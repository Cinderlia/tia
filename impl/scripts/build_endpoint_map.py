#!/usr/bin/env python3
"""Build the offline sink -> endpoint map used as a hint by the agents.

Not part of the agent runtime.  The pipeline is self-contained:

1. scan the app with noir (or reuse an existing --noir-json),
2. log in once through the TIA account catalogue, taking the richest account,
3. keep every endpoint the catalogue found (no body based filtering: an
   empty response is still a live endpoint, the tracer decides),
4. fill the tokens a page hands out (hidden inputs, meta tags, script vars)
   into the requests that need them,
5. for every endpoint send one GET/POST per batch of sink files with the
   opcode tracer directed at those files, and record which sink location that
   request actually executed.

Everything happens in the container, where noir and the PHP extension live.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import string
import subprocess
import sys
import tempfile
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urljoin

from tia.ad.http import HttpClient
from tia.ad.login import login
from tia.ad.opcode_trace import (
    PROBE_HEADER,
    PROBE_ID_LEN,
    OpcodeTraceAdapter,
    TraceRequest,
    TraceTarget,
)
from tia.inf.accounts import Account, load_accounts

BATCH = 16
_SKIP_URL = re.compile(r"log(?:_?out|off)|sign_?out|quit", re.IGNORECASE)
_SINK = re.compile(r"^(?P<file>[^:\s]+):(?P<line>\d+)")
_TRACE_LINE = re.compile(r"^(?P<file>[^|\s]+?):(?P<line>\d+)\s*\|")
_PROBER = Path(__file__).resolve().parent.parent / "tools" / "noir-prober" / "noir_prober.py"
_FORM = re.compile(r"<form\b[^>]*>(.*?)</form>", re.IGNORECASE | re.DOTALL)
_FORM_ACTION = re.compile(r"""action\s*=\s*["']([^"']*)["']""", re.IGNORECASE)
_INPUT = re.compile(r"<input\b[^>]*>", re.IGNORECASE)
_ATTR = re.compile(r"""([\w:-]+)\s*=\s*["']([^"']*)["']""")
_TOKEN_NAME = re.compile(
    r"(?:^|[_\-])(?:nonce|csrf|xsrf|token|authenticity|security)(?:$|[_\-])"
    r"|nonce|csrf|xsrf|authenticity_token|requestverificationtoken",
    re.IGNORECASE,
)
_META_CSRF = re.compile(
    r"""<meta\b[^>]*name\s*=\s*["'](?:csrf[-_]?token|_token|xsrf[-_]?token)["'][^>]*content\s*=\s*["']([^"']+)["']""",
    re.IGNORECASE,
)
_JS_TOKEN = re.compile(
    r"""(?:nonce|csrf(?:Token|Nonce)?|xsrf(?:Token)?)\s*["']?\s*[:=]\s*["']([A-Za-z0-9_\-]{6,})["']""",
    re.IGNORECASE,
)


def harvested_tokens(html: str) -> dict[str, str]:
    """Token-ish values a page hands out, keyed by their field name."""

    tokens: dict[str, str] = {}
    for input_match in _INPUT.finditer(html or ""):
        attrs = {key.lower(): value for key, value in _ATTR.findall(input_match.group(0))}
        name = attrs.get("name") or ""
        value = attrs.get("value") or ""
        if name and value and _TOKEN_NAME.search(name):
            tokens.setdefault(name, value)
    for match in _META_CSRF.finditer(html or ""):
        tokens.setdefault("csrf-token", match.group(1))
    for match in _JS_TOKEN.finditer(html or ""):
        tokens.setdefault("js-nonce", match.group(1))
    for anchor in re.finditer(r"<a\b[^>]*>", html or "", re.IGNORECASE):
        attrs = {key.lower(): value for key, value in _ATTR.findall(anchor.group(0))}
        for key in ("data-nonce", "data-security", "data-token", "rel"):
            value = attrs.get(key) or ""
            if len(value) >= 8 and re.fullmatch(r"[A-Za-z0-9_\-]+", value):
                tokens.setdefault("__nonce__", value)
                break
    return tokens


def fill_tokens(values: dict[str, str], pool: dict[str, str]) -> dict[str, str]:
    """Give the request the token values the page produced, never overwriting input."""

    out = dict(values)
    lowered = {key.lower() for key in out}
    for name, value in pool.items():
        key = name
        if not key or not value or key == "__nonce__":
            continue
        if key in out:
            continue
        out[key] = value
        lowered.add(key.lower())
    # A page may hand out the nonce only through a link attribute; fill the
    # empty token-named field with it.
    for key, value in list(out.items()):
        if value:
            continue
        if _TOKEN_NAME.search(key) and pool.get("__nonce__"):
            out[key] = pool["__nonce__"]
    return out


def menu_links(html: str, page_url: str) -> list[str]:
    """Admin menu links that point at a sub-page (``admin.php?page=…`` and friends)."""

    out: list[str] = []
    seen: set[str] = set()
    for href in re.findall(r"""href=["']([^"']+)["']""", html):
        href = href.replace("&#038;", "&").replace("&amp;", "&")
        if "page=" not in href and "action=" not in href:
            continue
        url = urljoin(page_url, href)
        if url in seen:
            continue
        seen.add(url)
        out.append(url)
    return out


def form_templates(html: str, page_url: str) -> list[tuple[str, dict[str, str]]]:
    """Every form on the page as (absolute action, fields the browser would send)."""

    out: list[tuple[str, dict[str, str]]] = []
    for match in _FORM.finditer(html or ""):
        block = match.group(0)
        action_match = _FORM_ACTION.search(block)
        action = (action_match.group(1) if action_match else "").strip() or page_url
        action = urljoin(page_url, action)
        fields: dict[str, str] = {}
        for input_match in _INPUT.finditer(block):
            attrs = {key.lower(): value for key, value in _ATTR.findall(input_match.group(0))}
            name = attrs.get("name")
            kind = (attrs.get("type") or "text").lower()
            if not name or kind in {"submit", "button", "image", "reset", "file"}:
                continue
            fields.setdefault(name, attrs.get("value", ""))
        if fields:
            out.append((action, fields))
    return out


def sinks_from_navi(root: Path) -> dict[str, set[int]]:
    """Every sink file in every chain, with the sink lines kept for the trace window."""

    found: dict[str, set[int]] = defaultdict(set)
    for graph in sorted(root.glob("*/taint-analysis-graphs.json")):
        try:
            data = json.loads(graph.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        for sink in data.get("sinks") or []:
            text = sink.get("sink") if isinstance(sink, dict) else str(sink)
            match = _SINK.match(str(text or "").strip())
            if match:
                found[match.group("file")].add(int(match.group("line")))
    return dict(found)


def highest_account(accounts: list[Account], base_url: str) -> Account | None:
    """The sweep wants the richest session, not the least-privileged one."""

    scoped = [
        account
        for account in accounts
        if not base_url or account.url_prefix.startswith(base_url.rstrip("/") + "/")
    ]
    if not scoped:
        return None
    return sorted(
        scoped,
        key=lambda account: (
            -len(account.roles),
            -len(" ".join(account.roles)),
            account.label,
        ),
    )[0]


def cookie_header(cookies: dict[str, str]) -> str:
    return "; ".join(f"{name}={value}" for name, value in sorted(cookies.items()))


def scan(app: Path, base_url: str, output: Path) -> bool:
    command = [
        "noir",
        "scan",
        ".",
        "-f",
        "json",
        "-o",
        str(output),
        "-u",
        base_url,
        "--no-color",
        "--no-spinner",
        "--no-log",
    ]
    result = subprocess.run(command, cwd=app, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        print(f"noir failed: {result.stderr.strip()[:400]}", file=sys.stderr)
    return result.returncode == 0 and output.exists()


def probe(noir_json: Path, cookie: str, timeout: float, workdir: Path) -> list[dict[str, Any]]:
    """Run the bundled prober and return its kept endpoints."""

    output = workdir / "probed"
    command = [
        sys.executable,
        str(_PROBER),
        str(noir_json),
        "-o",
        str(output),
        "--timeout",
        str(int(timeout)),
    ]
    if cookie:
        command.extend(["--cookie", cookie])
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        print(f"prober failed: {result.stderr.strip()[:400]}", file=sys.stderr)
        return []
    kept = output / noir_json.name
    try:
        data = json.loads(kept.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"cannot read prober output: {exc}", file=sys.stderr)
        return []
    return [item for item in data.get("endpoints") or [] if isinstance(item, dict) and item.get("url")]


def _group(params: Any, *names: str) -> dict[str, str]:
    values: dict[str, str] = {}
    if isinstance(params, dict):
        for group in names:
            for item in params.get(group) or []:
                if isinstance(item, dict) and item.get("name"):
                    values[str(item["name"])] = str(item.get("value") or "")
    elif isinstance(params, list) and names and names[0] in {"get", "query"}:
        for item in params:
            if isinstance(item, dict) and item.get("name"):
                values[str(item["name"])] = str(item.get("value") or "")
    return values


def attempts(endpoint: dict[str, Any]) -> list[tuple[str, dict[str, str], dict[str, str]]]:
    """GET the page, and POST the form values when the catalogue has any."""

    params = endpoint.get("params")
    get_values = {**_group(params, "get"), **_group(params, "query")}
    post_values = _group(params, "post")
    tries = [("GET", get_values, {})]
    if post_values:
        tries.append(("POST", {}, post_values))
    return tries


def _tokens_from_forms(templates: list[dict[str, Any]]) -> dict[str, str]:
    pool: dict[str, str] = {}
    for template in templates:
        for name, value in (template.get("fields") or {}).items():
            if value and _TOKEN_NAME.search(name):
                pool.setdefault(name, value)
    return pool


def executed_lines(raw: str) -> dict[str, set[int]]:
    hits: dict[str, set[int]] = defaultdict(set)
    for line in raw.splitlines():
        match = _TRACE_LINE.match(line.strip())
        if not match:
            continue
        hits[match.group("file")].add(int(match.group("line")))
    return dict(hits)


def _same_file(executed: str, sink_file: str) -> bool:
    return executed == sink_file or executed.endswith("/" + sink_file)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--navi", required=True, type=Path, help="navi root with one directory per chain")
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--app", type=Path, default=None, help="app root to scan with noir")
    parser.add_argument("--noir-json", type=Path, default=None, help="reuse an existing noir scan")
    parser.add_argument("--accounts", type=Path, default=None)
    parser.add_argument("--account", default="", help="force an account label instead of the richest")
    parser.add_argument("--prober", type=Path, default=_PROBER)
    parser.add_argument("--probed-json", type=Path, default=None, help="reuse an existing noir-prober output")
    parser.add_argument("--prober-filter", action="store_true", help="only probe endpoints the bundled prober kept")
    parser.add_argument("--max-endpoints", type=int, default=0, help="0 means every endpoint")
    parser.add_argument("--url-filter", default="", help="only endpoints whose url matches this regex")
    parser.add_argument("--timeout", type=float, default=30.0)
    args = parser.parse_args()

    sinks = sinks_from_navi(args.navi)
    if not sinks:
        print("no sinks found under navi", file=sys.stderr)
        return 1
    files = sorted(sinks)
    batches = [files[i : i + BATCH] for i in range(0, len(files), BATCH)]

    cookies: dict[str, str] = {}
    account = ""
    if args.accounts:
        accounts = load_accounts(args.accounts)
        entry = None
        if args.account:
            entry = next((item for item in accounts if item.label == args.account), None)
        else:
            entry = highest_account(accounts, args.base_url)
        if entry is not None:
            result = login(entry)
            if result.ok:
                cookies = result.cookies
                account = entry.label
            else:
                print(f"login failed ({entry.label}): {result.reason}", file=sys.stderr)

    with tempfile.TemporaryDirectory(prefix="endpoint-map-") as tmp:
        workdir = Path(tmp)
        noir_json = args.noir_json
        if noir_json is None:
            if args.app is None:
                print("either --noir-json or --app is required", file=sys.stderr)
                return 2
            noir_json = workdir / "noir.json"
            if not scan(args.app, args.base_url, noir_json):
                return 3
        print(f"noir: {len(json.loads(noir_json.read_text(encoding='utf-8')).get('endpoints') or [])} endpoints")
        if args.probed_json is not None:
            kept = json.loads(args.probed_json.read_text(encoding="utf-8")).get("endpoints") or []
        elif args.prober_filter:
            kept = probe(noir_json, cookie_header(cookies), args.timeout, workdir)
        else:
            kept = json.loads(noir_json.read_text(encoding="utf-8")).get("endpoints") or []
        url_filter = re.compile(args.url_filter) if args.url_filter else None
        endpoints = [
            item
            for item in kept
            if not _SKIP_URL.search(str(item.get("url") or ""))
            and (url_filter is None or url_filter.search(str(item.get("url") or "")))
        ]
        if args.max_endpoints:
            endpoints = endpoints[: args.max_endpoints]
        print(f"scanning {len(endpoints)} endpoints (account={account or 'anonymous'})")

        adapter = OpcodeTraceAdapter()
        client = HttpClient(timeout=args.timeout)
        forms: dict[str, dict[str, Any]] = {}
        by_action: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for endpoint in endpoints:
            page_url = str(endpoint.get("url") or "")
            try:
                page = client.fetch("GET", page_url, cookies=cookies, max_bytes=None)
            except Exception:  # noqa: BLE001 - offline helper
                continue
            if page.status != 200 or "text/html" not in page.content_type:
                continue
            for action, fields in form_templates(page.body, page_url):
                forms.setdefault(page_url, {"action": action, "fields": fields})
                by_action[action].append({"fields": fields, "form_page": page_url})
        print(f"forms harvested from {len(forms)} pages, {len(by_action)} submission actions")

        # Admin-menu pages register their form page at runtime, so the plugin
        # settings page (admin.php?page=<slug>) is not in noir. Every menu link
        # is fetched once: its forms tell which POST endpoint accepts its nonce.
        admin_root = urljoin(str(args.base_url or "").rstrip("/") + "/", "wp-admin/")
        if args.base_url:
            try:
                home = client.fetch("GET", admin_root, cookies=cookies, max_bytes=None)
            except Exception:  # noqa: BLE001 - offline helper
                home = None
            if home is not None and home.status == 200:
                menu_urls = [
                    url
                    for url in menu_links(home.body, admin_root)
                    if url.startswith(admin_root)
                ]
                for menu_url in menu_urls[:80]:
                    try:
                        page = client.fetch("GET", menu_url, cookies=cookies, max_bytes=None)
                    except Exception:  # noqa: BLE001 - offline helper
                        continue
                    if page.status != 200 or "text/html" not in page.content_type:
                        continue
                    for action, fields in form_templates(page.body, menu_url):
                        forms.setdefault(menu_url, {"action": action, "fields": fields})
                        by_action[action].append({"fields": fields, "form_page": menu_url})
                print(
                    f"menu pages: {len(menu_urls[:80])} fetched, "
                    f"{len(by_action)} submission actions total"
                )
        page_tokens: dict[str, dict[str, str]] = {}
        page_status: dict[str, int] = {}
        for endpoint in endpoints:
            page_url = str(endpoint.get("url") or "")
            try:
                page = client.fetch("GET", page_url, cookies=cookies, max_bytes=None)
            except Exception:  # noqa: BLE001 - offline helper
                continue
            page_status[page_url] = int(page.status)
            if page.status == 200 and page.body:
                page_tokens[page_url] = harvested_tokens(page.body)

        mapping: dict[str, list[dict[str, Any]]] = defaultdict(list)
        requests = 0
        for index, endpoint in enumerate(endpoints):
            url = str(endpoint.get("url") or "")
            pool = {**page_tokens.get(url, {}), **_tokens_from_forms(by_action.get(url) or [])}
            for method, query, form in attempts(endpoint):
                candidates: list[tuple[str, dict[str, str], str]] = []
                if method == "POST":
                    query = {}
                    filled = fill_tokens({key: value for key, value in (form or {}).items() if value}, pool)
                    for template in (by_action.get(url) or [])[:8]:
                        candidates.append(
                            (url, {**template["fields"], **filled}, str(template.get("form_page") or ""))
                        )
                if not candidates:
                    candidates = [(url, form or {}, "")]
                candidate_hits = 0
                for post_url, post_form, form_page in candidates[:20]:
                    if candidate_hits >= 20:
                        break
                    form = post_form
                    for batch_index, batch in enumerate(batches):
                        targets = tuple(
                            TraceTarget(
                                file=name,
                                line_from=max(0, min(sinks[name]) - 5),
                                line_to=max(sinks[name]) + 5,
                            )
                            for name in batch
                        )
                        probe_id = "".join(
                            random.choices(
                                string.ascii_lowercase + string.digits, k=PROBE_ID_LEN
                            )
                        )
                        try:
                            adapter.arm_probe(
                                probe_id,
                                TraceRequest(output=probe_id, targets=targets, max_lines=4000),
                            )
                        except Exception as exc:  # noqa: BLE001 - offline helper
                            print(f"trace arm failed: {exc}", file=sys.stderr)
                            continue
                        request_headers = {PROBE_HEADER: probe_id}
                        if form:
                            request_headers["Content-Type"] = (
                                "application/x-www-form-urlencoded"
                            )
                        response = None
                        try:
                            response = client.fetch(
                                method,
                                post_url,
                                params=query,
                                body=urlencode(form) if form else None,
                                headers=request_headers,
                                cookies=cookies,
                                max_bytes=2048,
                            )
                            if "wp-login.php" in str(getattr(response, "final_url", "")) and account and args.accounts:
                                entry = next(item for item in accounts if item.label == account)
                                again = login(entry)
                                if again.ok:
                                    cookies = again.cookies
                                    response = client.fetch(
                                        method,
                                        post_url,
                                        params=query,
                                        body=urlencode(form) if form else None,
                                        headers=request_headers,
                                        cookies=cookies,
                                        max_bytes=2048,
                                    )
                            raw = adapter.read_probe(probe_id).text or ""
                        except Exception as exc:  # noqa: BLE001 - offline helper
                            print(f"request failed {url}: {exc}", file=sys.stderr)
                            raw = ""
                        finally:
                            adapter.disarm_probe(probe_id)
                        requests += 1
                        hits = executed_lines(raw)
                        if os.environ.get("TIA_MAP_DEBUG"):
                            print(f"debug {index} {method} batch={batch_index} url={post_url} form_page={form_page} status={getattr(response, 'status', 0)} lines={len(raw.splitlines())} files={list(hits)[:2]}")
                        for file_name in batch:
                            executed: set[int] = set()
                            for path, lines in hits.items():
                                if _same_file(path, file_name):
                                    executed |= lines
                            if not executed:
                                continue
                            candidate_hits += 1
                            mapping[file_name].append(
                                {
                                    "url": post_url,
                                    "form_page": form_page,
                                    "method": method,
                                    "params": {**query, **form},
                                    "account": account,
                                    "status": int(getattr(response, "status", 0) or 0),
                                    "lines": sorted(executed)[:20],
                                    "hits": len(executed),
                                }
                            )

    for items in mapping.values():
        items.sort(key=lambda item: (-int(item.get("hits") or 0), str(item.get("url") or "")))
    unmatched = [
        f"{file}:{line}"
        for file, lines in sinks.items()
        for line in sorted(lines)
        if not any(line in (item.get("lines") or []) for item in mapping.get(file, []))
    ]
    payload = {
        "app": args.base_url,
        "built_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "account": account,
        "endpoints": len(endpoints),
        "requests": requests,
        "sinks": dict(mapping),
        "unmatched": unmatched,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(
        f"mapped {len(mapping)}/{len(sinks)} sink files "
        f"from {len(endpoints)} endpoints in {requests} requests -> {args.output}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
