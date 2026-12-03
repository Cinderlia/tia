#!/usr/bin/env python3
"""Build the offline sink -> endpoint map used as a hint by the agents.

Not part of the agent runtime.  The pipeline is self-contained:

1. scan the app with noir (or reuse an existing --noir-json),
2. log in once through the TIA account catalogue, taking the richest account,
3. filter the catalogue with the bundled noir-prober (it keeps live pages),
4. for every kept endpoint send one GET per batch of sink files with the
   opcode tracer directed at those files, and record which sink location that
   request actually executed.

Everything happens in the container, where noir and the PHP extension live.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from tia.ad.http import HttpClient
from tia.ad.login import login
from tia.ad.opcode_trace import OpcodeTraceAdapter, TraceRequest, TraceTarget
from tia.inf.accounts import Account, load_accounts

BATCH = 16
_SKIP_URL = re.compile(r"log(?:_?out|off)|sign_?out|quit", re.IGNORECASE)
_SINK = re.compile(r"^(?P<file>[^:\s]+):(?P<line>\d+)")
_TRACE_LINE = re.compile(r"^(?P<file>[^|\s]+?):(?P<line>\d+)\s*\|")
_PROBER = Path(__file__).resolve().parent.parent / "tools" / "noir-prober" / "noir_prober.py"


def sinks_from_navi(root: Path) -> dict[str, set[int]]:
    """Every sink location in every chain: read sinks and write points alike."""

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
        tries.append(("POST", get_values, post_values))
    return tries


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
    parser.add_argument("--max-endpoints", type=int, default=200)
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
        endpoints = [
            item
            for item in probe(noir_json, cookie_header(cookies), args.timeout, workdir)
            if not _SKIP_URL.search(str(item.get("url") or ""))
        ][: args.max_endpoints]
        print(f"prober kept {len(endpoints)} endpoints (account={account or 'anonymous'})")

        adapter = OpcodeTraceAdapter()
        client = HttpClient(timeout=args.timeout)
        mapping: dict[str, list[dict[str, Any]]] = defaultdict(list)
        requests = 0
        prefix = f"map-{os.getpid()}-"
        for index, endpoint in enumerate(endpoints):
            url = str(endpoint.get("url") or "")
            for method, query, form in attempts(endpoint):
                for batch_index, batch in enumerate(batches):
                    targets = tuple(
                        TraceTarget(
                            file=name,
                            line_from=max(0, min(sinks[name]) - 5),
                            line_to=max(sinks[name]) + 5,
                        )
                        for name in batch
                    )
                    name = f"{prefix}{index}-{method}-{batch_index}.log"
                    adapter.delete_output(name)
                    try:
                        adapter.arm(TraceRequest(output=name, targets=targets, max_lines=4000))
                    except Exception as exc:  # noqa: BLE001 - offline helper
                        print(f"trace arm failed: {exc}", file=sys.stderr)
                        continue
                    response = None
                    try:
                        response = client.fetch(
                            method,
                            url,
                            params=query,
                            body=urlencode(form) if form else None,
                            cookies=cookies,
                            max_bytes=2048,
                        )
                        if getattr(response, "status", 0) == 302 and account and args.accounts:
                            entry = next(item for item in accounts if item.label == account)
                            again = login(entry)
                            if again.ok:
                                cookies = again.cookies
                                response = client.fetch(
                                    method,
                                    url,
                                    params=query,
                                    body=urlencode(form) if form else None,
                                    cookies=cookies,
                                    max_bytes=2048,
                                )
                        raw = adapter.read_output(name) or ""
                    except Exception as exc:  # noqa: BLE001 - offline helper
                        print(f"request failed {url}: {exc}", file=sys.stderr)
                        raw = ""
                    finally:
                        adapter.disarm()
                    requests += 1
                    hits = executed_lines(raw)
                    if os.environ.get("TIA_MAP_DEBUG"):
                        print(f"debug {index} {method} batch={batch_index} url={url} status={getattr(response, 'status', 0)} lines={len(raw.splitlines())} files={list(hits)[:2]}")
                    for file_name in batch:
                        executed: set[int] = set()
                        for path, lines in hits.items():
                            if _same_file(path, file_name):
                                executed |= lines
                        for line in sorted(sinks[file_name]):
                            if line in executed or line - 1 in executed or line + 1 in executed:
                                key = f"{file_name}:{line}"
                                mapping[key].append(
                                    {
                                        "url": url,
                                        "method": method,
                                        "params": {**query, **form},
                                        "account": account,
                                        "status": int(getattr(response, "status", 0) or 0),
                                        "executed": f"{file_name}:{line}",
                                        "hits": len([n for n in executed if abs(n - line) <= 1]),
                                    }
                                )

    for items in mapping.values():
        items.sort(key=lambda item: (-int(item.get("hits") or 0), str(item.get("url") or "")))
    unmatched = [
        f"{file}:{line}"
        for file, lines in sinks.items()
        for line in sorted(lines)
        if f"{file}:{line}" not in mapping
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
        f"mapped {len(mapping)}/{sum(len(v) for v in sinks.values())} sinks "
        f"from {len(endpoints)} endpoints in {requests} requests -> {args.output}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
