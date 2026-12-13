"""Turn a katana crawl into a deduplicated manifest of endpoints and forms.

The crawler emits one record per request, so a page reached through different
session tokens (`?ceid=...`) or different resource ids (`?products_id=1`) shows
up many times.  The manifest keeps one entry per logical endpoint/form and
records which parameters are volatile (session/csrf tokens) so a later stage
does not tag them.

Usage::

    python -m tia.cap.crawl_manifest --input crawl.jsonl --json-out manifest.json
"""

from __future__ import annotations

import argparse
import json
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

_TOKEN_RE = re.compile(r"^[A-Za-z0-9+/=_\-]{16,}$")
_MAX_SAMPLES = 3
_UBIQUITOUS_RATIO = 0.8
_MIN_ENTROPY = 3.5


def shannon_entropy(text: str) -> float:
    """Return the Shannon entropy of *text* in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def looks_random(value: str) -> bool:
    """Guess whether *value* is a generated token rather than a resource id."""
    if not _TOKEN_RE.match(value):
        return False
    has_digit = any(char.isdigit() for char in value)
    has_alpha = any(char.isalpha() for char in value)
    return has_digit and has_alpha and shannon_entropy(value) >= _MIN_ENTROPY


def _path_and_query(endpoint: str) -> tuple[str, dict[str, list[str]]]:
    parts = urlsplit(endpoint)
    path = re.sub(r"/{2,}", "/", parts.path or "/")
    query: dict[str, list[str]] = {}
    for name, value in parse_qsl(parts.query, keep_blank_values=True):
        query.setdefault(name, []).append(value)
    return path, query


def _is_static(path: str) -> bool:
    return Path(path).suffix.lower() in {
        ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
        ".woff", ".woff2", ".ttf", ".eot", ".map", ".pdf", ".zip",
    }


def _cookie_tokens(records: list[dict[str, Any]]) -> tuple[set[str], set[str]]:
    """Return the cookie names and values the crawl observed in Set-Cookie."""
    names: set[str] = set()
    values: set[str] = set()
    for record in records:
        headers = (record.get("response") or {}).get("headers") or {}
        if not isinstance(headers, dict):
            continue
        for key, raw in headers.items():
            if str(key).lower() != "set-cookie":
                continue
            chunks = raw if isinstance(raw, list) else [raw]
            for chunk in chunks:
                for line in str(chunk).split("\n"):
                    first = line.split(";")[0].strip()
                    if "=" not in first:
                        continue
                    name, value = first.split("=", 1)
                    if name.strip() and value.strip():
                        names.add(name.strip())
                        values.add(value.strip())
    return names, values


def _form_path(action: str) -> str:
    return urlsplit(action).path or "/"


def load_records(path: Path) -> list[dict[str, Any]]:
    """Read katana JSONL records from *path*."""
    records: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(record, dict) and "request" in record:
                records.append(record)
    return records


def _page_observations(
    records: list[dict[str, Any]],
) -> tuple[dict[str, set[str]], dict[str, dict[str, set[str]]]]:
    """Collect, per parameter name, the paths it appears on and its values."""
    name_paths: dict[str, set[str]] = {}
    name_values: dict[str, dict[str, set[str]]] = {}
    for record in records:
        endpoint = str((record.get("request") or {}).get("endpoint") or "")
        if not endpoint:
            continue
        path, query = _path_and_query(endpoint)
        for name, values in query.items():
            name_paths.setdefault(name, set()).add(path)
            bucket = name_values.setdefault(name, {}).setdefault(path, set())
            bucket.update(values[:5])
    return name_paths, name_values


def find_volatile_params(
    records: list[dict[str, Any]], cookie_names: set[str] | None = None
) -> dict[str, list[str]]:
    """Return the parameter names that look like session or CSRF tokens."""
    observed_names, observed_values = _cookie_tokens(records)
    cookies = {name.lower() for name in (cookie_names or set())} | {
        name.lower() for name in observed_names
    }
    name_paths, name_values = _page_observations(records)
    total_paths = {
        path
        for record in records
        for path in [_path_and_query(str((record.get("request") or {}).get("endpoint") or ""))[0]]
        if not _is_static(path)
    }
    volatile: list[str] = []
    for name in sorted(name_paths):
        if name.lower() in cookies:
            volatile.append(name)
            continue
        paths = name_paths[name]
        buckets = name_values.get(name, {})
        values = [value for bucket in buckets.values() for value in bucket]
        if not values:
            continue
        if any(value in observed_values for value in values):
            volatile.append(name)
            continue
        random_values = {value for value in values if looks_random(value)}
        spread = {path for path, bucket in buckets.items() if bucket & random_values}
        if len(spread) >= 2:
            volatile.append(name)
            continue
        if len(paths) / max(len(total_paths), 1) >= _UBIQUITOUS_RATIO and any(
            len(bucket) >= 2 for bucket in buckets.values()
        ) and random_values:
            volatile.append(name)
    return {"volatile": volatile}


def _param_entry(
    name: str, volatile: set[str], samples: list[str], where: str
) -> dict[str, Any]:
    return {
        "name": name,
        "volatile": name in volatile,
        "where": where,
        "samples": samples[:_MAX_SAMPLES],
        "occurrences": len(samples),
    }


def build_manifest(
    records: list[dict[str, Any]],
    cookie_names: set[str] | None = None,
    path_prefix: str = "",
    session: str = "",
) -> dict[str, Any]:
    """Deduplicate *records* into pages and forms keyed by logical identity."""
    volatile = set(find_volatile_params(records, cookie_names)["volatile"])
    pages: dict[tuple[str, str, tuple[str, ...]], dict[str, Any]] = {}
    forms: dict[tuple[str, str, str, tuple[str, ...]], dict[str, Any]] = {}

    for record in records:
        request = record.get("request") or {}
        response = record.get("response") or {}
        endpoint = str(request.get("endpoint") or "")
        method = str(request.get("method") or "GET").upper()
        if not endpoint or int(response.get("status_code") or 200) >= 400:
            continue
        path, query = _path_and_query(endpoint)
        if _is_static(path) or (path_prefix and not path.startswith(path_prefix)):
            continue
        query_names = tuple(sorted(name for name in query if name not in volatile))
        page_key = (method, path, query_names)
        page = pages.get(page_key)
        if page is None:
            pages[page_key] = {
                "kind": "page",
                "method": method,
                "path": path,
                "url": endpoint,
                "params": {
                    name: _param_entry(name, volatile, list(values), "query")
                    for name, values in query.items()
                },
                "occurrences": 1,
            }
        else:
            page["occurrences"] += 1
            page["url"] = min(str(page["url"]), endpoint)
            for name, values in query.items():
                entry = page["params"].get(name)
                if entry is None:
                    page["params"][name] = _param_entry(name, volatile, list(values), "query")
                else:
                    entry["occurrences"] += len(values)
                    entry["samples"] = (entry["samples"] + list(values))[:_MAX_SAMPLES]

        for form in response.get("forms") or []:
            if not isinstance(form, dict):
                continue
            action = str(form.get("action") or endpoint)
            form_fields = [str(name) for name in (form.get("parameters") or []) if str(name)]
            field_names = tuple(sorted(set(name for name in form_fields if name not in volatile)))
            form_method = str(form.get("method") or method).upper()
            enctype = str(form.get("enctype") or "application/x-www-form-urlencoded")
            form_key = (form_method, _form_path(action), enctype, field_names)
            entry = forms.get(form_key)
            if entry is None:
                forms[form_key] = {
                    "kind": "form",
                    "method": form_method,
                    "path": _form_path(action),
                    "action": action,
                    "enctype": enctype,
                    "params": {
                        name: _param_entry(name, volatile, [], "form")
                        for name in form_fields
                    },
                    "occurrences": 1,
                }
            else:
                entry["occurrences"] += 1
                for name in form_fields:
                    entry["params"].setdefault(name, _param_entry(name, volatile, [], "form"))

    return {
        "session": session,
        "path_prefix": path_prefix,
        "volatile": sorted(volatile),
        "pages": [pages[key] for key in sorted(pages, key=lambda item: (item[1], item[0], item[2]))],
        "forms": [forms[key] for key in sorted(forms, key=lambda item: (item[1], item[0], item[2]))],
    }


def summarize(manifest: dict[str, Any]) -> str:
    """Return a one-line human summary of *manifest*."""
    volatile = ",".join(manifest.get("volatile") or []) or "-"
    return (
        f"pages={len(manifest.get('pages') or [])} "
        f"forms={len(manifest.get('forms') or [])} "
        f"volatile={volatile}"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True, help="katana JSONL file")
    parser.add_argument("--json-out", type=Path, help="write the manifest here")
    parser.add_argument("--cookie-names", default="", help="comma separated cookie names")
    parser.add_argument("--path-prefix", default="", help="only keep paths under this prefix")
    parser.add_argument("--session", default="", help="label of the crawl session")
    args = parser.parse_args(argv)
    cookies = {name.strip() for name in args.cookie_names.split(",") if name.strip()}
    records = load_records(args.input)
    manifest = build_manifest(
        records, cookies, path_prefix=args.path_prefix, session=args.session
    )
    if args.json_out:
        args.json_out.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(
        f"records={len(records)} session={args.session or '-'} "
        f"prefix={args.path_prefix or '-'} {summarize(manifest)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
