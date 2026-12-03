#!/usr/bin/env python3
"""Build the offline sink -> endpoint map used as a hint by the agents.

Not part of the agent runtime.  Inputs are the noir catalogue (filtered by
tools/noir-prober) and the navi chains; for every catalogue endpoint it sends
one GET per batch of sink files with the opcode tracer directed at those files,
then records which sink locations that request actually executed.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

from tia.ad.http import HttpClient
from tia.ad.login import login
from tia.ad.opcode_trace import OpcodeTraceAdapter, TraceRequest, TraceTarget
from tia.inf.accounts import load_accounts, pick_account

BATCH = 16
_SINK = re.compile(r"^(?P<file>[^:\s]+):(?P<line>\d+)")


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


def endpoints_from(path: Path) -> list[dict[str, Any]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"cannot read endpoints: {exc}", file=sys.stderr)
        return []
    items = data.get("endpoints") if isinstance(data, dict) else data
    return [item for item in items or [] if isinstance(item, dict) and item.get("url")]


def query_values(endpoint: dict[str, Any]) -> dict[str, str]:
    params = endpoint.get("params")
    values: dict[str, str] = {}
    if isinstance(params, dict):
        for group in ("get", "query"):
            for item in params.get(group) or []:
                if isinstance(item, dict) and item.get("name"):
                    values[str(item["name"])] = str(item.get("value") or "")
    elif isinstance(params, list):
        for item in params:
            if isinstance(item, dict) and item.get("name"):
                values[str(item["name"])] = str(item.get("value") or "")
    return values


def executed_lines(raw: str) -> dict[str, set[int]]:
    hits: dict[str, set[int]] = defaultdict(set)
    for line in raw.splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        file_name = str(item.get("file") or "")
        try:
            number = int(item.get("line") or 0)
        except (TypeError, ValueError):
            continue
        if file_name and number:
            hits[file_name].add(number)
    return dict(hits)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--navi", required=True, type=Path, help="navi root with one directory per chain")
    parser.add_argument("--endpoints", required=True, type=Path, help="noir-prober output JSON")
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--base-url", default="")
    parser.add_argument("--account", default="", help="account label used for the sweep")
    parser.add_argument("--accounts", type=Path, default=None)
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
    if args.account and args.accounts:
        catalog = load_accounts(args.accounts)
        entry = pick_account(catalog, base_url=args.base_url, label=args.account)
        if entry is not None:
            result = login(entry)
            if result.ok:
                cookies = result.cookies
                account = entry.label
            else:
                print(f"login failed: {result.reason}", file=sys.stderr)

    adapter = OpcodeTraceAdapter()
    client = HttpClient(timeout=args.timeout)
    mapping: dict[str, list[dict[str, Any]]] = defaultdict(list)
    endpoints = endpoints_from(args.endpoints)[: args.max_endpoints]
    requests = 0
    for index, endpoint in enumerate(endpoints):
        url = str(endpoint.get("url") or "")
        values = query_values(endpoint)
        for batch_index, batch in enumerate(batches):
            targets = tuple(
                TraceTarget(file=name, line_from=max(0, min(sinks[name]) - 5), line_to=max(sinks[name]) + 5)
                for name in batch
            )
            name = f"map-{index}-{batch_index}.log"
            try:
                adapter.arm(TraceRequest(output=name, targets=targets, max_lines=4000))
            except Exception as exc:  # noqa: BLE001 - offline helper
                print(f"trace arm failed: {exc}", file=sys.stderr)
                continue
            response = None
            try:
                response = client.fetch("GET", url, params=values, cookies=cookies, max_bytes=2048)
                raw = adapter.read_output(name) or ""
            except Exception as exc:  # noqa: BLE001 - offline helper
                print(f"request failed {url}: {exc}", file=sys.stderr)
                raw = ""
            finally:
                adapter.disarm()
            requests += 1
            hits = executed_lines(raw)
            for file_name in batch:
                executed = hits.get(file_name) or set()
                for line in sorted(sinks[file_name]):
                    if line in executed or line - 1 in executed or line + 1 in executed:
                        key = f"{file_name}:{line}"
                        mapping[key].append(
                            {
                                "url": url,
                                "method": "GET",
                                "params": values,
                                "account": account,
                                "status": int(getattr(response, "status", 0) or 0),
                                "executed": f"{file_name}:{line}",
                                "hits": len([n for n in executed if abs(n - line) <= 1]),
                            }
                        )

    for items in mapping.values():
        items.sort(key=lambda item: (-int(item.get("hits") or 0), str(item.get("url") or "")))
    unmatched = [f"{file}:{line}" for file, lines in sinks.items() for line in sorted(lines) if f"{file}:{line}" not in mapping]
    payload = {
        "app": str(args.navi),
        "built_at": __import__("datetime").datetime.now().astimezone().isoformat(timespec="seconds"),
        "account": account,
        "endpoints": len(endpoints),
        "requests": requests,
        "sinks": dict(mapping),
        "unmatched": unmatched,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"mapped {len(mapping)}/{sum(len(v) for v in sinks.values())} sinks with {requests} requests -> {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
