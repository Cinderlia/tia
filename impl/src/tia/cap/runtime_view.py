"""Runtime facts for the two requests a second-order case compares.

The trigger proves the read point on one request; the inject run reaches the
read page again after writing the payload. What the target actually did on
each request (executed SQL, rows it returned, executed lines, tag-flow hits)
is the only difference a later stage can reason about, so both snapshots are
kept as raw as the tools reported them and rendered side by side.

This module does no interpretation: it truncates long strings, computes the
mechanical set difference of executed file:line points, and prints the rest.
Anything app-specific stays out of it, so the same block works for any target
whose SQL probe and opcode trace produce facts.
"""

from __future__ import annotations

import json
from typing import Any

MAX_SQL = 600
MAX_ROWS = 4
MAX_HITS = 20
MAX_POINTS = 80


def _statement(item: dict[str, Any]) -> dict[str, Any]:
    rows = item.get("rows")
    kept: list[Any] = []
    if isinstance(rows, list):
        for row in rows[:MAX_ROWS]:
            if isinstance(row, (list, tuple)):
                kept.append([str(value) if value is not None else None for value in row])
            elif isinstance(row, dict):
                kept.append({str(key): value for key, value in row.items()})
            else:
                kept.append(row)
    return {
        "file": str(item.get("file") or item.get("target_file") or ""),
        "line": item.get("line") or item.get("target_line") or 0,
        "sql": str(item.get("sql") or "")[:MAX_SQL],
        "row_count": item.get("row_count"),
        "rows": kept,
    }


def snapshot(
    *,
    url: str = "",
    method: str = "",
    http: dict[str, Any] | None = None,
    statements: list[dict[str, Any]] | None = None,
    trace: dict[str, Any] | None = None,
    hits: list[str] | None = None,
) -> dict[str, Any]:
    """One request as the target ran it, with no rows dropped on the floor."""
    executed: list[str] = []
    for entry in (trace or {}).get("entries") or []:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("file") or "")
        line = entry.get("line")
        if name and line:
            point = f"{name}:{line}"
            if point not in executed:
                executed.append(point)
    facts: dict[str, Any] = {
        "url": str(url or ""),
        "method": str(method or ""),
        "statements": [
            _statement(item) for item in statements or [] if isinstance(item, dict)
        ],
        "executed": executed,
        "hits": [str(hit)[:MAX_SQL] for hit in (hits or [])][:MAX_HITS],
    }
    if http:
        facts["http"] = {
            key: http[key] for key in ("status", "bytes") if http.get(key) is not None
        }
    return facts


def _render_run(title: str, facts: dict[str, Any]) -> list[str]:
    lines = [f"{title}: {facts.get('method', '')} {facts.get('url', '')}".rstrip()]
    http = facts.get("http") or {}
    if http:
        lines.append(
            "  http: " + ", ".join(f"{key}={value}" for key, value in http.items())
        )
    for item in facts.get("statements") or []:
        lines.append(
            f"  sql {item.get('file')}:{item.get('line')} "
            f"rows={item.get('row_count')}: {item.get('sql')}"
        )
        if item.get("rows"):
            lines.append(
                "    rows: "
                + json.dumps(item["rows"], ensure_ascii=False, default=str)[:600]
            )
    for hit in facts.get("hits") or []:
        lines.append(f"  tag flow: {hit}")
    points = facts.get("executed") or []
    if points:
        shown = points[:MAX_POINTS]
        suffix = "" if len(points) <= MAX_POINTS else f" (+{len(points) - MAX_POINTS} more)"
        lines.append("  executed points: " + ", ".join(shown) + suffix)
    return lines


def render_diff(
    baseline: dict[str, Any] | None,
    inject: dict[str, Any] | None,
) -> str:
    """Both runs side by side, plus the points only one of them executed."""
    if not baseline and not inject:
        return ""
    parts: list[str] = []
    if baseline:
        parts.extend(_render_run("BASELINE RUN (the trigger's read request)", baseline))
    if inject:
        parts.extend(_render_run("INJECT RUN (this case's read request)", inject))
    baseline_points = set((baseline or {}).get("executed") or [])
    inject_points = set((inject or {}).get("executed") or [])
    only_baseline = [
        point for point in (baseline or {}).get("executed") or [] if point not in inject_points
    ]
    only_inject = [
        point for point in (inject or {}).get("executed") or [] if point not in baseline_points
    ]
    if only_baseline:
        parts.append(
            "executed only in the baseline: " + ", ".join(only_baseline[:MAX_POINTS])
        )
    if only_inject:
        parts.append(
            "executed only in the inject run: " + ", ".join(only_inject[:MAX_POINTS])
        )
    return "\n".join(parts)
