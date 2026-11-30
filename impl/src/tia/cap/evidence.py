"""Collect the raw probe output that surrounds a stored payload.

The probe (the sqlquery extension) reports every arm point that executed SQL
during one request.  Arming several points at once — the write line the injector
submitted through and the read lines the slice mentions — and filtering the
returned rows by the tag that is still alive gives the whole database row, not
just the predicate columns somebody guessed in advance.

Nothing here interprets the difference between the two runs: it only collects
verbatim material for I0.5 to read.
"""

from __future__ import annotations

import json
from typing import Any

MAX_TARGETS = 8
MAX_ROWS = 6


def _contains_tag(value: Any, tag: str) -> bool:
    if isinstance(value, dict):
        return any(_contains_tag(item, tag) for item in value.values())
    if isinstance(value, list):
        return any(_contains_tag(item, tag) for item in value)
    return tag in str(value)


def _row_text(row: Any, width: int = 1_200) -> str:
    return json.dumps(row, ensure_ascii=False, default=str)[:width]


def rows_as_dicts(columns: list[Any] | None, rows: list[Any] | None) -> list[dict[str, Any]]:
    """Turn list-shaped rows into dicts so columns and values line up."""
    names = [str(item) for item in (columns or [])]
    out: list[dict[str, Any]] = []
    for row in rows or []:
        if isinstance(row, dict):
            out.append(row)
        elif isinstance(row, list) and names:
            out.append(dict(zip(names, row, strict=False)))
    return out


def payload_rows(
    rows: list[Any], tag: str, columns: list[Any] | None = None
) -> list[dict[str, Any]]:
    """Rows whose values contain the tag — the payload's own stored row."""
    if not tag:
        return []
    return [row for row in rows_as_dicts(columns, rows) if _contains_tag(row, tag)]


def all_rows(queries: list[Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for query in queries:
        if not isinstance(query, dict):
            continue
        for row in query.get("rows") or []:
            if isinstance(row, dict):
                rows.append(row)
    return rows


def evidence_text(
    *,
    trigger_read_sql: str = "",
    trigger_rows: list[Any] | None = None,
    write_statements: list[str] | None = None,
    probe_queries: list[Any] | None = None,
    tag: str = "",
) -> str:
    """Verbatim blocks: what the success run read, what the failure run did."""
    parts: list[str] = []
    if trigger_read_sql:
        parts.append("== read SQL the successful run executed ==\n" + trigger_read_sql[:2_000])
    if trigger_rows:
        parts.append(
            "== rows the successful run returned ==\n"
            + "\n".join(_row_text(row) for row in trigger_rows[:MAX_ROWS])
        )
    if write_statements:
        parts.append(
            "== write SQL the failure run executed ==\n"
            + "\n".join(sql[:800] for sql in write_statements[:4])
        )
    if probe_queries:
        lines: list[str] = []
        for query in probe_queries[:MAX_TARGETS]:
            if not isinstance(query, dict):
                continue
            lines.append(f"-- {query.get('sql', '')[:600]}")
            for row in (query.get("rows") or [])[:MAX_ROWS]:
                lines.append(_row_text(row))
        if lines:
            parts.append("== probe output of the failed request (verbatim) ==\n" + "\n".join(lines))
    tagged = payload_rows(all_rows(probe_queries or []), tag)
    if tagged:
        parts.append(
            f"== rows containing the tag {tag} right after the write ==\n"
            + "\n".join(_row_text(row) for row in tagged[:MAX_ROWS])
        )
    return "\n\n".join(parts)
