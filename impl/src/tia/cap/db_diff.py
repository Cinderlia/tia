"""Compare what the two runs did to the database, not just how they routed.

A row can be missing from the page for a reason that has nothing to do with the
row the injector just wrote: the read query joins another table, filters on a
flag of a parent row, or needs a language column.  Comparing the executed SQL
and the stored values shows that difference directly, while still working when
the constraint *is* on the written row.
"""

from __future__ import annotations

import json
import re
from typing import Any

_EQUALITY = re.compile(
    r"`?(?P<column>[A-Za-z_][\w]*)`?\s*=\s*(?P<value>'(?:[^']|'')*'|\d+(?:\.\d+)?)",
)
_SELECT_LIST = re.compile(r"\bSELECT\b(?P<fields>.*?)\bFROM\b", re.IGNORECASE | re.DOTALL)
_TABLE = re.compile(r"\bFROM\s+`?(?P<table>[A-Za-z_][\w.]*)", re.IGNORECASE)


def read_predicates(sql: str) -> dict[str, str]:
    """Column equalities the read query needs, e.g. ``testimonials_status = 1``."""
    found: dict[str, str] = {}
    for match in _EQUALITY.finditer(sql or ""):
        column = match.group("column")
        value = match.group("value").strip("'")
        if column and column not in found:
            found[column] = value
    return found


def read_table(sql: str) -> str:
    match = _TABLE.search(sql or "")
    return match.group("table") if match else ""


def read_fields(sql: str) -> list[str]:
    """Best-effort field list: ``t.*, td.*`` is useless, so say nothing then."""
    match = _SELECT_LIST.search(sql or "")
    if not match:
        return []
    text = match.group("fields")
    if "*" in text:
        return []
    names = [part.strip().split(".")[-1] for part in text.split(",")]
    return [name for name in names if re.fullmatch(r"[A-Za-z_]\w*", name)]


def write_statements(notes: dict[str, Any]) -> list[str]:
    """The write SQL the application executed while the injector submitted."""
    statements: list[str] = []
    for item in notes.get("payload_write_sql") or []:
        if isinstance(item, dict) and item.get("sql"):
            statements.append(str(item["sql"]))
    probe = notes.get("probe") or {}
    if isinstance(probe, dict):
        statements.extend(str(item) for item in probe.get("statements") or [] if item)
        sql = str(probe.get("sql") or "")
        if sql and sql not in statements:
            statements.append(sql)
    for item in notes.get("write_attempts") or []:
        if isinstance(item, dict):
            for query in item.get("queries") or []:
                if isinstance(query, dict) and query.get("sql"):
                    statements.append(str(query["sql"]))
    return list(dict.fromkeys(statements))[:4]


def _row_text(row: Any, limit: int = 12) -> str:
    if not isinstance(row, dict):
        return json.dumps(row, ensure_ascii=False, default=str)[:400]
    parts = [f"{key}={value}" for key, value in list(row.items())[:limit]]
    return ", ".join(parts)


def db_diff(
    *,
    read_sql: str,
    write_sqls: list[str],
    read_rows: list[dict[str, Any]] | None = None,
    stored_rows: list[dict[str, Any]] | None = None,
) -> str:
    """A short, factual comparison of the two runs' database state."""
    lines: list[str] = []
    predicates = read_predicates(read_sql)
    if predicates:
        lines.append(
            "read predicate requires: "
            + ", ".join(f"{column}={value!r}" for column, value in predicates.items())
        )
    table = read_table(read_sql)
    if table:
        lines.append(f"read table: {table}")
    for sql in write_sqls:
        lines.append(f"application wrote: {sql[:600]}")
    for row in (read_rows or [])[:2]:
        lines.append(f"trigger read returned row: {_row_text(row)}")
    for row in (stored_rows or [])[:2]:
        lines.append(f"the stored row now holds: {_row_text(row)}")
    if not lines:
        return ""
    return "\n".join(lines)


def stored_row_for(
    kernel_rows: list[dict[str, Any]] | None,
    predicates: dict[str, str],
) -> list[dict[str, Any]]:
    """Filter rows to the ones already matching the read predicate."""
    rows = [row for row in kernel_rows or [] if isinstance(row, dict)]
    if not predicates:
        return rows
    keep = []
    for row in rows:
        if all(str(row.get(column)) == str(value) for column, value in predicates.items()):
            keep.append(row)
    return keep
