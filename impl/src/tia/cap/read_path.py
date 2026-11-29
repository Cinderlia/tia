"""Resolve the read path behind a sink that renders session state.

Not every page queries the database for the value it prints.  An application may
copy the row into the session while logging the user in
(``$_SESSION['user'] = $row['username']``) and print that copy afterwards; writing
any row then never changes what the page shows.  This module follows the session
variable back to the statement that produced it and reads the row of the account
the trigger agent is acting as, so the write can update exactly the row the read
path will render.

Nothing here writes.  It returns the statement it found and the row it read; the
caller decides whether that is enough to justify a write.
"""

from __future__ import annotations

import re
from typing import Any

SESSION_READ = re.compile(
    r"""\$_SESSION\s*\[\s*['"](?P<name>[A-Za-z_][A-Za-z0-9_]*)['"]\s*\]"""
)
_SELECT = re.compile(
    r"\bselect\s+(?P<cols>.+?)\s+from\s+`?(?P<table>[A-Za-z_][A-Za-z0-9_]*)`?(?P<rest>[^;]*)",
    re.IGNORECASE | re.DOTALL,
)
_WHERE = re.compile(r"\bwhere\b(?P<cond>.+)$", re.IGNORECASE | re.DOTALL)
_PLACEHOLDER = re.compile(
    r"`?(?P<col>[A-Za-z_][A-Za-z0-9_]*)`?\s*=\s*(?:\?|:[A-Za-z_][A-Za-z0-9_]*)"
)
_TEXT_KEYS = ("user", "name", "email", "login", "mail", "account")


def session_names(code: str) -> list[str]:
    """Session variables a sink expression reads, in first-seen order."""
    return list(dict.fromkeys(match.group("name") for match in SESSION_READ.finditer(code or "")))


def assignment_pattern(name: str) -> str:
    """A grep pattern for the statement that assigns this session variable."""
    return r"\$_SESSION\s*\[\s*['\"]" + re.escape(name) + r"['\"]\s*\]\s*="


def _parse_columns(text: str) -> list[str]:
    columns: list[str] = []
    for part in text.split(","):
        name = part.strip().strip("`").split(".")[-1].strip("`").strip()
        if not name or "*" in name:
            return []
        columns.append(name)
    return columns


def login_query(window: str, *, table: str = "") -> dict[str, Any]:
    """Find the SELECT in a source window that can produce a session row."""
    for match in _SELECT.finditer(window):
        name = match.group("table")
        if table and name.lower() != table.lower():
            continue
        where = _WHERE.search(match.group("rest"))
        if where is None:
            continue
        key = _PLACEHOLDER.search(where.group("cond"))
        if key is None:
            continue
        return {
            "table": name,
            "key_column": key.group("col"),
            "columns": _parse_columns(match.group("cols")),
            "sql": match.group(0).strip(),
        }
    return {}


def _literal(value: str, column: str) -> str:
    text = str(value)
    if any(word in column.lower() for word in _TEXT_KEYS):
        return "'" + text.replace("\\", "\\\\").replace("'", "\\'") + "'"
    if text.isdigit() or re.fullmatch(r"-?\d+", text):
        return text
    return "'" + text.replace("\\", "\\\\").replace("'", "\\'") + "'"


async def resolve_session_read_path(
    kernel: Any,
    *,
    sink_code: str,
    account_username: str,
    table: str = "",
    max_sources: int = 6,
) -> dict[str, Any]:
    """Follow a session value back to its query and read the account's row."""
    names = session_names(sink_code)
    if not names:
        return {"found": False, "reason": "this sink does not read a session value"}
    if not account_username:
        return {
            "found": False,
            "var": names[0],
            "reason": "no account username is bound to this case",
        }
    result: dict[str, Any] = {"found": False, "var": names[0], "reason": ""}
    for name in names:
        try:
            hits = await kernel.call(
                "source_grep",
                {
                    "pattern": assignment_pattern(name),
                    "path": ".",
                    "glob": "*.php",
                    "context": 30,
                    "max": max_sources,
                },
            )
        except Exception as exc:  # noqa: BLE001 - a missing source tree is a fact
            result["reason"] = f"source_grep failed: {type(exc).__name__}: {exc}"
            continue
        for hit in hits.get("hits") or []:
            window = "\n".join(
                [*list(hit.get("before") or []), str(hit.get("text") or ""), *list(hit.get("after") or [])]
            )
            query = login_query(window, table=table)
            if not query:
                continue
            sql = (
                f"SELECT * FROM `{query['table']}` "
                f"WHERE `{query['key_column']}` = {_literal(account_username, query['key_column'])} "
                "LIMIT 1"
            )
            try:
                read = await kernel.call("db_read", {"sql": sql})
            except Exception as exc:  # noqa: BLE001 - an unreadable row is a fact
                result.update(
                    {
                        "reason": f"the login query could not be read: {type(exc).__name__}: {exc}",
                        "read_sql": sql,
                    }
                )
                continue
            rows = [dict(row) for row in (read.get("rows") or [])]
            if not rows:
                result.update({"reason": "the login query returned no row", "read_sql": sql})
                continue
            result.update(
                {
                    "found": True,
                    "var": name,
                    "source": {"file": str(hit.get("file") or ""), "line": int(hit.get("line") or 0)},
                    "read_sql": sql,
                    "rows": rows[:8],
                    "table": query["table"],
                    "key_column": query["key_column"],
                }
            )
            return result
    if not result["reason"]:
        result["reason"] = "no login query assigns this session value"
    return result
