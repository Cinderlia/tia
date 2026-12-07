"""Offline evidence: each slice sink mapped to the endpoints that executed it.

The map is built once per target by ``scripts/build_endpoint_map.py`` (noir
catalogue + one directed trace per endpoint batch) and is only a hint: an
agent may name a different URL when the source says otherwise.  A missing map
is not an error, it only means the stages get no hint.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from tia.cap.registry import ToolOutput

ENV = "TIA_ENDPOINT_MAP"
MAX_HINT_CHARS = 900
DEFAULT_PATH = Path(__file__).resolve().parents[2] / "var" / "endpoint-map.json"
_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}


def map_path() -> Path:
    raw = os.environ.get(ENV)
    return Path(raw) if raw else DEFAULT_PATH


def load_map(path: Path | None = None) -> dict[str, Any]:
    target = Path(path) if path is not None else map_path()
    try:
        stamp = target.stat().st_mtime
    except OSError:
        return {}
    cached = _CACHE.get(str(target))
    if cached is not None and cached[0] == stamp:
        return cached[1]
    try:
        value = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    data = value if isinstance(value, dict) else {}
    _CACHE[str(target)] = (stamp, data)
    return data


def _line_of(key: str) -> int:
    _, _, tail = key.rpartition(":")
    try:
        return int(tail)
    except ValueError:
        return 0


def candidates(
    mapping: dict[str, Any], *, file: str, line: int = 0, limit: int = 5
) -> list[dict[str, Any]]:
    """Endpoints observed executing ``file`` (the exact line first)."""

    if not file:
        return []
    raw_sinks = mapping.get("sinks")
    sinks: dict[str, Any] = raw_sinks if isinstance(raw_sinks, dict) else {}
    exact = f"{file}:{line}" if line else ""
    ranked: list[tuple[int, str, dict[str, Any]]] = []
    for key, items in sinks.items():
        key_text = str(key)
        if key_text == file:
            distance = 0
        elif key_text.startswith(f"{file}:"):
            distance = 0 if key_text == exact else abs(_line_of(key_text) - line)
        else:
            continue
        for item in items or []:
            if isinstance(item, dict):
                ranked.append((distance, str(key), item))
    ranked.sort(
        key=lambda row: (
            row[0],
            0
            if str(row[2].get("form_page") or "")
            and str(row[2].get("form_page") or "") != str(row[2].get("url") or "")
            else 1,
            str(row[2].get("url") or ""),
            str(row[2].get("method") or ""),
        )
    )
    seen: set[tuple[str, str, str]] = set()
    out: list[dict[str, Any]] = []
    for distance, key, item in ranked:
        signature = (
            str(item.get("url") or ""),
            str(item.get("method") or "GET"),
            str(item.get("form_page") or ""),
        )
        if signature in seen:
            continue
        seen.add(signature)
        out.append({**item, "sink": key, "same_line": distance == 0})
        if len(out) >= max(1, limit):
            break
    return out


def candidate_lines(
    mapping: dict[str, Any], *, file: str, line: int = 0, limit: int = 3
) -> str:
    """A prompt fragment with observed endpoints, or ``""`` when there is no evidence."""

    if not file:
        return ""
    found = candidates(mapping, file=file, line=line, limit=limit)
    if not found:
        return ""
    rows = [
        "these endpoints were observed reaching the file where this sink lives "
        "(the source code is authoritative; treat them as references only and "
        "name a different url when the source or a response says so):"
    ]
    truncated = False
    for item in found:
        params = item.get("params")
        names = list(params or {})
        preview = ", ".join(names[:8])
        if len(names) > 8:
            preview += f", … (+{len(names) - 8})"
        form_page = str(item.get("form_page") or "")
        row = (
            f"- {item.get('method') or 'GET'} {item.get('url')} "
            f"params=[{preview}] "
            f"form_page={form_page or '-'} "
            f"account={item.get('account') or '-'}"
        )
        if sum(len(existing) + 1 for existing in rows) + len(row) + 1 > MAX_HINT_CHARS:
            truncated = True
            break
        rows.append(row)
    if len(rows) == 1:
        return ""
    if truncated:
        rows.append("- (more candidates omitted)")
    return "\n".join(rows)


async def endpoint_candidates(arguments: dict[str, Any]) -> ToolOutput:
    """Tool handler: return the observed endpoints for one sink location."""

    file = str(arguments.get("file") or "")
    try:
        line = int(arguments.get("line") or 0)
    except (TypeError, ValueError):
        line = 0
    try:
        limit = int(arguments.get("limit") or 5)
    except (TypeError, ValueError):
        limit = 5
    mapping = load_map()
    found = candidates(mapping, file=file, line=line, limit=limit)
    return ToolOutput(
        data={
            "ok": True,
            "source": "endpoint-map" if mapping else "none",
            "built_at": mapping.get("built_at"),
            "candidates": found,
        }
    )
