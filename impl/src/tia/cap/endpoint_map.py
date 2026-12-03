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
        if not str(key).startswith(f"{file}:"):
            continue
        distance = 0 if key == exact else abs(_line_of(str(key)) - line)
        for item in items or []:
            if isinstance(item, dict):
                ranked.append((distance, str(key), item))
    ranked.sort(key=lambda row: (row[0], str(row[2].get("url") or ""), str(row[2].get("method") or "")))
    seen: set[tuple[str, str]] = set()
    out: list[dict[str, Any]] = []
    for distance, key, item in ranked:
        signature = (str(item.get("url") or ""), str(item.get("method") or "GET"))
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

    if not file or not line:
        return ""
    raw = mapping.get("sinks")
    sinks: dict[str, Any] = raw if isinstance(raw, dict) else {}
    found = [item for item in sinks.get(f"{file}:{line}") or [] if isinstance(item, dict)][:limit]
    if not found:
        return ""
    rows = [
        "previously observed endpoints that executed this file (reference only: "
        "use another url if the source or the response says so):"
    ]
    for item in found:
        params = item.get("params")
        rows.append(
            f"- {item.get('method') or 'GET'} {item.get('url')} "
            f"params={json.dumps(params or {}, ensure_ascii=False)} "
            f"account={item.get('account') or '-'} executed={item.get('sink')}"
        )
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
