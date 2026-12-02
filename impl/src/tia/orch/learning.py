"""Cross-family learning.

First- and second-order slices are searched by two different agents, but a site
is one site. Every finished case leaves a small, cheap prior keyed by the sink
location (and its parent area): which payload shapes actually executed there,
which way the entry page reads, and how often the site yielded a verdict.

Both families read the same table and write to it, so a success discovered by
the direct agent is available to the next injection candidate at the same site
and vice versa. The prior only reorders work (queue score, shape order, payload
choice); it never decides a verdict.
"""

from __future__ import annotations

from pathlib import PurePosixPath
from typing import Any

SUCCESS_VERDICTS = {"EXECUTED", "EXECUTABLE"}


def _sink_file(raw: dict[str, Any]) -> str:
    sink_value = raw.get("sink")
    sink: dict[str, Any] = sink_value if isinstance(sink_value, dict) else {}
    return str(sink.get("file") or raw.get("sinkFile") or "")


def site_keys(raw: dict[str, Any]) -> tuple[str, str]:
    """(file signature, area signature) for a slice; both empty without a sink."""
    parts = [part for part in PurePosixPath(_sink_file(raw).lstrip("./")).parts if part not in ("", ".")]
    if not parts:
        return "", ""
    file_key = "/".join(parts[-3:])
    area_key = "/".join(parts[-3:-1]) if len(parts) >= 2 else file_key
    return file_key, area_key


def record_case(
    store: Any,
    raw: dict[str, Any],
    verdict: str,
    notes: dict[str, Any] | None,
    *,
    shape: str | None = None,
) -> None:
    """Best-effort: never let learning break a case."""
    try:
        file_key, area_key = site_keys(raw)
        if not file_key or store is None:
            return
        notes = notes or {}
        ok = str(verdict) in SUCCESS_VERDICTS
        attempts_value = notes.get("attempts") or notes.get("verify_attempts") or []
        attempts: list[Any] = attempts_value if isinstance(attempts_value, list) else []
        for attempt in attempts:
            if not isinstance(attempt, dict):
                continue
            name = str(attempt.get("shape") or shape or "")
            if not name:
                continue
            success = bool(attempt.get("executable"))
            store.bump_learning(file_key, "shape", name, success)
            context_kind = str(attempt.get("context_kind") or "")
            if success and context_kind:
                store.bump_learning(file_key, "context", context_kind, True)
        entry_value = notes.get("entry")
        entry: dict[str, Any] = entry_value if isinstance(entry_value, dict) else {}
        fields_value = entry.get("fields")
        for name in fields_value if isinstance(fields_value, list) else []:
            store.bump_learning(file_key, "entry_field", str(name), ok)
        store.bump_learning(file_key, "verdict", str(verdict), ok)
    except Exception:  # noqa: BLE001 - the prior is optional
        return


def _merge(rows: list[dict[str, Any]]) -> dict[tuple[str, str], dict[str, int]]:
    merged: dict[tuple[str, str], dict[str, int]] = {}
    for row in rows:
        key = (str(row["attribute"]), str(row["value"]))
        item = merged.setdefault(key, {"successes": 0, "failures": 0})
        item["successes"] += int(row["successes"])
        item["failures"] += int(row["failures"])
    return merged


def hints_for(store: Any, raw: dict[str, Any]) -> dict[str, Any]:
    """Aggregated prior for a slice: shape order, entry fields, case statistics."""
    try:
        file_key, area_key = site_keys(raw)
        if not file_key or store is None:
            return {}
        # One row set per exact site: both families share the same sink file.
        rows = store.learning_rows(file_key)
    except Exception:  # noqa: BLE001
        return {}
    merged = _merge(rows)
    verdict_rows = [item for (attr, _), item in merged.items() if attr == "verdict"]
    win = sum(item["successes"] for item in verdict_rows)
    lose = sum(item["failures"] for item in verdict_rows)
    shapes: list[tuple[str, int, int]] = []
    contexts: list[tuple[str, int]] = []
    fields: list[tuple[str, int, int]] = []
    for (attribute, value), item in merged.items():
        if attribute == "shape":
            shapes.append((value, item["successes"], item["failures"]))
        elif attribute == "context":
            contexts.append((value, item["successes"]))
        elif attribute == "entry_field":
            fields.append((value, item["successes"], item["failures"]))
    preferred = [value for value, ok, bad in sorted(shapes, key=lambda it: (-it[1], it[2])) if ok > 0 and ok >= bad]
    avoid = [value for value, ok, bad in shapes if ok == 0 and bad >= 2]
    return {
        "signature": file_key,
        "area": area_key,
        "successes": win,
        "failures": lose,
        "preferred_shapes": preferred,
        "avoid_shapes": avoid,
        "contexts": [value for value, ok in sorted(contexts, key=lambda it: -it[1]) if ok > 0],
        "entry_fields": [value for value, ok, bad in sorted(fields, key=lambda it: (-it[1], it[2])) if ok > 0],
    }


