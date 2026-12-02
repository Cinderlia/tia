"""Read-page entry data shared by the trigger and inject agents.

``EntryField`` is the serialized shape of one read-page parameter and
``derive_payload_constraints`` carries the facts the trigger side knows about the
output context over to the inject side.  Deciding which parameters a page takes
is the model's job now; nothing here infers a page from source text.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal, cast

Usage = Literal["contains", "exact", "unknown"]


@dataclass(slots=True)
class EntryCandidate:
    """One way to open the read page."""

    method: str
    values: dict[str, str]
    confidence: int
    basis: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class EntryField:
    """One read-page parameter and how the page compares it."""

    name: str
    usage: Usage
    numeric: bool = False


def entry_field(item: dict[str, Any]) -> EntryField:
    """Normalise a serialised entry field (from a slice or a previous agent)."""
    usage = str(item.get("usage") or "unknown")
    if usage not in ("contains", "exact", "unknown"):
        usage = "unknown"
    return EntryField(
        name=str(item.get("name") or ""),
        usage=cast(Usage, usage),
        numeric=bool(item.get("numeric")),
    )


def derive_payload_constraints(
    verify: dict[str, Any] | None,
    *,
    column: str | None,
    column_length: int | None,
    payload: str,
) -> dict[str, Any]:
    """Summarise what the inject agent needs to know about the output side.

    The trigger agent can see the sink context but not the input-side filter; the
    inject agent sees the form but not the sink. This object carries the facts
    from the trigger side to the injection side.
    """
    best = (verify or {}).get("best") or {}
    return {
        "column": column,
        "max_length": column_length,
        "payload_length": len(payload),
        "context_kind": best.get("context_kind"),
        "quoting": best.get("quoting"),
        "executable": best.get("executable"),
        "executable_reason": best.get("executable_reason"),
        "match_kind": best.get("match_kind"),
        "requires_breakout": str(best.get("quoting") or "").lower() not in ("", "none"),
        "node_path": best.get("node_path"),
    }
