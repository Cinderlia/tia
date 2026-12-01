"""A copy path / chain is a list of write hops, not a second delivery engine.

Each hop names the write slice that performs it.  Hop zero carries the payload;
later hops carry nothing (the application copies the stored row itself) and may
bind a field to an earlier hop's insert id (``step-0.id``).  The inject stages
(I2 -> I3 when a value is needed -> I5, one write-point probe per hop) walk the
list; nothing here builds a request, guesses a URL or sends anything.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from tia.cap.placeholders import PAYLOAD

_STEP_REF = re.compile(r"^\s*step-(\d+)\.id\s*$")


@dataclass
class Hop:
    """One application write, described by the slice that performs it."""

    slice: dict[str, Any]
    value: str | None = None
    binds: dict[str, str] = field(default_factory=dict)
    final: bool = False
    index: int = 0


def _slice_of(hop: dict[str, Any]) -> dict[str, Any]:
    raw = hop.get("raw")
    return dict(raw) if isinstance(raw, dict) else dict(hop.get("slice") or {})


def hops_from_copy_paths(paths: list[dict[str, Any]] | None) -> list[Hop]:
    """The first path's hops; the first hop carries the payload."""
    for path in paths or []:
        hops = [hop for hop in path.get("hops") or [] if isinstance(hop, dict)]
        if not hops:
            continue
        built: list[Hop] = []
        for index, hop in enumerate(hops):
            built.append(
                Hop(
                    slice=_slice_of(hop),
                    value=PAYLOAD if index == 0 else None,
                    binds={},
                    final=index == len(hops) - 1,
                    index=index,
                )
            )
        return built
    return []


def hops_from_chain_steps(steps: list[Any] | None) -> list[Hop]:
    """Every chain step is a hop; a step with ``payload`` carries the marker."""
    built: list[Hop] = []
    for index, step in enumerate(steps or []):
        if not isinstance(step, dict):
            continue
        binds = {
            str(name): str(ref)
            for name, ref in (step.get("needs") or {}).items()
            if isinstance(ref, str)
        }
        built.append(
            Hop(
                slice=_slice_of(step),
                value=PAYLOAD if step.get("payload") else None,
                binds=binds,
                final=index == len(steps or []) - 1,
                index=index,
            )
        )
    return built


def build_hops(
    *,
    copy_paths: list[dict[str, Any]] | None = None,
    chain_steps: list[Any] | None = None,
) -> list[Hop]:
    """The hop list for whichever sequence the pairing published."""
    return hops_from_copy_paths(copy_paths) or hops_from_chain_steps(chain_steps)


def bind_step_ids(values: dict[str, str], binds: dict[str, str], ids: dict[int, int]) -> dict[str, str]:
    """Resolve ``step-N.id`` bindings and ``{{STEPn_ID}}`` tokens in one mapping."""
    resolved = dict(values)
    for name, ref in binds.items():
        match = _STEP_REF.match(ref)
        if match is None:
            continue
        resolved[name] = str(ids.get(int(match.group(1)), resolved.get(name, "")))
    for index, value in ids.items():
        token = "{{STEP" + str(index) + "_ID}}"
        for name, text in list(resolved.items()):
            resolved[name] = text.replace(token, str(value))
    return resolved
