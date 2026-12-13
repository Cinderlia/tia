"""Runtime flow observations: where the request's tag travels.

``tia_flow`` writes one line per hop that carries the tag (an internal call
argument, a return value, an echo), each with the full call stack.  This module
parses those lines into structured ``Hit`` values and wraps the probe lifecycle
so a caller can arm a request, send it, and read back what happened.
"""

from __future__ import annotations

import random
import re
import string
from dataclasses import dataclass
from typing import Any

from tia.ad.flow_probe import (
    PROBE_HEADER,
    PROBE_ID_LEN,
    FlowConfig,
    FlowProbeAdapter,
    FlowSnapshot,
)

MAX_HITS = 5000
_KIND = re.compile(r"^hit=(call|return|echo) (.*)$")
_VALUE = re.compile(r'value="((?:[^"\\]|\\.)*)"')
_FUNC = re.compile(r"func=(\S+)")
_ARG = re.compile(r"arg=(\d+)")
_STACK = re.compile(r"stack=(.*)$")


@dataclass(frozen=True)
class Frame:
    """One caller in the captured stack."""

    func: str
    file: str
    line: int


@dataclass(frozen=True)
class Hit:
    """One place the tag was observed at runtime."""

    kind: str
    func: str
    arg: int
    value: str
    frames: tuple[Frame, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "func": self.func,
            "arg": self.arg,
            "value": self.value,
            "stack": [f"{frame.func}@{frame.file}:{frame.line}" for frame in self.frames],
        }


def _unescape(value: str) -> str:
    return value.replace('\\"', '"').replace("\\\\", "\\")


def parse_frames(text: str) -> tuple[Frame, ...]:
    frames: list[Frame] = []
    for part in text.split(" > "):
        part = part.strip()
        if not part:
            continue
        func, _, where = part.partition("@")
        file = ""
        line = 0
        if where and where != "?":
            file, _, raw = where.rpartition(":")
            try:
                line = int(raw)
            except ValueError:
                file = where
                line = 0
        frames.append(Frame(func=func or "-", file=file, line=line))
    return tuple(frames)


def parse_hits(text: str) -> list[Hit]:
    hits: list[Hit] = []
    for line in text.splitlines():
        match = _KIND.match(line)
        if match is None:
            continue
        kind, rest = match.group(1), match.group(2)
        value_match = _VALUE.search(rest)
        func_match = _FUNC.search(rest)
        arg_match = _ARG.search(rest)
        stack_match = _STACK.search(rest)
        hits.append(
            Hit(
                kind=kind,
                func=func_match.group(1) if func_match else "-",
                arg=int(arg_match.group(1)) if arg_match else 0,
                value=_unescape(value_match.group(1)) if value_match else "",
                frames=parse_frames(stack_match.group(1)) if stack_match else (),
            )
        )
    return hits


def summarize_hits(hits: list[Hit]) -> dict[str, Any]:
    by_kind: dict[str, int] = {}
    files: set[str] = set()
    for hit in hits:
        by_kind[hit.kind] = by_kind.get(hit.kind, 0) + 1
        for frame in hit.frames:
            if frame.file:
                files.add(f"{frame.file}:{frame.line}")
    return {"total": len(hits), "by_kind": by_kind, "locations": len(files)}


def _where(hit: Hit) -> str:
    for frame in hit.frames:
        if frame.file:
            return f"{frame.file}:{frame.line}"
    return ""


def render_trail(
    hits: list[Hit], *, max_hops: int = 40, max_value: int = 200
) -> str:
    """One compact line per hop: the function, where it ran, and its value.

    Consecutive hops with the same value are marked as unchanged; a changed
    value is shown as ``old -> new`` so a filter or a rewrite is visible.
    """
    lines: list[str] = []
    previous: str | None = None
    for hit in hits:
        where = _where(hit)
        shown = hit.value if len(hit.value) <= max_value else hit.value[:max_value] + "…"
        label = hit.func if hit.kind != "echo" else "echo"
        if hit.kind == "return":
            label = f"{hit.func} (return)"
        if previous is not None and hit.value == previous:
            lines.append(f"{label} @ {where} = unchanged")
        else:
            arrow = "" if previous is None else "-> "
            lines.append(f"{label} @ {where} = {arrow}{shown!r}")
        previous = hit.value
        if len(lines) >= max_hops:
            lines.append(f"... {len(hits) - len(lines)} more hops")
            break
    return chr(10).join(lines)


def roll_probe_id() -> str:
    return "".join(
        random.choices(string.ascii_lowercase + string.digits, k=PROBE_ID_LEN)
    )


class FlowProbe:
    """A flow probe armed around one request the caller already sends."""

    def __init__(
        self,
        *,
        tag: str,
        verbose: bool = False,
        max_value: int = 400,
        adapter: FlowProbeAdapter | None = None,
    ) -> None:
        self.tag = tag
        self.verbose = verbose
        self.max_value = max_value
        self.adapter = adapter or FlowProbeAdapter()
        self.probe_id = ""
        self._snapshot: FlowSnapshot | None = None

    def arm(self) -> str:
        self.probe_id = roll_probe_id()
        self.adapter.arm_probe(
            self.probe_id,
            FlowConfig(tag=self.tag, verbose=self.verbose, max_value=self.max_value),
        )
        return self.probe_id

    def headers(self) -> dict[str, str]:
        if not self.probe_id:
            raise RuntimeError("arm() must run before headers()")
        return {PROBE_HEADER: self.probe_id}

    def read(self) -> FlowSnapshot:
        self._snapshot = self.adapter.read_probe(self.probe_id)
        return self._snapshot

    def hits(self) -> list[Hit]:
        snapshot = self._snapshot or self.read()
        return parse_hits(snapshot.text)[:MAX_HITS]

    def disarm(self) -> None:
        if self.probe_id:
            self.adapter.disarm_probe(self.probe_id)
