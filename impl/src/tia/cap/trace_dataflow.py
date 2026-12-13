"""Extract the tag's dataflow from an all-mode opcode trace.

With ``all`` mode the tracer writes one line per executed opcode::

    file:line | op=NAME | pc=N | depth=D | all=1 | func=F | o1=value | o2=value

A line belongs to the tag's path when the tag appears in an operand value
(the extension renders the real value of string operands in this mode).  The
ordered, de-duplicated ``(file, line)`` sequence is what a slice is checked
against; the raw trace itself is disposable and the adapter deletes it after
the pass.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_HEAD = re.compile(
    r"^(?P<file>.+?):(?P<line>\d+) \| op=(?P<op>[^|]+) \| pc=\d+ \| depth=(?P<depth>-?\d+)"
)


@dataclass(frozen=True)
class Hit:
    """One executed opcode whose operand carried the tag."""

    seq: int
    file: str
    line: int
    op: str
    depth: int
    func: str
    value: str


def extract(text: str, tag: str) -> list[Hit]:
    """Return the tag-carrying opcode lines in execution order."""

    hits: list[Hit] = []
    if not text or not tag:
        return hits
    for seq, raw in enumerate(text.splitlines()):
        if tag not in raw:
            continue
        head = _HEAD.match(raw)
        if head is None:
            continue
        func = ""
        value = ""
        for field in raw.split(" | "):
            if field.startswith("func="):
                func = field[5:]
            elif field.startswith("o1=") or field.startswith("o2="):
                candidate = field[3:]
                if tag in candidate and not value:
                    value = candidate
        hits.append(
            Hit(
                seq=seq,
                file=head.group("file"),
                line=int(head.group("line")),
                op=head.group("op").strip(),
                depth=int(head.group("depth")),
                func=func,
                value=value[:200],
            )
        )
    return hits


@dataclass(frozen=True)
class SourceHit:
    """One executed opcode that reads a superglobal (a source anchor)."""

    seq: int
    file: str
    line: int
    op: str
    depth: int
    func: str
    name: str


_SOURCE_FIELD = re.compile(r"source=superglobal:([^ |]+)")


def extract_sources(text: str) -> list[SourceHit]:
    """Return the superglobal-read anchors the extension logged for a request."""

    out: list[SourceHit] = []
    seen: set[tuple[str, int]] = set()
    if not text:
        return out
    for seq, raw in enumerate(text.splitlines()):
        field = _SOURCE_FIELD.search(raw)
        if field is None:
            continue
        head = _HEAD.match(raw)
        if head is None:
            continue
        key = (head.group("file"), int(head.group("line")))
        if key in seen:
            continue
        seen.add(key)
        func = ""
        for part in raw.split(" | "):
            if part.startswith("func="):
                func = part[5:]
                break
        out.append(
            SourceHit(
                seq=seq,
                file=key[0],
                line=key[1],
                op=head.group("op").strip(),
                depth=int(head.group("depth")),
                func=func,
                name=field.group(1),
            )
        )
    return out


def nodes(hits: list[Hit]) -> list[str]:
    """Ordered, de-duplicated ``file:line`` nodes that carried the tag."""

    seen: set[str] = set()
    out: list[str] = []
    for hit in hits:
        key = f"{hit.file}:{hit.line}"
        if key in seen:
            continue
        seen.add(key)
        out.append(key)
    return out


def summarize(hits: list[Hit], max_nodes: int = 40) -> str:
    """One compact line describing the node sequence."""

    keys = nodes(hits)
    if not keys:
        return ""
    shown = keys[:max_nodes]
    text = " -> ".join(shown)
    if len(keys) > max_nodes:
        text += f" ... (+{len(keys) - max_nodes} more)"
    return text
