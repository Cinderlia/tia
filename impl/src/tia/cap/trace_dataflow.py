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
from collections.abc import Iterable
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

INPUT_SOURCES = frozenset({"_GET", "_POST", "_REQUEST", "_COOKIE", "_FILES", "_SERVER", "_ENV", "_SESSION"})
OUTPUT_FUNCS = frozenset(
    {"printf", "vprintf", "print_r", "var_dump", "sprintf", "vsprintf", "fprintf", "file_put_contents"}
)


@dataclass(frozen=True)
class Window:
    """The part of the executed path a request is allowed to explain.

    Start at the first superglobal read (``source``) and stop after the last
    output/SQL sink (``sink``); a missing side leaves that end untouched.
    """

    start_seq: int
    end_seq: int
    first_source: str
    last_sink: str
    nodes: list[str]
    kept: int
    total: int
    kept_raw: int = 0
    internal_dropped: int = 0


def _sink_key(hit: Hit) -> str:
    return f"{hit.file}:{hit.line}"


def _is_sink_hit(hit: Hit) -> bool:
    return hit.op in ("ZEND_ECHO", "ZEND_PRINT") or hit.func in OUTPUT_FUNCS


def collapse(hits: list[Hit]) -> tuple[list[Hit], int]:
    """Collapse intra-function steps, keeping only function boundaries.

    A run of consecutive hits in the same function is represented by its
    first and last step; the internal steps (a byte loop, a regex chain, a
    parser loop) neither change the source nor the destination of the value,
    so the caller/callee edges stay intact without them.
    """

    if not hits:
        return [], 0
    runs: list[tuple[str, list[Hit]]] = []
    for hit in hits:
        if runs and runs[-1][0] == hit.func:
            runs[-1][1].append(hit)
        else:
            runs.append((hit.func, [hit]))
    kept: list[Hit] = []
    for func, group in runs:
        if func == "" or len(group) == 1:
            kept.extend(group)
            continue
        kept.append(group[0])
        kept.extend(hit for hit in group[1:-1] if _is_sink_hit(hit))
        kept.append(group[-1])
    kept.sort(key=lambda hit: hit.seq)
    kept = _collapse_cycles(kept)
    return kept, len(hits) - len(kept)


def _collapse_cycles(hits: list[Hit], max_period: int = 6) -> list[Hit]:
    """Keep one iteration of each repeated same-function call cycle.

    A loop over rows/tokens/attributes runs the same call sequence again and
    again; the value still passes through those edges, but the repetition is
    not new dataflow.  Sink hits inside a repeated block are never dropped.
    """

    out = list(hits)
    changed = True
    while changed:
        changed = False
        index = 0
        while index < len(out):
            advanced = False
            for period in range(1, max_period + 1):
                if index + 2 * period > len(out):
                    break
                first = [hit.func for hit in out[index : index + period]]
                second = [hit.func for hit in out[index + period : index + 2 * period]]
                if not first or first[0] == "" or first != second:
                    continue
                duplicate = out[index + period : index + 2 * period]
                if any(_is_sink_hit(hit) for hit in duplicate):
                    continue
                del out[index + period : index + 2 * period]
                changed = True
                advanced = True
                break
            if not advanced:
                index += 1
    return out


def trim(text: str, tag: str, extra_sinks: Iterable[str] = ()) -> Window:
    """Cut the path at the first source and the last sink.

    ``extra_sinks`` are ``file:line`` anchors from another channel (the SQL
    probe) that the trace itself does not mark as output.
    """

    hits = extract(text, tag)
    sources = extract_sources(text)
    entries: list[tuple[int, str, int]] = []
    for seq, raw in enumerate(text.splitlines()):
        head = _HEAD.match(raw)
        if head is not None:
            entries.append((seq, head.group("file"), int(head.group("line"))))
    total = len(nodes(hits))
    if not entries:
        return Window(0, 0, "", "", [], 0, total)
    inputs = sources
    start = min((source.seq for source in inputs), default=entries[0][0])
    trace_sink_seqs = {
        hit.seq
        for hit in hits
        if hit.op in ("ZEND_ECHO", "ZEND_PRINT") or hit.func in OUTPUT_FUNCS
    }
    anchors = {_sink_key(hit) for hit in hits if hit.seq in trace_sink_seqs}
    anchors.update(extra_sinks)
    extra_seqs: list[int] = []
    for anchor in extra_sinks:
        file_name, _, raw_line = anchor.rpartition(":")
        try:
            wanted = int(raw_line)
        except ValueError:
            continue
        candidates = [
            (abs(line - wanted), seq, file_name)
            for seq, name, line in entries
            if name == file_name
        ]
        if candidates:
            extra_seqs.append(min(candidates)[1])
    sink_seqs = [seq for seq, file_name, line in entries if f"{file_name}:{line}" in anchors]
    sink_seqs.extend(trace_sink_seqs)
    sink_seqs.extend(extra_seqs)
    end = max(sink_seqs, default=entries[-1][0])
    if end < start:
        end = entries[-1][0]
    raw_hits = [hit for hit in hits if start <= hit.seq <= end]
    kept_hits, internal_dropped = collapse(raw_hits)
    first_source = ""
    if inputs:
        first = min(inputs, key=lambda item: item.seq)
        first_source = f"{first.file}:{first.line}"
    last_sink = ""
    if sink_seqs:
        final = max(sink_seqs)
        match = next(
            (entry for entry in entries if entry[0] == final),
            None,
        )
        if match is not None:
            last_sink = f"{match[1]}:{match[2]}"
    return Window(
        start_seq=start,
        end_seq=end,
        first_source=first_source,
        last_sink=last_sink,
        nodes=nodes(kept_hits),
        kept=len(nodes(kept_hits)),
        total=total,
        kept_raw=len(nodes(raw_hits)),
        internal_dropped=internal_dropped,
    )
