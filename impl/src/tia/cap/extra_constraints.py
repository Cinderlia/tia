"""I0.5 extra constraints: why the row is in the database but not on the page.

The trigger proved a read page that renders the row.  The inject-side read page
is the same page, so a ``WRITTEN_NOT_VISIBLE`` means something else about the
state: a filter in the read SQL, a permission branch, a language column, a
status that a moderator has to set.  The constraint is derived from the
difference between the two runs' traces, not from a guess about the source.

Only the LLM decides which constraint is missing; local code validates the
shape and executes it.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from typing import Any

from tia.ad.llm import llm_stage

MAX_CONSTRAINTS = 5
MAX_OPS = 8
MAX_TRACE_CHARS = 6_000
MAX_DIFF_CHARS = 2_400

CONSTRAINT_PROMPT = """You are looking at the same read page fetched twice.

The first fetch was made by the trigger agent right after it wrote the row: the
row WAS rendered.  The second fetch was made by the inject agent after it wrote
the row through the application: the row was NOT rendered.  Both runs are real;
the difference is state, not code.

RAW EVIDENCE below holds what both runs actually produced: the SQL the trigger
run executed together with the rows it returned, the SQL the inject run executed,
the probe output of the failed request and the row that contains the tag.  Read
it against the slice and the source, find where the two runs diverge, and name
the extra conditions that must hold before the read path shows the row.  The
evidence decides; do not assume a shape.

Return at most five constraints as JSON:
{"constraints": [
  {"kind": "sql" | "request",
   "requirement": "plain language: what must become true, for which concrete row, and to what value; name the row by the keys the evidence gives (that is, state the real numbers/keys, do not leave them implied), and keep it self-contained; do not force a template",
   "evidence": "file:line or the SQL predicate that proves it",
   "table": "table name, when the evidence names it (optional)",
   "column": "column name, when the evidence names it (optional)",
   "wanted": "the value the column must have, when one is required (optional)",
   "read_point": "file:line of the read-path line that applies the constraint",
   "write_point": "file:line of the application statement that sets it, if the source shows it",
   "sql": "the raw application statement that sets it, copied whole from the source (optional)",
   "action": "the application action/page that sets it, if the trace shows one",
   "why": "why this explains the difference"}
]}
The requirement is the contract downstream stages act on; keep it concrete and
self-contained, but do NOT force a fixed template. Use the table/column fields
only as hints when the evidence names them.

Every requirement must carry the real data a downstream stage needs to act and
to check the result, all copied from the evidence rather than invented:
- which row it applies to, identified by the keys the evidence shows (the id the
  write request got back, the primary key of the row carrying the marker, the
  join key of its description row), and
- which column must change, and the exact value it must become.
A requirement that only names a column, without saying which concrete row, is
incomplete: downstream cannot tell whether it acted on the right row. State the
row and the value in plain language; do not reduce it to a template.

For kind "request" do not describe the change in prose: put it in "ops", one
entry per change to the read request that produced the page:
  {"kind": "request",
   "ops": [
     {"op": "replace" | "add" | "remove", "type": "GET" | "POST",
      "params": {"<name>": "<value>"}}],
   "evidence": "file:line or the SQL predicate that proves it",
   "why": "why this explains the difference"}
"replace" overwrites a parameter that already exists, "add" adds a missing one,
"remove" deletes one; "params" is a flat object of name to final value.

Rules:
- Only report constraints the evidence supports; an empty list is a valid answer.
- Return every constraint the difference needs, in the order they must hold:
  sql constraints are applied one after another through the application, then
  the request constraints are applied to the read request for the next I6 run.
  Several sql and several request entries in the same list are expected.
- Never propose writing the target column directly; the constraint must be
  satisfiable through the application.
"""


def compact(value: Any, limit: int = MAX_TRACE_CHARS) -> str:
    """Render a trace-ish value as a bounded, readable string."""
    if value is None:
        return ""
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
    if len(text) > limit:
        return text[:limit] + "…"
    return text


def _lines(trace: Any) -> set[tuple[str, int]]:
    """Pull ``(file, line)`` pairs out of any of the trace shapes we store."""
    pairs: set[tuple[str, int]] = set()
    if isinstance(trace, dict):
        raw = (
            trace.get("entries")
            or trace.get("lines")
            or trace.get("executed")
            or trace.get("nodes")
            or []
        )
    else:
        raw = trace or []
    for item in raw:
        if isinstance(item, dict):
            file_name = item.get("file") or item.get("file_name") or ""
            line = item.get("line") or item.get("line_no") or 0
            if file_name and line:
                pairs.add((str(file_name), int(line)))
        elif isinstance(item, (list, tuple)) and len(item) >= 2:
            pairs.add((str(item[0]), int(item[1])))
    return pairs


def trace_diff(first: Any, second: Any) -> str:
    """Return the lines that ran in exactly one of the two runs.

    Both traces are directed: the sink file and the files that appear most
    often in the slice.  Lines common to both runs are noise; the lines that
    ran only in one run are where the branch diverged.
    """
    left = _lines(first)
    right = _lines(second)
    only_left = sorted(left - right)
    only_right = sorted(right - left)
    if not only_left and not only_right:
        return "both traces executed the same lines"
    parts: list[str] = []
    if only_left:
        parts.append("ran only in the trigger run:")
        parts.extend(f"  {name}:{line}" for name, line in only_left[:40])
    if only_right:
        parts.append("ran only in the inject run:")
        parts.extend(f"  {name}:{line}" for name, line in only_right[:40])
    text = "\n".join(parts)
    if len(text) > MAX_DIFF_CHARS:
        text = text[:MAX_DIFF_CHARS] + "…"
    return text


def frequent_files(nodes: Any, limit: int = 4) -> list[str]:
    """The files the slice mentions most often, excluding the sink's own file."""
    counts: Counter[str] = Counter()
    for node in nodes or []:
        if isinstance(node, dict):
            file_name = str(node.get("file") or node.get("file_name") or "")
        elif isinstance(node, str) and ":" in node:
            file_name = node.rsplit(":", 1)[0]
        else:
            file_name = ""
        if file_name:
            counts[file_name] += 1
    return [name for name, _ in counts.most_common(limit)]


def _clean(value: Any, limit: int = 200) -> str:
    return " ".join(str(value or "").split())[:limit]


OPERATIONS = ("add", "replace", "remove")
TYPES = ("GET", "POST")


def _clean_ops(raw: Any) -> list[dict[str, Any]]:
    """Validate the structured request edits the model proposes."""
    if not isinstance(raw, list):
        return []
    ops: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        op = str(item.get("op") or "").strip().lower()
        kind = str(item.get("type") or "").strip().upper()
        params = item.get("params")
        if op not in OPERATIONS or kind not in TYPES:
            continue
        if not isinstance(params, dict):
            continue
        clean = {
            _clean(name, 64): _clean(value, 300)
            for name, value in params.items()
            if _clean(name, 64)
        }
        if op != "remove" and not clean:
            continue
        if op == "remove" and not clean:
            continue
        ops.append({"op": op, "type": kind, "params": clean})
        if len(ops) >= MAX_OPS:
            break
    return ops


def accept_constraints(reply: Any) -> list[dict[str, Any]]:
    """Validate the model's constraint list; drop what cannot be executed."""
    if not isinstance(reply, dict):
        return []
    raw = reply.get("constraints")
    if not isinstance(raw, list):
        return []
    accepted: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        kind = str(item.get("kind") or "").strip().lower()
        if kind not in {"request", "sql"}:
            continue
        constraint = _clean(
            item.get("requirement") or item.get("constraint"), 600
        )
        ops: list[dict[str, Any]] = []
        if kind == "request":
            ops = _clean_ops(item.get("ops"))
            if not ops:
                continue
            if not constraint:
                constraint = " ".join(
                    f"{op['type']} {op['op']} "
                    + ", ".join(f"{name}={value}" for name, value in op["params"].items())
                    for op in ops
                )[:600]
        if not constraint:
            continue
        row: dict[str, Any] = {
            "kind": kind,
            "requirement": constraint,
            "constraint": constraint,
            "evidence": _clean(item.get("evidence")),
            "why": _clean(item.get("why")),
            "action": _clean(item.get("action")),
        }
        if ops:
            row["ops"] = ops
        if kind == "sql":
            table = _clean(item.get("table"), 64)
            column = _clean(item.get("column"), 64)
            wanted = _clean(item.get("wanted"), 200)
            row.update({"table": table, "column": column, "wanted": wanted})
            point = _clean(item.get("read_point"), 200)
            if re.fullmatch(r"(.+):(\d+)", point):
                row["read_point"] = point
            write_point = _clean(item.get("write_point"), 200)
            if re.fullmatch(r"(.+):(\d+)", write_point):
                row["write_point"] = write_point
            statement = _clean(item.get("sql"), 1200)
            if statement:
                row["sql"] = statement
        accepted.append(row)
        if len(accepted) >= MAX_CONSTRAINTS:
            break
    return accepted


async def derive_constraints(
    model: Any,
    *,
    sink_code: str,
    read_sql: str = "",
    trigger_trace: Any = None,
    inject_trace: Any = None,
    source_window: str = "",
    raw_evidence: str = "",
    read_slice: Any = None,
) -> list[dict[str, str]]:
    """Ask the model for the state constraints that explain the missing row."""
    if model is None:
        return []
    payload = {
        "sink_code": compact(sink_code, 2_000),
        "read_sql": compact(read_sql, 1_200),
        "trigger_trace": compact(trigger_trace),
        "inject_trace": compact(inject_trace),
        "trace_diff": trace_diff(trigger_trace, inject_trace),
        "read_slice": compact(read_slice, 6_000),
        "raw_evidence": compact(raw_evidence, 6_000),
        "source_window": compact(source_window, 2_000),
    }
    try:
        with llm_stage("I0.5"):
            reply = await model.complete_json(
                CONSTRAINT_PROMPT, json.dumps(payload, ensure_ascii=False)
            )
    except Exception:  # pragma: no cover - the model layer already logs failures
        return []
    return accept_constraints(reply)
