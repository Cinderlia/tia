"""Trigger the agent main flow (P0–P6).

P0 Create case → P1 Locate read points and entry → P2 Read point reachable → P3 Prepare data → P4 Write payload
→ P5 verify_tag forensics → P6 Rollback + report.

This implementation uses a "deterministic planner" instead of an LLM planner: decision rules for each step are defined here;
the LLM only affects "what to do next", not "what the tool returns". Integrate the planner once the main flow is stable.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import secrets
import sys
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from urllib.parse import urlencode

from tia.ad.llm import LlmClient
from tia.cap.case import parse_sink
from tia.cap.cleanup import cleanup_new_rows, cleanup_tagged_rows, key_snapshot
from tia.cap.endpoint_map import candidate_lines, load_map
from tia.cap.entry import (
    EntryCandidate,
    derive_payload_constraints,
)
from tia.cap.investigate import prior_facts, run_investigation
from tia.cap.locks import TableLocks
from tia.cap.navigation import accept_location, locate_page, page_feedback
from tia.cap.read_evidence import collect_slice_read_sql
from tia.cap.schema import fetch_brief, render_brief
from tia.cap.send import RequestTemplate, TemplateError, parse_template, send_request
from tia.cap.session import renew_session
from tia.cap.tags import TAG_CHARS, TAG_SLOT, attach_tag, roll_tag
from tia.cap.trace import trace_targets as build_trace_targets
from tia.dom.state_probe import StateProbeRequest, constant_review, run_state_probe
from tia.inf.accounts import load_accounts, public_catalog
from tia.inf.reports import write_case_report
from tia.inf.runtime import get_runtime
from tia.inf.settings import attempt_limit
from tia.inf.store import now_iso
from tia.orch.kernel import Kernel, LocalToolClient, StepRecord, ToolCallError, ToolClient
from tia.orch.learning import record_case
from tia.schemas.envelope import ToolError
from tia.schemas.plan import ConstraintPlan, ConstraintWrite, PayloadPlan, Step
from tia.schemas.verdict import TriggerVerdict
from tia.sinks.base import Observation, trigger_verdict
from tia.sinks.registry import sink_class_for

#: Exploration budget: enough attempts for complex entry pages, still bounded.
ENTRY_ATTEMPTS = attempt_limit("entry", 8)
#: How many payload shapes one slice may try before the slice is judged.
PAYLOAD_ATTEMPTS = attempt_limit("payload", 3)
#: Bounded discovery of database-only branch conditions.
CONSTRAINT_ROUNDS = attempt_limit("constraint_rounds", 3)
CONSTRAINT_WRITES = attempt_limit("constraint_writes", 3)

_INSERT_RE = re.compile(r"insert\s+into\s+`?(\w+)`?\s*\(([^)]*)\)", re.IGNORECASE)
_SELECT_TABLE_RE = re.compile(r"\bfrom\s+`?(\w+)`?", re.IGNORECASE)
_POST_VAR_RE = re.compile(r"\$_(?:POST|GET|REQUEST)\[\s*['\"]([A-Za-z_]\w*)['\"]\s*\]")
_FORM_ACTION_RE = re.compile(r"<form[^>]*action=[\"']([^\"']*)[\"']", re.IGNORECASE)
_FORM_METHOD_RE = re.compile(r"<form[^>]*method=[\"']([a-zA-Z]+)[\"']", re.IGNORECASE)
_INPUT_NAME_RE = re.compile(r"<(?:input|textarea)[^>]*name=[\"']([^\"']+)[\"']", re.IGNORECASE)


@dataclass(slots=True)
class StageRecord:
    stage: str
    ok: bool
    note: str = ""


@dataclass(slots=True)
class TriggerResult:
    case_id: str
    verdict: str
    residue: int | None
    report: str
    stages: list[StageRecord] = field(default_factory=list)
    notes: dict[str, Any] = field(default_factory=dict)
    trace: list[StepRecord] = field(default_factory=list)


_SELECT_RE = re.compile(r"\bselect\b[^;]*?\bfrom\s+`?([A-Za-z_][\w]*)`?", re.I)
def _read_line(lines: list[dict[str, Any]], table: str) -> int | None:
    """Line number of the SELECT that reads the target table, if the source shows it."""
    for item in lines:
        text = str(item.get("text", ""))
        match = _SELECT_RE.search(text)
        if match is not None and match.group(1).lower() == table.lower():
            number = item.get("n")
            if isinstance(number, int):
                return number
    return None


_MAX_READ_LINES = 4


def _select_lines(lines: list[dict[str, Any]], table: str, limit: int = _MAX_READ_LINES) -> list[int]:
    """Line numbers of SELECT statements that read the target table."""
    found: list[int] = []
    for item in lines:
        text = str(item.get("text", ""))
        match = _SELECT_RE.search(text)
        number = item.get("n")
        if match is None or match.group(1).lower() != table.lower():
            continue
        if isinstance(number, int) and number not in found:
            found.append(number)
            if len(found) >= limit:
                break
    return found


#: A sink expression reaches a column through ``$row['column']`` (any variable).
_SINK_COLUMN = re.compile(r"\[\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]\s*\]")


def _observed_from_evidence(
    evidence: dict[str, Any],
) -> tuple[list[str], dict[str, list[str]]]:
    """Tables an executed statement touched, with the columns it returned.

    The probe reports the result metadata mysqld hands back (``org_table`` is the
    real table behind an alias), so this needs no SQL parsing and no source guess.
    """
    order: list[str] = []
    columns: dict[str, list[str]] = {}

    def remember(table: str, names: list[str] | None = None) -> None:
        name = table.strip().strip("`")
        if not name:
            return
        if name not in order:
            order.append(name)
        if names:
            bucket = columns.setdefault(name, [])
            for column in names:
                if column and column not in bucket:
                    bucket.append(column)

    for probe in evidence.get("probes") or []:
        for query in probe.get("queries") or []:
            by_table: dict[str, list[str]] = {}
            for column_field in query.get("fields") or []:
                if not isinstance(column_field, dict):
                    continue
                table = str(column_field.get("org_table") or column_field.get("table") or "")
                column = str(column_field.get("org_name") or column_field.get("name") or "")
                by_table.setdefault(table, []).append(column)
            for table, names in by_table.items():
                remember(table, names)
            write = query.get("write")
            if isinstance(write, dict):
                remember(str(write.get("table") or ""))
    return order, columns


async def _resolve_storage(
    kernel: Kernel,
    *,
    case_id: str,
    base_url: str,
    sink_file: str,
    sink_line: int,
    sink_code: str,
    read_lines: list[dict[str, Any]],
    params: list[str],
    flow: dict[str, Any] | None,
    notes: dict[str, Any],
    slice_doc: dict[str, Any] | None = None,
    trace: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Capture the SQL the slice's own read points really executed."""
    stored = notes.get("read_evidence") or {}
    if stored.get("reads"):
        return {
            "table": "",
            "columns": [],
            "read_point": str(notes.get("read_point") or ""),
            "observed_tables": [],
            "read_evidence": stored,
        }
    evidence: dict[str, Any] = {}
    try:
        evidence = await collect_slice_read_sql(
            kernel.call,
            case_id=case_id,
            url=base_url,
            slice_doc=dict(slice_doc or {}),
            trace=dict(trace or {}),
            account=str(notes.get("account") or ""),
        )
    except Exception as exc:  # noqa: BLE001 - evidence capture is best effort
        notes["read_evidence_error"] = str(exc)
    observed, by_table = _observed_from_evidence(evidence)
    reads: list[dict[str, Any]] = []
    for probe in evidence.get("probes") or []:
        for query in probe.get("queries") or []:
            sql = str(query.get("sql") or "").strip()
            if sql:
                reads.append({"sql": sql, "rows": list(query.get("rows") or [])[:8]})
    return {
        "table": "",
        "columns": [],
        "observed_tables": observed,
        "by_table": by_table,
        "evidence": evidence,
        "reads": reads,
        "statements": list(evidence.get("statements") or []),
        "read_evidence": {
            "reads": reads,
            "statements": list(evidence.get("statements") or []),
            "trace_id": evidence.get("trace_id"),
        },
    }


_STORAGE_POINT = re.compile(r"^[^:\s]+:\d+$")
_IDENTIFIER = re.compile(r"\[\s*['\"]([A-Za-z_][A-Za-z0-9_]*)")


def _storage_accept(
    reply: dict[str, Any], *, notes: dict[str, Any] | None = None
) -> tuple[bool, str]:
    """Check the shape of the answer; which table the evidence shows is the model's call."""
    if reply.get("give_up"):
        why = str(reply.get("why") or "").strip()
        if not why:
            return False, "give_up needs why: the evidence that no table can serve this read"
        if notes is not None:
            notes["p2b_give_up"] = why
        return True, ""
    table = str(reply.get("table") or "").strip()
    if not table:
        return False, "table is required"
    columns = [str(column).strip() for column in reply.get("columns") or []]
    if any(not column for column in columns):
        return False, "column names must be non-empty strings"
    point = str(reply.get("read_point") or "")
    if point and not _STORAGE_POINT.match(point):
        return False, "read_point must look like file:line"
    return True, ""


async def _decide_storage(
    kernel: Kernel,
    *,
    storage: dict[str, Any],
    sink: dict[str, Any],
    sink_code: str,
    flow: dict[str, Any] | None,
    notes: dict[str, Any],
) -> dict[str, Any] | None:
    """Ask the model which table and columns the executed read path exposed."""
    observed = [str(name) for name in storage.get("observed_tables") or []]
    by_table = {
        str(name): [str(column) for column in columns]
        for name, columns in (storage.get("by_table") or {}).items()
    }
    executed = [str(item) for item in storage.get("statements") or []][:8]
    rows = [
        f"{sql} -> {json.dumps(row, ensure_ascii=False)[:400]}"
        for read in storage.get("reads") or []
        for sql, row in [(read.get("sql"), row) for row in read.get("rows") or []]
    ][:8]
    context_parts = [
        f"sink: {sink.get('file')}:{sink.get('line')}",
        f"sink code: {sink_code}",
        f"observed tables: {', '.join(observed) or '(none)'}",
        f"observed columns: {json.dumps(by_table, ensure_ascii=False)[:1200]}",
        f"executed statements: {chr(10).join(executed) or '(none)'}",
        f"returned rows: {chr(10).join(rows) or '(none)'}",
    ]
    if flow and flow.get("table"):
        context_parts.append(f"flow hint: table {flow.get('table')} columns {flow.get('columns')}")
    model = LlmClient.from_env()
    if model is None:
        notes["storage_error"] = "no model configured for P2b"
        return None
    return await run_investigation(
        model,
        kernel.call,
        agent="trigger",
        stage="P2b storage",
        task=(
            "Name the database table and payload column behind this sink, using the SQL the "
            "read path really executed. Only name a table or column that the evidence shows. "
            "If the evidence proves that no table can serve this read, submit "
            '{"give_up": true, "why": "<the evidence>"} instead. Reachability is '
            "decided at execution time: the read probe runs the query, so do not give "
            "up merely because the storage looks unreachable in the source."
        ),
        context=chr(10).join(context_parts),
        tools=["source_read", "source_grep", "includer_trace", "trace_run", "db_schema", "db_read"],
        submit_schema=(
            '{"table":"database table the read path selects from",'
            '"columns":["payload column first, then the columns that identify the row"],'
            '"read_point":"file:line of the executed read statement, when known",'
            '"why":"one sentence"}'
        ),
        validate=lambda reply: _storage_accept(reply, notes=notes),
        notes=notes,
    )


async def _capture_read_sql(
    kernel: Kernel,
    case_id: str,
    sink_file: str,
    lines: list[dict[str, Any]],
    table: str,
    base_url: str,
    tag: str,
) -> dict[str, Any]:
    """Run the read page once with the capture armed and keep the executed SQL."""
    note: dict[str, Any] = {"lines": [], "reads": []}
    candidates = _select_lines(lines, table)
    if not candidates:
        return note
    note["lines"] = candidates
    try:
        await kernel.call(
            "probe_arm",
            {
                "case_id": case_id,
                "targets": [{"file": sink_file, "line": line} for line in candidates],
            },
        )
    except ToolCallError as exc:
        note["error"] = exc.code.value
        return note
    try:
        run = await kernel.call("probe_run", {"case_id": case_id, "url": base_url})
    except ToolCallError as exc:
        note["error"] = exc.code.value
        return note
    finally:
        with contextlib.suppress(ToolCallError):
            await kernel.call("probe_disarm", {"case_id": case_id})
    seen: set[str] = set()
    for query in run.get("queries") or []:
        sql = str(query.get("sql") or "").strip()
        if not sql:
            continue
        key = " ".join(sql.lower().split())
        if key in seen:
            continue
        seen.add(key)
        note["reads"].append(
            {
                "sql": sql,
                "line": query.get("matched_at_line") or query.get("matched_at"),
                "rows": list(query.get("rows") or [])[:8],
            }
        )
    note["hit"] = bool(note["reads"])
    return note


def normalize_slice(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize navi sink/slice JSON into Slice form (sink unified as dict)."""
    doc = dict(raw)
    sink: Any = doc.get("sink")
    if isinstance(sink, dict) and "file" in sink and "line" in sink:
        file_, line_, code_ = str(sink["file"]), int(sink["line"]), str(sink.get("code", ""))
    elif doc.get("sinkFile"):
        # navi slice form: sinkFile / sinkLine / sinkCode
        file_ = str(doc["sinkFile"])
        line_ = int(doc.get("sinkLine") or 0)
        code_ = str(doc.get("sinkCode") or "")
    else:
        file_, line_, code_ = parse_sink(sink)
    doc["sink"] = {"file": file_, "line": line_, "code": code_}
    doc.setdefault("kind", doc.get("sink_kind") or "unknown")
    return doc


def _tag() -> str:
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(secrets.choice(alphabet) for _ in range(4))


def _today() -> str:
    return datetime.now().strftime("%d %b %Y")


def _infer_target(source_text: str, params: list[str]) -> dict[str, Any]:
    insert = _INSERT_RE.search(source_text)
    select = _SELECT_TABLE_RE.search(source_text)
    columns: list[str] = []
    table = ""
    if insert:
        table = insert.group(1)
        columns = [c.strip().strip("`") for c in insert.group(2).split(",") if c.strip()]
    elif select:
        table = select.group(1)
    return {"table": table, "insert_columns": columns, "params": params or []}


def _column_value(column: str, *, payload: str, tag: str, column_type: str = "") -> str:
    """Value for a column: real payload in strings, a legal filler elsewhere."""
    declared = (column_type or "").lower()
    if any(kind in declared for kind in ("int", "decimal", "float", "double", "numeric")):
        return "1"
    if any(kind in declared for kind in ("date", "time")):
        return _today()
    return payload


_LITERAL_EQ_RE = re.compile(
    r"(?:where|and|or)\s+`?(\w+)`?\s*=\s*'([^']{1,40})'", re.IGNORECASE
)
_ROW_CMP_RE = re.compile(
    r"\$?\w+\[\s*['\"](\w+)['\"]\s*\]\s*(?:===?|!==?)\s*['\"]([^'\"]{1,40})['\"]"
)
_NULL_CMP_RE = re.compile(r"\$?\w+\[\s*['\"](\w+)['\"]\s*\]\s*is\s+null", re.IGNORECASE)


def _constraint_candidates(
    source_text: str, table_meta: dict[str, Any], payload_column: str
) -> list[dict[str, Any]]:
    """Static hints for branch conditions that a database write could satisfy.

    Only values that literally appear next to a real column are proposed; the
    caller proves each one by writing it and re-reading the page, so a wrong
    guess costs one bounded attempt instead of corrupting the plan.
    """
    columns = {
        str(col.get("name")): str(col.get("type") or "")
        for col in table_meta.get("columns") or []
    }
    found: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def add(column: str, value: str, predicate: str, why: str) -> None:
        if column not in columns or column == payload_column:
            return
        key = (column, value)
        if key in seen:
            return
        seen.add(key)
        found.append(
            {
                "column": column,
                "value": value,
                "predicate": predicate.strip(),
                "why": why,
            }
        )

    for match in _LITERAL_EQ_RE.finditer(source_text):
        add(
            match.group(1),
            match.group(2),
            match.group(0),
            "the SQL filter compares this column to a literal",
        )
    for match in _ROW_CMP_RE.finditer(source_text):
        add(
            match.group(1),
            match.group(2),
            match.group(0),
            "the branch compares this row field to a literal",
        )
    for match in _NULL_CMP_RE.finditer(source_text):
        add(
            match.group(1),
            "",
            match.group(0),
            "the branch requires a NULL value",
        )
    # Boolean-ish columns mentioned in a condition usually gate visibility.
    for name, col_type in columns.items():
        if name == payload_column:
            continue
        if name not in source_text:
            continue
        if re.search(r"\b(tinyint|bool|boolean|bit)\b", col_type, re.IGNORECASE):
            add(name, "1", name, "a boolean column guards the branch")
    return found[: max(1, CONSTRAINT_WRITES)]


async def _fetch_verify(
    kernel: Kernel,
    base_url: str,
    method: str,
    values: dict[str, str],
    tag: str,
    payload: str,
) -> dict[str, Any] | None:
    """Fetch the trigger page the same way the entry was solved, then verify."""
    try:
        if method.upper() == "GET":
            fetched = await kernel.call(
                "http_request",
                {
                    "method": "GET",
                    "url": base_url,
                    "params": values,
                },
            )
        else:
            fetched = await kernel.call(
                "http_request",
                {
                    "method": "POST",
                    "url": base_url,
                    "body": urlencode(values),
                    "headers": {"Content-Type": "application/x-www-form-urlencoded"},
                },
            )
        args: dict[str, Any] = {"tag": tag, "payload": payload}
        body = str(fetched.get("body") or "")
        if body:
            args["html"] = body
            args["content_type"] = str(fetched.get("content_type") or "text/html")
        else:
            args["url"] = base_url
        result = await kernel.call("verify_tag", args)
        return result if isinstance(result, dict) else None
    except ToolCallError:
        return None


async def _node_windows(
    kernel: Kernel, slice_doc: dict[str, Any], sink_file: str, limit: int = 6
) -> list[dict[str, Any]]:
    """Read short windows around taint nodes that live in other files.

    A sink can be a shared template while the SQL that feeds it sits in the
    calling module (the NAVI chain records both).  Inference needs that view.
    """
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for node in slice_doc.get("nodes") or []:
        if not isinstance(node, dict):
            continue
        file = str(node.get("file") or "")
        line = int(node.get("line") or 0)
        if not file or not line or file == sink_file or file in seen:
            continue
        seen.add(file)
        try:
            window = await kernel.call("source_read", {"file": file, "around": {"line": line, "n": 8}})
        except ToolCallError:
            continue
        out.append(window)
        if len(out) >= limit:
            break
    return out





async def _sql_probe_verify(
    kernel: Kernel,
    case_id: str,
    file: str,
    line: int,
    url: str,
    method: str,
    values: dict[str, str],
    tag: str,
    sink_class: Any,
    context: str,
) -> dict[str, Any]:
    """Read a stored value back and let the SQL probe judge the read page."""
    with contextlib.suppress(ToolCallError):
        await kernel.call(
            "probe_arm",
            {"case_id": case_id, "file": file, "line": line, "output": f"trigger-read-{tag}.json"},
        )
    arguments: dict[str, Any] = {"case_id": case_id, "url": url, "method": method.upper()}
    if method.upper() == "POST":
        arguments["body"] = urlencode(values)
        arguments["headers"] = {"Content-Type": "application/x-www-form-urlencoded"}
    else:
        arguments["params"] = values
    try:
        run = await kernel.call("probe_run", arguments)
    finally:
        with contextlib.suppress(ToolCallError):
            await kernel.call("probe_disarm", {"case_id": case_id})
    queries = run.get("queries") or []
    statements = [str(item.get("sql") or "") for item in queries if isinstance(item, dict)]
    marker = any(tag in statement for statement in statements)
    facts = {
        "executed": bool(queries),
        "error": str(run.get("error") or ""),
        "statements": statements[:3],
    }
    outcome = sink_class.accept(
        Observation(
            channel="sql_probe",
            request={"url": url, "method": method, "values": values},
            payload=tag,
            marker_seen=marker,
            facts={"sql_probe": facts},
        ),
        context,
    )
    return {
        "found": marker,
        "best": {"executable": outcome.confirmed, "context_kind": "sql_probe"},
        "sql_probe": facts,
        "sql_probe_level": outcome.level,
    }

def _account_username(label: str) -> str:
    """The username bound to an account label, for tracing a session read path."""
    if not label:
        return ""
    try:
        accounts = load_accounts(get_runtime().settings.accounts_path)
    except Exception:  # noqa: BLE001 - a missing account file is a fact, not a crash
        return ""
    account = next((item for item in accounts if item.label == label), None)
    return account.username if account is not None else ""


async def _renew_page_session(account: str) -> bool:
    """Log the writing account in again so the page reads the value just written."""
    if not account:
        return False
    runtime = get_runtime()
    try:
        accounts = load_accounts(runtime.settings.accounts_path)
    except Exception:  # noqa: BLE001
        return False
    item = next((entry for entry in accounts if entry.label == account), None)
    if item is None:
        return False
    session = runtime.store.find_session(account, item.base_url)
    if session is None:
        return False
    await renew_session(str(session["id"]))
    return True


async def run_trigger(
    raw_slice: dict[str, Any],
    *,
    base_url: str,
    payload_base: str = "<script>alert(1)</script>",
    budget: int = 40,
    client: ToolClient | None = None,
    slice_id: str | None = None,
    flow: dict[str, Any] | None = None,
    feedback: str = "",
    shape_hint: str = "",
) -> TriggerResult:
    """Run the trigger agent and always revert the rows it wrote directly.

    P6 reverts on the normal path; this guard covers exceptions, timeouts and
    budget exhaustion, which would otherwise leave a payload row in the target.
    """
    case: dict[str, Any] = {}
    try:
        return await _run_trigger(
            raw_slice,
            base_url=base_url,
            payload_base=payload_base,
            budget=budget,
            client=client,
            slice_id=slice_id,
            flow=flow,
            case=case,
            feedback=feedback,
            shape_hint=shape_hint,
        )
    finally:
        case_id = str(case.get("case_id") or "")
        try:
            if case_id:
                await _revert_pending_writes(case_id)
            await _sweep_tagged_rows(case.get("cleanup"))
        except Exception as exc:  # noqa: BLE001 - cleanup must not mask the verdict
            print(
                f"[trigger] cleanup failed: {type(exc).__name__}: {exc}",
                file=sys.stderr,
                flush=True,
            )
        locks = case.get("locks")
        if locks is not None:
            with contextlib.suppress(Exception):
                locks.release()


async def _revert_pending_writes(case_id: str) -> None:
    """Undo direct writes left pending by an interrupted trigger run."""
    from tia.cap.db import db_undo
    from tia.schemas.envelope import ToolError

    rt = get_runtime()
    try:
        if not rt.store.list_changes(case_id, pending_only=True):
            return
        await db_undo({"case_id": case_id})
    except ToolError:
        pass


async def _sweep_tagged_rows(state: dict[str, Any] | None) -> None:
    """Delete every row carrying this run's tag, whoever wrote it."""
    if not state or state.get("kernel") is None:
        return
    kernel = state["kernel"]
    case_id = str(state.get("case_id") or "")
    tags = [str(item) for item in (state.get("tags") or [state.get("tag") or ""]) if item]
    snapshots = dict(state.get("snapshots") or {})
    table = str(state.get("table") or "")
    if table in snapshots:
        for tag in tags:
            await cleanup_new_rows(kernel, case_id=case_id, snapshots=snapshots, tag=tag)
        return
    for tag in tags:
        await cleanup_tagged_rows(
            kernel,
            case_id=case_id,
            table=table,
            columns=[str(column) for column in state.get("columns") or []],
            tag=tag,
        )


@dataclass(slots=True)
class _TriggerState:
    """State handed from one trigger stage to the next (P0..P6).

    Each stage is its own function with its own model call; this object is the
    only thing they share, so a stage can be rerun without redoing the others.
    """

    kernel: Kernel
    notes: dict[str, Any]
    stages: list[StageRecord]
    slice_doc: dict[str, Any]
    sink: dict[str, Any]
    sink_file: str
    sink_line: int
    params: list[str]
    base_url: str
    site_root: str
    flow: dict[str, Any] | None = None
    case: dict[str, Any] | None = None
    case_id: str = ""
    source_text: str = ""
    inference_text: str = ""
    read_lines: list[dict[str, Any]] = field(default_factory=list)
    read_location: Any = None
    read_url: str = ""
    page: dict[str, Any] = field(default_factory=dict)
    status: int = 0
    body: str = ""
    storage: dict[str, Any] = field(default_factory=dict)
    read_evidence: dict[str, Any] = field(default_factory=dict)
    table: str = ""
    columns: list[str] = field(default_factory=list)
    observed: list[str] = field(default_factory=list)
    table_meta: dict[str, Any] = field(default_factory=dict)
    release: Any = None


async def _early(state: _TriggerState, verdict: str) -> TriggerResult:
    """Stop the case at the current stage through the same tail as a normal end.

    A stage that cannot go on still has to leave a closed case: undo what this
    case wrote, record the verdict and the notes, and write the report.  Skipping
    that tail used to leave the case open with empty notes, so its evidence and
    the reason for the verdict never reached the store or the reports.
    """
    notes = state.notes
    notes.setdefault("explanation", f"stopped at {verdict}")
    rt = get_runtime()
    if state.case_id:
        residue = await _stage_p6_cleanup(state)
        if state.release is not None:
            await state.release()
        rt.store.set_case_verdict(state.case_id, verdict, ceiling="EXECUTABLE")
        notes["usage"] = state.kernel.usage_report()
        rt.store.merge_case_notes(state.case_id, notes)
        report = await state.kernel.report()
        rt.store.set_case_report(state.case_id, report)
        write_case_report(rt.store, state.case_id)
        notes["account"] = os.environ.get("TIA_ACCOUNT") or "anonymous (no login)"
        notes["observed_at"] = now_iso()
        record_case(rt.store, {"sinkFile": state.sink_file}, verdict, notes)
    else:
        residue = None
        report = await state.kernel.report()
    return TriggerResult(
        case_id=state.case_id,
        verdict=verdict,
        residue=residue,
        report=report,
        stages=state.stages,
        notes=notes,
        trace=state.kernel.trace,
    )


async def _abandon(state: _TriggerState, stage: str) -> TriggerResult:
    """The model ruled the path out; close the case as unproven, never as safe."""

    key = f"{stage.lower()}_give_up"
    why = str(state.notes.get(key) or "")
    state.notes["abandoned"] = {"stage": stage, "why": why}
    state.stages.append(StageRecord(stage, False, f"abandoned: {why}"))
    state.notes.setdefault("explanation", f"abandoned at {stage}: {why}")
    return await _early(state, "INFEASIBLE")


async def _stage_p0_open(state: _TriggerState) -> TriggerResult | None:
    """P0 Create case (doc §4 P0)."""
    opened = await state.kernel.call(
        "case_open", {"slice": state.slice_doc, "agent": "trigger", "write_targets": []}
    )
    state.case_id = str(opened["case_id"])
    state.kernel.case_id = state.case_id
    if state.case is not None:
        state.case["case_id"] = state.case_id
    state.stages.append(StageRecord("P0", True, f"case_id={state.case_id}"))
    return None


async def _stage_p1_read_page(state: _TriggerState) -> TriggerResult | None:
    """P1 Locate read points and entry: source window, then the model names the page."""
    kernel = state.kernel
    source = await kernel.call(
        "source_read", {"file": state.sink_file, "around": {"line": state.sink_line, "n": 40}}
    )
    state.source_text = "\n".join(str(line["text"]) for line in source["lines"])
    state.notes["source_sha256"] = source["sha256"]
    node_windows = await _node_windows(kernel, state.slice_doc, state.sink_file)
    state.inference_text = "\n".join(
        [state.source_text]
        + [
            "\n".join(str(line["text"]) for line in window["lines"])
            for window in node_windows
        ]
    )
    # The target table belongs to P2b: this stage only locates the read points
    # and the entry, and a slice without a table yet is not a failed slice.
    post_vars = sorted(set(_POST_VAR_RE.findall(state.source_text))) or state.params
    read_lines = [line for line in source["lines"] if isinstance(line, dict)]
    for window in node_windows:
        read_lines.extend(line for line in window["lines"] if isinstance(line, dict))
    state.read_lines = read_lines
    # The page is a decision, not a path transformation: the model reads the
    # slice, the source window and any flow hint, then names the page and its
    # parameters.  This is the P1 model call and it is the only one here.
    accounts = public_catalog(get_runtime().settings.accounts_path)

    async def _investigate_call(
        tool: str, arguments: dict[str, Any], **kwargs: Any
    ) -> dict[str, Any]:
        data = await kernel.call(tool, arguments, **kwargs)
        return data if isinstance(data, dict) else {}

    def _accept_page(reply: dict[str, Any]) -> tuple[bool, str]:
        if reply.get("give_up"):
            why = str(reply.get("why") or "").strip()
            if not why:
                return False, "give_up needs why: the evidence that no reachable page renders this sink"
            state.notes["p1_give_up"] = why
            return True, ""
        location = accept_location(reply, base_url=state.base_url, accounts=accounts)
        if location is None:
            return False, (
                "url must be an absolute http(s) address on the target origin; "
                "method GET or POST; at most 8 scalar params; never put a probe "
                "tag in a parameter"
            )
        state.read_location = location
        return True, ""

    nodes = [
        f"{str(node.get('file') or '')}:{int(node.get('line') or 0)}"
        for node in state.slice_doc.get("nodes") or []
        if isinstance(node, dict) and node.get("file")
    ]
    context_parts = [
        f"site root: {state.base_url}",
        f"sink rendered at {state.sink_file}:{state.sink_line}",
        f"slice params: {', '.join(state.params) or '(none)'}",
        f"slice nodes: {', '.join(nodes) or '(none)'}",
    ]
    flow_hint = str((state.flow or {}).get("read_url") or "")
    observed = candidate_lines(load_map(), file=state.sink_file, line=state.sink_line)
    if observed:
        context_parts.append(observed)
    if flow_hint:
        context_parts.append(f"flow hint page: {flow_hint}")
    if accounts:
        context_parts.append(
            "accounts: "
            + ", ".join(
                f"{item['label']}({','.join(item.get('roles') or [])})"
                for item in accounts
            )
        )
    feedback = ""
    proven: dict[str, Any] = {}
    for _attempt in range(3):
        state.read_location = None
        state.notes.pop("p1_give_up", None)
        accepted = await run_investigation(
            LlmClient.from_env(),
            _investigate_call,
            agent="trigger",
            stage="P1 locate read page",
            task=(
                "Find the page a real user opens so the row this sink renders becomes "
                "visible, and name that page with the HTTP method and the parameters "
                "needed to reach it. The parameters navigate the page: they are never "
                "the payload, and never a probe value. If you are unsure, look at the "
                "source window and the entry file before answering. A normal answer may "
                'be a guess; if the evidence already proves that no reachable page renders '
                'this sink, submit {"give_up": true, "why": "<the evidence>"} instead. '
                "Examples: the sink is only reached from a CLI script, or the page requires "
                "a role no account has. These are examples, not the only reasons. "
                "Reachability is decided at execution time: the harness opens the page and "
                "arms the probe, so do not give up merely because the sink looks hard to "
                "reach in the source."
            ),
            context=chr(10).join(context_parts + ([feedback] if feedback else [])),
            tools=[
                "source_read",
                "source_grep",
                "includer_trace",
                "endpoint_search",
                "form_parse",
                "flow_lookup",
                "trace_run",
            ],
            submit_schema=(
                '{"url": "<absolute page url>", "method": "GET|POST", '
                '"params": {"<name>": "<value>"}, "account": "<label or empty>", '
                '"confidence": 0-100, "why": "<what in the source proves it>"}'
            ),
            validate=_accept_page,
            notes=state.notes,
            prior=prior_facts(state.notes),
        )
        if state.notes.get("p1_give_up"):
            return await _abandon(state, "P1")
        location = state.read_location
        if location is None and isinstance(accepted, dict):
            # run_investigation returns the submission it accepted; the stage
            # state is the normal channel, this covers a caller that only
            # received the value.
            location = accept_location(accepted, base_url=state.base_url, accounts=accounts)
            state.read_location = location
        if location is None:
            feedback = "the last answer did not name a reachable page"
            continue
        state.read_url = location.url
        account = location.account or get_runtime().settings.default_account
        try:
            sent = await send_request(
                state.kernel,
                RequestTemplate(
                    method=location.method,
                    url=location.url,
                    params={str(key): str(value) for key, value in location.params.items()},
                    account=account,
                ),
                case_id=state.case_id,
                arm_probe=False,
                trace_targets=build_trace_targets(
                    state.sink_file, list(state.slice_doc.get("nodes") or [])
                ),
                notes=state.notes,
            )
            state.page = sent.get("response") or {}
            trace = sent.get("trace") or {}
            if trace.get("entries"):
                state.notes["page_trace"] = trace
                state.notes["read_trace_slice"] = trace
        except (ToolCallError, ToolError) as exc:
            state.page = {"status": 599, "body": "", "error": f"{exc.code.value}: {exc.message}"}
        status = int(state.page.get("status", 0))
        body_text = str(state.page.get("body", ""))
        if status < 400 and body_text:
            proven = await collect_slice_read_sql(
                state.kernel.call,
                case_id=state.case_id,
                url=location.url,
                slice_doc=state.slice_doc,
                trace=state.notes.get("page_trace") or {},
                account=account,
            )
            if proven.get("statements"):
                break
            feedback = (
                "the read point did not execute on this page: "
                + str(proven.get("error") or "the probe produced no output")
            )
        else:
            feedback = f"the page did not load: status {status}"
        state.stages.append(StageRecord("P1", False, feedback[:200]))
    else:
        state.stages.append(StageRecord("P1", False, "the read point never executed"))
        state.notes["explanation"] = "the read point never executed on any located page"
        return await _early(state, "READ_PATH_NOT_PROVEN")
    state.read_url = state.read_location.url if state.read_location else state.base_url
    state.base_url = state.read_url
    state.notes["base_url"] = state.read_url
    state.notes["read_url"] = state.read_url
    state.notes["read_location"] = state.read_location.to_dict() if state.read_location else {}
    state.notes["post_vars"] = post_vars
    statements = [str(item) for item in proven.get("statements") or []]
    if statements:
        state.notes["read_sql"] = statements
        state.notes["read_evidence"] = {
            "reads": [{"sql": sql, "rows": []} for sql in statements],
            "statements": statements,
            "trace_id": proven.get("trace_id"),
            "points": proven.get("points"),
        }
    state.status = int(state.page.get("status", 0))
    state.body = str(state.page.get("body", ""))
    form_action = _FORM_ACTION_RE.search(state.body)
    form_method = _FORM_METHOD_RE.search(state.body)
    form_fields = sorted(set(_INPUT_NAME_RE.findall(state.body)))
    state.notes.update(
        {
            "page_status": state.status,
            "form_action": form_action.group(1) if form_action else None,
            "form_method": form_method.group(1).upper() if form_method else None,
            "form_fields": form_fields,
        }
    )
    state.stages.append(StageRecord("P1", True, f"read page {state.read_url} ran the read point"))
    return None


async def _stage_p2b_storage(state: _TriggerState) -> TriggerResult | None:
    """P2b Resolve the storage from the executed SQL (never from a source guess)."""
    kernel = state.kernel
    storage_attempts = 0
    while True:
        state.storage = await _resolve_storage(
            kernel,
            case_id=state.case_id,
            base_url=state.read_url,
            sink_file=state.sink_file,
            sink_line=state.sink_line,
            sink_code=str(state.sink.get("code") or ""),
            read_lines=state.read_lines,
            params=state.params,
            flow=state.flow,
            notes=state.notes,
            slice_doc=state.slice_doc,
            trace=state.notes.get("page_trace") or {},
        )
        decision = await _decide_storage(
            kernel,
            storage=state.storage,
            sink=state.sink,
            sink_code=str(state.sink.get("code") or ""),
            flow=state.flow,
            notes=state.notes,
        )
        if decision is not None and decision.get("give_up"):
            return await _abandon(state, "P2b")
        if decision is not None:
            state.storage["table"] = str(decision.get("table") or "").strip()
            state.storage["columns"] = [str(column) for column in decision.get("columns") or []]
            state.storage["read_point"] = str(decision.get("read_point") or "")
            state.notes["inference_source"] = "model"
        table = str(state.storage.get("table") or "")
        if table:
            break
        storage_attempts += 1
        if storage_attempts > 2:
            break
        executed = [
            f"{item.get('file')}:{item.get('line')} {str(item.get('text') or '')[:80]}"
            for item in (state.storage.get("read_evidence") or {}).get("executed") or []
        ][:10]
        feedback_text = page_feedback(
            url=state.read_url,
            status=state.status,
            body="",
            sink_file=state.sink_file,
            trace="\n".join(executed),
            problem="The page ran no statement that names the database storage behind this sink.",
        )
        relocated = await locate_page(
            LlmClient.from_env(),
            role="read",
            base_url=state.site_root,
            sink_file=state.sink_file,
            sink_line=state.sink_line,
            sink_code=str(state.sink.get("code") or ""),
            page_hint=(state.read_location.why if state.read_location else ""),
            feedback=feedback_text,
        )
        if relocated is not None and relocated.give_up:
            state.notes["p2b_give_up"] = relocated.why
            return await _abandon(state, "P2b")
        if relocated is None or relocated.url == state.read_url:
            break
        state.read_url = relocated.url
        state.read_location = relocated
        state.base_url = state.read_url
        state.notes["read_url"] = state.read_url
        state.notes["read_location"] = relocated.to_dict()
        try:
            state.page = await kernel.call(
                "http_request",
                {"method": "GET", "url": state.read_url, "params": dict(relocated.params)},
            )
        except (ToolCallError, ToolError) as exc:
            state.notes["relocated_page_error"] = f"{exc.code.value}: {exc.message}"
            state.status = 0
        else:
            state.status = int(state.page.get("status", 0))
            state.notes["page_status"] = state.status
    state.columns = [str(column) for column in state.storage.get("columns") or []]
    state.read_evidence = dict(state.storage.get("read_evidence") or {})
    state.observed = [str(name) for name in state.storage.get("observed_tables") or []]
    table = str(state.storage.get("table") or "")
    if not table:
        state.stages.append(
            StageRecord("P2b", False, "READ_PATH_NOT_PROVEN: no executed statement names the storage")
        )
        return await _early(state, "READ_PATH_NOT_PROVEN")
    state.table = table
    if table not in state.observed:
        state.observed.insert(0, table)
    read_point = str(state.storage.get("read_point") or "")
    state.notes.update(
        {
            "table": table,
            "columns": state.columns,
            "read_line": _read_line(state.read_lines, table),
            "observed_tables": state.observed,
        }
    )
    if read_point:
        state.notes["read_point"] = read_point
    targets = [{"table": name, "mode": "observed"} for name in state.observed]
    kernel.set_write_targets(targets)
    await kernel.call(
        "case_note", {"case_id": state.case_id, "key": "write_targets", "value": targets}
    )
    state.stages.append(
        StageRecord(
            "P2b", True, f"table={table} columns={state.columns} observed={len(targets)}"
        )
    )
    return None


async def _stage_p3_schema(state: _TriggerState) -> TriggerResult | None:
    """P3 Read the schema when it is reachable (never a precondition for writing)."""
    kernel = state.kernel
    state.table_meta = {"columns": [], "primary_key": []}
    try:
        schema = await kernel.call("db_schema", {"table": state.table})
        state.table_meta = dict(schema["tables"][0])
    except (ToolCallError, ToolError) as exc:
        state.notes["schema_error"] = f"{exc.code.value}: {exc.message}"
    state.notes["table_meta"] = {
        "columns": [c["name"] for c in state.table_meta.get("columns") or []],
        "primary_key": state.table_meta.get("primary_key", []),
    }
    state.stages.append(
        StageRecord(
            "P3",
            True,
            f"Table {state.table} has {len(state.notes['table_meta']['columns'])} known columns",
        )
    )
    return None


_P4_POINT = re.compile(r"^[^:\\s]+:\d+$")


def _p4_sql_accept(reply: dict[str, Any], *, table: str, columns: list[str]) -> tuple[bool, str]:
    sql = str(reply.get("sql") or "").strip()
    if not sql:
        return False, "sql is required"
    if sql.count(_PAYLOAD_SLOT) != 1:
        return False, (
            "sql must contain the placeholder {{PAYLOAD}} exactly once, at the "
            "position where the payload value goes; do not write the payload twice"
        )
    index = sql.index(_PAYLOAD_SLOT)
    before = sql[index - 1 : index] if index else ""
    after = sql[index + len(_PAYLOAD_SLOT) : index + len(_PAYLOAD_SLOT) + 1]
    if before in {"'", '"'} or after in {"'", '"'}:
        return False, (
            "write the placeholder bare: it stands for the whole quoted value, so "
            "local code supplies the quotes -- SET comment = {{PAYLOAD}}, not "
            "SET comment = '{{PAYLOAD}}'"
        )
    head = sql.split(None, 1)[0].lower() if sql.split() else ""
    if head not in {"update", "insert"}:
        return False, "sql must be a single UPDATE or INSERT statement"
    if sql.count(";") > 1 or (";" in sql and not sql.rstrip().endswith(";")):
        return False, "sql must be a single statement"
    lowered = sql.lower()
    if table.lower() not in lowered:
        return False, f"sql must write to table {table}"
    if head == "update" and " where " not in lowered:
        return False, "an UPDATE must carry a WHERE clause"
    column = str(reply.get("column") or "")
    if column and columns and column not in columns:
        return False, f"column {column} is not writable here; choose from {', '.join(columns)}"
    try:
        max_chars = int(str(reply.get("max_chars") or ""))
    except (TypeError, ValueError):
        return False, "max_chars must be the number of characters the placeholder's value may take"
    if max_chars <= TAG_CHARS:
        return False, f"max_chars must leave room for a value longer than {TAG_CHARS} characters"
    return True, ""


_DEFAULT_PAYLOADS = ("<script>alert(1)</script>", "<svg onload=alert(1)>")


def _default_payload(budget: int) -> str:
    """The shortest plain value that proves the sink runs and fits the column."""
    for value in _DEFAULT_PAYLOADS:
        if len(value) <= budget:
            return value
    return ""


def _p4_payload_accept(reply: dict[str, Any], *, budget: int) -> tuple[bool, str]:
    payload = str(reply.get("payload") or "")
    if not payload.strip():
        return False, "payload is required"
    if TAG_SLOT in payload:
        return False, "the value must stand on its own; do not write any marker"
    if len(payload) > budget:
        return False, f"payload is {len(payload)} characters; at most {budget} fit in this column"
    return True, ""


def _with_tag(payload: str, tag: str) -> str:
    """Append the fresh tag; the model is never asked to place it."""
    return attach_tag(payload, tag) if TAG_SLOT in payload else payload + tag


async def _stage_p4_craft(
    state: _TriggerState,
    *,
    feedback: str = "",
    shape_hint: str = "",
    error: str = "",
) -> dict[str, Any] | None:
    """P4: the model picks the column and statement, then a value that fits."""
    notes = state.notes
    table_meta = state.table_meta
    pk_columns = list(table_meta.get("primary_key") or [])
    columns = state.columns or [
        c["name"] for c in table_meta["columns"] if c["name"] not in pk_columns
    ]
    if not columns:
        notes["p4_error"] = "no writable column is known"
        return None
    lengths = {c["name"]: c.get("length") for c in table_meta["columns"]}
    reads = list(state.read_evidence.get("reads") or [])
    rows = [dict(row) for read in reads for row in read.get("rows") or []][:8]
    context_parts = [
        f"sink: {state.sink.get('file')}:{state.sink.get('line')}",
        f"sink code: {state.sink.get('code')}",
        f"table: {state.table}",
        f"writable columns: {json.dumps(columns)}",
        f"column lengths: {json.dumps(lengths, default=str)}",
        f"executed read sql: {chr(10).join(str(read.get('sql')) for read in reads) or '(none)'}",
        f"returned rows: {json.dumps(rows, ensure_ascii=False, default=str)[:2000]}",
        f"read proven: {bool(reads)}",
    ]
    markup = str((notes.get("best") or {}).get("chain_html") or "")
    if not markup:
        snapshots = list(notes.get("read_snapshots") or [])
        if snapshots:
            markup = str((snapshots[-1] or {}).get("chain_html") or "")
    if markup:
        context_parts.append(
            "markup the previous payload appeared in:" + chr(10) + markup[:800]
        )
    if shape_hint:
        context_parts.append(f"the previous read showed this context: {shape_hint}")
    kind = str(notes.get("shape_hint") or (notes.get("best") or {}).get("context_kind") or "")
    if kind:
        context_parts.append(f"context the read page rendered the last payload in: {kind}")
    previous = list(notes.get("payload_attempts") or [])
    if previous:
        context_parts.append(
            f"value the last round sent: {str(previous[-1].get('payload') or '')}"
        )
    if feedback:
        context_parts.append(f"feedback from the last attempt: {feedback}")
    if error:
        context_parts.append(f"the last write failed with: {error}")
    model = LlmClient.from_env()
    if model is None:
        notes["p4_error"] = "no model configured for P4"
        return None

    def accept_sql(reply: dict[str, Any]) -> tuple[bool, str]:
        if reply.get("give_up"):
            why = str(reply.get("why") or "").strip()
            if not why:
                return False, "give_up needs why: the evidence that no write reaches this read"
            state.notes["p4_give_up"] = why
            return True, ""
        return _p4_sql_accept(reply, table=state.table, columns=columns)

    write = await run_investigation(
        model,
        state.kernel.call,
        agent="trigger",
        stage="P4 write sql" if not error else "P4 repair write sql",
        task=(
            f"Choose the column and write the single statement that stores a value in "
            f"{state.table}. Return the statement with exactly one bare placeholder "
            "{{PAYLOAD}} where the value goes; local code turns it into a quoted SQL "
            "literal, so do not add quotes around the placeholder and do not write the "
            "value itself. Also report max_chars: the largest number of characters the "
            "value may occupy in that column (a varchar(N) column allows N; a text "
            "column allows thousands). Pick a column the sink reads back, and prefer text "
            "columns over numeric, date, or enum columns that cannot hold an arbitrary "
            "string. Use the tools when you need the schema or the source. A normal answer "
            "may be a guess; if the evidence proves that no write can put a value where the "
            'sink prints it, submit {"give_up": true, "why": "<the evidence>"} instead.'
        ),
        context=chr(10).join(context_parts),
        tools=["source_read", "source_grep", "db_schema", "context_classify", "filter_analyze"],
        submit_schema=(
            '{"sql":"UPDATE comments SET comment = {{PAYLOAD}} WHERE comments_id = 1",'
            '"column":"the column the sink reads",'
            '"max_chars":100,'
            '"reason":"one sentence"}'
        ),
        validate=accept_sql,
        notes=notes,
        prior=prior_facts(notes, db=True),
    )
    if notes.get("p4_give_up"):
        notes["p4_error"] = "ABANDONED"
        return None
    if write is None:
        notes["p4_error"] = notes.get("p4_error") or "NO_WRITE_SQL"
        return None
    max_chars = int(str(write.get("max_chars") or 0))
    budget = max(1, max_chars - TAG_CHARS)
    default = _default_payload(budget)
    if default and not error and not feedback:
        # The first attempt only has to prove that the sink runs: a plain value
        # that fits is enough, so the payload stage stays for the cases where
        # that value does not come back executed.
        notes["p4_default_payload"] = default
        notes["p4_payload_source"] = "default"
        return {
            "sql": write.get("sql"),
            "column": write.get("column"),
            "max_chars": max_chars,
            "payload": default,
            "reason": write.get("reason"),
        }

    def accept_payload(reply: dict[str, Any]) -> tuple[bool, str]:
        if reply.get("give_up"):
            why = str(reply.get("why") or "").strip()
            if not why:
                return False, "give_up needs why: the evidence that no value can execute here"
            state.notes["p4_give_up"] = why
            return True, ""
        return _p4_payload_accept(reply, budget=budget)

    value = await run_investigation(
        model,
        state.kernel.call,
        agent="trigger",
        stage="P4 payload",
        task=(
            f"Write one value that will be stored in column {write.get('column')} and "
            f"printed by the code at the sink. It may be at most {budget} characters. Its "
            "only job is to make the code at the sink run when the row is read back: pick "
            "the form that fits the context where the value is printed (for HTML text a "
            "<script> or <img onerror> element is enough). Use the tools to look at the "
            "sink and the template that prints it; do not return SQL or any SQL syntax. "
            "Submit only the value. If the evidence proves that no value can execute at this "
            'sink, submit {"give_up": true, "why": "<the evidence>"} instead.'
        ),
        context=chr(10).join(context_parts + [f"column: {write.get('column')}", f"budget: {budget}"]),
        tools=["source_read", "source_grep", "context_classify", "filter_analyze"],
        submit_schema='{"payload":"<script>alert(1)</script>","reason":"one sentence"}',
        validate=accept_payload,
        notes=notes,
        prior=prior_facts(notes),
    )
    if notes.get("p4_give_up"):
        notes["p4_error"] = "ABANDONED"
        return None
    if value is None:
        notes["p4_error"] = notes.get("p4_error") or "NO_PAYLOAD"
        return None
    return {
        "sql": write.get("sql"),
        "column": write.get("column"),
        "max_chars": max_chars,
        "payload": value.get("payload"),
        "reason": write.get("reason"),
    }


async def _stage_p5_read_request(
    state: _TriggerState, variants: list[EntryCandidate]
) -> list[EntryCandidate]:
    """P5 read request: the model picks how the read page is opened.

    The payload and the tag never appear here: this stage decides which page
    state is read (parameters, session, order), not what is written.
    """
    accepted: list[Any] = []

    async def call(
        tool: str, arguments: dict[str, Any], **kwargs: Any
    ) -> dict[str, Any]:
        data = await state.kernel.call(tool, arguments, **kwargs)
        return data if isinstance(data, dict) else {}

    def _accept_read_request(reply: dict[str, Any]) -> tuple[bool, str]:
        try:
            accepted.append(parse_template(reply, base_url=state.base_url))
        except TemplateError as exc:
            return False, str(exc)
        return True, ""

    context_parts = [
        f"read page: {state.read_url}",
        f"the page was opened as: {(state.read_location.method if state.read_location else 'GET').upper()} "
        + json.dumps(dict(state.read_location.params) if state.read_location else {}, ensure_ascii=False),
        f"form fields on the page: {', '.join(state.notes.get('form_fields') or []) or '(none)'}",
    ]
    if state.read_evidence:
        context_parts.append(
            "executed read SQL: "
            + "; ".join(str(item.get("sql") or "") for item in state.read_evidence.get("reads") or [])
        )
    await run_investigation(
        LlmClient.from_env(),
        call,
        agent="trigger",
        stage="P5 read request",
        task=(
            "The row was just written. Decide how to open the read page so the "
            "page queries and renders the rows, including the one just written. "
            "Choose the navigation parameters, method and session the page "
            "needs; do not put a payload, a probe value or a tag in them."
        ),
        context=chr(10).join(context_parts),
        tools=[
            "source_read",
            "source_grep",
            "db_read",
            "form_parse",
            "flow_lookup",
            "http_request",
            "trace_run",
        ],
        submit_schema=(
            '{"method": "GET|POST", "params": {"<name>": "<value>"}, '
            '"why": "<what in the page or source needs this parameter>"}'
        ),
        validate=_accept_read_request,
        notes=state.notes,
        prior=prior_facts(state.notes),
    )
    if not accepted:
        return variants
    template = accepted[-1]
    state.notes["read_request_plan"] = template.to_dict()
    planned = EntryCandidate(
        method=template.method,
        values={**template.query, **template.params},
        confidence=90,
        basis={"plan": "investigation"},
    )
    return [planned] + [
        c for c in variants if (c.method, c.values) != (planned.method, planned.values)
    ]


async def _stage_p6_cleanup(state: _TriggerState) -> int | None:
    """P6 Rollback: undo this case's changes and measure what is left."""
    kernel, notes = state.kernel, state.notes
    residue: int | None = None
    try:
        undo = await kernel.call("db_undo", {"case_id": state.case_id})
        residue = int(undo.get("residue", -1))
        notes["undo"] = undo.get("reverted")
    except ToolCallError as exc:
        notes["undo_error"] = f"{exc.code.value}: {exc.message}"
    state.stages.append(StageRecord("P6", residue == 0, f"residue={residue}"))
    return residue


async def _run_trigger(
    raw_slice: dict[str, Any],
    *,
    base_url: str,
    payload_base: str = "<script>alert(1)</script>",
    budget: int = 40,
    client: ToolClient | None = None,
    slice_id: str | None = None,
    flow: dict[str, Any] | None = None,
    case: dict[str, Any] | None = None,
    feedback: str = "",
    shape_hint: str = "",
) -> TriggerResult:
    rt = get_runtime()
    slice_doc = normalize_slice(raw_slice)
    sink_class = sink_class_for(str(slice_doc.get("kind") or ""))
    # The sink class decides how it is proved: a class that never persists a
    # payload is proved through the request itself, regardless of what writers a
    # flow happens to carry.  Writers only matter to classes that store a value.
    if not sink_class.writes_database():
        from tia.dom.request_prover import run_request_prover

        return await run_request_prover(
            raw_slice,
            base_url=base_url,
            payload_base=payload_base,
            budget=budget,
            client=client,
            slice_id=slice_id,
            flow=flow,
            case=case,
        )
    sink = slice_doc["sink"]
    sink_file, sink_line = sink["file"], sink["line"]
    params = [str(p) for p in (slice_doc.get("params") or [])]
    stages: list[StageRecord] = []
    notes: dict[str, Any] = {
        "base_url": base_url,
        "sink": f"{sink_file}:{sink_line}",
        "sink_file": sink_file,
        "sink_code": str(sink.get("code") or ""),
    }
    if flow:
        notes["flow_id"] = str(flow.get("flow_id") or "")
        notes["flow_class"] = str(flow.get("sink_class") or "")
        notes["flow_writers"] = list(flow.get("writer_slice_ids") or [])
    kernel = Kernel(
        profile="trigger", budget=budget, client=client or LocalToolClient(profile="trigger")
    )

    def done(result: TriggerResult) -> TriggerResult:
        result.notes["usage"] = kernel.usage_report()
        record_case(rt.store, {"sinkFile": sink_file}, result.verdict, result.notes)
        return result

    # The origin never changes; a located page may.
    site_root = base_url

    # P0..P2b: each stage is its own function with its own model call ----------
    state = _TriggerState(
        kernel=kernel,
        notes=notes,
        stages=stages,
        slice_doc=slice_doc,
        sink=sink,
        sink_file=sink_file,
        sink_line=sink_line,
        params=params,
        base_url=base_url,
        site_root=site_root,
        flow=flow,
        case=case,
    )
    kernel.slice_id = slice_id
    for stage_fn in (_stage_p0_open, _stage_p1_read_page, _stage_p2b_storage):
        early = await stage_fn(state)
        if early is not None:
            return done(early)
        for key, label in (("p1_give_up", "P1"), ("p2b_give_up", "P2b")):
            if state.notes.get(key):
                return await _abandon(state, label)
    case_id = state.case_id
    source_text = state.source_text
    read_lines = state.read_lines
    read_location = state.read_location
    base_url = state.base_url
    body = state.body
    table = state.table
    columns = state.columns
    read_evidence = state.read_evidence
    read_line = _read_line(read_lines, table)

    # P3 Read the schema when it is reachable, and only when it is needed --------
    state.table = table
    state.columns = columns
    early = await _stage_p3_schema(state)
    if early is not None:
        return done(early)
    table_meta = state.table_meta

    # P4 Craft payload candidates from the sink context and write them --------
    tag = _tag()
    sink_class = sink_class_for(str(slice_doc.get("kind") or "Xss"))
    context_hint = ""
    channel = sink_class.observation_channel()
    if shape_hint:
        notes["rollback_shape"] = shape_hint
    if feedback:
        notes["feedback"] = feedback
    notes.update({"context_hint": context_hint, "sink_class": sink_class.name})
    used_tags: list[str] = []
    kept_tag = ""
    pk_columns = list(table_meta.get("primary_key") or [])
    value_columns = columns or [
        c["name"] for c in table_meta["columns"] if c["name"] not in pk_columns
    ]
    column_length = {c["name"]: c.get("length") for c in table_meta["columns"]}
    payload_column = value_columns[0] if value_columns else ""
    # P2b already captured the statement the application runs, before anything is
    # written: its SELECT list fixes which `$rows[i]` maps to which column, and
    # its rows tell the model which row the read path will render.
    if not read_evidence.get("reads"):
        read_evidence = await _capture_read_sql(
            kernel, case_id, sink_file, read_lines, table, base_url, tag
        )
    if read_evidence.get("reads"):
        notes["read_sql"] = [str(item["sql"]) for item in read_evidence["reads"]]
        notes["read_rows"] = [
            dict(row) for item in read_evidence["reads"] for row in item.get("rows") or []
        ][:8]
    if read_evidence.get("error"):
        notes["read_sql_error"] = read_evidence["error"]
    # A captured read proves the path even when the table is empty (an INSERT is
    # then the right write).  Every request runs under the bound account, so the
    # framework does not trace PHP session variables back to their query.
    schema_text = ""

    async def read_schema_text() -> str:
        """Fetch the table schema only when a statement failed and needs repair."""
        nonlocal schema_text
        if schema_text:
            return schema_text
        try:
            brief = await fetch_brief(kernel.call, table, payload_columns=value_columns)
        except (ToolCallError, ValueError) as exc:
            notes["schema_brief_error"] = str(exc)
            return ""
        schema_text = render_brief(brief)
        notes["schema_brief"] = brief.to_dict()
        return schema_text
    # The application writes rows as well (the verification POST submits the
    # form), so tag-based cleanup covers both our direct writes and the app's.
    if case is not None:
        # Record the keys before the payload write so cleanup can delete by key
        # range instead of scanning the whole table for the tag.
        snapshots = await key_snapshot(kernel, [table])
        case["cleanup"] = {
            "kernel": kernel,
            "case_id": case_id,
            "table": table,
            "columns": value_columns,
            "snapshots": snapshots,
        }

    # P4 is an investigation of its own: the model writes the payload and the
    # statement that stores it, and local code only checks the structure.
    state.table_meta = table_meta
    state.columns = value_columns
    state.read_evidence = read_evidence
    craft = await _stage_p4_craft(state, feedback=feedback, shape_hint=shape_hint)
    if notes.get("p4_give_up"):
        return await _abandon(state, "P4")
    payloads: list[tuple[str, str]] = []
    write_sql = ""
    if craft is not None:
        notes["p4_craft"] = craft
        payloads = [(str(craft.get("shape") or "model"), str(craft.get("payload") or ""))]
        write_sql = str(craft.get("sql") or "")
        notes["write_sql_template"] = write_sql
        notes["write_table"] = state.table
        payload_column = str(craft.get("column") or payload_column)
        notes["payload_column"] = payload_column
        notes["column_chosen_by"] = "llm_p4"
        head = write_sql.split(None, 1)[0].lower() if write_sql.split() else ""
        notes["write_mode"] = "update" if head == "update" else "insert"
    else:
        notes["write_plan_error"] = notes.get("p4_error", "NO_P4_CRAFT")
        notes["write_mode"] = "insert"

    # One writer and verifier per table. The lease is taken immediately before
    # each write and released right after the undo that closes it, so a slow
    # model plan never holds a table another case is waiting for.
    locks: TableLocks | None = None
    lock_held = False
    if sink_class.writes_database() and table:
        locks = TableLocks(get_runtime().store, owner=case_id, tables=[table])
    if case is not None:
        case["locks"] = locks

    async def acquire_lock() -> bool:
        nonlocal lock_held
        if locks is None or lock_held:
            return True
        try:
            await locks.acquire()
        except ToolError as exc:
            # Losing the race for a table is a retryable case failure, never a
            # reason to take the whole campaign down.
            notes["lock_error"] = f"{exc.code.value}: {exc.message}"
            return False
        lock_held = True
        return True

    async def release_lock() -> None:
        nonlocal lock_held
        if locks is None or not lock_held:
            return
        with contextlib.suppress(Exception):
            locks.release()
        lock_held = False
    state.release = release_lock
    change: dict[str, Any] | None = None
    change_id: str | None = None
    db_error: str | None = None
    verify: dict[str, Any] | None = None
    verify_attempts: list[dict[str, Any]] = []
    payload_attempts: list[dict[str, Any]] = []
    chosen: dict[str, Any] | None = None
    entry_request: tuple[str, dict[str, str]] | None = None

    for shape, payload in payloads:
        # A fresh tag per attempt: a value is used once, so an echo from a
        # failed attempt can never be mistaken for this attempt's payload.
        tag = roll_tag()
        used_tags.append(tag)
        payload = _with_tag(payload, tag)
        if not write_sql:
            payload_attempts.append(
                {
                    "shape": shape,
                    "payload": payload,
                    "written": False,
                    "error": notes.get("write_plan_error", "NO_WRITE_SQL"),
                }
            )
            continue
        rounds = 0
        while True:
            if not await acquire_lock():
                payload_attempts.append(
                    {
                        "shape": shape,
                        "payload": payload,
                        "written": False,
                        "error": notes.get("lock_error", "LOCK_TIMEOUT"),
                    }
                )
                break
            try:
                sql = _render_write_sql(write_sql, payload)
                written = await kernel.call("db_write", {"sql": sql})
            except (ToolCallError, ToolError) as exc:
                await release_lock()
                db_error = f"{exc.code.value}: {exc.message}"
                rounds += 1
                if rounds > 2:
                    payload_attempts.append(
                        {
                            "shape": shape,
                            "payload": payload,
                            "written": False,
                            "error": db_error,
                        }
                    )
                    break
                repair = await _stage_p4_craft(state, feedback=feedback, error=db_error)
                if repair is None:
                    payload_attempts.append(
                        {
                            "shape": shape,
                            "payload": payload,
                            "written": False,
                            "error": f"{db_error}; repair: {notes.get('p4_error', 'NO_CRAFT')}",
                        }
                    )
                    break
                notes["p4_repair"] = repair
                write_sql = str(repair.get("sql") or "")
                payload = _with_tag(str(repair.get("payload") or ""), tag)
                payload_column = str(repair.get("column") or payload_column)
                notes["payload_column"] = payload_column
                if not write_sql:
                    payload_attempts.append(
                        {
                            "shape": shape,
                            "payload": payload,
                            "written": False,
                            "error": f"{db_error}; repair produced no sql",
                        }
                    )
                    break
                continue
            change = written.get("change") if isinstance(written, dict) else None
            change_id = change.get("change_id") if change else None
            notes["change_id"] = change_id
            # This write landed; an earlier failed attempt no longer decides
            # the verdict.
            db_error = None
            notes["write_sql"] = sql
            notes["insert_sql"] = sql
            payload_attempts.append({"shape": shape, "payload": payload, "written": True})
            break

        # A session-backed sink prints the value cached at login, so the account
        # has to log in again before the read page can show the fresh row.
        if change_id is not None and notes.get("read_path_source"):
            try:
                notes["session_renewed"] = await _renew_page_session(str(notes.get("account") or ""))
            except ToolError as exc:
                notes["session_renew_error"] = f"{exc.code.value}: {exc.message}"
        variants: list[EntryCandidate] = []
        if read_location is not None and read_location.params:
            variants.append(
                EntryCandidate(
                    method=read_location.method,
                    values=dict(read_location.params),
                    confidence=read_location.confidence,
                    basis={"page": read_location.why or "located"},
                )
            )
        if not variants:
            # The page itself is still a valid first attempt: the sink may render
            # without any parameter, and the verification result is what tells us.
            variants.append(
                EntryCandidate(
                    method="GET",
                    values={},
                    confidence=40,
                    basis={"page": "no located parameters"},
                )
            )
        variants = await _stage_p5_read_request(state, variants)
        if variants and entry_request is None:
            entry_request = (variants[0].method, variants[0].values)
        read_plan = notes.get("read_request_plan") or {}
        if read_line is not None and read_plan:
            try:
                read_template = parse_template(read_plan, base_url=state.base_url)
            except TemplateError:
                read_template = None
            if read_template is not None:
                sent = await send_request(
                    kernel,
                    read_template,
                    target={"file": sink_file, "line": read_line},
                    case_id=case_id,
                    arm_probe=True,
                    notes=notes,
                )
                queries = sent.get("queries") or []
                first = queries[0] if queries else {}
                notes["sink_read"] = {
                    "line": read_line,
                    "hit": bool(sent.get("executed")),
                    "sql": first.get("sql"),
                    "matched_at": first.get("matched_at"),
                    "rows_with_tag": sum(
                        1
                        for query in queries
                        for row in query.get("rows") or []
                        if isinstance(row, dict)
                        and any(tag in str(value) for value in row.values())
                    ),
                }

        attempt_verify: dict[str, Any] | None = None
        for candidate in variants:
            attempt: dict[str, Any] = {
                "shape": shape,
                "payload": payload,
                "method": candidate.method,
                "values": candidate.values,
                "confidence": candidate.confidence,
                "basis": candidate.basis,
                "found": False,
            }
            try:
                if channel == "sql_probe":
                    if read_line is None:
                        attempt["error"] = "no read line to watch"
                        verify_attempts.append(attempt)
                        continue
                    attempt_verify = await _sql_probe_verify(
                        kernel,
                        case_id,
                        sink_file,
                        read_line,
                        base_url,
                        candidate.method,
                        dict(candidate.values),
                        tag,
                        sink_class,
                        context_hint,
                    )
                    attempt["status"] = 200
                else:
                    if candidate.method == "GET":
                        fetched = await kernel.call(
                            "http_request",
                            {"method": "GET", "url": base_url, "params": candidate.values},
                        )
                    else:
                        fetched = await kernel.call(
                            "http_request",
                            {
                                "method": "POST",
                                "url": base_url,
                                "body": urlencode(candidate.values),
                                "headers": {"Content-Type": "application/x-www-form-urlencoded"},
                            },
                        )
                    attempt["status"] = fetched.get("status")
                    body = str(fetched.get("body") or "")
                    verify_args: dict[str, Any] = {"tag": tag, "payload": payload}
                    if body:
                        verify_args["html"] = body
                        verify_args["content_type"] = str(
                            fetched.get("content_type") or "text/html"
                        )
                    else:
                        verify_args["url"] = base_url
                    attempt_verify = await kernel.call("verify_tag", verify_args)
            except ToolCallError as exc:
                attempt["error"] = f"{exc.code.value}: {exc.message}"
                verify_attempts.append(attempt)
                continue
            attempt["found"] = bool(attempt_verify.get("found"))
            attempt["executable"] = bool((attempt_verify.get("best") or {}).get("executable"))
            attempt["occurrence_count"] = attempt_verify.get("occurrence_count")
            verify_attempts.append(attempt)
            if attempt["found"]:
                if (
                    verify is None
                    or attempt["executable"]
                    or not bool((verify.get("best") or {}).get("executable"))
                ):
                    verify = attempt_verify
                entry_request = (candidate.method, candidate.values)
                chosen = {"shape": shape, "payload": payload, "values": candidate.values,
                          "method": candidate.method, "tag": tag}
                if attempt["executable"]:
                    break
        payload_attempts[-1]["found"] = bool(attempt_verify and attempt_verify.get("found"))
        payload_attempts[-1]["executable"] = bool(
            attempt_verify and (attempt_verify.get("best") or {}).get("executable")
        )
        if attempt_verify is not None and bool((attempt_verify.get("best") or {}).get("executable")):
            break
        # Not executable yet.  If the page did not show the value at all, keep
        # the row: a database-only branch condition may be hiding it, and the
        # constraint discovery below needs a row to rewrite.  If the page did
        # show it (context/encoding problem), drop the row and try the next
        # payload shape.
        if change_id:
            if attempt_verify is not None and not bool(attempt_verify.get("found")):
                kept_tag = tag
                break
            with contextlib.suppress(ToolCallError):
                await kernel.call("db_undo", {"change_id": change_id})
            await release_lock()
            change = None
        else:
            kept_tag = tag

    if notes.get("lock_error") and change_id is None and chosen is None:
        stages.append(StageRecord("P4", False, "table lock timed out"))
        return TriggerResult(
            case_id=case_id,
            verdict="LOCK_TIMEOUT",
            residue=None,
            report="",
            stages=stages,
            notes=notes,
            trace=kernel.trace,
        )
    if chosen is not None:
        kept_tag = str(chosen.get("tag") or kept_tag)
    tag = kept_tag
    if chosen is None and verify is not None:
        chosen = {"shape": "unknown", "payload": payloads[0][1], "values": {}, "method": "GET"}
    # P3/P5 attribution: database-only branch conditions ----------------------
    # The payload is in place but the page still does not render it. Instead of
    # giving up, look for literal branch conditions in the source, satisfy each
    # one with a direct write, and re-read the page. Direct writes are discovery
    # only: they are recorded as ConstraintWrite steps and P6 rolls them back.
    constraints: list[dict[str, Any]] = []
    constraint_attempts: list[dict[str, Any]] = []
    best_now = (verify or {}).get("best") or {}
    if (
        change is not None
        and payload_column
        and not bool(best_now.get("executable"))
        and entry_request is not None
    ):
        trigger_method, trigger_values = entry_request
        for round_index in range(max(1, CONSTRAINT_ROUNDS)):
            progressed = False
            for hint in _constraint_candidates(source_text, table_meta, payload_column):
                if any(item["column"] == hint["column"] for item in constraints):
                    continue
                column = hint["column"]
                value_sql = (
                    "NULL" if hint["value"] == "" else _sql_literal(str(hint["value"]))
                )
                sql = (
                    f"UPDATE `{table}` SET `{column}`={value_sql} "
                    f"WHERE `{payload_column}` LIKE '%{tag}%'"
                )
                discovery_id: str | None = None
                try:
                    written_condition = await kernel.call("db_write", {"sql": sql})
                    change_condition = (
                        written_condition.get("change") if isinstance(written_condition, dict) else None
                    )
                    discovery_id = str((change_condition or {}).get("change_id") or "") or None
                except ToolCallError as exc:
                    constraint_attempts.append(
                        {
                            "round": round_index,
                            "column": column,
                            "value": hint["value"],
                            "written": False,
                            "error": f"{exc.code.value}: {exc.message}",
                        }
                    )
                    continue
                refreshed = await _fetch_verify(
                    kernel, base_url, trigger_method, trigger_values, tag, str((chosen or {}).get("payload") or "")
                )
                new_best = (refreshed or {}).get("best") or {}
                progressed_now = bool(new_best.get("executable"))
                constraint_attempts.append(
                    {
                        "round": round_index,
                        "column": column,
                        "value": hint["value"],
                        "predicate": hint["predicate"],
                        "written": True,
                        "found": bool((refreshed or {}).get("found")),
                        "executable": progressed_now,
                    }
                )
                if progressed_now:
                    constraint = ConstraintWrite(
                        constraint_id=f"dc-{len(constraints) + 1}",
                        at=f"{sink.get('file')}:{sink.get('line')}",
                        predicate=hint["predicate"],
                        why=hint["why"],
                        table=table,
                        column=column,
                        value=hint["value"],
                        sql=sql,
                        depends_on=["payload"] if constraints == [] else [],
                        replay="app_request",
                        confidence=70,
                        evidence_refs=[],
                    )
                    constraints.append(constraint.model_dump())
                    verify = refreshed
                    progressed = True
                    break
                if discovery_id:
                    with contextlib.suppress(ToolCallError):
                        await kernel.call("db_undo", {"change_id": discovery_id})
            if progressed or not constraints:
                continue
            if bool(((verify or {}).get("best") or {}).get("executable")):
                break

    if constraints:
        notes["constraints"] = constraints
    notes["constraint_attempts"] = constraint_attempts
    best_now = (verify or {}).get("best") or {}
    if constraints or (change is not None and str((chosen or {}).get("payload") or "")):
        payload_plan = PayloadPlan(
            table=table,
            column=payload_column,
            payload=str((chosen or {}).get("payload") or ""),
            tag=tag,
            context_kind=str(best_now.get("context_kind") or context_hint),
            out_filter="none" if bool(best_now.get("executable")) else "unknown",
            length_budget=(
                int(column_length[payload_column])
                if column_length.get(payload_column) is not None
                else None
            ),
            sink=f"{sink.get('file')}:{sink.get('line')}\n{sink.get('code')}",
            evidence_refs=[],
        )
        steps = [Step(kind="payload", ref="payload")]
        steps += [
            Step(kind="constraint", ref=str(item["constraint_id"]), phase="after_payload")
            for item in constraints
        ]
        trigger_method, trigger_values = entry_request or ("GET", {})
        notes["constraint_plan"] = ConstraintPlan(
            steps=steps,
            payload=payload_plan,
            constraints=[ConstraintWrite.model_validate(item) for item in constraints],
            final_trigger={
                "url": base_url,
                "method": trigger_method.upper(),
                "fields": trigger_values,
            },
        ).model_dump()

    notes["payload_attempts"] = payload_attempts
    notes["payload_candidates"] = [payload for _, payload in payloads]
    if chosen is not None:
        notes["payload_shape"] = chosen["shape"]
        notes["payload"] = chosen["payload"]
        if entry_request is not None:
            notes["read_entry_values"] = entry_request[1]

    stages.append(
        StageRecord(
            "P4",
            any(item.get("written") for item in payload_attempts),
            f"shapes={[shape for shape, _ in payloads]}"
            + (f" db_error={db_error}" if db_error else ""),
        )
    )

    # P5 Verify the reflected payload -----------------------------------------
    notes["entry_attempts"] = verify_attempts
    if verify is not None:
        notes["occurrence_count"] = verify.get("occurrence_count")
        best = verify.get("best") or {}
        notes["best"] = {
            "context_kind": best.get("context_kind"),
            "executable": best.get("executable"),
            "reason": best.get("executable_reason"),
            "node_path": best.get("node_path"),
        }
        final_payload = str((chosen or {}).get("payload") or "")
        if channel != "sql_probe":
            notes["payload_constraints"] = derive_payload_constraints(
                verify,
                column=payload_column,
                column_length=column_length.get(payload_column),
                payload=final_payload,
            )
        if channel != "sql_probe" and bool(best.get("executable")) and chosen is not None:
            try:
                confirmed = await kernel.call(
                    "verify_tag",
                    {
                        "url": base_url,
                        "tag": tag,
                        "payload": final_payload,
                        "execute": True,
                        "execute_method": str(chosen.get("method") or "GET").upper(),
                        "execute_fields": {
                            str(key): str(value)
                            for key, value in dict(chosen.get("values") or {}).items()
                        },
                    },
                )
                notes["execution"] = confirmed.get("execution")
                verify["execution"] = confirmed.get("execution")
            except ToolCallError:
                notes["execution"] = None
    elif channel != "sql_probe" and db_error is None:
        try:
            verify = await kernel.call(
                "verify_tag", {"tag": tag, "payload": payloads[0][1], "url": base_url}
            )
        except ToolCallError as exc:
            notes["verify_error"] = f"{exc.code.value}: {exc.message}"

    sink_read = notes.get("sink_read") or {}
    stages.append(
        StageRecord(
            "P5",
            verify is not None and bool(verify.get("found")),
            f"found={bool(verify and verify.get('found'))} occurrences={notes.get('occurrence_count')}"
            f" payloads={len(payload_attempts)} attempts={len(verify_attempts)}"
            f" sink_read={sink_read.get('rows_with_tag')}/{sink_read.get('row_count')}",
        )
    )

    wrote_any = any(bool(item.get("written")) for item in payload_attempts)
    if db_error:
        verdict, explanation = TriggerVerdict.SQL_ERROR, f"Write phase failed: {db_error}"
    else:
        if channel == "sql_probe":
            outcome = sink_class.accept(
                Observation(
                    channel="sql_probe",
                    payload=final_payload if verify is not None else payload_base,
                    marker_seen=bool(verify and verify.get("found")),
                    facts={"sql_probe": (verify or {}).get("sql_probe") or {}},
                ),
                context_hint,
            )
        else:
            outcome = sink_class.accept(
                Observation(
                    channel="page",
                    payload=payload_base,
                    marker_seen=bool(verify and verify.get("found")),
                    facts={"verify": verify, "written": change is not None or wrote_any},
                ),
                context_hint,
            )
        verdict = TriggerVerdict(trigger_verdict(outcome))
        explanation = outcome.reason
    if verdict is not TriggerVerdict.EXECUTED and notes.get("read_path_error") == "READ_PATH_NOT_PROVEN":
        verdict = TriggerVerdict.READ_PATH_NOT_PROVEN
        explanation = (
            "no write was attempted: no row or session query is proven to reach this "
            f"sink (write plan: {notes.get('write_plan_error', 'skipped')})"
        )
    if constraints:
        notes["explanation"] = (
            f"{explanation}; {len(constraints)} database condition(s) were required and "
            "recorded as replay steps"
        )
    else:
        notes["explanation"] = explanation

    # P6 Rollback + report ------------------------------------------------------
    residue: int | None = None
    state.case_id = case_id
    try:
        residue = await _stage_p6_cleanup(state)
    finally:
        await release_lock()

    rt.store.set_case_verdict(case_id, str(verdict), ceiling="EXECUTABLE")
    notes["usage"] = kernel.usage_report()
    rt.store.merge_case_notes(case_id, notes)
    report = await kernel.report()
    rt.store.set_case_report(case_id, report)
    write_case_report(rt.store, case_id)
    stages.append(StageRecord("P6", True, "Report generated"))
    notes["account"] = os.environ.get("TIA_ACCOUNT") or "anonymous (no login)"
    notes["observed_at"] = now_iso()
    return done(
        TriggerResult(
            case_id=case_id,
            verdict=str(verdict),
            residue=residue,
            report=report,
            stages=stages,
            notes=notes,
            trace=kernel.trace,
        )
    )



async def _retry_insert_with_state(
    kernel: Kernel,
    case_id: str,
    table: str,
    value_columns: list[str],
    values: list[str],
    sql: str,
    exc: ToolCallError,
    notes: dict[str, Any],
    *,
    payload_column: str = "",
) -> tuple[Any, str] | None:
    """Ask state_probe which values make this INSERT legal, then retry once."""

    request = StateProbeRequest(
        case_id=case_id,
        table=table,
        payload_columns=[payload_column] if payload_column else [],
        failed_sql=sql[:2000],
        error_text=exc.message[:500],
        register_targets=getattr(kernel, "set_write_targets", None),
        review=constant_review(),
    )
    plan = await run_state_probe(kernel.call, request)
    notes["state_plan"] = plan.to_dict()
    try:
        from tia.inf.runtime import get_runtime

        get_runtime().store.save_state_plan(case_id, plan.to_dict())
    except Exception:  # noqa: BLE001 - persistence must not break the run
        pass
    if plan.status != "READY":
        return None
    merged = dict(zip(value_columns, values, strict=True))
    merged.update(plan.values)
    columns = list(merged)
    retry_sql = (
        f"INSERT INTO `{table}` ({', '.join(f'`{c}`' for c in columns)}) "
        f"VALUES ({', '.join(_state_literal(merged[c]) for c in columns)})"
    )
    written = await kernel.call("db_write", {"sql": retry_sql})
    notes["state_plan_retry"] = True
    return written, retry_sql


_PAYLOAD_SLOT = "{{PAYLOAD}}"


def _render_write_sql(template: str, payload: str) -> str:
    """Place the tag-carrying payload where the statement expects the value.

    P4 submits the payload on its own and leaves ``{{PAYLOAD}}`` in the SQL, so
    the value exists once and the statement cannot drift from it.
    """
    return template.replace(_PAYLOAD_SLOT, _sql_literal(payload), 1)


def _sql_literal(value: object) -> str:
    escaped = str(value).replace("\\", "\\\\").replace("'", "\\'")
    return f"'{escaped}'"


def _state_literal(value: object) -> str:
    text = str(value)
    if text == "NOW()":
        return text
    if re.fullmatch(r"-?\d+(\.\d+)?", text):
        return text
    return _sql_literal(text)
