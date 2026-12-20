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
import sys
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from html import unescape
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, parse_qsl, urlencode, urlsplit, urlunsplit

from tia.ad.llm import LlmClient, llm_stage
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
from tia.cap.endpoint_map import candidate_lines, load_map
from tia.cap.endpoint_map import candidates as candidate_rows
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
from tia.cap.probe import cleanup_case_probes
from tia.cap.request_plan import PlannedRequest, plan_request
from tia.cap.requests import (
    endpoints_from_html,
    endpoints_from_source,
    extract_token,
    nonces_from,
)
from tia.cap.runtime_view import (
    render_diff as render_runtime_diff,
)
from tia.cap.runtime_view import snapshot as runtime_snapshot
from tia.cap.scanner_hint import evidence_of, template_from_evidence
from tia.cap.schema import fetch_brief, render_brief
from tia.cap.send import (
    RequestTemplate,
    TemplateError,
    page_view,
    parse_template,
    send_request,
    token_refused,
)
from tia.cap.session import looks_like_login, renew_session
from tia.cap.slice_view import slice_view
from tia.cap.sql_escape import BOOLEAN_RULES, compare_arms
from tia.cap.tags import TAG_CHARS, TAG_SLOT, roll_tag, tag_variants
from tia.cap.trace import trace_targets as build_trace_targets
from tia.dom.hops import bind_step_ids, build_hops
from tia.dom.trigger import StageRecord
from tia.inf.accounts import public_catalog
from tia.inf.navi import sql_text_points
from tia.inf.reports import write_case_report
from tia.inf.runtime import get_runtime
from tia.inf.settings import attempt_limit
from tia.orch.kernel import Kernel, LocalToolClient, ToolCallError, ToolClient
from tia.orch.learning import record_case
from tia.schemas.envelope import ToolError
from tia.sinks.base import Observation, inject_verdict
from tia.sinks.registry import sink_class_for

DEFAULT_PAYLOAD = "<script>alert(1)</script>"

# The rows this run wrote through the application, so cleanup can always find
# them: state is set before the first POST and cleared once residue is zero.
_ACTIVE_CLEANUP: ContextVar[dict[str, Any] | None] = ContextVar(
    "tia_inject_cleanup", default=None
)


async def _capture_pre_image(
    kernel: Kernel,
    *,
    case_id: str,
    hop_index: int,
    template_raw: dict[str, Any],
    notes: dict[str, Any],
) -> None:
    """Read the row a hop is about to update, so cleanup can restore it."""

    pre = template_raw.get("pre_image")
    if not isinstance(pre, dict):
        return
    table = str(pre.get("table") or "")
    where = pre.get("where")
    if not table or not isinstance(where, dict) or not where:
        return
    clauses = " AND ".join(
        f"`{name}` = {_sql_value(value)}" for name, value in where.items()
    )
    try:
        data = await kernel.call(
            "db_read", {"sql": f"SELECT * FROM `{table}` WHERE {clauses} LIMIT 20"}
        )
    except ToolCallError:
        return
    rows = data.get("rows") or []
    if not isinstance(rows, list) or not rows:
        return
    notes.setdefault("pre_images", []).append(
        {
            "hop": hop_index,
            "table": table,
            "where": {str(key): str(value) for key, value in where.items()},
            "rows": [row for row in rows[:20] if isinstance(row, dict)],
        }
    )


def _sql_value(value: Any) -> str:
    """One literal for a restore statement; numbers stay unquoted."""

    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, (int, float)):
        return str(value)
    if value is None:
        return "NULL"
    return "'" + str(value).replace("\\", "\\\\").replace("'", "''") + "'"


async def _restore_pre_images(
    kernel: Kernel, state: dict[str, Any], notes: dict[str, Any]
) -> int:
    """Put back the rows an UPDATE hop changed before cleanup deletes anything."""

    restored = 0
    case_id = str(state.get("case_id") or "")
    for entry in notes.get("pre_images") or []:
        if not isinstance(entry, dict):
            continue
        table = str(entry.get("table") or "")
        rows = [row for row in entry.get("rows") or [] if isinstance(row, dict)]
        if not (table and rows):
            continue
        try:
            schema = await kernel.call("db_schema", {"table": table})
        except ToolCallError:
            continue
        found = schema.get("tables") or []
        keys = (found[0].get("primary_key") if found else []) or []
        if not keys:
            continue
        key = str(keys[0])
        for row in rows:
            if key not in row:
                continue
            assignments = ", ".join(
                f"`{name}` = {_sql_value(value)}"
                for name, value in row.items()
                if name != key
            )
            if not assignments:
                continue
            try:
                await kernel.call(
                    "db_write",
                    {
                        "case_id": case_id,
                        "sql": (
                            f"UPDATE `{table}` SET {assignments} WHERE "
                            f"`{key}` = {_sql_value(row[key])}"
                        ),
                        "allow_multi": True,
                    },
                )
                restored += 1
            except ToolCallError:
                continue
    return restored


async def _cleanup_tagged_rows(kernel: Kernel, state: dict[str, Any]) -> int:
    """Delete every row this run left behind, whoever wrote it.

    The tag covers rows the application created, the insert ids the probe
    reported cover parent rows that carry no tag, and the foreign keys of the
    target table cover the parents those insert ids could not name.
    """
    case_id = str(state.get("case_id") or "")
    tag = str(state.get("tag") or "")
    notes = state.get("notes") or {}
    # An UPDATE hop changed a row that existed before the run.  Put the
    # pre-image back first: the tag leaves the row with it, and the tag
    # deletion below then only sees rows the run itself inserted.
    restored = await _restore_pre_images(kernel, state, notes)
    if restored:
        notes["pre_images_restored"] = restored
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
        # A chain hop may have written another table (the settings row the
        # next hop reads, for example).  Clean those by the same tags.
        for item in notes.get("hop_write_targets") or []:
            hop_table = str((item or {}).get("table") or "")
            hop_columns = [
                str(column) for column in (item or {}).get("columns") or [] if str(column)
            ]
            if not hop_table or hop_table == table or not hop_columns:
                continue
            for one in tags or ([tag] if tag else []):
                left = await cleanup_tagged_rows(
                    kernel,
                    case_id=case_id,
                    table=hop_table,
                    columns=hop_columns,
                    tag=one,
                )
                if left > 0:
                    residue += left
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


def _i1_target_accept(reply: dict[str, Any]) -> tuple[bool, str]:
    """Only the answer's shape is checked; which table and column are the model's judgment."""
    if not str(reply.get("table") or "").strip():
        return False, "table is required"
    if not str(reply.get("column") or "").strip():
        return False, "column is required"
    columns = reply.get("columns")
    if columns is not None and not isinstance(columns, list):
        return False, "columns must be a list"
    return True, ""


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


def _hop_write_probe(
    sent: dict[str, Any], file_: str, line: int, tags: list[str]
) -> dict[str, Any]:
    """The write-point evidence of one chain hop, shaped like the single-hop probe.

    A later hop may carry no tag of its own: the payload is already in the
    database and only flows through the rows this hop writes, so any tag
    written by an earlier hop counts too.
    """

    candidates = [str(item) for item in tags if str(item)]
    carried_rows: list[dict[str, Any]] = []
    for query in sent.get("queries") or []:
        write = query.get("write") or {}
        columns = write.get("columns") or []
        for row in rows_as_dicts(columns, write.get("rows") or []):
            values = row.values() if isinstance(row, dict) else row
            if any(tag in str(value) for value in values for tag in candidates):
                carried_rows.append(
                    {
                        "sql": query.get("sql"),
                        "columns": columns,
                        "row": row,
                        "last_insert_id": query.get("last_insert_id"),
                        "affected_rows": query.get("affected_rows"),
                    }
                )
    return {
        "target": {"file": file_, "line": line},
        "tag": str(sent.get("tag") or ""),
        "tags": candidates,
        "executed": bool(sent.get("executed")),
        "error": "",
        "queries": sent.get("queries") or [],
        "tag_rows": carried_rows,
    }


def _hop_probe_tags(
    notes: dict[str, Any], sent: dict[str, Any], hop_index: int
) -> list[str]:
    """The tags this hop's probe should look for in the rows it wrote."""

    tags: list[str] = []
    if hop_index == 0:
        sent_tag = str(sent.get("tag") or "")
        return [sent_tag] if sent_tag else []
    for probe in notes.get("hop_probes") or []:
        if not isinstance(probe, dict):
            continue
        for tag in probe.get("tags") or []:
            if str(tag) and str(tag) not in tags:
                tags.append(str(tag))
        probe_tag = str(probe.get("tag") or "")
        if probe_tag and probe_tag not in tags:
            tags.append(probe_tag)
    sent_tag = str(sent.get("tag") or "")
    if sent_tag and sent_tag not in tags:
        tags.append(sent_tag)
    return tags


def _norm_ident(value: Any) -> str:
    """Normalise a table or column name for comparison (no quotes, no schema)."""

    text = str(value or "").strip().strip("`\"'")
    if "." in text:
        text = text.rsplit(".", 1)[1]
    return text.strip("`\"'").lower()


def _hop_position_ok(
    sent: dict[str, Any], notes: dict[str, Any]
) -> tuple[bool, str]:
    """The first hop must store the tag in the target table.column.

    Only the position is checked, never the row, the WHERE clause or the
    operation: the trigger may UPDATE one row while the application INSERTs
    another. A structured write statement is the evidence that can prove the
    position; when the probe saw none (or the target has no table/column) the
    check passes and the tag_rows verdict stands.
    """

    target = notes.get("target") or {}
    table = _norm_ident(target.get("table"))
    column = _norm_ident(target.get("column"))
    tag = str(sent.get("tag") or "")
    if not table or not column or not tag:
        return True, ""
    structured = 0
    landed: list[str] = []
    for query in sent.get("queries") or []:
        write = query.get("write") if isinstance(query, dict) else None
        if not isinstance(write, dict) or not write.get("columns"):
            continue
        structured += 1
        write_table = _norm_ident(write.get("table"))
        columns = [str(item) for item in write.get("columns") or []]
        for row in rows_as_dicts(columns, write.get("rows") or []):
            if not isinstance(row, dict):
                continue
            for name, value in row.items():
                if tag not in str(value):
                    continue
                norm_name = _norm_ident(name)
                if write_table == table and norm_name == column:
                    return True, ""
                where = f"{write_table}.{norm_name}" if norm_name else write_table
                if where not in landed:
                    landed.append(where)
    if not structured:
        return True, ""
    reason = (
        f"the write point executed but the tag did not land in {table}.{column}"
    )
    if landed:
        reason += f"; it landed in {', '.join(landed)}"
    return False, reason


def _hop_accept(
    probe: dict[str, Any], sent: dict[str, Any], hop_index: int, notes: dict[str, Any]
) -> tuple[bool, str]:
    """Decide whether one hop succeeded: the database stored the tag.

    The first hop writes the payload from the request, so its position is
    checked against the trigger's target column; a later hop only carries the
    tag that is already stored from row to row.
    """

    if not sent.get("executed"):
        return False, ""
    if not probe.get("tag_rows"):
        return False, ""
    if hop_index == 0:
        return _hop_position_ok(sent, notes)
    return True, ""


def _carried_tag(notes: dict[str, Any]) -> str:
    """The tag an earlier hop stored; a later hop reuses it in its placeholder."""

    for probe in notes.get("hop_probes") or []:
        if not isinstance(probe, dict):
            continue
        for tag in probe.get("tags") or []:
            if str(tag):
                return str(tag)
        probe_tag = str(probe.get("tag") or "")
        if probe_tag:
            return probe_tag
    return ""


def _hop_db_facts(probe: dict[str, Any], sent: dict[str, Any]) -> str:
    """The database side of a hop whose write point ran but stored nothing."""

    lines = ["the write point executed but the database did not change:"]
    for query in sent.get("queries") or []:
        write = query.get("write") or {}
        if not write:
            continue
        lines.append(
            f"write table={write.get('table')} affected_rows={query.get('affected_rows')} "
            f"last_insert_id={query.get('last_insert_id')} "
            f"columns={write.get('columns')}"
        )
    lines.append(f"rows carrying the tag: {len(probe.get('tag_rows') or [])}")
    return "; ".join(lines)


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


def _accept_give_up(
    reply: dict[str, Any], *, stage: str, notes: dict[str, Any], rule: str
) -> tuple[bool, str] | None:
    """Accept a give_up only when it carries the evidence the stage demands."""

    if not reply.get("give_up"):
        return None
    why = str(reply.get("why") or "").strip()
    if not why:
        return False, f"give_up needs why: {rule}"
    notes["inject_give_up"] = {"stage": stage, "why": why}
    return True, ""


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
    state["notes"] = notes
    if not state.get("tags"):
        # A chain never goes through the single-hop delivery path that fills
        # this list, so take the tags of the requests the hops actually sent.
        journal = [
            str(item.get("tag") or "")
            for item in notes.get("attempts") or []
            if isinstance(item, dict) and str(item.get("tag") or "")
        ]
        state["tags"] = list(dict.fromkeys(journal))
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
    target: dict[str, Any] | None = None
    if known and known.get("table") and known.get("column"):
        target = {
            "table": str(known.get("table") or ""),
            "columns": [str(known.get("column") or "")],
            "column": str(known.get("column") or ""),
            "source": "constraint",
        }
    if target is None:
        model = LlmClient.from_env()
        if model is not None:
            reply = await run_investigation(
                model,
                kernel.call,
                agent="inject",
                stage="I1 write path",
                task=(
                    "Name the table and the payload column this write path inserts or updates. "
                    "The slice and the source window are the evidence; ask for more source when unsure."
                ),
                context=(
                    f"sink: {sink_file}:{sink_line}\n"
                    f"slice params: {params}\n"
                    f"slice: {json.dumps({key: raw_slice.get(key) for key in ('kind', 'sink', 'params')}, ensure_ascii=False)}"
                ),
                tools=["source_read", "source_grep", "db_schema"],
                submit_schema=(
                    '{"table":"database table this write reaches",'
                    '"column":"the column that carries the payload",'
                    '"columns":["that column first, then the rest"],'
                    '"line":0,"why":"one sentence"}'
                ),
                validate=_i1_target_accept,
                notes=notes,
            )
            if reply:
                columns = [str(column) for column in reply.get("columns") or [] if str(column)]
                column = str(reply.get("column") or "")
                if column and column not in columns:
                    columns.insert(0, column)
                if columns:
                    target = {
                        "table": str(reply.get("table") or ""),
                        "column": column or columns[0],
                        "columns": columns,
                        "source": "model",
                    }
                    if isinstance(reply.get("line"), int) and reply["line"] > 0:
                        target["line"] = reply["line"]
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




def _clean_field_literal(value: Any) -> str:
    """Trim the field/shape name; keep it verbatim otherwise."""

    return str(value or "").strip()


def _as_dict(value: Any) -> dict[str, Any]:
    """Keep a mapping as a plain dict (empty for anything else)."""

    return value if isinstance(value, dict) else {}


def _chain_dataflow_hint(notes: dict[str, Any], index: int, total: int) -> str:
    """Render the I1 chain outline: hard facts and soft hints separately."""
    data = notes.get("chain_dataflow") or {}
    hops = [item for item in data.get("hops") or [] if isinstance(item, dict)]
    if not hops:
        return ""
    mine = next((item for item in hops if int(item.get("hop", -1)) == index), None)
    lines = [f"chain outline, hop {index} of {total - 1} from I1:"]
    entry = data.get("entry_hop")
    if isinstance(entry, int):
        lines.append(f"- the payload enters the chain at hop {entry}")
    fields: list[str] = []
    hard_parts: list[str] = []
    soft_parts: list[str] = []
    if mine is not None:
        hard = _as_dict(mine.get("hard"))
        soft = _as_dict(mine.get("soft"))
        if hard.get("write_table"):
            columns = [str(c) for c in hard.get("write_columns") or [] if str(c)]
            hard_parts.append(
                "writes table " + str(hard["write_table"])
                + (
                    " (columns in that statement: " + ", ".join(columns) + ")"
                    if columns
                    else ""
                )
            )
        if hard.get("write_statement"):
            hard_parts.append("statement: " + str(hard["write_statement"])[:600])
        if hard.get("evidence"):
            hard_parts.append("evidence: " + str(hard["evidence"]))
        if hard_parts:
            lines.append(
                "- hard facts from I1 (source/SQL-backed, not verified by the runner):"
            )
            lines.extend("  - " + part for part in hard_parts)
        if soft.get("direction"):
            soft_parts.append("direction: " + str(soft["direction"]))
        fields = [str(f) for f in soft.get("candidate_fields") or [] if str(f)]
        if fields:
            soft_parts.append(
                "candidate request fields (only if the source shows them): "
                + ", ".join(fields)
            )
        if soft.get("shape"):
            soft_parts.append("value shape hint: " + str(soft["shape"]))
        if soft.get("downstream"):
            soft_parts.append(
                "where the next hop may read this write: " + str(soft["downstream"])
            )
        if soft.get("note"):
            soft_parts.append("note: " + str(soft["note"]))
        if soft_parts:
            lines.append(
                "- soft hints from I1 (direction only, unverified, no guessed "
                "data; decide yourself and check the source):"
            )
            lines.extend("  - " + part for part in soft_parts)
        if not hard_parts and not soft_parts:
            lines.append("- I1 gave no outline for this hop; decide from the source")
        if not fields:
            lines.append(
                "- I1 did not name a request field for this hop; read the source "
                "and decide which parameter carries the value"
            )
    if data.get("why"):
        lines.append(f"- overall: {data['why']}")
    return chr(10).join(lines)


def _chain_hint_entry(notes: dict[str, Any], index: int) -> dict[str, Any]:
    """Return the I1 chain outline recorded for one hop, if any."""
    data = notes.get("chain_dataflow") or {}
    for item in data.get("hops") or []:
        if isinstance(item, dict) and int(item.get("hop", -1)) == index:
            return item
    return {}


def _hop_hard_write_facts(hint: dict[str, Any]) -> dict[str, Any]:
    """The hard write facts of one hop (table, statement columns, statement)."""
    hard = _as_dict(hint.get("hard"))
    table = str(hard.get("write_table") or "").strip()
    columns = [
        str(item).strip()
        for item in hard.get("write_columns") or []
        if str(item).strip()
    ]
    if not table or not columns:
        return {}
    facts: dict[str, Any] = {"table": table, "columns": columns}
    if hard.get("write_statement"):
        facts["sql"] = str(hard["write_statement"])
    if hard.get("evidence"):
        facts["evidence"] = str(hard["evidence"])
    return facts


def _payload_field_of(template_raw: dict[str, Any]) -> str:
    """Name the request field that carries the payload placeholder."""
    for section in ("query", "params", "body"):
        values = template_raw.get(section)
        if not isinstance(values, dict):
            continue
        for name, value in values.items():
            if "{{PAYLOAD" in str(value):
                return str(name)
    return ""


def _record_hop_deviation(
    notes: dict[str, Any], hop_index: int, template_raw: dict[str, Any]
) -> None:
    """Record, side by side, what I1 hinted and what I2 actually chose."""
    hint = _chain_hint_entry(notes, hop_index)
    if not hint:
        return
    soft = _as_dict(hint.get("soft"))
    fields = [str(f) for f in soft.get("candidate_fields") or [] if str(f)]
    expected_field = _clean_field_literal(fields[0] if fields else hint.get("field"))
    expected_shape = _clean_field_literal(soft.get("shape") or hint.get("shape"))
    actual_field = _payload_field_of(template_raw)
    if expected_field and actual_field:
        actual_shape = "array-member" if "[" in actual_field else "scalar"
        deviated = actual_field != expected_field or (
            expected_shape in {"scalar", "array-member"} and expected_shape != actual_shape
        )
    else:
        actual_shape = "array-member" if "[" in actual_field else ("scalar" if actual_field else "")
        deviated = False
    notes.setdefault("hop_deviations", []).append(
        {
            "hop": hop_index,
            "expected_field": expected_field,
            "expected_shape": expected_shape,
            "actual_field": actual_field,
            "actual_shape": actual_shape,
            "deviated": deviated,
        }
    )


def _accept_hop_deviation(notes: dict[str, Any], hop_index: int) -> None:
    """A hop that stored the tag is not a deviation, whatever I1 predicted."""
    for item in notes.get("hop_deviations") or []:
        if isinstance(item, dict) and int(item.get("hop", -1)) == hop_index:
            item["deviated"] = False
            item["accepted"] = True


def _rollback_i3_feedback(notes: dict[str, Any]) -> str:
    """What the read page did with the stored payload, for an I3 rebuild."""

    parts: list[str] = []
    explanation = str(notes.get("explanation") or "")
    if explanation:
        parts.append(explanation)
    parts.append(
        "tag_in_db={} tag_in_page={} executable={} context={}".format(
            notes.get("tag_in_db"),
            notes.get("tag_in_page"),
            notes.get("executable"),
            notes.get("context_kind"),
        )
    )
    execution = notes.get("execution")
    if isinstance(execution, dict) and execution:
        parts.append(
            "browser execution: "
            + json.dumps(execution, ensure_ascii=False, default=str)[:800]
        )
    markup = chain_context(notes)
    if markup:
        parts.append("markup around the rendered value:" + chr(10) + markup)
    return chr(10).join(parts)


async def _cleanup_hop_tags(
    kernel: Kernel, *, case_id: str, notes: dict[str, Any], from_hop: int
) -> None:
    """Remove the rows the retried hops wrote, then forget their bookkeeping."""
    tags = [
        str(item.get("tag") or "")
        for item in notes.get("hop_probes") or []
        if isinstance(item, dict) and int(item.get("hop", -1)) >= from_hop
    ]
    # A hop that failed verification never became a probe, but every request
    # it sent still left its tag behind.
    tags.extend(
        str(item.get("tag") or "")
        for item in notes.get("hop_sent_tags") or []
        if isinstance(item, dict) and int(item.get("hop", -1)) >= from_hop
    )
    targets = [
        item for item in notes.get("hop_write_targets") or [] if isinstance(item, dict)
    ]
    for tag in dict.fromkeys(tag for tag in tags if tag):
        for target in targets:
            table = str(target.get("table") or "")
            columns = [str(item) for item in target.get("columns") or []]
            if not table or not columns:
                continue
            try:
                await cleanup_tagged_rows(
                    kernel, case_id=case_id, table=table, columns=columns, tag=tag
                )
            except ToolCallError:
                continue
    notes["hop_probes"] = [
        item
        for item in notes.get("hop_probes") or []
        if isinstance(item, dict) and int(item.get("hop", -1)) < from_hop
    ]
    notes["hops"] = [
        item
        for item in notes.get("hops") or []
        if isinstance(item, dict) and int(item.get("hop", -1)) < from_hop
    ]
    notes["hop_deviations"] = [
        item
        for item in notes.get("hop_deviations") or []
        if isinstance(item, dict) and int(item.get("hop", -1)) < from_hop
    ]
    notes["pre_images"] = [
        item
        for item in notes.get("pre_images") or []
        if isinstance(item, dict) and int(item.get("hop", -1)) < from_hop
    ]


def _hop_evidence_text(notes: dict[str, Any]) -> str:
    """Render the previous hop's real write as evidence for the next hop."""
    probes = [item for item in notes.get("hop_probes") or [] if isinstance(item, dict)]
    if not probes:
        return ""
    last = probes[-1]
    target = last.get("target") or {}
    lines = [
        "data source: write-point probe recorded on hop "
        f"{last.get('hop')}'s request at {target.get('file')}:{target.get('line')}. "
        "for reference only (it is recorded data, not a rule; verify anything "
        "you rely on against the source):",
        "the previous hop actually wrote this (real data, not a guess): "
        f"hop {last.get('hop')} at {target.get('file')}:{target.get('line')}",
    ]
    for query in (last.get("queries") or [])[:4]:
        if not isinstance(query, dict):
            continue
        if query.get("sql"):
            lines.append("- sql: " + str(query["sql"])[:800])
        for key in ("bindings", "last_insert_id", "affected_rows"):
            if query.get(key) not in (None, "", []):
                lines.append(
                    f"  {key}: "
                    + json.dumps(query[key], ensure_ascii=False, default=str)[:400]
                )
    rows = last.get("tag_rows") or []
    if rows:
        lines.append(
            "  rows that carry the payload tag: "
            + json.dumps(rows[:3], ensure_ascii=False, default=str)[:1200]
        )
    return chr(10).join(lines)


async def _stage_i1_chain_dataflow(
    *,
    kernel: Kernel,
    hops: list[Any],
    payload: str,
    read_sql: str | list[str],
    read_rows: list[Any],
    notes: dict[str, Any],
    stages: list[StageRecord],
    write_facts: dict[str, Any] | None = None,
    verify_url: str | None = None,
    read_class: str = "",
) -> dict[str, Any]:
    """I1 chain mode: outline how the payload moves between the hops.

    The output is split into hard facts (source/SQL-backed) and soft hints
    (direction only). Nothing in it is validated: the per-hop I2 reads the
    source and decides for itself.
    """

    def stage(name: str, ok: bool, note: str) -> None:
        stages.append(StageRecord(stage=name, ok=ok, note=note))

    model = LlmClient.from_env()
    if model is None:
        notes["chain_dataflow"] = {"hops": [], "why": "no model configured for I1"}
        stage("I1.dataflow", False, "no model configured")
        return dict(notes["chain_dataflow"])
    hop_blocks: list[str] = []
    for index, hop in enumerate(hops):
        raw = dict(hop.slice)
        sink = str(raw.get("sink") or raw.get("sinkCode") or "")
        file_ = str(
            raw.get("sinkFile") or (sink.split(":", 1)[0] if ":" in sink else "")
        )
        match = re.search(r":(\d+)", sink)
        line = int(match.group(1)) if match else int(raw.get("sinkLine") or 0)
        hop_blocks.append(
            f"hop {index} (carries the payload: {'yes' if hop.value else 'no'}) "
            f"writes at {file_}:{line}"
            + chr(10)
            + (slice_view(raw) or "(no slice view)")
        )
    sql_text = read_sql if isinstance(read_sql, str) else chr(10).join(read_sql)
    facts = dict(write_facts or {})
    context_parts = [
        f"number of hops: {len(hops)}",
        chr(10).join(hop_blocks),
    ]
    # Read-side hard facts come from the runner, not from I1.
    read_parts: list[str] = []
    if verify_url:
        read_parts.append("read page url: " + str(verify_url))
    if read_class:
        read_parts.append("sink class: " + str(read_class))
    if sql_text:
        read_parts.append(
            "the read page's executed statement(s):" + chr(10) + sql_text[:3000]
        )
    if read_rows:
        read_parts.append(
            "rows that statement returned during the trigger run:"
            + chr(10)
            + json.dumps(read_rows[:3], ensure_ascii=False, default=str)[:1500]
        )
    if read_parts:
        context_parts.append(
            "hard facts from the runner about the read page (do not repeat "
            "them; they are already given to every planner):"
            + chr(10)
            + chr(10).join("- " + part for part in read_parts)
        )
    if facts.get("sql"):
        context_parts.append(
            "statement trigger executed (the value must land in the target):"
            + chr(10)
            + str(facts["sql"])
        )
    if facts.get("table") and facts.get("column"):
        context_parts.append(
            f"the value must land in {facts['table']}.{facts['column']}"
        )
    if facts.get("max_chars"):
        context_parts.append(
            f"that column accepts about {facts['max_chars']} characters"
        )
    if payload:
        context_parts.append("the payload that must travel: " + payload[:400])

    accepted: list[dict[str, Any]] = []

    def _accept(reply: dict[str, Any]) -> tuple[bool, str]:
        # No content validation: I1's output is a direction, not a contract.
        accepted.append(reply)
        return True, ""

    try:
        await run_investigation(
            model,
            kernel.call,
            agent="inject",
            stage="I1 chain dataflow",
            task=(
                "Outline how the payload moves from one hop to the next, split "
                "into hard facts and soft hints. For each hop:\n"
                "- hard facts: only what source lines, SQL statements or the "
                "database schema/data prove. Name the table the hop writes and "
                "the columns that write statement mentions (a list, not one "
                "chosen column), quote the statement or name file:line as "
                "evidence. Hard facts must be real and trusted; when you cannot "
                "prove something, leave it out instead of writing it.\n"
                "- soft hints: a direction for the per-hop planner (how the next "
                "hop or the read page picks the value up), optional candidate "
                "request fields and value shape only when you actually saw that "
                "name in the source, and where the next hop may read this "
                "write. Never put guessed identifiers in soft hints; leave the "
                "entry empty when you do not know.\n"
                "Do not output confidence scores. Do not repeat the read-page "
                "facts (verify url, read statement, rows) or the trigger write: "
                "the runner already passes those to every planner. Most "
                "importantly, find the link from this write to what the next "
                "hop reads: grep the option/key/column the handler reads and "
                "read the lines around it; when a handler reads one array "
                "member, say which member and where. This is a direction, not "
                "a rule: the per-hop planner still reads the source and may "
                "disagree."
            ),
            context=chr(10).join(context_parts),
            tools=["source_read", "source_grep", "db_schema"],
            submit_schema=(
                '{"entry_hop": 0, "hops": [{"hop": 0, '
                '"hard": {"write_table": "<table or empty>", '
                '"write_columns": ["<columns in the write statement>"], '
                '"write_statement": "<statement or empty>", '
                '"evidence": "<file:line or empty>"}, '
                '"soft": {"direction": "<direction, no guessed data>", '
                '"candidate_fields": ["<request field seen in source, or omit>"], '
                '"shape": "scalar|array-member|row|id or empty", '
                '"downstream": "<where the next hop reads it, or empty>", '
                '"note": "<optional>"}}], '
                '"why": "<one sentence>"}'
            ),
            validate=_accept,
            notes=notes,
            prior=prior_facts(notes, db=True),
        )
    except ToolCallError as exc:
        notes["chain_dataflow"] = {
            "hops": [],
            "why": f"I1 chain dataflow failed: {exc}",
        }
        stage("I1.dataflow", False, str(exc))
        return dict(notes["chain_dataflow"])
    data = accepted[-1] if accepted else {}
    hops_out = data.get("hops") if isinstance(data, dict) else None
    clean_hops: list[dict[str, Any]] = []
    if isinstance(hops_out, list):
        for item in hops_out:
            if not isinstance(item, dict):
                continue
            hard = _as_dict(item.get("hard"))
            soft = _as_dict(item.get("soft"))
            clean_hops.append(
                {
                    "hop": item.get("hop"),
                    "hard": {
                        "write_table": str(hard.get("write_table") or "").strip(),
                        "write_columns": [
                            str(col).strip()
                            for col in hard.get("write_columns") or []
                            if str(col).strip()
                        ],
                        "write_statement": str(
                            hard.get("write_statement") or ""
                        ).strip(),
                        "evidence": str(hard.get("evidence") or "").strip(),
                    },
                    "soft": {
                        "direction": str(soft.get("direction") or "").strip(),
                        "candidate_fields": [
                            str(f).strip()
                            for f in soft.get("candidate_fields") or []
                            if str(f).strip()
                        ],
                        "shape": str(soft.get("shape") or "").strip(),
                        "downstream": str(soft.get("downstream") or "").strip(),
                        "note": str(soft.get("note") or "").strip(),
                    },
                }
            )
    notes["chain_dataflow"] = {
        "entry_hop": data.get("entry_hop") if isinstance(data, dict) else None,
        "hops": clean_hops,
        "why": str((data or {}).get("why") or ""),
    }
    stage(
        "I1.dataflow",
        True,
        f"{len(clean_hops)} hops described"
        if clean_hops
        else "no hop outline; planners decide from the source",
    )
    return dict(notes["chain_dataflow"])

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
    budget_value = constraints.get("max_length") if constraints else None
    accepted_payloads: list[tuple[str, str]] = []

    def _accept_payload(reply: dict[str, Any]) -> tuple[bool, str]:
        decision = _accept_give_up(
            reply,
            stage="I3",
            notes=notes,
            rule="input-side filtering that cannot be escaped",
        )
        if decision is not None:
            return decision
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
        if sink_class.name == "sqli":
            false_candidate = str(reply.get("payload_false") or "")
            if not false_candidate:
                return False, (
                    "give the same injection with its predicate made false as "
                    "\"payload_false\"; the two stored values are what the "
                    "boolean comparison needs"
                )
            if TAG_SLOT in false_candidate:
                return False, "payload_false must not contain a tag"
            if isinstance(budget_value, int) and len(false_candidate) + TAG_CHARS > budget_value:
                return False, (
                    f"payload_false is {len(false_candidate)} chars and the column "
                    f"accepts at most {budget_value}; the framework also appends "
                    "a 5-char tag"
                )
            if false_candidate == candidate:
                return False, "payload_false must differ from payload: the predicate has to flip"
            notes["payload_false"] = false_candidate
        accepted_payloads.append((candidate, str(reply.get("why") or "")))
        return True, ""

    context = [
        f"value the last round sent: {payload_base}",
        f"target column: {target.get('table')}.{target.get('column')} "
        f"({column_limits.get(str(target.get('column') or ''), '?')})",
        f"context the output sits in: {constraints.get('context_kind') or notes.get('context_kind') or 'unknown'}",
        f"column length budget: {budget_value if budget_value is not None else 'unknown'}",
        "sink code:" + chr(10) + str(notes.get("read_sink_code") or ""),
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
            (
                "Craft the SQL fragment that will be stored in the target column "
                "and reach the read page's statement. It must escape the literal "
                "the read page builds; give the attack value only, the framework "
                "appends its own tag. " + BOOLEAN_RULES
            )
            if sink_class.name == "sqli"
            else (
                "Craft the attack vector that will be stored in the target column "
                "and executed by the read page. It must run script in a browser: "
                "any mechanism is fine (an element with an event handler, a script "
                "block, a javascript: url, template syntax that the app evaluates). "
                "Do not assume a particular function is allowed to run; execution "
                "is what the harness detects, not a dialog. Do not add any tag or "
                "placeholder: the request shape already marks where the value goes. "
                "Stay within the column length budget. Read the sink "
                "and its filters before answering. If input-side filtering cannot be "
                "escaped, submit {\"give_up\": true, \"why\": \"<the evidence>\"}. "
                "Reachability is decided at execution time, not by how the source looks."
            )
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
            (
                '{"payload": "<the injection carrying a true predicate>", '
                '"payload_false": "<the same injection with the predicate false>", '
                '"why": "<what in the sink proves it executes>"}'
            )
            if sink_class.name == "sqli"
            else (
                '{"payload": "<executable attack vector>", '
                '"why": "<what in the sink proves it executes>"}'
            )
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
    trigger_write: dict[str, Any] | None = None,
    carries_payload: bool = True,
    chain_hint: str = "",
    hop_evidence: str = "",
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
        if tool == "page_view":
            view_url = str(arguments.get("url") or "").strip()
            raw_params = arguments.get("params")
            if not view_url or (raw_params is not None and not isinstance(raw_params, dict)):
                return {"error": "page_view needs a url and a params object"}
            return await page_view(
                kernel,
                url=view_url,
                params={
                    str(key): str(value)
                    for key, value in (raw_params or {}).items()
                },
                account=str(arguments.get("account") or "")
                or get_runtime().settings.default_account,
                charge=bool(kwargs.get("charge")),
                stage=str(kwargs.get("stage") or ""),
            )
        data = await call(tool, arguments, **kwargs)
        return data if isinstance(data, dict) else {}

    templates: list[dict[str, Any]] = []

    def _accept_write_page(reply: dict[str, Any]) -> tuple[bool, str]:
        decision = _accept_give_up(
            reply,
            stage="I2",
            notes=notes,
            rule="the evidence that the data flow cannot reach any HTTP-reachable write",
        )
        if decision is not None:
            return decision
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
        form_page = str(reply.get("form_page") or "").strip()
        if form_page:
            if form_page.startswith("/"):
                form_page = f"{base.scheme}://{base.netloc}{form_page}"
            fp = urlsplit(form_page)
            if (fp.scheme, fp.netloc) != (base.scheme, base.netloc):
                form_page = ""
            else:
                reply["form_page"] = form_page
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
        # Anything else the model shaped is a legal request: the request is
        # sent as it is and the probe decides whether the tag landed.
        account = str(reply.get("account") or "")
        labels = [str(item.get("label") or "") for item in accounts]
        if account not in labels:
            account = labels[0] if labels else ""
        pre_image = reply.get("pre_image")
        normalized_pre: dict[str, Any] | None = None
        if isinstance(pre_image, dict):
            pre_table = str(pre_image.get("table") or "")
            pre_where = pre_image.get("where")
            if pre_table and isinstance(pre_where, dict) and pre_where:
                normalized_pre = {
                    "table": pre_table,
                    "where": {
                        str(key): str(value)
                        for key, value in pre_where.items()
                        if not isinstance(value, (dict, list))
                    },
                }
                if not normalized_pre["where"]:
                    normalized_pre = None
        templates.append(
            {
                "method": method,
                "url": url,
                "query": query,
                "params": post,
                "account": account,
                "why": str(reply.get("why") or ""),
                "form_page": form_page or None,
                "pre_image": normalized_pre,
            }
        )
        return True, ""

    view = slice_view(raw_slice)
    context_parts = [
        f"site root: {site_root}",
        f"sink writes {sink} at {sink_file}:{sink_line}",
        view or "slice: (none)",
        "slice node roles: source carries the request input, sink is the call "
        "this slice reaches, sqlRead is a statement the read page ran, sqlText "
        "is declared SQL text; a (control) edge is a branch or dispatch "
        "condition the request must satisfy; a (nonce) edge goes from the code "
        "that renders a token to the check that verifies it, so that page is "
        "the form_page and its token goes back in the field the check names",
    ]
    observed = candidate_lines(load_map(), file=sink_file, line=sink_line, limit=8)
    if observed:
        context_parts.append(observed)
    hop_facts = str(notes.get("hop_facts") or "")
    if hop_facts:
        context_parts.append("earlier hops already done in this chain:" + chr(10) + hop_facts)
    if hop_evidence:
        context_parts.append(hop_evidence)
    if chain_hint:
        context_parts.append(chain_hint)
    form_pages: list[str] = []
    for item in candidate_rows(load_map(), file=sink_file, line=sink_line, limit=50):
        seen_page = str(item.get("form_page") or "")
        if seen_page and seen_page not in form_pages:
            form_pages.append(seen_page)
    if form_pages:
        context_parts.append(
            "form pages observed rendering the form for these endpoints "
            "(a browser GETs one of them for its token fields; name it as "
            "form_page):"
            + chr(10)
            + chr(10).join(f"- {page}" for page in form_pages[:12])
        )
    statements = sql_text_points(raw_slice)
    if statements:
        context_parts.append(
            "slice sql statements (declared):"
            + chr(10)
            + chr(10).join(
                f"{item['file']}:{item['line']}  {item['code']}" for item in statements
            )[:3000]
        )
    context_parts.append(
        "locate the flow with the source tools: source_grep the target "
        "identifiers (the table, column and option/key names that appear in the "
        "write facts and the slice) over the application source, then "
        "source_read around the hits and the page that renders the form; do not "
        "guess field names from convention"
    )
    context_parts.append(
        "field names and value formats must match what the application's PHP "
        "actually reads: check the source and the observed form before choosing "
        "a name, and keep the same bracket/index structure (an array read from "
        "`$x['y']` needs `x[y]=…`, a scalar read needs `x=…`); do not assume "
        "either shape without the source saying so"
    )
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
    write_facts = dict(trigger_write or {})
    if write_facts.get("sql"):
        context_parts.append(
            "statement trigger executed (payload placeholder kept):"
            + chr(10)
            + str(write_facts["sql"])
        )
    if write_facts.get("table") and write_facts.get("column"):
        context_parts.append(
            "the value must land in "
            f"{write_facts['table']}.{write_facts['column']}"
        )
    elif write_facts.get("table") and write_facts.get("columns"):
        context_parts.append(
            "this hop's write touches "
            f"{write_facts['table']} "
            "(columns in its statement: "
            + ", ".join(str(c) for c in write_facts["columns"])
            + "); the payload does not have to land in one chosen column here"
        )
    if write_facts.get("evidence"):
        context_parts.append(
            "hard-fact evidence for that write: " + str(write_facts["evidence"])
        )
    if write_facts.get("max_chars"):
        context_parts.append(
            f"that column accepts about {write_facts['max_chars']} characters"
        )
    # Read-side hard facts come from the runner (notes), not from I1.
    read_sql_notes = notes.get("read_sql")
    if isinstance(read_sql_notes, list):
        read_sql_text = chr(10).join(str(item) for item in read_sql_notes)
    else:
        read_sql_text = str(read_sql_notes or "")
    if read_sql_text:
        context_parts.append(
            "the read page's executed statement(s) (hard fact from the runner):"
            + chr(10)
            + read_sql_text[:3000]
        )
    read_rows_notes = notes.get("read_rows")
    if isinstance(read_rows_notes, list) and read_rows_notes:
        context_parts.append(
            "rows the read statement returned (hard fact from the runner):"
            + chr(10)
            + json.dumps(read_rows_notes[:3], ensure_ascii=False, default=str)[:1500]
        )
    read_class_notes = str(notes.get("flow_class") or "")
    if read_class_notes:
        context_parts.append("sink class being verified: " + read_class_notes)
    if feedback:
        context_parts.append("previous attempt failed:" + chr(10) + feedback)
    payload_rule = (
        (
            "Put exactly one payload placeholder in exactly one "
            "value: the field this slice writes. " + PAYLOAD + " inserts the "
            "payload as it is. " + PAYLOAD_JSON + " inserts the payload "
            "escaped so it survives inside a JSON string: use it when the "
            "server parses that value as JSON, for example params: {<json "
            "field>: '{\"text\": \"" + PAYLOAD_JSON + "\"}'}. Do not put the "
            "payload, a probe value or a tag anywhere else; the other values "
            "only navigate. Place the placeholder so the value lands in the same "
            "column as the statement above: that column is already proven to be "
            "rendered by the read page. Do not move the payload to another column."
        )
        if carries_payload
        else (
            "This hop does not carry the attack payload: the application already "
            "holds the value in the database from an earlier hop, and this "
            "request makes it copy that value on. Give every field its final "
            "real value (a row id, a name, a title). A per-page form token (a "
            "nonce or security field) is fetched for you: name the page that "
            "renders the form as form_page and leave the token field empty. The "
            "hop passes only when the request reaches the write point and the "
            "stored value lands in the database again."
        )
    )
    example_shape = (
        (
            "Example shape: {method: POST, url: <absolute page url>, "
            "query: {<GET parameter>: <value>}, params: {<POST form field>: "
            "<value>, <field that carries the value>: " + PAYLOAD + "}, "
            "account: <label or empty>, form_page: <the absolute page a "
            "browser opens to render that form, or empty when the request is "
            "made directly>, why: <source evidence>}."
        )
        if carries_payload
        else (
            "Example shape: {method: POST, url: <absolute page url>, "
            "query: {<GET parameter>: <value>}, params: {<POST form field>: "
            "<real value>, <token field>: <empty>}, account: <label or empty>, "
            "form_page: <the absolute page a browser opens to render that "
            "form, or empty when the request is made directly>, why: <source "
            "evidence>}."
        )
    )
    hinted: dict[str, Any] | None = None
    if feedback and notes.get("i2_scanner_hint"):
        # the proved request failed once: the model gets the next attempt
        notes["i2_hint_failed"] = True
    if not notes.get("i2_hint_failed") and not constraint_task and carries_payload:
        evidence = evidence_of(raw_slice)
        if evidence is not None:
            hinted = template_from_evidence(evidence, placeholder=PAYLOAD)
    if hinted is not None:
        ok_hint, why_hint = _accept_write_page(hinted)
        if ok_hint and templates:
            notes["i2_scanner_hint"] = {
                "url": str(hinted.get("url") or ""),
                "method": str(hinted.get("method") or ""),
            }
            stage("I2", True, "scanner write request " + str(hinted.get("method")) + " " + str(hinted.get("url")))
        else:
            notes["i2_hint_error"] = why_hint or "scanner request rejected"
            hinted = None
    if hinted is None:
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
                    "objects. " + payload_rule + " If the page has no form, still name the request a "
                    "browser would make when it is submitted. " + example_shape + " When the "
                    "page address comes from a registration or routing call in the source, "
                    "read that call and use the address it implies; source evidence takes "
                    "priority. When the source gives no direct address, you may derive it "
                    "from an option name, a feature name or a title, and say in why which "
                    "of those you used. Applications "
                    "differ: one may open an admin page through a fixed script plus a page "
                    "parameter (for example WordPress opens a page registered with "
                    "add_management_page at tools.php?page=<menu slug>), another through its "
                    "own router. Treat that as an example only; the registration or routing "
                    "call in this application's source decides. The url you name must "
                "be the request that executes the write (a form's action attribute), not the "
                "page that renders the form; name that page as form_page. A normal submit may "
                    "guess; a give_up must rest on proof. "
                    "Reachability is decided at execution time: the harness sends the request "
                    "and arms the write point, so do not give up merely because the path "
                    "looks hard to reach in the source. Start with source_grep over the "
                    "target identifiers that appear in the write facts (table, column, "
                    "option/key names), then source_read around the hits; do not guess "
                    "field names from convention. If you need to see the forms "
                    "and links a page actually renders, call page_view with the "
                    "page url and the query values to send; it is read-only and "
                    "never submits the request, so the write request must still "
                    "be named in submit. When the write handler is an "
                    "admin-ajax action, take the exact action value from the "
                    "add_action('wp_ajax_<name>', ...) registration in the source, not "
                    "from the function name. If a request reached the write handler "
                    "but the tag was not in any stored row, the handler read some "
                    "other field or setting member: read what the handler actually "
                    "reads and send the payload there."
                )
            ),
            context=chr(10).join(context_parts),
            tools=[
                "source_read",
                "source_grep",
                "page_view",
                "includer_trace",
                "endpoint_search",
            ],
            submit_schema=(
                '{"method": "GET|POST", "url": "<absolute page url>", '
                '"query": {"<GET parameter>": "<value>"}, '
                '"params": {"<POST parameter>": "<value>"}, '
                '"account": "<label or empty>", '
                '"form_page": "<absolute page that renders the form, or empty>", '
                '"pre_image": {"table": "<table the request updates>", '
                '"where": {"<column>": "<value that identifies the row>"}}, '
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
    page_template = RequestTemplate(
        method="GET",
        url=page_url,
        params={
            str(key): str(value)
            for key, value in (
                write_location.params if write_location else {}
            ).items()
        },
        account=(
            (write_location.account if write_location and write_location.account else "")
            or get_runtime().settings.default_account
        ),
    )
    try:
        sent_page = await send_request(
            kernel,
            page_template,
            case_id=str(kernel.case_id or ""),
            arm_probe=False,
            trace_targets=build_trace_targets(
                sink_file, list(raw_slice.get("nodes") or [])
            ),
            notes=notes,
        )
        page = sent_page.get("response") or {}
        page_trace = sent_page.get("trace") or {}
        if page_trace.get("entries"):
            notes["page_trace"] = page_trace
    except (ToolCallError, ToolError) as exc:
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
    state: dict[str, Any],
) -> str:
    """I6 Tri-state acceptance: in DB, on the read page, executable.

    Returns the inject verdict; the tri-state facts land in notes.
    """
    # The read page is verified against the tag of the attempt that wrote the
    # payload, never against a fresh one: a tag lives for exactly one request.
    attempt_tag = _payload_tag(notes)
    if attempt_tag:
        tag = attempt_tag
    # The read-page request the trigger proved, when the caller knows it.  The
    # runtime evidence below records the method even when no read page ran.
    entry_method = str((verify_entry or {}).get("method") or "GET").upper()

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
    tags = [tag] + [str(item) for item in notes.get("attempt_tags") or []]
    in_db = any(
        _tag_in_write_evidence(notes, item) or _tag_in_sent_request(notes, item)
        for item in dict.fromkeys(tags)
        if item
    )
    notes["tag_in_db"] = in_db
    stage("I6", in_db, f"tag_in_db={in_db} (from the write probe)")

    # The read-side sink class decides the acceptance channel.  A SQL injection
    # read page proves itself through the database probe, not through markup.
    flow_class = str((flow or {}).get("sink_class") or "")
    read_class = sink_class_for(flow_class or str(raw_slice.get("kind") or "Xss"))
    found_values: dict[str, str] = {}
    found_method = ""
    read_channel = read_class.observation_channel()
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
        # Two delivery rounds: the true value is already in the database (I5
        # wrote it); the false predicate goes through the same request in the
        # second round.  Each round is read through the read point and cleaned
        # up before the next one, so the comparison sees only the stored value.
        return await _stage_i6_sql_boolean(
            kernel=kernel,
            case_id=case_id,
            target=target,
            tag=tag,
            payload=payload,
            false_payload=str(notes.get("payload_false") or ""),
            sink_file=str(raw_slice.get("sinkFile") or ""),
            sink_line=int(raw_slice.get("sinkLine") or 0),
            template=notes.get("request_template"),
            base_url=verify_url or "",
            verify_url=verify_url,
            verify_method=sql_method,
            verify_values=verify_values,
            read_file=read_file,
            read_line=read_line,
            read_class=read_class,
            notes=notes,
            stages=stages,
            state=state,
        )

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
        if read_file and read_line:
            # The read point itself is probed here, so I0.5 sees which statements
            # the read page actually ran and the request that made it run them.
            probe_id = ""
            try:
                armed = await call(
                    "probe_arm",
                    {
                        "case_id": case_id,
                        "targets": [{"file": read_file, "line": read_line}],
                    },
                )
                probe_id = str(armed.get("probe_id") or "")
                if probe_id:
                    try:
                        probe_run = await call(
                            "probe_run",
                            {
                                "case_id": case_id,
                                "probe_id": probe_id,
                                "url": verify_url,
                                "method": "GET",
                            },
                        )
                    finally:
                        await call(
                            "probe_disarm", {"case_id": case_id, "probe_id": probe_id}
                        )
                    statements = []
                    for query in (probe_run.get("queries") or [])[:6]:
                        if not isinstance(query, dict):
                            continue
                        statements.append(
                            {
                                "file": query.get("file") or query.get("target_file"),
                                "line": query.get("line") or query.get("target_line"),
                                "sql": str(query.get("sql") or "")[:1500],
                                "rows": (query.get("rows") or [])[:3],
                                "row_count": query.get("row_count"),
                            }
                        )
                    notes["i6_probe"] = {
                        "url": verify_url,
                        "method": "GET",
                        "params": {},
                        "status": probe_run.get("status"),
                        "queries": statements,
                        "tag_rows": [],
                    }
            except ToolCallError as exc:
                notes["i6_probe"] = {
                    "url": verify_url,
                    "method": "GET",
                    "error": str(
                        exc.envelope.error.message if exc.envelope.error else exc
                    ),
                }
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
        read_probe_id = ""
        if read_targets:
            with contextlib.suppress(ToolCallError):
                armed = await call(
                    "probe_arm",
                    {
                        "case_id": case_id,
                        "targets": read_targets,
                    },
                )
                read_probe_id = str(armed.get("probe_id") or "")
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
                                "probe_id": read_probe_id,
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
                        stage="I6",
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
                    stage="I6",
                )
                if again is not None and again.source == "rejected":
                    notes["read_request_plan_rejection"] = again.rejection
                    observation = f"local validator rejected the plan: {again.rejection}"
                elif again is not None and again.source == "llm" and again.values:
                    notes["read_request_plan"] = again.to_dict()
                    queue.append(dict(again.values))
        if read_armed:
            with contextlib.suppress(ToolCallError):
                await call("probe_disarm", {"case_id": case_id, "probe_id": read_probe_id})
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
    probe = notes.get("i6_probe") or {}
    notes["runtime_inject"] = runtime_snapshot(
        url=str(verify_url or getattr(form, "action", "") or ""),
        method=str(notes.get("entry_method") or entry_method or "GET"),
        http=(
            {"status": probe.get("status")}
            if probe.get("status") is not None
            else {}
        ),
        statements=probe.get("queries"),
        trace=notes.get("page_trace"),
    )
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


async def _stage_i6_sql_boolean(
    *,
    kernel: Kernel,
    case_id: str,
    target: dict[str, Any],
    tag: str,
    payload: str,
    false_payload: str,
    sink_file: str,
    sink_line: int,
    template: dict[str, Any] | None,
    base_url: str,
    verify_url: str | None,
    verify_method: str,
    verify_values: dict[str, str] | None,
    read_file: str,
    read_line: int,
    read_class: Any,
    notes: dict[str, Any],
    stages: list[StageRecord],
    state: dict[str, Any],
) -> str:
    """I6 for a stored SQL value: two write/read rounds and one comparison.

    The true value is already in the database (I5 sent it).  This function reads
    the page once, deletes that row, delivers the false predicate through the
    same request, reads again, deletes it, and compares the two probe runs.
    The two arms therefore differ only in the stored value's predicate truth.
    """

    async def call(
        tool: str, arguments: dict[str, Any], **kwargs: Any
    ) -> dict[str, Any]:
        data = await kernel.call(tool, arguments, **kwargs)
        return data if isinstance(data, dict) else {}

    def stage(name: str, ok: bool, note: str) -> None:
        stages.append(StageRecord(stage=name, ok=ok, note=note))

    table = str(target.get("table") or "")
    columns = [str(item) for item in target.get("columns") or [] if item]
    column = str(target.get("column") or "")
    if column and column not in columns:
        columns.append(column)

    async def read_round(label: str) -> dict[str, Any]:
        if not (verify_url and read_file and read_line):
            return {}
        armed = False
        probe_id = ""
        with contextlib.suppress(ToolCallError):
            reply = await call(
                "probe_arm",
                {
                    "case_id": case_id,
                    "targets": [{"file": read_file, "line": read_line}],
                },
            )
            probe_id = str(reply.get("probe_id") or "")
            armed = True
        run: dict[str, Any] = {}
        try:
            arguments: dict[str, Any] = {
                "case_id": case_id,
                "probe_id": probe_id,
                "url": verify_url,
                "method": verify_method,
            }
            if verify_method == "POST":
                arguments["body"] = urlencode(dict(verify_values or {}))
                arguments["headers"] = {
                    "Content-Type": "application/x-www-form-urlencoded"
                }
            elif verify_values:
                arguments["params"] = dict(verify_values)
            run = await call("probe_run", arguments)
        except ToolCallError as exc:
            run = {"error": f"{exc.code.value}: {exc.message}"}
        finally:
            if armed:
                with contextlib.suppress(ToolCallError):
                    await call("probe_disarm", {"case_id": case_id, "probe_id": probe_id})
        return run

    async def clean_round(round_tag: str) -> None:
        if not round_tag:
            return
        if table and columns:
            with contextlib.suppress(ToolCallError):
                await cleanup_tagged_rows(
                    kernel,
                    case_id=case_id,
                    table=table,
                    columns=columns,
                    tag=round_tag,
                )
        tags = state.setdefault("tags", [])
        if round_tag not in tags:
            tags.append(round_tag)

    def probe_facts(run: dict[str, Any], marker: str) -> dict[str, Any]:
        queries = [item for item in run.get("queries") or [] if isinstance(item, dict)]
        statements = [str(item.get("sql") or "") for item in queries][:3]
        row_text = json.dumps([item.get("rows") or [] for item in queries], default=str)
        return {
            "statements": statements,
            "rows": sum(len(item.get("rows") or []) for item in queries),
            "error": str(run.get("error") or ""),
            "seen": bool(marker) and (any(marker in item for item in statements) or marker in row_text),
        }

    rounds: list[dict[str, Any]] = []
    runs: list[dict[str, Any]] = []

    first = await read_round(f"{tag}-true")
    runs.append(first)
    rounds.append({"arm": "true", "tag": tag, "probe": probe_facts(first, tag)})
    await clean_round(tag)

    second_tag = ""
    second_error = ""
    if false_payload and isinstance(template, dict):
        try:
            request_template = parse_template(template, base_url=base_url)
            sent = await send_request(
                kernel,
                request_template,
                payload=false_payload,
                target={"file": sink_file, "line": sink_line},
                case_id=case_id,
                notes=notes,
            )
            second_tag = str(sent.get("tag") or "")
            notes["payload_second_request"] = {
                "method": sent.get("method"),
                "url": sent.get("url"),
                "field": sent.get("field"),
                "tag": second_tag,
                "error": str(sent.get("error") or ""),
            }
        except (TemplateError, ToolCallError) as exc:
            second_error = f"{type(exc).__name__}: {exc}"
    else:
        second_error = "no false payload" if not false_payload else "no request template"
    if second_tag:
        second = await read_round(f"{second_tag}-false")
        runs.append(second)
        rounds.append(
            {"arm": "false", "tag": second_tag, "probe": probe_facts(second, second_tag)}
        )
        await clean_round(second_tag)
    if second_error:
        notes["i6_second_round_error"] = second_error

    if len(runs) < 2:
        notes["verify_on"] = "sql_probe"
        notes["sql_boolean"] = {
            "rounds": rounds,
            "level": "NO_SECOND_ROUND",
            "error": second_error,
        }
        stage("I6", False, "the false-predicate round did not run")
        return "NOT_CONFIRMED"

    escape = compare_arms(runs[0], runs[1], marker=tag)
    first_seen = bool(rounds[0]["probe"].get("seen"))
    second_seen = bool(rounds[1]["probe"].get("seen"))
    level = str(escape.get("level") or "")
    confirmed = (
        level in {"CONFIRMED", "ERROR_DIFFERENTIAL"} and first_seen and second_seen
    )
    notes["sql_boolean"] = {
        "rounds": rounds,
        "level": level,
        "first_seen": first_seen,
        "second_seen": second_seen,
        "detail": escape.get("detail"),
    }
    statements = [item for row in rounds for item in row["probe"]["statements"]]
    observation = Observation(
        channel="sql_probe",
        request={
            "url": verify_url or "",
            "method": verify_method,
            "values": dict(verify_values or {}),
        },
        payload=tag,
        marker_seen=first_seen,
        facts={
            "sql_probe": {
                "executed": bool(statements),
                "error": str(rounds[0]["probe"].get("error") or ""),
                "statements": statements[:3],
                "level": (
                    "SQLI_ESCAPE_CONFIRMED" if confirmed else "SQLI_VALUE_IN_SQL"
                ),
                "boolean": escape.get("detail"),
            }
        },
    )
    outcome = read_class.accept(observation, "sql_probe")
    notes["verify_on"] = "sql_probe"
    notes["sql_probe_verdict"] = outcome.level
    notes["verify_attempts"] = [
        {"arm": row["arm"], "tag": row["tag"], "probe": row["probe"]}
        for row in rounds
    ]
    stage("I6", confirmed, f"sql_probe two rounds level={level}")
    return "EXECUTABLE" if confirmed else "NOT_CONFIRMED"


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


def _hop_facts(summary: list[dict[str, Any]], submitted: dict[str, Any]) -> str:
    """The facts a later hop needs: where the value went and what the row is."""
    lines: list[str] = []
    for item in summary:
        lines.append(
            f"- hop {item.get('hop')}: {item.get('file')}:{item.get('line')} ran, "
            f"last_insert_id={item.get('inserted')}"
        )
    write = submitted.get("write") if isinstance(submitted, dict) else None
    if isinstance(write, dict) and write:
        lines.append(
            "- the last hop wrote " + str(write.get("sql") or "")[:800]
        )
    return chr(10).join(lines)[:2000]


def _observed_form_matches(sent: dict[str, Any]) -> bool:
    """True when the form the page rendered posts to the same page as the request."""
    form = sent.get("observed_form") or {}
    action = str(form.get("action") or "") if isinstance(form, dict) else ""
    if not action:
        return False
    try:
        left = urlsplit(action)
        right = urlsplit(str(sent.get("url") or ""))
    except ValueError:
        return False
    return (left.scheme, left.netloc, left.path) == (
        right.scheme,
        right.netloc,
        right.path,
    )


async def _send_hop(
    *,
    kernel: Kernel,
    case_id: str,
    base_url: str,
    sink_file: str,
    sink_line: int,
    template_raw: dict[str, Any],
    template: RequestTemplate,
    payload: str | None,
    text: str,
    notes: dict[str, Any],
    stages: list[StageRecord],
    hop_index: int,
    placeholder_tag: str = "",
) -> dict[str, Any] | None:
    """Send one hop, then repair the entry once when it did not arrive.

    A write page usually needs its own nonce. The first attempt may carry a
    stale or guessed one; the page that renders the form is fetched again and
    the model rebuilds the request from the fields a browser would submit.
    """

    async def _send(data: dict[str, Any], current: RequestTemplate) -> dict[str, Any] | None:
        try:
            parsed = parse_template(data, base_url=base_url)
        except TemplateError as exc:
            stages.append(StageRecord(f"I2.hop{hop_index}", False, str(exc)))
            return None
        if placeholder_tag and payload is None:
            parsed = replace(
                parsed,
                query={
                    str(name): fill_mark(value, placeholder_tag)[0]
                    for name, value in parsed.query.items()
                },
                params={
                    str(name): fill_mark(value, placeholder_tag)[0]
                    for name, value in parsed.params.items()
                },
            )
        return await send_request(
            kernel,
            parsed,
            payload=payload,
            target={"file": sink_file, "line": sink_line},
            case_id=case_id,
            notes=notes,
        )

    sent = await send_request(
        kernel,
        template,
        payload=payload,
        target={"file": sink_file, "line": sink_line},
        case_id=case_id,
        notes=notes,
    )
    if sent.get("executed"):
        return sent
    why = str(template_raw.get("why") or "")
    method = str(template.method).upper()
    seen_form = sent.get("observed_form") or {}
    if seen_form and (_observed_form_matches(sent) or method == "POST"):
        rebuilt = await _replan_with_form(
            kernel=kernel,
            base_url=base_url,
            form=seen_form,
            url=str(sent.get("url") or ""),
            method=str(sent.get("method") or "POST"),
            sink=f"{sink_file}:{sink_line}",
            why=why,
            text=text,
        )
        if rebuilt:
            notes["form_feedback"] = "observed_form"
            notes["observed_form"] = seen_form
            retried = await _send(rebuilt, template)
            if retried is not None and retried.get("executed"):
                return retried
            if retried is not None:
                sent = retried
    tried = notes.setdefault("form_pages_tried", [])
    for seen in sent.get("form_pages") or []:
        line = f"{seen.get('url')} (HTTP {seen.get('status')}, {seen.get('fields')} hidden fields)"
        if line not in tried:
            tried.append(line)
    page = await _plan_form_page(
        kernel=kernel,
        base_url=base_url,
        url=str(sent.get("url") or template.url),
        method=str(sent.get("method") or "POST"),
        sink=f"{sink_file}:{sink_line}",
        why=why,
        text=text,
        feedback=(
            "These pages did not render the form with its hidden fields: " + "; ".join(tried)
            if tried
            else ""
        ),
    )
    if not page or any(page in line for line in tried):
        return sent
    notes["form_page"] = page
    notes["token_retry_on_miss"] = True
    retry_raw = dict(template_raw)
    retry_raw["form_page"] = page
    retried = await _send(retry_raw, template)
    return retried if retried is not None else sent


def _hop_failure_feedback(
    sent: dict[str, Any], file_: str, line: int, notes: dict[str, Any]
) -> str:
    """The evidence a failed hop hands back to I2 for another investigation."""

    response = sent.get("response") or {}
    body = str(response.get("body") or "")[:200]
    tried = notes.get("form_pages_tried") or []
    executed = bool(sent.get("executed"))
    parts = [
        (
            f"the previous request reached the write point {file_}:{line} but did not store "
            "the row the read page needs; the handler ran, but the tag was not in any row "
            "it stored: check which request field or stored setting member the handler "
            "actually reads"
            if executed
            else f"the previous request did not reach the write point {file_}:{line}"
        ),
        f"request: {sent.get('method')} {sent.get('url')}",
        f"status: {response.get('status')}",
        f"response head: {body!r}",
        f"write-point probe statements: {len(sent.get('queries') or [])}",
    ]
    form = sent.get("observed_form") or notes.get("observed_form") or {}
    fields = form.get("fields") if isinstance(form, dict) else None
    if isinstance(fields, dict) and fields:
        parts.append("the form on that page had fields: " + ", ".join(list(fields)[:30]))
    trail = str((sent.get("flow") or {}).get("trail") or "")
    if trail:
        parts.append("how the tag moved on that request:\n" + trail)
    if tried:
        parts.append(
            "pages already fetched for token fields: " + "; ".join(str(item) for item in tried)
        )
    parts.append("name a different request that reaches the same write point")
    return "; ".join(parts)


async def _walk_hops(
    *,
    kernel: Kernel,
    case_id: str,
    base_url: str,
    hops: list[Any],
    payload: str,
    tag: str,
    verify_url: str | None,
    notes: dict[str, Any],
    stages: list[StageRecord],
    start: int = 0,
    write_facts: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Walk the hop list through the inject stages: I2, then I5 per hop."""

    ids: dict[int, int] = {
        int(item.get("hop", -1)): int(item.get("inserted") or 0)
        for item in notes.get("hops") or []
        if isinstance(item, dict) and int(item.get("hop", -1)) >= 0
    }
    marked = payload
    hop_probe: dict[str, Any] = {}
    submitted: dict[str, Any] = {}
    delivery: Delivery | None = None
    summary: list[dict[str, Any]] = []
    for hop in hops:
        if hop.index < start:
            continue
        raw = dict(hop.slice)
        sink = str(raw.get("sink") or raw.get("sinkCode") or "")
        file_ = str(raw.get("sinkFile") or (sink.split(":", 1)[0] if ":" in sink else ""))
        match = re.search(r":(\d+)", sink)
        line = int(match.group(1)) if match else int(raw.get("sinkLine") or 0)
        if not file_ or not line:
            stages.append(StageRecord(f"I2.hop{hop.index}", False, "a hop carries no sink location"))
            return {
                "failure": "WRITE_NOT_REACHED",
                "failed_hop": hop.index,
                "summary": "a hop carries no sink location",
            }
        try:
            source = await kernel.call(
                "source_read",
                {"file": file_, "line_from": max(1, line - 40), "line_to": line + 40},
            )
        except ToolCallError:
            source = {}
        text = chr(10).join(
            str(item.get("text") or "")
            for item in (source.get("lines") or [])
            if isinstance(item, dict)
        )
        params = [str(item) for item in raw.get("params") or [] if str(item)]
        carried = _carried_tag(notes)
        chain_hint = _chain_dataflow_hint(notes, hop.index, len(hops))
        hop_evidence = _hop_evidence_text(notes)
        hop_hint = _chain_hint_entry(notes, hop.index)
        i2_write_facts: dict[str, Any] = dict(write_facts or {})
        if not hop.value:
            # Non-carry hops get only the hard facts of their own write
            # (table + the columns the statement mentions), never one guessed
            # column.
            i2_write_facts = _hop_hard_write_facts(hop_hint)
        feedback = ""
        deny = ""
        sent: dict[str, Any] | None = None
        for _attempt in range(3):
            notes.pop("request_template", None)
            _forms, _candidates, _column_params, _page, failed = await _stage_i2_entry(
                kernel=kernel,
                base_url=base_url,
                sink=sink,
                sink_file=file_,
                sink_line=line,
                raw_slice=raw,
                text=text,
                params=params,
                verify_url=verify_url,
                notes=notes,
                stages=stages,
                feedback=feedback,
                prior=prior_facts(notes),
                carries_payload=bool(hop.value),
                chain_hint=chain_hint,
                hop_evidence=hop_evidence,
                trigger_write=i2_write_facts,
            )
            if failed:
                stages.append(StageRecord(f"I2.hop{hop.index}", False, str(failed)))
                return {"failure": failed, "failed_hop": hop.index, "summary": str(failed)}
            template_raw = notes.get("request_template")
            if not isinstance(template_raw, dict):
                stages.append(StageRecord(f"I2.hop{hop.index}", False, "no request template"))
                return {
                    "failure": "NO_HTTP_ENTRY",
                    "failed_hop": hop.index,
                    "summary": "no request template",
                }
            try:
                template = parse_template(template_raw, base_url=base_url)
            except TemplateError as exc:
                stages.append(StageRecord(f"I2.hop{hop.index}", False, str(exc)))
                return {
                    "failure": "NO_HTTP_ENTRY",
                    "failed_hop": hop.index,
                    "summary": str(exc),
                }
            _record_hop_deviation(notes, hop.index, template_raw)
            query = bind_step_ids(template.query, hop.binds, ids)
            params_bound = bind_step_ids(template.params, hop.binds, ids)
            if not hop.value and carried:
                # The payload already sits in the database: the placeholder in
                # this hop's template stands for the tag an earlier hop stored.
                query = {
                    str(name): fill_mark(value, carried)[0]
                    for name, value in query.items()
                }
                params_bound = {
                    str(name): fill_mark(value, carried)[0]
                    for name, value in params_bound.items()
                }
            bound = RequestTemplate(
                method=template.method,
                url=template.url,
                query=query,
                params=params_bound,
                account=template.account,
                why=template.why,
                form_page=template.form_page,
            )
            captured = {
                int(item.get("hop", -1))
                for item in notes.get("pre_images") or []
                if isinstance(item, dict)
            }
            if hop.index not in captured:
                await _capture_pre_image(
                    kernel,
                    case_id=case_id,
                    hop_index=hop.index,
                    template_raw=template_raw,
                    notes=notes,
                )
            sent = await _send_hop(
                kernel=kernel,
                case_id=case_id,
                base_url=base_url,
                sink_file=file_,
                sink_line=line,
                template_raw=template_raw,
                template=bound,
                payload=marked if hop.value else None,
                text=text,
                notes=notes,
                stages=stages,
                hop_index=hop.index,
                placeholder_tag="" if hop.value else carried,
            )
            if sent is None:
                stages.append(StageRecord(f"I2.hop{hop.index}", False, "the hop request could not be built"))
                return {
                    "failure": "NO_HTTP_ENTRY",
                    "failed_hop": hop.index,
                    "summary": "the hop request could not be built",
                }
            sent_tag_now = str(sent.get("tag") or "")
            if sent_tag_now:
                notes.setdefault("hop_sent_tags", []).append(
                    {"hop": hop.index, "tag": sent_tag_now}
                )
                notes.setdefault("attempt_tags", []).append(sent_tag_now)
            probe_tags = _hop_probe_tags(notes, sent, hop.index)
            hop_probe = _hop_write_probe(sent, file_, line, probe_tags)
            accepted, why = _hop_accept(hop_probe, sent, hop.index, notes)
            if accepted:
                _accept_hop_deviation(notes, hop.index)
                deny = ""
                break
            deny = why
            feedback = _hop_failure_feedback(sent, file_, line, notes)
            if why:
                feedback += "; " + why
            if sent.get("executed"):
                # The write point ran but the row it should store is not there:
                # retry this hop with the database facts, never walk on to the
                # next hop with a hole behind.
                feedback += "; " + _hop_db_facts(hop_probe, sent)
                notes["hop_retry_after_execution"] = (
                    int(notes.get("hop_retry_after_execution") or 0) + 1
                )
            notes["hop_reinvestigate"] = int(notes.get("hop_reinvestigate") or 0) + 1
        executed = bool(sent and sent.get("executed"))
        wrote = bool((hop_probe or {}).get("tag_rows"))
        if not executed or not wrote or deny:
            reason = deny or (
                "the write point stored nothing"
                if executed
                else "never reached its write point"
            )
            stages.append(StageRecord(f"I5.hop{hop.index}", False, reason))
            notes["hop_failure"] = {
                "hop": hop.index,
                "target": f"{file_}:{line}",
                "executed": executed,
                "wrote": wrote,
                "tag_rows": len((hop_probe or {}).get("tag_rows") or []),
                "reinvestigations": int(notes.get("hop_reinvestigate") or 0),
                "database": _hop_db_facts(hop_probe or {}, sent or {}),
            }
            if deny:
                notes["hop_failure"]["reason"] = deny
            return {
                "failure": "WRITE_NOT_REACHED",
                "failed_hop": hop.index,
                "db_state": notes.get("hop_write_targets") or [],
                "summary": reason,
            }
        # The failure branch returns above; every reachable path has a reply.
        assert sent is not None
        sent_tag = str(sent.get("tag") or "")
        hop_probe["hop"] = hop.index
        notes.setdefault("hop_probes", []).append(hop_probe)
        # The last hop is the one I6 and I0.5 accept against.
        notes["i5_write_probe"] = hop_probe
        attempts = notes.setdefault("attempts", [])
        attempt_no = len(attempts) + 1
        attempts.append(
            {
                "attempt": attempt_no,
                "hop": hop.index,
                "tag": sent_tag,
                "payload": str(sent.get("payload") or ""),
                "payload_written": bool(hop.value),
                "request": {"method": sent.get("method"), "url": sent.get("url")},
                "status": (sent.get("response") or {}).get("status"),
                "evidence": {
                    "probe_id": str(sent.get("probe_id") or ""),
                    "queries": len(sent.get("queries") or []),
                    "tag_rows": len(hop_probe.get("tag_rows") or []),
                },
            }
        )
        if hop.value and sent_tag:
            notes["payload_attempt"] = attempt_no
        if sent_tag:
            notes["attempt_tag"] = sent_tag
        writes = [query for query in (sent.get("queries") or []) if query.get("write")]
        for query in writes:
            write = query.get("write") or {}
            hop_table = str(write.get("table") or "")
            if not hop_table:
                continue
            targets = notes.setdefault("hop_write_targets", [])
            entry = next(
                (item for item in targets if item.get("table") == hop_table), None
            )
            if entry is None:
                entry = {"table": hop_table, "columns": []}
                targets.append(entry)
            for column in write.get("columns") or []:
                if str(column) and str(column) not in entry["columns"]:
                    entry["columns"].append(str(column))
        if writes:
            notes["payload_write_sql"] = [
                {
                    "sql": query.get("sql"),
                    "last_insert_id": query.get("last_insert_id"),
                    "affected_rows": query.get("affected_rows"),
                    "write": query.get("write"),
                }
                for query in writes
            ]
        inserted = 0
        for query_doc in sent.get("queries") or []:
            write = query_doc.get("write") or {}
            if write and int(query_doc.get("last_insert_id") or 0) > inserted:
                inserted = int(query_doc.get("last_insert_id") or 0)
        ids[hop.index] = inserted
        if hop.value:
            marked = str(sent.get("payload") or marked)
        merged = {**dict(sent.get("values_query") or {}), **dict(sent.get("values_params") or {})}
        submitted = {
            "method": sent.get("method"),
            "url": sent.get("url"),
            "values": merged,
            "account": sent.get("account") or "",
            "status": (sent.get("response") or {}).get("status"),
            "queries": sent.get("queries") or [],
        }
        plan = PlannedRequest(
            url=str(sent.get("url") or ""),
            method=str(sent.get("method") or "POST"),
            values=merged,
            payload_field=str(sent.get("field") or ""),
            source="hop",
            reason=f"hop {hop.index}",
        )
        attempt = DeliveryAttempt(
            round=hop.index + 1,
            method=str(sent.get("method") or "POST"),
            url=str(sent.get("url") or ""),
            values=merged,
            payload=marked,
            tag=str(sent.get("tag") or ""),
            status=(sent.get("response") or {}).get("status"),
            content_type=str((sent.get("response") or {}).get("content_type") or ""),
            html=str((sent.get("response") or {}).get("body") or ""),
            probe_hit=True,
            plan_source="hop",
            account=str(sent.get("account") or ""),
        )
        delivery = Delivery(plan=plan, attempts=[attempt], tag=str(sent.get("tag") or ""))
        stages.append(StageRecord(f"I5.hop{hop.index}", True, "the write point ran"))
        summary.append(
            {"hop": hop.index, "file": file_, "line": line, "inserted": inserted, "final": hop.final}
        )
        notes["hops"] = list(summary)
        notes["hop_facts"] = _hop_facts(summary, {"write": (sent.get("queries") or [{}])[0].get("write")})
    notes["hops"] = summary
    return {"delivery": delivery, "payload": marked, "submitted": submitted, "stored": 1, "summary": summary}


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


async def _plan_form_page(
    *,
    kernel: Kernel,
    base_url: str,
    url: str,
    method: str,
    sink: str,
    why: str,
    text: str,
    feedback: str = "",
) -> str:
    """Ask the model for the page that renders the form behind a refused entry.

    The harness only ever wants the address. Tokens stay local: the page is
    fetched again and its hidden fields are copied by ``send_request``.
    """

    model = LlmClient.from_env()
    if model is None:
        return ""
    prompt = (
        "A submission was refused because it carried no valid nonce or CSRF token.\n"
        f"The request was {method} {url} and it must reach the write point {sink}.\n"
        f"The planner said: {why or '(no reason recorded)'}\n"
        "Name the page a browser opens (GET) to render the form that posts there,"
        " so the harness can read the token from it. When the source registers or"
        " routes that page, use the address the registration call implies; source"
        " evidence takes priority. When the source gives no direct address, you may"
        " derive it from an option or feature name and say why. Applications differ:"
        " one may open an admin page through a fixed script plus a page parameter (for"
        " example WordPress admin pages), another through its own router; the"
        " registration or routing call in this application's source decides."
        " Reply JSON only:"
        ' {"form_page": "<absolute URL on the same origin, or empty>"}'
        + (f"\n{feedback}" if feedback else "")
    )
    try:
        with llm_stage("I2"):
            reply = await model.complete_json(prompt, text[-6000:])
    except Exception:  # noqa: BLE001 - a missing page must not kill the attempt
        return ""
    page = str(reply.get("form_page") or "").strip()
    if not page:
        return ""
    if page.startswith("/"):
        base = urlsplit(base_url)
        page = f"{base.scheme}://{base.netloc}{page}"
    parsed = urlsplit(page)
    if (parsed.scheme, parsed.netloc) != (
        urlsplit(base_url).scheme,
        urlsplit(base_url).netloc,
    ):
        return ""
    return page


async def _replan_with_form(
    *,
    kernel: Kernel,
    base_url: str,
    form: dict[str, Any],
    url: str,
    method: str,
    sink: str,
    why: str,
    text: str,
) -> dict[str, Any]:
    """Rebuild the request from the form a page actually rendered.

    The harness fetched that page for its token; the same response carries the
    field names the browser would submit. The model decides which field takes
    the payload, the harness only replaces it.
    """

    fields = form.get("fields") if isinstance(form, dict) else None
    if not isinstance(fields, dict) or not fields:
        return {}
    model = LlmClient.from_env()
    if model is None:
        return {}
    rows = [
        f"- {name} = {value}" for name, value in list(fields.items())[:40]
    ]
    prompt = (
        "A request did not reach its write point. The page below rendered the form "
        "a browser submits to that handler; its field names are the truth.\n"
        f"The request was {method} {url}; it must reach the write point {sink}.\n"
        f"The planner said: {why or '(no reason recorded)'}\n"
        f"The form action is {form.get('action') or url} ({form.get('method') or 'POST'}).\n"
        "These are its fields (token values are masked; the harness refreshes them):\n"
        + "\n".join(rows)
        + "\nRebuild the request the browser would submit, replacing the one value that "
        "must carry the payload with " + PAYLOAD + ". Keep the field names exactly as "
        "listed, including array notation such as name[key]. Reply JSON only:"
        + (
            ' {"method": "GET", "url": "<form action>", "query": {"<field>": "'
            + PAYLOAD
            + '"}, "params": {}, "account": "", '
            '"why": "<one sentence>", "form_page": "<page that rendered this form>"}'
            if str(method).upper() == "GET"
            else ' {"method": "POST", "url": "<form action>", "query": {}, '
            '"params": {"<field>": "' + PAYLOAD + '"}, "account": "", '
            '"why": "<one sentence>", "form_page": "<page that rendered this form>"}'
        )
    )
    try:
        with llm_stage("I2"):
            reply = await model.complete_json(prompt, text[-6000:])
    except Exception:  # noqa: BLE001 - a bad rebuild must not kill the attempt
        return {}
    return reply if isinstance(reply, dict) else {}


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
    write_facts: dict[str, Any] | None = None,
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

    hops = build_hops(copy_paths=copy_paths, chain_steps=chain_steps)
    template_raw = notes.get("request_template") if not hops else None
    if isinstance(template_raw, dict):

        last_parsed: RequestTemplate | None = None

        async def _send_template(data: dict[str, Any]) -> dict[str, Any] | None:
            nonlocal last_parsed
            try:
                parsed = parse_template(data, base_url=base_url)
            except TemplateError as exc:
                stage("I5", False, str(exc))
                return None
            last_parsed = parsed
            return await send_request(
                kernel,
                parsed,
                payload=payload,
                target={"file": sink_file, "line": sink_line},
                case_id=case_id,
                notes=notes,
            )

        def _refused(reply: dict[str, Any]) -> bool:
            response = reply.get("response") or {}
            return token_refused(
                int(response.get("status") or 0), str(response.get("body") or "")
            )

        sent = await _send_template(template_raw)
        if sent is None:
            return None, {}, payload, "ENV_ERROR"
        if _refused(sent):
            page = str(template_raw.get("form_page") or "")
            notes["token_refused"] = {
                "status": int((sent.get("response") or {}).get("status") or 0),
                "url": str(sent.get("url") or ""),
                "form_page": page,
            }
            seen_form = sent.get("observed_form") or {}
            if (
                seen_form
                and (
                    _observed_form_matches(sent)
                    or str(sent.get("method") or "").upper() == "POST"
                )
                and not notes.get("form_feedback")
            ):
                form_rebuilt = await _replan_with_form(
                    kernel=kernel,
                    base_url=base_url,
                    form=seen_form,
                    url=str(sent.get("url") or ""),
                    method=str(sent.get("method") or "POST"),
                    sink=f"{sink_file}:{sink_line}",
                    why=str(template_raw.get("why") or ""),
                    text=text,
                )
                if form_rebuilt:
                    notes["form_feedback"] = "observed_form"
                    notes["observed_form"] = seen_form
                    retry = await _send_template(form_rebuilt)
                    if retry is not None:
                        sent = retry
                        template_raw = form_rebuilt
                        notes["form_feedback_retry"] = True
            if not page:
                page = await _plan_form_page(
                    kernel=kernel,
                    base_url=base_url,
                    url=str(sent.get("url") or ""),
                    method=str(sent.get("method") or "POST"),
                    sink=f"{sink_file}:{sink_line}",
                    why=str(template_raw.get("why") or ""),
                    text=text,
                )
                notes["form_page"] = page
            if page:
                retry_raw = dict(template_raw)
                retry_raw["form_page"] = page
                retry = await _send_template(retry_raw)
                if retry is not None:
                    sent = retry
                    notes["token_retry"] = True
                    if _refused(sent):
                        notes["token_still_refused"] = True
            if _refused(sent):
                stage("I5", False, "the submission was refused for a missing token")
                return None, {}, str(sent.get("payload") or payload), "TOKEN_REJECTED"
        request_template = last_parsed
        if request_template is None:
            return None, {}, payload, "ENV_ERROR"
        if sent.get("tokens_added"):
            notes["tokens_refreshed"] = sent["tokens_added"]
        for _attempt_round in range(3):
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
                    values = row.values() if isinstance(row, dict) else row
                    if any(attempt_tag in str(value) for value in values):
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
            if evidence.get("executed"):
                break
            seen_form = sent.get("observed_form") or {}
            if (
                seen_form
                and (
                    _observed_form_matches(sent)
                    or str(sent.get("method") or "").upper() == "POST"
                )
                and not notes.get("form_feedback")
            ):
                form_rebuilt = await _replan_with_form(
                    kernel=kernel,
                    base_url=base_url,
                    form=seen_form,
                    url=str(sent.get("url") or ""),
                    method=method,
                    sink=f"{sink_file}:{sink_line}",
                    why=str(template_raw.get("why") or ""),
                    text=text,
                )
                if form_rebuilt:
                    notes["form_feedback"] = "observed_form"
                    notes["observed_form"] = seen_form
                    note_form = str(form_rebuilt.get("form_page") or "")
                    if note_form:
                        form_rebuilt["form_page"] = note_form
                    retried = await _send_template(form_rebuilt)
                    if retried is not None:
                        template_raw = form_rebuilt
                        sent = retried
                        notes["form_feedback_retry"] = True
                        continue
            tried = notes.setdefault("form_pages_tried", [])
            for seen in sent.get("form_pages") or []:
                line = (
                    f"{seen.get('url')} (HTTP {seen.get('status')}, "
                    f"{seen.get('fields')} hidden fields)"
                )
                if line not in tried:
                    tried.append(line)
            page = await _plan_form_page(
                kernel=kernel,
                base_url=base_url,
                url=str(sent.get("url") or ""),
                method=method,
                sink=f"{sink_file}:{sink_line}",
                why=str(template_raw.get("why") or ""),
                text=text,
                feedback=(
                    "These pages did not render the form with its hidden fields: "
                    + "; ".join(tried)
                    if tried
                    else ""
                ),
            )
            if not page or any(page in line for line in tried):
                break
            notes["form_page"] = page
            notes["token_retry_on_miss"] = True
            retry_raw = dict(template_raw)
            retry_raw["form_page"] = page
            retried = await _send_template(retry_raw)
            if retried is None:
                break
            sent = retried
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

    if not hops:
        # I5 only sends the request I2 named, one hop at a time.
        stage("I5", False, "I2 named no request template")
        return None, {}, payload, "ENV_ERROR"
    hop_start = 0
    hop_walk: dict[str, Any] = {}
    rolled_back: set[int] = set()
    while True:
        hop_walk = await _walk_hops(
            kernel=kernel,
            case_id=case_id,
            base_url=base_url,
            hops=hops,
            payload=payload,
            tag=tag,
            verify_url=verify_url,
            notes=notes,
            stages=stages,
            start=hop_start,
            write_facts=write_facts,
        )
        if not hop_walk.get("failure"):
            break
        failed_hop = int(hop_walk.get("failed_hop") or 0)
        if failed_hop in rolled_back:
            break
        rolled_back.add(failed_hop)
        notes["hop_rollback"] = {
            "from": failed_hop,
            "failed_hop": failed_hop,
            "why": (
                "the hop did not store the tag; its own writes are rolled back "
                "and only this hop is retried"
            ),
        }
        stage("I5.hop_rollback", True, f"retrying hop {failed_hop}")
        await _cleanup_hop_tags(
            kernel, case_id=case_id, notes=notes, from_hop=failed_hop
        )
        hop_start = failed_hop
    if hop_walk.get("failure"):
        stage("I5", False, str(hop_walk.get("summary") or "a hop did not reach its write point"))
        return None, dict(hop_walk.get("submitted") or {}), payload, str(hop_walk["failure"])

    delivery: Delivery | None = hop_walk.get("delivery")
    submitted = dict(hop_walk.get("submitted") or {})
    stored = int(hop_walk["stored"] or 0)
    notes["write_signal"] = "probe"
    if delivery is not None and delivery.last is not None and not submitted:
        submitted = {"http": {"status": delivery.last.status, "html": delivery.last.html}}
    if not stored:
        stage("I5", False, "POST never reached the sink")
        return None, {}, payload, "WRITE_NOT_REACHED"
    state["pending"] = True
    state["column"] = str(target.get("column") or "")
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
    status = submitted.get("status")
    stage("I5", True, f"sent the hop that reached its write point → {status}")
    if submitted.get("queries"):
        query = (submitted.get("queries") or [{}])[0]
        notes["probe"] = {
            "mode": "write",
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


def _merge_query(url: str, values: dict[str, str]) -> str:
    """Return ``url`` with ``values`` replacing the same query keys."""

    if not (url and values):
        return url
    parsed = urlsplit(url)
    query = dict(parse_qsl(parsed.query, keep_blank_values=True))
    query.update(values)
    return urlunsplit(parsed._replace(query=urlencode(query)))


def _apply_request_ops(
    ops: list[dict[str, Any]],
    *,
    url: str,
    values: dict[str, str],
) -> tuple[str, dict[str, str], list[dict[str, Any]]]:
    """Apply the model's structured edits to the read request.

    ``ops[].type`` says which side the edit belongs to: GET edits the URL query,
    POST edits the request body values.  Nothing is inferred from prose.
    """
    parsed = urlsplit(url)
    query = dict(parse_qsl(parsed.query, keep_blank_values=True))
    body = dict(values or {})
    applied: list[dict[str, Any]] = []
    for op in ops or []:
        kind = str(op.get("type") or "GET").strip().upper()
        change = str(op.get("op") or "").strip().lower()
        params = op.get("params")
        if change not in {"add", "replace", "remove"} or kind not in {"GET", "POST"}:
            continue
        if not isinstance(params, dict):
            continue
        target = query if kind == "GET" else body
        for name, value in params.items():
            name = str(name)
            before = target.get(name)
            if change == "remove":
                target.pop(name, None)
                after = None
            else:
                target[name] = str(value)
                after = target[name]
            applied.append(
                {"type": kind, "op": change, "name": name, "before": before, "after": after}
            )
    new_url = urlunsplit(parsed._replace(query=urlencode(query)))
    return new_url, body, applied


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
        decision = _accept_give_up(
            reply,
            stage="I0.6",
            notes=notes,
            rule="evidence that no code path writes this column",
        )
        if decision is not None:
            return decision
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
            "file, line and code. Do not guess from a screen name or a role. If the "
            "evidence proves no code path writes this column, submit give_up with why: "
            "the write probe is what decides reachability, not the look of the source."
        ),
        context=context,
        tools=["source_grep", "source_read", "includer_trace", "form_parse"],
        submit_schema=(
            '{"file":"relative path","line":123,"code":"the line that writes the column",'
            '"evidence":"how you found it"} or {"give_up":true,"why":"<evidence>"}'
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
    probe_id = ""
    try:
        armed = await kernel.call(
            "probe_arm", {"case_id": case_id, "file": file, "line": line}
        )
        probe_id = str(armed.get("probe_id") or "")
        page = await kernel.call(
            "probe_run",
            {
                "case_id": case_id,
                "probe_id": probe_id,
                "url": url,
                **({"account_label": account} if account else {}),
            },
        )
        page = page if isinstance(page, dict) else {}
        await kernel.call("probe_disarm", {"case_id": case_id, "probe_id": probe_id})
    except ToolCallError as exc:
        with contextlib.suppress(ToolCallError):
            await kernel.call("probe_disarm", {"case_id": case_id, "probe_id": probe_id})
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
    armed = False
    probe_id = ""
    try:
        armed_reply = await kernel.call(
            "probe_arm",
            {
                "case_id": case_id,
                "targets": [{"file": point["file"], "line": int(point.get("line") or 0)}],
            },
        )
        probe_id = str(armed_reply.get("probe_id") or "")
        armed = True
        arguments: dict[str, Any] = {
            "case_id": case_id,
            "probe_id": probe_id,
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
                await kernel.call("probe_disarm", {"case_id": case_id, "probe_id": probe_id})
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
    armed = False
    probe_id = ""
    try:
        armed_reply = await kernel.call(
            "probe_arm",
            {
                "case_id": case_id,
                "targets": [{"file": point["file"], "line": int(point.get("line") or 0)}],
            },
        )
        probe_id = str(armed_reply.get("probe_id") or "")
        armed = True
        response = await kernel.call(
            "probe_run",
            {
                "case_id": case_id,
                "probe_id": probe_id,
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
                await kernel.call("probe_disarm", {"case_id": case_id, "probe_id": probe_id})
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
    feedback: str = "",
) -> tuple[list[dict[str, Any]], str]:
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

    fake = (os.environ.get("TIA_FAKE_I0_5") or "").strip()
    if fake:
        # Debug backdoor: replace the I0.5 model answer with a fixed JSON
        # constraint list (path or inline JSON) to exercise I0.7/I2.1.
        try:
            source = Path(fake).read_text(encoding="utf-8") if Path(fake).is_file() else fake
            payload = json.loads(source)
        except (OSError, json.JSONDecodeError) as exc:
            stages.append(
                StageRecord(stage="I0.5", ok=False, note=f"FAKE_I0_5 invalid: {exc}")
            )
            return [], "FAKE_I0_5_INVALID"
        items = payload.get("constraints") if isinstance(payload, dict) else payload
        constraints = [dict(item) for item in (items or []) if isinstance(item, dict)]
        notes["i0_5_fake"] = True
        _stage_trace(notes, "I0.5", f"FAKE constraints={len(constraints)} from TIA_FAKE_I0_5")
        stages.append(
            StageRecord(
                stage="I0.5",
                ok=bool(constraints),
                note=f"FAKE from TIA_FAKE_I0_5: {len(constraints)} constraint(s)",
            )
        )
        return constraints, ""

    async def call(
        tool: str, arguments: dict[str, Any], **kwargs: Any
    ) -> dict[str, Any]:
        data = await kernel.call(tool, arguments, **kwargs)
        return data if isinstance(data, dict) else {}

    accepted: list[list[dict[str, Any]]] = []
    gave_up: list[str] = []

    def _accept(reply: dict[str, Any]) -> tuple[bool, str]:
        if reply.get("give_up"):
            why = str(reply.get("why") or "").strip()
            if not why:
                return False, "say why you give up in one line under 'why'"
            gave_up.append(why)
            return True, ""
        found = accept_constraints(reply)
        if not found:
            return False, (
                "give at least one constraint as {kind: sql, ...} or "
                "{kind: request, ops: [{op: add|replace|remove, type: GET|POST, "
                "params: {name: value}}], why}; for kind=sql also name table, "
                "column and the value the row needs"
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
    trigger_request = notes.get("trigger_read_request") or {}
    i6 = notes.get("i6_probe") or {}
    i6_request = {
        key: i6.get(key)
        for key in ("url", "method", "params", "status", "error")
        if i6.get(key) not in (None, "", {})
    }
    context_parts = [
        f"sink: {sink_file}:{sink_line}",
        "trigger read slice: " + slice_text,
        "source A — the trigger agent's read request and the statements it ran: "
        + json.dumps(trigger_request, ensure_ascii=False)
        + chr(10)
        + "source A statements (truncated): "
        + (trigger_read_sql[:1500] or "(none)")
        + chr(10)
        + "source A rows (truncated): "
        + json.dumps((notes.get("read_rows") or [])[:3], ensure_ascii=False, default=str)[:1200],
        "source B — this inject run's own read request (I6) and what it ran: "
        + json.dumps(i6_request, ensure_ascii=False),
        "source B statements and rows, and the write evidence of both runs:"
        + chr(10)
        + evidence,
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
    hop_targets = [
        item for item in notes.get("hop_write_targets") or [] if isinstance(item, dict)
    ]
    if hop_targets:
        last = hop_targets[-1]
        context_parts.append(
            "the last hop stored the payload through "
            + str(last.get("table") or "?")
            + "."
            + ", ".join(str(name) for name in last.get("columns") or [])
        )
    runtime = render_runtime_diff(
        notes.get("runtime_baseline"), notes.get("runtime_inject")
    )
    if runtime:
        context_parts.append(
            "RUNTIME DIFF (baseline = the trigger's read request, inject = this "
            "case's read request; raw SQL, rows and executed points, no "
            "interpretation):"
            + chr(10)
            + runtime
        )
    read_page = ""
    if isinstance(notes.get("read_evidence"), dict):
        read_page = str(notes["read_evidence"].get("read_url") or "")
    read_page = str(notes.get("read_url") or read_page or "")
    if read_page:
        context_parts.append("the read page the trigger used: " + read_page)
    previous = [str(item) for item in notes.get("i0_5_previous") or []]
    if previous:
        context_parts.append("constraints tried before (still hidden):" + chr(10) + chr(10).join(previous))
    if feedback:
        context_parts.append(
            "the previous round's SQL constraint could not be satisfied (do not repeat it):"
            + chr(10)
            + feedback
        )
    await run_investigation(
        LlmClient.from_env(),
        call,
        agent="inject",
        stage="I0.5 extra constraints",
        task=(
            "The payload this case stored is in the database (see the last hop's "
            "write point and the rows that carry the tag below), but the read page "
            "did not execute a statement that returned it, while the same page did "
            "show the trigger run's row. Compare the raw evidence of both runs, the "
            "slice and the source, and decide what must additionally hold for the "
            "page to render the stored payload: the database state (kind=sql) or "
            "the read request that selects the row/page (kind=request). Both kinds "
            "are valid; choose the one the evidence supports. Constraints must be "
            "satisfiable by a real request or a real application action and must "
            "not write the sink column directly. If the evidence shows no request "
            "or database state a user could set makes the page render the stored "
            "payload, set give_up to true and explain in one line instead of "
            "inventing a constraint."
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
            '"action": "<how a user satisfies it>", "why": "<evidence>"}], '
            '"give_up": "<true when no extra constraint can render the payload>", '
            '"why": "<one line on why giving up>"}'
        ),
        validate=_accept,
        notes=notes,
        prior=prior_facts(notes, db=True),
    )
    constraints = accepted[-1] if accepted else []
    if gave_up:
        why = gave_up[-1]
        notes["i0_5_give_up"] = why
        stages.append(
            StageRecord(stage="I0.5", ok=False, note=("GAVE_UP: " + why)[:250])
        )
        return [], "GIVE_UP"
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


def _known_tags(notes: dict[str, Any] | None) -> list[str]:
    """Tags that earlier runs recorded, so a handed-over payload can be cleaned."""
    if not isinstance(notes, dict):
        return []
    found: list[str] = []
    for key in ("payload_tag", "attempt_tag"):
        value = str(notes.get(key) or "")
        if value:
            found.append(value)
    for key in ("attempt_tags", "tags"):
        for value in notes.get(key) or []:
            if str(value):
                found.append(str(value))
    for item in notes.get("attempts") or []:
        if isinstance(item, dict) and str(item.get("tag") or ""):
            found.append(str(item["tag"]))
    return list(dict.fromkeys(found))


def _payload_tag(notes: dict[str, Any]) -> str:
    """The tag of the request that wrote the payload, looked up in the journal."""
    number = notes.get("payload_attempt")
    for item in notes.get("attempts") or []:
        if not isinstance(item, dict):
            continue
        if number is not None and item.get("attempt") != number:
            continue
        if str(item.get("tag") or ""):
            return str(item["tag"])
    for probe in reversed(notes.get("hop_probes") or []):
        if isinstance(probe, dict) and str(probe.get("tag") or ""):
            return str(probe["tag"])
    probe = notes.get("i5_write_probe")
    if isinstance(probe, dict) and str(probe.get("tag") or ""):
        return str(probe["tag"])
    return ""


def _reuse_payload(payload: str, tags: list[str] | None = None) -> str:
    """Take the proven payload as a template; recorded tags are stripped first."""
    text = payload
    for tag in tags or []:
        if tag:
            text = text.replace(tag, "")
    return text if TAG_SLOT in text else text + TAG_SLOT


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
    trigger_write: dict[str, Any] | None = None,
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
    read_notes: dict[str, Any] | None = None,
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
    if read_notes:
        # The trigger's own read evidence, kept together with the request it
        # came from, so I0.5 can tell it apart from this run's own probe.
        notes["trigger_read_request"] = {
            key: read_notes.get(key)
            for key in ("read_url", "read_location", "page_status")
            if read_notes.get(key) not in (None, "")
        }
        if read_notes.get("read_rows"):
            notes["read_rows"] = list(read_notes["read_rows"])[:5]
        sql_text = read_notes.get("read_sql")
        if sql_text and not read_sql:
            if isinstance(sql_text, list):
                notes["read_sql"] = [str(item)[:4000] for item in sql_text[:4]]
            else:
                notes["read_sql"] = str(sql_text)[:4000]
        evidence = read_notes.get("read_evidence")
        if isinstance(evidence, dict):
            reads = []
            for read in (evidence.get("reads") or [])[:4]:
                if not isinstance(read, dict):
                    continue
                reads.append(
                    {
                        "file": read.get("file"),
                        "line": read.get("line"),
                        "sql": str(read.get("sql") or "")[:1500],
                        "rows": (read.get("rows") or [])[:3],
                        "row_count": read.get("row_count"),
                    }
                )
            notes["read_evidence"] = {
                "reads": reads,
                "statements": [
                    str(item)[:1500] for item in (evidence.get("statements") or [])[:4]
                ],
            }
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
        for source_item in raw_slice.get("sources") or []:
            if source_item.get("param"):
                params.append(str(source_item["param"]))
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

    # ---- I1 is retired here: the statement trigger ran names the storage ----
    # Trigger already proved that a value written into this table.column is
    # rendered by the read page. The inject side only has to reproduce the
    # write through an application request, so the target is a fact.
    write_facts = dict(trigger_write or {})
    target: dict[str, Any] | None = None
    path_failure = ""
    text = ""
    source: dict[str, Any] = {}
    if write_facts.get("table") and write_facts.get("column"):
        try:
            window = await kernel.call(
                "source_read",
                {
                    "file": sink_file,
                    "line_from": max(1, sink_line - 40),
                    "line_to": sink_line + 10,
                },
            )
        except ToolCallError as exc:
            window = {}
            notes["i1_source_error"] = str(exc)
        source = window if isinstance(window, dict) else {}
        text = "\n".join(str(item.get("text", "")) for item in source.get("lines") or [])
        target = {
            "table": str(write_facts["table"]),
            "column": str(write_facts["column"]),
            "columns": [str(write_facts["column"])],
            "source": "trigger_write_sql",
        }
        notes["target"] = target
        notes["trigger_write_sql"] = str(write_facts.get("sql") or "")
        notes["trigger_max_chars"] = write_facts.get("max_chars")
        kernel.set_write_targets(
            [{"table": target["table"], "column": target["column"], "mode": "delete"}]
        )
        stages.append(
            StageRecord(
                stage="I1",
                ok=True,
                note=(
                    "trigger write sql names "
                    f"{target['table']}.{target['column']}"
                ),
            )
        )
        _stage_trace(
            notes,
            "I1",
            f"target from trigger write sql: {target['table']}.{target['column']}",
        )
    else:
        # The trigger writes the payload through one statement and then reads it
        # back.  Without that statement there is nothing to copy: fail here
        # instead of rebuilding a target from source text.
        notes["error"] = (
            "the trigger case did not record the statement it executed"
        )
        _stage_trace(notes, "I1", "no trigger write sql", "ENV_ERROR")
        stages.append(StageRecord(stage="I1", ok=False, note=str(notes["error"])))
        result.verdict = "ENV_ERROR"
        notes["explanation"] = str(notes["error"])
        return await _finish(kernel, result)
    if path_failure:
        result.verdict = path_failure
        return await _finish(kernel, result)
    assert target is not None

    planned_hops = build_hops(copy_paths=copy_paths, chain_steps=chain_steps)
    if len(planned_hops) > 1:
        read_rows_ctx: list[Any] = []
        evidence_doc = notes.get("read_evidence")
        if isinstance(evidence_doc, dict):
            for read in evidence_doc.get("reads") or []:
                rows = read.get("rows") if isinstance(read, dict) else None
                if isinstance(rows, list):
                    read_rows_ctx.extend(rows[:3])
        await _stage_i1_chain_dataflow(
            kernel=kernel,
            hops=planned_hops,
            payload=str(read_payload or payload_base or ""),
            read_sql=read_sql,
            read_rows=read_rows_ctx,
            notes=notes,
            stages=stages,
            write_facts=write_facts,
            verify_url=verify_url,
            read_class=str(notes.get("flow_class") or raw_slice.get("kind") or ""),
        )
        _stage_trace(
            notes,
            "I1.dataflow",
            str((notes.get("chain_dataflow") or {}).get("why") or ""),
        )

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
    if planned_hops:
        # A chain rebuilds its entry per hop: I2 runs once for every hop with
        # that hop's own slice, and the top-level template is never delivered.
        # Running I2 here too would pick an entry for the first sink and leave
        # two competing templates behind.
        forms: list[_Form] = []
        candidates: list[str] = []
        column_params: dict[str, str] = {}
        entry_failure = ""
        _stage_trace(notes, "I2", "chain mode: entry reconstruction runs per hop")
    else:
        forms, candidates, column_params, base_url, entry_failure = (
            await _stage_i2_entry(
                kernel=kernel,
                base_url=base_url,
                sink=sink,
                sink_file=sink_file,
                sink_line=sink_line,
                raw_slice=raw_slice,
                text=text,
                params=params,
                verify_url=verify_url,
                trigger_write=write_facts,
                notes=notes,
                stages=stages,
            )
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
    widths: dict[str, int | None] = {}
    column_limits: dict[str, str] = {}
    sink_class = sink_class_for(str(raw_slice.get("kind") or "Xss"))
    constraints: dict[str, Any] = dict(payload_constraints or {})
    if read_payload and not feedback and not shape_hint:
        payload = _reuse_payload(read_payload, _known_tags(read_notes))
        stage("I3", True, "reused the payload that already ran in the trigger")
        notes["payload_reused"] = True
    elif not feedback and not shape_hint:
        print(
            "[warn] inject: the trigger payload was not passed; using the default payload",
            file=sys.stderr,
            flush=True,
        )
        payload = _reuse_payload(DEFAULT_PAYLOAD)
        notes["payload_default"] = True
        _stage_trace(notes, "I3", "no trigger payload; default payload used")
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

    # The tag is attached locally at send time.  The plain append may not
    # survive the page a sink renders, so the same value is sent again with the
    # tag inside the script block or inside an alert argument until one shows
    # up on the page.
    payload_variants = tag_variants(payload)
    payload_variant_index = 0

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

    # ---- I5 delivery and acceptance: a failure rolls back to the stage that caused it ----
    rollback_rounds = 0
    while True:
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
            write_facts=write_facts,
        )
        _stage_trace(notes, "I5", "submitted" if submitted else "not submitted", delivery_failure)
        if delivery_failure:
            if (
                planned_hops
                and delivery_failure == "WRITE_NOT_REACHED"
                and rollback_rounds < 2
            ):
                rollback_rounds += 1
                stages.append(
                    StageRecord(
                        stage="I5.rollback",
                        ok=True,
                        note=(
                            "the tag was not stored: rolled back the hops and "
                            "retrying the chain"
                        ),
                    )
                )
                await _cleanup_hop_tags(
                    kernel, case_id=result.case_id, notes=notes, from_hop=0
                )
                continue
            result.verdict = delivery_failure
            return await _finish(kernel, result)
        if delivery is not None and delivery.last is not None and delivery.last.tag:
            tag = delivery.last.tag
            notes["attempt_tag"] = tag
            journal_tags = [
                str(item.get("tag") or "")
                for item in notes.get("attempts") or []
                if isinstance(item, dict) and str(item.get("tag") or "")
            ]
            state["tags"] = list(
                dict.fromkeys(
                    [
                        *journal_tags,
                        *[str(item) for item in notes.get("attempt_tags") or []],
                    ]
                )
            )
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
            state=state,
        )

        _execution = notes.get("execution")
        _chrome_state = _execution.get("executed") if isinstance(_execution, dict) else None
        _stage_trace(
            notes,
            "I6",
            f"tag_in_db={notes.get('tag_in_db')} tag_in_page={notes.get('tag_in_page')} "
            f"static_executable={notes.get('executable')} chrome_executed={_chrome_state}",
            verdict,
        )

        # ---- tag position: a tag appended at the end may not survive the page ----
        if (
            verdict in ("WRITTEN_NOT_VISIBLE", "NOT_EXECUTABLE")
            and payload_variant_index + 1 < len(payload_variants)
        ):
            payload_variant_index += 1
            payload = payload_variants[payload_variant_index]
            notes.setdefault("tag_variant_rounds", []).append(
                {"index": payload_variant_index, "verdict": verdict}
            )
            if planned_hops:
                await _cleanup_hop_tags(
                    kernel, case_id=result.case_id, notes=notes, from_hop=0
                )
            stages.append(
                StageRecord(
                    stage="I6.tag_variant",
                    ok=True,
                    note=(
                        f"tag position {payload_variant_index}: the tag did not "
                        "come through the read page; resending the same value "
                        "with a fresh tag at another position"
                    ),
                )
            )
            continue

        # ---- I0.5 extra constraints: the row is stored but the page filters it ----
        kernel.reset_budget()
        notes["i0_5_budget_reset"] = True
        rounds = 0
        i0_5_feedback = ""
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
                feedback=i0_5_feedback,
            )
            if failure or not found:
                _stage_trace(notes, "I0.5", "no extra constraint", failure or "none found")
                if failure == "GIVE_UP":
                    notes["abandoned"] = {
                        "stage": "I0.5",
                        "why": str(notes.get("i0_5_give_up") or "")[:500],
                    }
                    result.verdict = "INFEASIBLE"
                break
            _stage_trace(notes, "I0.5", f"found {len(found)} constraints: " + "; ".join(item["constraint"] for item in found))
            if os.environ.get("TIA_DEBUG"):
                print(
                    "[i0.5] constraints=" + json.dumps(found, ensure_ascii=False)[:600],
                    flush=True,
                )
            request_ops: list[dict[str, Any]] = []
            sql_items: list[dict[str, Any]] = []
            for item in found:
                if item.get("kind") == "request":
                    ops = item.get("ops")
                    if isinstance(ops, list):
                        request_ops.extend(ops)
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
                    if not applied.get("ok") and not notes.get("i0_7_used"):
                        # I0.6 (static write slice or pairing write slice) could not
                        # change the record: one I0.7 pass over scanner write-action
                        # slices, then I2 + I2.1, before falling back to I0.5.
                        notes["i0_7_used"] = True
                        from tia.dom.approval_hop import stage_i0_7_write_action

                        i0_7 = await stage_i0_7_write_action(
                            kernel=kernel,
                            constraint=constraint,
                            read_point=constraint.get("read_point")
                            if isinstance(constraint.get("read_point"), dict)
                            else None,
                            base_url=base_url,
                            accounts=accounts,
                            notes=notes,
                            stages=stages,
                        )
                        if i0_7.get("attempted"):
                            tried.append("i0.7")
                            if i0_7.get("ok"):
                                applied = i0_7
                    info = dict(applied.get("info") or {})
                    info["tried_write_slices"] = tried
                    notes.setdefault("constraint_steps", []).append(info)
                    if not applied.get("ok"):
                        failed = {
                            "constraint": str(
                                constraint.get("requirement")
                                or constraint.get("predicate")
                                or "a constraint"
                            )[:300],
                            "table": str(constraint.get("table") or ""),
                            "column": str(constraint.get("column") or ""),
                            "value": str(constraint.get("value") or ""),
                            "error": str(info.get("error") or "CONSTRAINT_UNSATISFIED"),
                            "tried_write_slices": list(tried),
                            "round": rounds,
                        }
                        notes.setdefault("i0_5_failures", []).append(failed)
                        i0_5_feedback = (
                            "The previous round tried this SQL constraint and it could not be "
                            f"satisfied: {failed['constraint']!r} "
                            f"({failed['table']}.{failed['column']} = {failed['value']!r}); "
                            f"{failed['error']}; write slices tried: "
                            + (", ".join(tried) if tried else "none")
                            + ". This SQL constraint is a dead end: do not repeat it. Choose a "
                            "different SQL condition that the application itself can set, or a "
                            "request constraint (ops), or give_up with why."
                        )
                        unresolved = str(failed["constraint"])[:200]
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
                    _stage_trace(
                        notes,
                        "I0.5",
                        f"constraint could not be satisfied, asking I0.5 again: {unresolved}",
                    )
                    continue
                i0_5_feedback = ""
                _stage_trace(
                    notes,
                    "I0.5",
                    f"{len(sql_items)} sql constraints sent through the app entry; I6 decides",
                )
            if not request_ops and not sql_items:
                break
            verify_url, verify_values, applied_ops = _apply_request_ops(
                request_ops,
                url=str(verify_url or ""),
                values=dict(verify_values or {}),
            )
            notes["i0_5_request_ops"] = applied_ops
            if os.environ.get("TIA_DEBUG"):
                print(
                    f"[i0.5] request_ops={applied_ops} "
                    f"verify_url={verify_url} sql_items={len(sql_items)}",
                    flush=True,
                )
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
                state=state,
            )

        # ---- rollback: an I6 failure goes back to the stage that caused it ----
        if (
            planned_hops
            and verdict in ("NOT_EXECUTABLE", "WRITE_NOT_REACHED")
            and rollback_rounds < 2
        ):
            rollback_rounds += 1
            if verdict == "NOT_EXECUTABLE":
                i3_feedback = _rollback_i3_feedback(notes)
                payload, widths, column_limits, sink_class, constraints = (
                    await _stage_i3_payload(
                        kernel=kernel,
                        target=target,
                        payload_base=payload_base,
                        tag=tag,
                        payload_constraints=payload_constraints,
                        raw_slice=raw_slice,
                        learning=learning,
                        feedback=i3_feedback,
                        shape_hint=shape_hint,
                        text=text,
                        notes=notes,
                        stages=stages,
                    )
                )
                if not payload:
                    break
                note = (
                    "the tag was stored and shown but did not execute: "
                    "rebuilt the payload (I3) and retrying the chain"
                )
            else:
                note = (
                    "the tag was not stored: rolled back the hops and "
                    "retrying the chain"
                )
            stages.append(StageRecord(stage="I5.rollback", ok=True, note=note))
            await _cleanup_hop_tags(
                kernel, case_id=result.case_id, notes=notes, from_hop=0
            )
            continue
        break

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
    if result.case_id:
        with contextlib.suppress(Exception):
            cleanup_case_probes(result.case_id)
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
    trigger_write: dict[str, Any] | None = None,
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
    read_notes: dict[str, Any] | None = None,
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
            trigger_write=trigger_write,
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
            read_notes=read_notes,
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


def _failure_record(result: InjectResult) -> dict[str, Any] | None:
    """Say where a negative verdict was produced and on what evidence.

    Two different things look alike in a report: the attempt that was sent and
    simply did not reach the sink, and the inputs that made the attempt
    impossible (no entry template, no account, no write target).  The first is
    a result, the second is a configuration problem, and the fix differs.
    """
    verdict = str(result.verdict)
    if verdict in {"EXECUTABLE", "EXECUTED", ""}:
        return None
    stages = list(result.stages)
    failed = next((item for item in reversed(stages) if not item.ok), None)
    stage = failed.stage if failed is not None else (stages[-1].stage if stages else "")
    note = failed.note if failed is not None else ""
    notes = result.notes or {}
    request_raw = notes.get("request")
    request: dict[str, Any] = request_raw if isinstance(request_raw, dict) else {}
    request_sent = bool(
        request.get("action")
        or notes.get("request_template")
        or notes.get("payload_write_sql")
        or notes.get("tag_in_page")
    )
    kind = "attempt" if request_sent else "configuration"
    return {
        "stage": stage or "unknown",
        "kind": kind,
        "verdict": verdict,
        "reason": str(notes.get("explanation") or note or ""),
        "request_sent": request_sent,
    }


async def _finish(kernel: Kernel, result: InjectResult, cleanup: bool = True) -> InjectResult:
    give_up = result.notes.get("inject_give_up")
    if isinstance(give_up, dict) and give_up and str(result.verdict) != "EXECUTABLE":
        result.verdict = "INFEASIBLE"
        result.notes["abandoned"] = give_up
        result.notes.setdefault("explanation", f"abandoned at {give_up.get('stage')}: {give_up.get('why')}")
    failure = _failure_record(result)
    if failure is not None:
        result.notes["failure"] = failure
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
    result.notes["account"] = os.environ.get("TIA_ACCOUNT") or "anonymous (no login)"
    result.notes["usage"] = kernel.usage_report()
    report = ""
    if result.case_id:
        get_runtime().store.merge_case_notes(result.case_id, result.notes)
        # Render the report only after the notes are stored: the failure
        # record (and the usage) live in the notes the report prints.
        try:
            data = await kernel.call(
                "case_report",
                {"case_id": result.case_id, "format": "markdown"},
            )
            report = str(data.get("markdown", "")) if isinstance(data, dict) else ""
        except ToolCallError:
            report = ""
    result.report = report
    if result.case_id and report:
        get_runtime().store.set_case_report(result.case_id, report)
        write_case_report(get_runtime().store, result.case_id)
    result.trace = kernel.trace
    return result


def _today() -> str:
    return _dt.date.today().isoformat()
