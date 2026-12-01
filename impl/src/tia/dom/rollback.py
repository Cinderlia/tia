"""Failure analysis for stage rollback.

The pipeline records what each stage produced.  When the final check fails, this
module turns the failure into the stage the design documents point at, plus
factual feedback: the tri-state evidence, the executed read SQL, the row the
application wrote and the raw request/response/error all travel with the reason
so the next model round can change something real instead of guessing again.

The tables below follow the trigger agent design (§4, §5.2), the injection agent
design (§6.1, §6.2) and the acceptance spec (§8, tri-state to verdict).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from tia.cap.db_diff import db_diff, write_statements

#: Stage directories, in declaration order (docs: trigger §4, inject §5,
#: direct §D stages, main §M stages).
STAGES: dict[str, tuple[str, ...]] = {
    "trigger": ("P0", "P1", "P2", "P3", "P4", "P5", "P6"),
    "inject": ("I0", "I1", "I2", "I3", "I4", "I5", "I5.5", "I6", "I7"),
    "direct": ("D0", "D1", "D2", "D3", "D4", "D5", "D6"),
    "main": ("M0", "M1", "M2", "M3", "M4", "M5"),
}

#: Injection agent doc §6.2, with its cross-agent rows dropped: this framework
#: never rolls a failure back into another agent.  A verdict whose cause sits on
#: the other side ends the case instead of being retried (see INJECT_TERMINAL).
INJECT_TARGETS: dict[str, tuple[str, str]] = {
    "PATH_UNREACHABLE": ("inject", "I1"),
    "ENTRY_AMBIGUOUS": ("inject", "I2"),
    "WRITE_NOT_REACHED": ("inject", "I2"),
    "WRITTEN_NOT_VISIBLE": ("inject", "I0.5"),
    "CONSTRAINT_UNSAT": ("inject", "I4"),
    "UNKNOWN_TRANSFORM": ("inject", "I3"),
    "TYPE_COERCED": ("inject", "I4"),
    "LENGTH_EXCEEDED": ("inject", "I4"),
    "NOT_EXECUTABLE": ("inject", "I3"),
}

#: Verdicts whose cause is on the other side of the handoff (or in a stale
#: baseline).  They end the case with their evidence; nothing is retried.
INJECT_TERMINAL: set[str] = {
    "BASELINE_DIRTY",
    "NO_HTTP_ENTRY",
    "OUTPUT_FILTERED",
}

#: Injection agent doc §6.2: the second occurrence of the same verdict forces the
#: stage to change; these are the places it moves to (same agent only).
INJECT_ESCALATION: dict[str, tuple[str, str]] = {
    "WRITE_NOT_REACHED": ("inject", "I2"),
    "NOT_EXECUTABLE": ("inject", "I4"),
    "CONSTRAINT_UNSAT": ("inject", "I4"),
    "TYPE_COERCED": ("inject", "I4"),
    "LENGTH_EXCEEDED": ("inject", "I4"),
    "ENTRY_AMBIGUOUS": ("inject", "I2"),
    "UNKNOWN_TRANSFORM": ("inject", "I2"),
}

#: Trigger agent design §5.2 / §4: verdict -> stage to redo.
TRIGGER_TARGETS: dict[str, str] = {
    "NOT_EXECUTED": "P1",
    "READ_EMPTY": "P3",
    "SQL_ERROR": "P3",
    "READ_NOT_REFLECTED": "P4",
    "REFLECTED_ENCODED": "P4",
    "REFLECTED_INERT": "P4",
    "REFLECTED_ESCAPED": "P4",
    "BLOCKED_CSP": "P4",
}

#: Same-verdict rule for the trigger side: move the second occurrence onward.
TRIGGER_ESCALATION: dict[str, str] = {
    "NOT_EXECUTED": "",  # no other entry exists: BLOCKED_NO_ENTRY, stop
    "READ_EMPTY": "P4",
    "SQL_ERROR": "P4",
    "READ_NOT_REFLECTED": "P3",
    "REFLECTED_INERT": "P3",
    "REFLECTED_ENCODED": "P3",
    "REFLECTED_ESCAPED": "P3",
    "BLOCKED_CSP": "",
}

#: Verdicts that do not consume an attempt and must not be retried blindly.
_NO_RETRY = {"ENV_ERROR", "AUTH_BLOCKED", "READ_PATH_NOT_PROVEN"}

#: Verdicts that mean "the write path is fine, only the read side needs another
#: look" when the tag is already stored in the database.
_READ_AGAIN = {"WRITTEN_NOT_VISIBLE", "READ_NOT_REFLECTED"}

#: Output contexts that a different payload shape can escape.
_ESCAPE_SHAPES: dict[str, str] = {
    "attr": "attr_breakout",
    "script_string": "script_string",
    "script_block": "script_block",
    "comment": "comment_breakout",
}

_SHAPE_FOR_CONTEXT: dict[str, str] = {
    "html_text": "html_tag",
    "attr": "attr_breakout",
    "script_string": "script_string",
    "script_block": "script_block",
    "comment": "comment_breakout",
    "text": "html_tag",
}

_RAW_CHARS = 40


@dataclass(slots=True)
class FailureReport:
    """One failure, attributed to a stage of a named agent.

    ``agent`` is the agent that has to fix the cause: it is not always the agent
    that observed the failure (injection failures routinely point back at the
    trigger agent's ReadSelector, doc §6.1).
    """

    stage: str
    reason: str
    detail: str = ""
    shape_hint: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    agent: str = ""
    request: str = ""
    response: str = ""
    error: str = ""
    verdict: str = ""
    tri_state: dict[str, Any] = field(default_factory=dict)
    give_up: bool = False
    needs: str = ""

    def feedback(self) -> str:
        """One block with the raw material the next round must see."""
        lines = [f"agent={self.agent or '?'} stage={self.stage} reason={self.reason}"]
        if self.verdict:
            lines.append(f"verdict: {self.verdict}")
        if self.tri_state:
            lines.append(
                "tri-state: "
                + " ".join(f"{key}={value}" for key, value in self.tri_state.items())
            )
        if self.request:
            lines.append(f"request: {self.request}")
        if self.response:
            lines.append(f"response: {self.response}")
        if self.error:
            lines.append(f"error: {self.error}")
        if self.detail:
            lines.append(f"context: {self.detail}")
        if self.needs:
            lines.append(f"needs: {self.needs}")
        return "\n".join(lines)

    def decision(self) -> dict[str, Any]:
        """The rollback request a human decides on: who, where, why and on what evidence.

        Cross-agent rollback is not automatic (the user decides the target), so a
        failure whose cause sits in another agent is reported with exactly this
        structure instead of being retried.
        """
        return {
            "agent": self.agent,
            "stage": self.stage,
            "reason": self.reason,
            "verdict": self.verdict,
            "needs": self.needs,
            "tri_state": dict(self.tri_state),
            "evidence": self.detail,
        }


def escape_shape(context_kind: str | None) -> str:
    return _ESCAPE_SHAPES.get(str(context_kind or ""), "")


def shape_for_context(context_kind: str | None) -> str:
    return _SHAPE_FOR_CONTEXT.get(str(context_kind or ""), "html_tag")


def _clip(value: object, limit: int = _RAW_CHARS) -> str:
    text = " ".join(str(value or "").split())
    return text[:limit]


def _attempt_material(notes: dict[str, Any]) -> tuple[str, str, str]:
    """Last request actually sent, its status/body head and the raw error."""
    attempts = notes.get("attempts") or []
    delivery = notes.get("delivery") or {}
    if delivery.get("attempts"):
        attempts = delivery["attempts"]
    request = response = error = ""
    if attempts and isinstance(attempts[-1], dict):
        last = attempts[-1]
        method = str(last.get("method") or "")
        url = str(last.get("url") or "")
        values = last.get("values") or {}
        body = " | ".join(f"{key}={value}" for key, value in values.items())
        request = _clip(f"{method} {url} {body}".strip(), 240)
        status = last.get("status")
        html = str(last.get("html") or "")
        if status is not None or html:
            response = _clip(f"{status if status is not None else ''} {html}".strip())
        error = _clip(last.get("error"))
    payload_attempts = notes.get("payload_attempts") or []
    if payload_attempts and isinstance(payload_attempts[-1], dict):
        last_payload = payload_attempts[-1]
        if not request:
            request = _clip(
                f"{last_payload.get('shape', '')}: {last_payload.get('payload', '')}",
                240,
            )
        if not error:
            error = _clip(last_payload.get("error"))
        if not request and last_payload.get("sql"):
            request = _clip(str(last_payload["sql"]), 240)
    if notes.get("write_sql"):
        request = _clip(str(notes["write_sql"]), 240)
    if not error and notes.get("write_plan_error"):
        error = _clip(notes["write_plan_error"])
    return request, response, error


def _read_facts(notes: dict[str, Any]) -> list[str]:
    """Executed read SQL, its selector and the row that came back."""
    parts: list[str] = []
    read_sql = notes.get("read_sql") or []
    if isinstance(read_sql, str):
        read_sql = [read_sql]
    for statement in read_sql[:2]:
        parts.append(f"read_sql: {_clip(statement, 400)}")
    entry = notes.get("read_entry_values") or {}
    if entry:
        parts.append(f"read_selector: {_clip(entry, 240)}")
    rows = notes.get("read_rows") or []
    if rows:
        parts.append(f"read_rows: {_clip(rows[:3], 240)}")
    return parts


def _written_facts(notes: dict[str, Any]) -> list[str]:
    parts: list[str] = []
    write_attempts = notes.get("write_attempts") or []
    if write_attempts and isinstance(write_attempts[-1], dict):
        last = write_attempts[-1]
        pairs = [
            f"{key}={last[key]}"
            for key in ("status", "probe_hit", "tag_in_db", "error")
            if last.get(key) not in (None, "")
        ]
        if pairs:
            parts.append("write: " + " ".join(pairs))
    if notes.get("write_sql"):
        parts.append(f"write_sql: {_clip(notes['write_sql'], 400)}")
    return parts


_PERMISSION_WORDS = (
    "login",
    "sign in",
    "signin",
    "permission",
    "denied",
    "not authorized",
    "forbidden",
    "admin only",
)


def _permission_wall(notes: dict[str, Any]) -> bool:
    """True when the recorded responses look like a login or permission wall."""
    bodies: list[str] = []
    for key in ("write_attempts", "payload_attempts", "delivery_attempts", "verify_attempts"):
        for item in notes.get(key) or []:
            if not isinstance(item, dict):
                continue
            try:
                status = int(item.get("status") or 0)
            except (TypeError, ValueError):
                status = 0
            if status in (401, 403):
                return True
            for field_name in ("response", "body", "page"):
                value = item.get(field_name)
                if value:
                    bodies.append(str(value))
    for key in ("page_html", "page_body", "body", "read_page_error", "session_renew_error"):
        value = notes.get(key)
        if value:
            bodies.append(str(value))
    text = " ".join(bodies).lower()
    return any(word in text for word in _PERMISSION_WORDS)


def _permission_feedback() -> str:
    return (
        "the response looks like a login or permission wall; relocate the page "
        "with another account label from the account catalog"
    )


def _context_detail(notes: dict[str, Any]) -> str:
    parts: list[str] = []
    snapshots = notes.get("read_snapshots") or []
    if snapshots:
        last = snapshots[-1]
        snapshot = str(last.get("snapshot") or "") if isinstance(last, dict) else str(last)
        if snapshot:
            parts.append(f"rendered inside: {snapshot}")
    verify_attempts = notes.get("verify_attempts") or []
    if verify_attempts:
        last_verify = verify_attempts[-1]
        if isinstance(last_verify, dict):
            keys = ("status", "found", "executable", "context_kind", "error")
            pairs = [
                f"read {key}={last_verify[key]}"
                for key in keys
                if last_verify.get(key) not in (None, "")
            ]
            parts.extend(pairs)
    if notes.get("read_page_error"):
        parts.append(f"read request error: {_clip(notes['read_page_error'])}")
    parts.extend(_read_facts(notes))
    parts.extend(_written_facts(notes))
    difference = db_diff(
        read_sql=str(notes.get("read_sql") or ""),
        write_sqls=write_statements(notes),
        read_rows=notes.get("read_rows") or [],
        stored_rows=notes.get("stored_rows") or [],
    )
    if difference:
        parts.append("db difference: " + difference.replace("\n", " | ")[:1200])
    return "; ".join(parts)


def _feedback(notes: dict[str, Any]) -> str:
    """Summary of the recorded failure; raw request/response/error included."""
    parts: list[str] = []
    detail = _context_detail(notes)
    if detail:
        parts.append(detail)
    if notes.get("execution") is None and notes.get("verify_on"):
        parts.append(f"verification channel: {notes['verify_on']}")
    if _permission_wall(notes):
        parts.append(_permission_feedback())
    return "; ".join(parts)


def _tri_state(notes: dict[str, Any]) -> dict[str, Any]:
    return {
        "tag_in_db": bool(notes.get("tag_in_db")),
        "tag_in_page": bool(notes.get("tag_in_page")),
        "executable": bool(notes.get("executable")),
        "context_kind": str(notes.get("context_kind") or ""),
    }


def escalate(report: FailureReport, previous_verdict: str) -> FailureReport:
    """Apply the "same verdict twice forces a stage change" rule (doc §6.2)."""
    if not previous_verdict or previous_verdict != report.verdict:
        return report
    if report.agent == "inject":
        target = INJECT_ESCALATION.get(report.verdict)
        if target is None:
            report.give_up = True
            report.reason += " (same verdict twice: stop)"
            return report
        agent, stage = target
        if (agent, stage) == (report.agent, report.stage):
            report.give_up = True
            report.reason += " (same verdict twice: stop)"
            return report
        report.agent, report.stage = agent, stage
        report.reason += f" (same verdict twice: forced to {agent} {stage})"
        report.needs = report.needs or "a different stage"
        return report
    if report.agent == "trigger":
        stage = TRIGGER_ESCALATION.get(report.verdict, "")
        if not stage:
            report.give_up = True
            report.reason += " (same verdict twice: stop)"
            return report
        report.stage = stage
        report.reason += f" (same verdict twice: forced to {stage})"
        return report
    return report


def classify_inject(result: Any) -> FailureReport | None:
    """Pick the stage to redo for a failed inject case (doc §6.1/§6.2)."""
    verdict = str(getattr(result, "verdict", "") or "")
    notes: dict[str, Any] = getattr(result, "notes", None) or {}
    if verdict in {"EXECUTABLE", "EXECUTED"}:
        return None
    if verdict in _NO_RETRY:
        # Environment/login failures consume no attempt: report them, do not retry.
        return None
    request, response, error = _attempt_material(notes)
    tri = _tri_state(notes)
    detail = _feedback(notes)
    if _permission_wall(notes):
        return FailureReport(
            stage="I2",
            agent="inject",
            reason="a login or permission wall blocked the page; relocate it with another account",
            detail=detail,
            request=request,
            response=response,
            error=error,
            verdict=verdict,
            tri_state=tri,
            needs="account",
        )
    base: dict[str, Any] = {
        "detail": detail,
        "request": request,
        "response": response,
        "error": error,
        "verdict": verdict,
        "tri_state": tri,
    }
    copy_failure = str(notes.get("copy_failure") or "")
    if copy_failure:
        return FailureReport(
            stage="I2",
            reason=(
                "the copy chain could not carry the marker to the read column "
                f"({copy_failure}); the entry write is not enough"
            ),
            agent="inject",
            **base,
        )
    canary = notes.get("canary") or {}
    if canary.get("says") == "payload" and verdict in {
        "WRITE_NOT_REACHED",
        "WRITTEN_NOT_VISIBLE",
    }:
        return FailureReport(
            stage="I3",
            reason=(
                "a request carrying a benign tag went through, so the request "
                "shape is right and the payload is what fails"
            ),
            agent="inject",
            **base,
        )
    in_db = tri["tag_in_db"]
    on_page = tri["tag_in_page"]
    executable = tri["executable"]
    if in_db and not on_page:
        # Doc §6.1: written but not readable -> the trigger side supplies the
        # ReadSelector (session, filter, ordering); the payload is not the cause.
        return FailureReport(
            stage="P5",
            reason=(
                "the row is in the database but the read request did not show it; "
                "the read selector (session, filter, ordering) is what the trigger "
                "agent must supply again"
            ),
            agent="trigger",
            needs="read_selector",
            **base,
        )
    if on_page and not in_db:
        # Doc §8 third row: the page shows what the database does not hold.
        return FailureReport(
            stage="P6",
            reason=(
                "the page shows a tag that the database does not hold; the read is "
                "cached, static or from another source (BASELINE_DIRTY)"
            ),
            agent="trigger",
            needs="baseline_reset",
            **base,
        )
    if in_db and on_page and not executable:
        # Doc §6.1: rendered but not executable -> context/encoding (I3) or value
        # (I4).  The payload shape is the first thing to redo.
        shape = shape_for_context(tri["context_kind"])
        return FailureReport(
            stage="I3",
            reason=(
                f"the tag was rendered in {tri['context_kind'] or 'unknown'} but did not "
                f"execute; redo the payload for that context (shape {shape})"
            ),
            shape_hint=shape,
            agent="inject",
            **base,
        )
    if not in_db and not on_page:
        write_probe_hit = bool((notes.get("write_attempts") or [{}])[-1].get("probe_hit"))
        if write_probe_hit:
            return FailureReport(
                stage="I4",
                reason=(
                    "the request reached the write point but no row was stored; the value "
                    "or the constraints do not satisfy the write path"
                ),
                agent="inject",
                needs="value_or_constraints",
                **base,
            )
        return FailureReport(
            stage="I2",
            reason=(
                "the request never reached the write point; the entry (form, fields, "
                "session) is wrong"
            ),
            agent="inject",
            needs="entry",
            **base,
        )
    target = INJECT_TARGETS.get(verdict)
    if target is None:
        return None
    agent, stage = target
    return FailureReport(
        stage=stage,
        reason=f"verdict {verdict} points at {agent} {stage}",
        agent=agent,
        **base,
    )


def classify_direct(result: Any) -> FailureReport | None:
    """First-order failure: payload shape (D3) or entry choice (D2) (doc D stages)."""
    verdict = str(getattr(result, "verdict", "") or "")
    notes: dict[str, Any] = getattr(result, "notes", None) or {}
    if verdict in {"EXECUTED", "EXECUTABLE"}:
        return None
    request, response, error = _attempt_material(notes)
    if _permission_wall(notes):
        return FailureReport(
            stage="D2",
            agent="direct",
            reason="a login or permission wall blocked the page; relocate it with another account",
            detail=_feedback(notes),
            request=request,
            response=response,
            error=error,
            verdict=verdict,
            tri_state=_tri_state(notes),
            needs="account",
        )

    attempts = [item for item in (notes.get("attempts") or []) if isinstance(item, dict)]
    found_attempts = [item for item in attempts if item.get("found")]
    executable = any(bool(item.get("executable")) for item in found_attempts)
    canary = notes.get("canary") if isinstance(notes.get("canary"), dict) else {}
    last = (found_attempts or attempts or [{}])[-1]
    if last:
        request = last.get("request") or request
        if last.get("status") is not None:
            response = (
                f"status {last.get('status')}; rendered in {last.get('context_kind') or 'unknown'}"
                f"; markup around the value: {str(last.get('chain_html') or '')[:600]}"
            )
    if found_attempts and not executable:
        context_kind = str(last.get("context_kind") or "html_text")
        return FailureReport(
            stage="D3",
            reason=(
                f"the value was rendered in {context_kind} but did not execute; this is a "
                "payload problem, craft the value for that context"
            ),
            detail=_feedback(notes),
            agent="direct",
            request=request,
            response=response,
            error=error,
            verdict=verdict,
            tri_state=_tri_state(notes),
            needs="payload",
        )
    canary_note = (
        f"a request carrying only a marker on the same route "
        f"{'did' if canary.get('found_on_page') else 'did not'} reach the page"
        if canary
        else ""
    )
    return FailureReport(
        stage="D2",
        reason=(
            "the value never appeared on the page; the request that reaches the sink was "
            "wrong" + (f" ({canary_note})" if canary_note else "")
        ),
        detail=_feedback(notes),
        agent="direct",
        request=request,
        response=response,
        error=error,
        verdict=verdict,
        tri_state=_tri_state(notes),
        needs="request",
    )


def classify_trigger(result: Any) -> FailureReport | None:
    """Second-order failure: P1 entry, P3 data, or P4 payload/write (trigger doc §4/§5.2)."""
    verdict = str(getattr(result, "verdict", "") or "")
    notes: dict[str, Any] = getattr(result, "notes", None) or {}
    if verdict in {"EXECUTED", "EXECUTABLE"}:
        return None
    if notes.get("read_path_error") == "READ_PATH_NOT_PROVEN":
        # Nothing was written and no write statement exists: repeating the case
        # with the same evidence would fail the same way, so it is not retried.
        return None
    request, response, error = _attempt_material(notes)
    if _permission_wall(notes):
        return FailureReport(
            stage="P1",
            agent="trigger",
            reason="a login or permission wall blocked the read page; relocate it with another account",
            detail=_feedback(notes),
            request=request,
            response=response,
            error=error,
            verdict=verdict,
            tri_state=_tri_state(notes),
            needs="account",
        )

    plan_error = str(notes.get("write_plan_error") or "")
    base: dict[str, Any] = {
        "detail": _feedback(notes),
        "request": request,
        "response": response,
        "error": error,
        "verdict": verdict,
    }
    if plan_error:
        # Doc §4 P4: the SQL author stage gets the raw error and the table facts.
        return FailureReport(
            stage="P4",
            reason=(
                "the write SQL could not be generated or accepted; the payload/write "
                "stage gets this error and the table facts"
            ),
            agent="trigger",
            needs="write_sql",
            **{**base, "error": _clip(plan_error, 400)},
        )
    rows = notes.get("read_rows") or []
    sql_errors = notes.get("read_sql_error") or ""
    if verdict == "NOT_EXECUTED":
        return FailureReport(
            stage="P1",
            reason=(
                "the read point did not execute; the entry or the read page was wrong "
                "(permission branch, missing parameter or wrong URL)"
            ),
            agent="trigger",
            needs="entry",
            **base,
        )
    if verdict == "READ_EMPTY" or (verdict == "SQL_ERROR" and not rows):
        return FailureReport(
            stage="P3",
            reason=(
                "the read point executed but selected no row"
                + (f" (SQL: {_clip(sql_errors, 160)})" if sql_errors else "")
                + "; the data or the WHERE conditions must be prepared"
            ),
            agent="trigger",
            needs="seed_data",
            **base,
        )
    if verdict == "READ_NOT_REFLECTED":
        if not rows:
            return FailureReport(
                stage="P3",
                reason=(
                    "the read path returned no row carrying the payload; prepare the "
                    "data the read query filters on"
                ),
                agent="trigger",
                needs="seed_data",
                **base,
            )
        return FailureReport(
            stage="P4",
            reason=(
                "a row was read but the page did not carry the payload; the write or "
                "the payload itself is the place to redo"
            ),
            agent="trigger",
            needs="payload",
            **base,
        )
    stage = TRIGGER_TARGETS.get(verdict, "P4")
    shape = ""
    if verdict.startswith("REFLECTED"):
        shape = shape_for_context(notes.get("context_kind"))
    return FailureReport(
        stage=stage,
        reason=f"verdict {verdict} points at {stage} (trigger agent doc §5.2)",
        shape_hint=shape,
        agent="trigger",
        **base,
    )
