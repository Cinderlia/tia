"""Failure analysis for stage rollback.

The pipeline records what each stage produced.  When the final check fails,
this module turns the failure into a target stage plus factual feedback: the
raw request, the raw response and the raw error travel with the reason so the
next model round can change something real instead of guessing again.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

#: Output contexts that a different payload shape can escape; the request itself
#: stays the same, only the payload written earlier is regenerated.
_ESCAPE_SHAPES: dict[str, str] = {
    "attr": "attr_breakout",
    "script_string": "script_string",
    "script_block": "script_block",
    "comment": "comment_breakout",
}

#: When the tag is rendered somewhere, the payload shape is the thing to redo.
_SHAPE_FOR_CONTEXT: dict[str, str] = {
    "html_text": "html_tag",
    "attr": "attr_breakout",
    "script_string": "script_string",
    "script_block": "script_block",
    "comment": "comment_breakout",
    "text": "html_tag",
}

#: Verdicts that mean "the write path is fine, only the read request needs another
#: look" when the tag is already stored in the database.
_READ_AGAIN = {"WRITTEN_NOT_VISIBLE", "READ_NOT_REFLECTED"}

#: How much of the raw response is kept for the next round.  The reason text is
#: allowed to be longer, the raw material is deliberately short.
_RAW_CHARS = 40


@dataclass(slots=True)
class FailureReport:
    stage: str
    reason: str
    detail: str = ""
    shape_hint: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    agent: str = ""
    request: str = ""
    response: str = ""
    error: str = ""

    def feedback(self) -> str:
        """One block with the raw material the next round must see."""
        lines = [f"stage={self.stage} reason={self.reason}"]
        if self.request:
            lines.append(f"request: {self.request}")
        if self.response:
            lines.append(f"response: {self.response}")
        if self.error:
            lines.append(f"error: {self.error}")
        if self.detail:
            lines.append(f"context: {self.detail}")
        return "\n".join(lines)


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
    read_sql = notes.get("read_sql") or []
    if read_sql:
        parts.append(f"executed read SQL: {_clip(str(read_sql[0]), 160)}")
    read_rows = notes.get("read_rows") or []
    if read_rows:
        parts.append(f"returned rows: {_clip(str(read_rows[:3]), 160)}")
    return "; ".join(parts)


def _feedback(notes: dict[str, Any]) -> str:
    """Summary of the recorded failure; raw request/response/error included."""
    parts: list[str] = []
    detail = _context_detail(notes)
    if detail:
        parts.append(detail)
    write_attempts = notes.get("write_attempts") or []
    if write_attempts:
        last_write = write_attempts[-1]
        if isinstance(last_write, dict):
            keys = ("status", "probe_hit", "error")
            pairs = [
                f"write {key}={last_write[key]}"
                for key in keys
                if last_write.get(key) not in (None, "")
            ]
            parts.extend(pairs)
    if notes.get("execution") is None and notes.get("verify_on"):
        parts.append(f"verification channel: {notes['verify_on']}")
    return "; ".join(parts)


def classify_inject(result: Any) -> FailureReport | None:
    """Pick the stage to redo for a failed inject case, if one is worth redoing."""
    verdict = str(getattr(result, "verdict", "") or "")
    notes: dict[str, Any] = getattr(result, "notes", None) or {}
    if verdict in {"EXECUTABLE", "EXECUTED"}:
        return None
    request, response, error = _attempt_material(notes)
    copy_failure = str(notes.get("copy_failure") or "")
    if copy_failure:
        return FailureReport(
            stage="inject",
            reason=(
                "the copy chain could not carry the marker to the read column "
                f"({copy_failure}); the entry write is not enough"
            ),
            detail=_feedback(notes),
            agent="inject",
            request=request,
            response=response,
            error=error,
        )
    context_kind = str(notes.get("context_kind") or "")
    found = bool(notes.get("tag_in_page"))
    executable = bool(notes.get("executable"))
    in_db = bool(notes.get("tag_in_db"))
    if found and not executable:
        shape = shape_for_context(context_kind)
        return FailureReport(
            stage="inject",
            reason=(
                f"the payload reached the page but landed in {context_kind or 'unknown'} "
                f"and did not execute; try shape {shape}"
            ),
            detail=_feedback(notes),
            shape_hint=shape,
            agent="inject",
            request=request,
            response=response,
            error=error,
        )
    if in_db and verdict in _READ_AGAIN:
        return FailureReport(
            stage="inject",
            reason=(
                "the payload is stored but the read request did not show it; the write "
                "path is not the problem"
            ),
            detail=_feedback(notes),
            agent="inject",
            request=request,
            response=response,
            error=error,
        )
    if in_db and not found:
        return FailureReport(
            stage="inject",
            reason="the payload is stored but the read page never rendered it",
            detail=_feedback(notes),
            agent="inject",
            request=request,
            response=response,
            error=error,
        )
    return None


def classify_direct(result: Any) -> FailureReport | None:
    """First-order failure: payload shape, entry choice, or an encoded output."""
    verdict = str(getattr(result, "verdict", "") or "")
    notes: dict[str, Any] = getattr(result, "notes", None) or {}
    if verdict in {"EXECUTED", "EXECUTABLE"}:
        return None
    request, response, error = _attempt_material(notes)
    attempts = notes.get("attempts") or []
    found_attempts = [item for item in attempts if isinstance(item, dict) and item.get("found")]
    executable = any(bool(item.get("executable")) for item in found_attempts)
    if found_attempts and not executable:
        last = found_attempts[-1]
        context_kind = str(last.get("context_kind") or "html_text")
        shape = shape_for_context(context_kind)
        return FailureReport(
            stage="payload",
            reason=(
                f"the tag was rendered in {context_kind} but did not execute; this is a "
                f"payload problem, retry with shape {shape}"
            ),
            detail=_feedback(notes),
            shape_hint=shape,
            agent="direct",
            request=request,
            response=response,
            error=error,
        )
    return FailureReport(
        stage="entry",
        reason=(
            "the tag never appeared on the page; the entry or the parameter that "
            "reaches the sink was wrong"
        ),
        detail=_feedback(notes),
        agent="direct",
        request=request,
        response=response,
        error=error,
    )


def classify_trigger(result: Any) -> FailureReport | None:
    """Second-order failure: SQL authoring, payload shape, or read entry."""
    verdict = str(getattr(result, "verdict", "") or "")
    notes: dict[str, Any] = getattr(result, "notes", None) or {}
    if verdict in {"EXECUTED", "EXECUTABLE"}:
        return None
    if notes.get("read_path_error") == "READ_PATH_NOT_PROVEN":
        # Nothing was written and no write statement exists: repeating the case
        # with the same evidence would fail the same way, so it is not retried.
        return None
    request, response, error = _attempt_material(notes)
    plan_error = str(notes.get("write_plan_error") or "")
    if plan_error:
        return FailureReport(
            stage="sql",
            reason=(
                "the write SQL could not be generated or accepted; the SQL author "
                "stage gets this error and the table facts"
            ),
            detail=_feedback(notes),
            agent="trigger",
            request=request,
            response=response,
            error=_clip(plan_error, 400),
        )
    payload_attempts = notes.get("payload_attempts") or []
    last: dict[str, Any] = {}
    if payload_attempts and isinstance(payload_attempts[-1], dict):
        last = payload_attempts[-1]
    if last.get("found") and not last.get("executable"):
        context_kind = str(notes.get("context_hint") or "html_text")
        shape = shape_for_context(context_kind)
        return FailureReport(
            stage="payload",
            reason=(
                f"the payload was written and rendered in {context_kind} but did not "
                f"execute; retry with shape {shape}"
            ),
            detail=_feedback(notes),
            shape_hint=shape,
            agent="trigger",
            request=request,
            response=response,
            error=error,
        )
    if last and not last.get("written"):
        return FailureReport(
            stage="payload",
            reason="the payload was never written to the table; rewrite the write statement",
            detail=_feedback(notes),
            agent="trigger",
            request=request,
            response=response,
            error=_clip(last.get("error") or error, 400),
        )
    return FailureReport(
        stage="entry",
        reason=(
            "the payload reached the table but the read page never rendered it; the "
            "read entry or its parameter is wrong"
        ),
        detail=_feedback(notes),
        agent="trigger",
        request=request,
        response=response,
        error=error,
    )
