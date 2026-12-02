"""Request-only prover: reach a sink without writing a stored value first.

The XSS path stores a payload and reads it back.  Some sinks (SQL injection,
command injection, path traversal…) need nothing stored: the payload arrives in
the request itself.  The only thing that changes between such classes is the
observation channel, which the sink class owns; this module therefore contains no
vulnerability-specific rule.  It fills the request from the page's own form, sends
bounded payload candidates, and asks the class whether the observation proves the
sink was reached.
"""

from __future__ import annotations

import contextlib
import secrets
from typing import Any
from urllib.parse import urlencode

from tia.ad.llm import LlmClient
from tia.cap.blind import blind_check
from tia.cap.investigate import run_investigation
from tia.dom.trigger import StageRecord, TriggerResult, normalize_slice
from tia.inf.reports import write_case_report
from tia.inf.runtime import get_runtime
from tia.inf.settings import attempt_limit
from tia.orch.kernel import Kernel, LocalToolClient, ToolCallError, ToolClient
from tia.orch.learning import record_case
from tia.sinks.base import Observation, trigger_verdict
from tia.sinks.registry import sink_class_for

#: How many (payload, request) pairs one slice may send.
REQUEST_ATTEMPTS = attempt_limit("request", 6)
MARKER_SLOT = "__TIA_MARKER__"



def _model() -> LlmClient | None:
    """The model that decides which request reaches the statement."""

    return LlmClient.from_env()


def _tag() -> str:
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(secrets.choice(alphabet) for _ in range(4))


def _target_line(raw: dict[str, Any], sink_line: int) -> int:
    """Line the probe should watch: the statement line when the slice names one."""
    probe = raw.get("sqlProbe")
    config = probe.get("extensionConfig") if isinstance(probe, dict) else None
    if isinstance(config, dict):
        with contextlib.suppress(TypeError, ValueError):
            line = int(config.get("line") or 0)
            if line > 0:
                return line
    return int(sink_line or 0)


def _accept_value(reply: dict[str, Any]) -> tuple[bool, str]:
    """A value is usable when it carries the marker the probe will look for."""

    payload = str(reply.get("payload") or "")
    if not payload.strip():
        return False, "payload is empty"
    if MARKER_SLOT not in payload:
        return False, f"put {MARKER_SLOT} where the database should see the marker"
    return True, ""


def _accept_request(reply: dict[str, Any]) -> tuple[bool, str]:
    """A request is well formed when the local executor could send it."""

    method = str(reply.get("method") or "").upper()
    if method not in {"GET", "POST"}:
        return False, "method must be GET or POST"
    action = str(reply.get("action") or reply.get("url") or "").strip()
    if not action.startswith(("http://", "https://")):
        return False, "action must be an absolute http(s) URL"
    if not str(reply.get("carrier") or "").strip():
        return False, "name the request field that carries the value"
    extras = reply.get("extras") or {}
    if not isinstance(extras, dict):
        return False, "extras must be an object of field/value pairs"
    return True, ""


def _normalize_request(reply: dict[str, Any]) -> dict[str, Any]:
    """The validated submission, with the field values the executor needs."""

    extras = reply.get("extras") or {}
    return {
        "method": str(reply.get("method") or "").upper(),
        "action": str(reply.get("action") or reply.get("url") or "").strip(),
        "carrier": str(reply.get("carrier") or "").strip(),
        "extras": {str(name): str(value) for name, value in extras.items()},
        "statement": str(reply.get("statement") or ""),
        "table": str(reply.get("table") or ""),
    }


async def run_request_prover(
    raw_slice: dict[str, Any],
    *,
    base_url: str,
    payload_base: str = "",
    budget: int = 40,
    client: ToolClient | None = None,
    slice_id: str | None = None,
    flow: dict[str, Any] | None = None,
    case: dict[str, Any] | None = None,
) -> TriggerResult:
    rt = get_runtime()
    slice_doc = normalize_slice(raw_slice)
    kind = str(slice_doc.get("kind") or "")
    sink_class = sink_class_for(kind)
    sink = slice_doc["sink"]
    sink_file, sink_line = sink["file"], sink["line"]
    params = [str(p) for p in (slice_doc.get("params") or [])]
    stages: list[StageRecord] = []
    notes: dict[str, Any] = {
        "base_url": base_url,
        "sink": f"{sink_file}:{sink_line}",
        "sink_file": sink_file,
        "sink_code": str(sink.get("code") or ""),
        "sink_class": sink_class.name,
    }
    if flow:
        notes["flow_id"] = str(flow.get("flow_id") or "")
        notes["flow_class"] = str(flow.get("sink_class") or "")

    kernel = Kernel(
        profile="trigger",
        budget=budget,
        client=client or LocalToolClient(profile="trigger"),
    )

    def done(result: TriggerResult) -> TriggerResult:
        record_case(rt.store, {"sinkFile": sink_file}, result.verdict, result.notes)
        if case_id:
            with contextlib.suppress(Exception):
                rt.store.merge_case_notes(case_id, result.notes)
        return result

    # P0 create the case ---------------------------------------------------------
    opened = await kernel.call(
        "case_open", {"slice": slice_doc, "agent": "trigger", "write_targets": []}
    )
    case_id = str(opened["case_id"])
    kernel.case_id = case_id
    kernel.slice_id = slice_id
    stages.append(StageRecord("P0", True, f"case_id={case_id}"))

    if "sql_probe" not in sink_class.channels():
        stages.append(StageRecord("P1", False, f"no request-only channel for {sink_class.name}"))
        return done(
            TriggerResult(
                case_id=case_id,
                verdict="NOT_EXECUTED",
                residue=None,
                report=await kernel.report(),
                stages=stages,
                notes=notes,
                trace=kernel.trace,
            )
        )

    # P1 read the sink window; the model will name the statement and its carrier ----
    source = await kernel.call(
        "source_read", {"file": sink_file, "around": {"line": sink_line, "n": 40}}
    )
    source_text = "\n".join(str(line["text"]) for line in source["lines"])
    notes["source_sha256"] = source["sha256"]
    probe_line = _target_line(raw_slice, sink_line)
    if probe_line <= 0:
        stages.append(StageRecord("P1", False, "no line to watch for this slice"))
        return done(
            TriggerResult(
                case_id=case_id,
                verdict="NOT_EXECUTED",
                residue=None,
                report=await kernel.report(),
                stages=stages,
                notes=notes,
                trace=kernel.trace,
            )
        )
    notes.update({"probe_line": probe_line, "params": params})
    stages.append(StageRecord("P1", True, f"watch_line={probe_line}"))

    # P2 the model writes the request that carries the value to this statement ------
    page = await kernel.call("http_request", {"method": "GET", "url": base_url})
    status = int(page.get("status", 0))
    body = str(page.get("body", ""))
    notes["page_status"] = status
    if status >= 400:
        stages.append(StageRecord("P2", False, f"status={status}"))
        rt.store.set_case_verdict(case_id, "READ_EMPTY", ceiling="EXECUTABLE")
        report = await kernel.report()
        if not report.strip():
            await kernel.call("case_report", {"case_id": case_id, "format": "markdown"})
            report = await kernel.report()
        rt.store.set_case_report(case_id, report)
        write_case_report(rt.store, case_id)
        return done(
            TriggerResult(
                case_id=case_id,
                verdict="READ_EMPTY",
                residue=0,
                report=report,
                stages=stages,
                notes=notes,
                trace=kernel.trace,
            )
        )
    request = await run_investigation(
        _model(),
        kernel.call,
        agent="trigger",
        stage="P2 request",
        task=(
            "The application executes the statement below when a request reaches this "
            "page. Write one request that makes it run with your value inside: name the "
            "request field that carries the value, and every sibling field the "
            "application needs to take this branch. Read the source when the page "
            "does not show the branch."
        ),
        context="\n".join(
            [
                f"PAGE {status} {base_url}",
                f"PAGE BODY\n{body[:1200]}",
                f"SOURCE WINDOW ({sink_file}:{max(1, sink_line - 20)}-{sink_line + 20})",
                source_text[:2400],
                f"SLICE PARAMETERS: {', '.join(params) or '(none)'}",
            ]
        ),
        tools=["source_read", "source_grep", "http_request", "form_parse"],
        submit_schema='{"method":"POST","action":"<absolute url>","carrier":"<field name>","extras":{"<field>":"<value>"},"statement":"<the executed SQL>","table":"<table the statement writes, or empty>"}',
        validate=_accept_request,
        notes=notes,
    )
    request = _normalize_request(request) if request is not None else None
    if request is None:
        stages.append(StageRecord("P2", False, "no request planned"))
        rt.store.set_case_verdict(case_id, "NOT_EXECUTED", ceiling="EXECUTABLE")
        report = await kernel.report()
        if not report.strip():
            await kernel.call("case_report", {"case_id": case_id, "format": "markdown"})
            report = await kernel.report()
        rt.store.set_case_report(case_id, report)
        write_case_report(rt.store, case_id)
        return done(
            TriggerResult(
                case_id=case_id,
                verdict="NOT_EXECUTED",
                residue=None,
                report=report,
                stages=stages,
                notes=notes,
                trace=kernel.trace,
            )
        )
    method = request["method"]
    action = request["action"]
    param = request["carrier"]
    extras = request["extras"]
    notes.update(
        {
            "request": {"action": action, "method": method, "carrier": param, "extras": extras},
            "statement": request["statement"],
        }
    )
    stages.append(StageRecord("P2", True, f"request={method} {action} carrier={param}"))

    tag = _tag()
    marker = f"tia{tag}"
    notes["tag"] = tag
    stages.append(StageRecord("P3", True, "the model writes the value"))

    # The model named the table the request writes; register it for the sweep guard.
    table = request["table"]
    if table:
        targets = [{"table": table, "mode": "delete"}]
        kernel.set_write_targets(targets)
        await kernel.call(
            "case_note", {"case_id": case_id, "key": "write_targets", "value": targets}
        )
        if case is not None:
            case["cleanup"] = {
                "kernel": kernel,
                "case_id": case_id,
                "table": table,
                "columns": [],
                "tag": tag,
            }

    # P4 the model writes one value; the probe says whether the engine saw it ----
    outcome_level = "NO_DB_OBSERVATION"
    last_outcome: Any = None
    chosen: dict[str, Any] | None = None
    attempts: list[dict[str, Any]] = []
    blind_pairs: list[tuple[str, str, str]] = []
    feedback = ""
    try:
        await kernel.call(
            "probe_arm", {"case_id": case_id, "file": sink_file, "line": probe_line}
        )
        for _round in range(REQUEST_ATTEMPTS):
            reply = await run_investigation(
                _model(),
                kernel.call,
                agent="trigger",
                stage="P4 value",
                task=(
                    "The statement below runs when this request reaches the page. Write "
                    "one value that makes the database execute it with your text inside. "
                    f"Put the literal token {MARKER_SLOT} where the database should see "
                    "the marker; the framework replaces that token with a random string. "
                    "If you also want a blind fallback, give blind_true and blind_false "
                    "values that differ only in whether the predicate is true."
                ),
                context="\n".join(
                    [
                        f"REQUEST {method} {action}",
                        f"CARRIER {param}",
                        f"STATEMENT {request['statement']}",
                        f"SINK ({sink_file}:{sink_line})",
                        str(sink.get("code") or ""),
                        f"SOURCE WINDOW\n{source_text[:2400]}",
                        feedback,
                    ]
                ).strip(),
                tools=["source_read", "source_grep", "http_request"],
                submit_schema='{"payload":"<value carrying __TIA_MARKER__>","blind_pairs":[{"kind":"boolean|time","true":"<value carrying __TIA_MARKER__>","false":"<…>"}],"why":"<why this should run>"}',
                validate=_accept_value,
                notes=notes,
            )
            if reply is None:
                break
            pairs_reply = reply.get("blind_pairs")
            if isinstance(pairs_reply, list):
                for item in pairs_reply:
                    if not isinstance(item, dict):
                        continue
                    true_value = str(item.get("true") or "").strip()
                    false_value = str(item.get("false") or "").strip()
                    if true_value and false_value:
                        blind_pairs.append(
                            (
                                str(item.get("kind") or "boolean"),
                                true_value.replace(MARKER_SLOT, marker),
                                false_value.replace(MARKER_SLOT, marker),
                            )
                        )
            true_value = str(reply.get("blind_true") or "").strip()
            false_value = str(reply.get("blind_false") or "").strip()
            if true_value and false_value:
                blind_pairs = [
                    (
                        "boolean",
                        true_value.replace(MARKER_SLOT, marker),
                        false_value.replace(MARKER_SLOT, marker),
                    )
                ]
            payload = str(reply["payload"]).replace(MARKER_SLOT, marker)
            values = {**extras, param: payload}
            arguments: dict[str, Any] = {
                "case_id": case_id,
                "url": action,
                "method": method,
            }
            if method == "POST":
                arguments["body"] = urlencode(values)
                arguments["headers"] = {"Content-Type": "application/x-www-form-urlencoded"}
            else:
                arguments["params"] = values
            try:
                run = await kernel.call("probe_run", arguments)
            except ToolCallError as exc:
                attempts.append({"payload": payload, "error": exc.code.value})
                feedback = f"THE LAST REQUEST FAILED: {exc.code.value}"
                continue
            queries = run.get("queries") or []
            sql_texts = [str(q.get("sql") or "") for q in queries if isinstance(q, dict)]
            marker_seen = any(marker in sql for sql in sql_texts)
            error = str(run.get("error") or "")
            observation = Observation(
                channel="sql_probe",
                request={"url": action, "method": method, "values": values},
                payload=payload,
                marker_seen=marker_seen,
                facts={
                    "sql_probe": {
                        "executed": bool(queries),
                        "error": error,
                        "statements": sql_texts[:3],
                    }
                },
            )
            outcome = sink_class.accept(observation, "")
            last_outcome = outcome
            attempts.append(
                {
                    "payload": payload,
                    "fields": sorted(values),
                    "status": (run.get("http") or {}).get("status"),
                    "marker_seen": marker_seen,
                    "executed": bool(queries),
                    "error": error[:200],
                    "level": outcome.level,
                    "statements": sql_texts[:2],
                }
            )
            outcome_level = outcome.level
            if outcome.confirmed:
                chosen = {"payload": payload, "reason": outcome.reason}
                break
            feedback = "\n".join(
                [
                    "THE LAST VALUE DID NOT REACH AN EXECUTED STATEMENT.",
                    f"executed={bool(queries)} error={error[:200]}",
                    "statements\n" + "\n".join(sql_texts[:3]),
                ]
            )
    finally:
        with contextlib.suppress(ToolCallError):
            await kernel.call("probe_disarm", {"case_id": case_id})

    # P4.5 blind acceptance: once the in-band diagnosis has run, ask the class for
    # a true/false (or delayed) pair.  Blind evidence is the stricter verdict: it
    # needs both the probe diagnosis and a behavioural differential, so it is only
    # accepted after the diagnosis gate, never on its own.
    blind: dict[str, Any] | None = None
    if blind_pairs:
        pairs = blind_pairs
        blind_result = await blind_check(
            kernel,
            case_id=case_id,
            file=sink_file,
            line=probe_line,
            url=action,
            method=method,
            field=param,
            base_values=extras,
            pairs=pairs,
            tag=tag,
        )
        blind = {
            "kind": blind_result.kind,
            "confirmed": blind_result.confirmed,
            "diagnosis": blind_result.diagnosis,
            "detail": blind_result.detail,
        }
        if blind_result.confirmed:
            true_payload = str(blind_result.detail.get("true_payload") or "")
            observation = Observation(
                channel="blind",
                request={"url": action, "method": method, "values": {param: true_payload}},
                payload=true_payload,
                marker_seen=True,
                facts={"blind": blind},
            )
            outcome = sink_class.accept(observation, "")
            last_outcome = outcome
            outcome_level = outcome.level
            if chosen is None:
                chosen = {
                    "shape": f"blind:{blind_result.kind}",
                    "payload": true_payload,
                    "reason": outcome.reason,
                }
            attempts.append(
                {
                    "shape": chosen.get("shape") or f"blind:{blind_result.kind}",
                    "payload": true_payload,
                    "level": outcome.level,
                    "blind": blind_result.detail,
                }
            )
        stages.append(
            StageRecord(
                "P4.5",
                blind_result.confirmed,
                f"blind kind={blind_result.kind or '-'} diagnosis={blind_result.diagnosis}",
            )
        )
    notes["blind"] = blind

    notes["attempts"] = attempts
    if chosen:
        notes["payload"] = chosen["payload"]
        notes["payload_shape"] = "model"
        notes["payload_constraints"] = {
            "context_kind": "",
            "payload": chosen["payload"],
            "parameter": param,
            "watch_line": probe_line,
        }
    stages.append(
        StageRecord(
            "P4",
            bool(chosen),
            f"attempts={len(attempts)} marker={(chosen or {}).get('shape', '-')}",
        )
    )

    # P5 verdict from the class ------------------------------------------------------
    verdict = trigger_verdict(last_outcome) if last_outcome is not None else "NOT_EXECUTED"
    notes["sql_probe_level"] = outcome_level
    notes["explanation"] = (
        "the payload reached an executed statement"
        if outcome_level == "SQLI_CONFIRMED"
        else "the engine evaluated the injected predicate (blind differential)"
        if outcome_level == "SQLI_BLIND"
        else "the payload did not reach an executed statement"
    )
    stages.append(
        StageRecord("P5", outcome_level in {"SQLI_CONFIRMED", "SQLI_BLIND"}, notes["explanation"])
    )

    # P6 report (no database write, so no undo) --------------------------------------
    # Persist the verdict before rendering it, or the report header says undetermined.
    rt.store.set_case_verdict(case_id, verdict, ceiling="EXECUTABLE")
    report = await kernel.report()
    if not report.strip():
        await kernel.call("case_report", {"case_id": case_id, "format": "markdown"})
        report = await kernel.report()
    rt.store.set_case_report(case_id, report)
    write_case_report(rt.store, case_id)
    stages.append(StageRecord("P6", True, "report written"))
    return done(
        TriggerResult(
            case_id=case_id,
            verdict=verdict,
            residue=0,
            report=report,
            stages=stages,
            notes=notes,
            trace=kernel.trace,
        )
    )
