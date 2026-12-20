"""Direct (first-order) agent.

First-order slices name both the input parameter and the sink on one request
path, so the pipeline is the trigger agent's skeleton minus the database: prove
the entry, deliver a payload through the application's own form, and let
``verify_tag`` decide. Delivery, candidate ranking, payload shapes, length
budgeting and the verdict vocabulary are the same pieces the inject and trigger
agents use — this module only sequences them.

Family selection is by slice origin (the navi ``direct/`` tree), never by
inspecting slice features.
"""

from __future__ import annotations

import contextlib
import json
import os
from typing import Any

from tia.ad.llm import LlmClient
from tia.cap.endpoint_map import candidate_lines, load_map
from tia.cap.investigate import prior_facts, run_investigation
from tia.cap.probe import cleanup_case_probes
from tia.cap.scanner_hint import evidence_of, template_from_evidence
from tia.cap.send import RequestTemplate, TemplateError, parse_template, send_request
from tia.cap.slice_view import slice_view
from tia.cap.tags import tag_variants
from tia.cap.trace import trace_targets as build_trace_targets
from tia.dom.trigger import StageRecord, TriggerResult, normalize_slice
from tia.inf.accounts import public_catalog
from tia.inf.reports import write_case_report
from tia.inf.runtime import get_runtime
from tia.orch.kernel import Kernel, LocalToolClient, ToolCallError, ToolClient
from tia.orch.learning import record_case
from tia.sinks.base import Observation, trigger_verdict
from tia.sinks.registry import sink_class_for

DEFAULT_DIRECT_PAYLOADS = ("<script>alert(1)</script>", "<svg onload=alert(1)>")


async def run_direct(
    raw_slice: dict[str, Any],
    *,
    base_url: str,
    payload_base: str = "<script>alert(1)</script>",
    budget: int = 40,
    client: ToolClient | None = None,
    slice_id: str | None = None,
    feedback: str = "",
    shape_hint: str = "",
) -> TriggerResult:
    """D1 case and source, D2 request, D4 delivery, D6 report."""
    del payload_base
    raw = normalize_slice(raw_slice)
    kernel = Kernel(
        "inject",  # same capability surface as the trigger/inject agents
        case_id=None,
        budget=budget,
        client=client or LocalToolClient("inject"),
    )
    opened = await kernel.call(
        "case_open",
        {"slice": raw, "agent": "direct", "write_targets": []},
    )
    case_id = str(opened["case_id"])
    kernel.case_id = case_id
    kernel.slice_id = slice_id
    stages = [StageRecord("D1", True, f"case={case_id}")]
    notes: dict[str, Any] = {"order_mode": "direct"}

    file, line, sink_code = _sink_of(raw)
    if not file:
        stages.append(StageRecord("D1", False, "slice has no sink file"))
        return await _finish(kernel, case_id, "NOT_EXECUTED", stages, notes)

    params = [str(item) for item in (raw.get("params") or [])]
    notes.update(
        {
            "sink_file": file,
            "sink": f"{file}:{line}",
            "sink_code": sink_code,
            "params": params,
        }
    )
    stages.append(StageRecord("D1", True, f"file={file}:{line}"))

    # D2 the model names the request that carries the payload into the sink.
    template = await _stage_d2_entry(
        kernel,
        base_url=base_url,
        file=file,
        line=line,
        sink_code=sink_code,
        params=params,
        slice_doc=raw,
        notes=notes,
        stages=stages,
        feedback=feedback,
    )
    if template is None:
        if notes.get("d2_give_up"):
            return await _abandon(kernel, case_id, notes, stages, "D2")
        return await _finish(
            kernel, case_id, str(notes.get("d2_verdict") or "READ_NOT_REFLECTED"), stages, notes
        )
    notes["request_template"] = template.to_dict()
    stages.append(StageRecord("D2", True, f"{template.method} {template.url}"))

    # D4 send exactly that request.  The first round carries a default value: the
    # sink either proves execution at once or the failure decides which stage to ask.
    attempts: list[dict[str, Any]] = []

    async def _attempt_once(value: str, request: RequestTemplate) -> dict[str, Any]:
        sent = await send_request(
            kernel,
            request,
            payload=value,
            case_id=case_id,
            trace_targets=build_trace_targets(file, list(raw.get("nodes") or [])),
            notes=notes,
        )
        tag = str(sent.get("tag") or "")
        marked = str(sent.get("payload") or "")
        response = sent.get("response") or {}
        html = str(response.get("body") or "")
        values = {**sent.get("values_query", {}), **sent.get("values_params", {})}
        verify = await kernel.call(
            "verify_tag",
            {
                "html": html,
                "content_type": str(response.get("content_type") or "text/html"),
                "tag": tag,
                "payload": marked,
            },
        )
        best = verify.get("best") if isinstance(verify.get("best"), dict) else {}
        status = int(response.get("status") or 0)
        rejected = status >= 400
        record = {
            "method": str(sent.get("method") or "POST"),
            "url": str(sent.get("url") or ""),
            "values": values,
            "submitted": values,
            "payload": marked,
            "tag": tag,
            "status": status,
            "probe_hit": bool(sent.get("executed")),
            "write_sql": [item.get("sql") for item in sent.get("queries") or [] if item.get("write")],
            "verify": verify,
            "found": bool(verify.get("found")) and not rejected,
            "rejected": rejected,
            "executable": bool(best.get("executable")),
            "context_kind": best.get("context_kind"),
            "reason": best.get("executable_reason"),
            "chain_html": str(best.get("chain_html") or ""),
            "request": sent.get("request"),
            "flow": sent.get("flow") or {},
        }
        attempts.append(record)
        return record

    async def _attempt(value: str, request: RequestTemplate) -> dict[str, Any]:
        # The tag is attached locally at send time.  Try the plain append first,
        # then the same value with the tag inside the script block or inside the
        # alert argument; the markup a sink renders may drop trailing text.
        last: dict[str, Any] = {}
        for variant in tag_variants(value):
            last = await _attempt_once(variant, request)
            if last.get("found"):
                break
        return last

    final = await _attempt(DEFAULT_DIRECT_PAYLOADS[0], template)
    notes["payload_source"] = "default"
    if not final["found"]:
        # The value may be wrong for the sink's syntax even though the request is
        # right, so let D3 shape one value from the raw evidence before blaming
        # the request.
        rebuilt = await _stage_d3_payload(
            kernel,
            file=file,
            line=line,
            sink_code=sink_code,
            template=template,
            previous=final,
            notes=notes,
            stages=stages,
            rebuild=True,
        )
        if notes.get("d3_give_up"):
            return await _abandon(kernel, case_id, notes, stages, "D3")
        if rebuilt is not None:
            notes["payload_source"] = "evidence"
            final = await _attempt(rebuilt, template)
    if not final["found"]:
        canary = await _attempt("c", template)
        notes["canary"] = {
            "tag": canary.get("tag"),
            "status": canary.get("status"),
            "found_on_page": bool(canary.get("found")),
        }
        if not canary.get("found"):
            again = await _stage_d2_entry(
                kernel,
                base_url=base_url,
                file=file,
                line=line,
                sink_code=sink_code,
                params=params,
                slice_doc=raw,
                notes=notes,
                stages=stages,
                feedback=_entry_feedback(final),
            )
            if notes.get("d2_give_up"):
                return await _abandon(kernel, case_id, notes, stages, "D2")
            if again is not None:
                template = again
                notes["request_template"] = template.to_dict()
                stages.append(StageRecord("D2", True, f"{template.method} {template.url}"))
                final = await _attempt(DEFAULT_DIRECT_PAYLOADS[0], template)
    elif not final["executable"]:
        rebuilt = await _stage_d3_payload(
            kernel,
            file=file,
            line=line,
            sink_code=sink_code,
            template=template,
            previous=final,
            notes=notes,
            stages=stages,
            rebuild=True,
        )
        if notes.get("d3_give_up"):
            return await _abandon(kernel, case_id, notes, stages, "D3")
        if rebuilt is not None:
            final = await _attempt(rebuilt, template)

    if not attempts:
        notes["attempts"] = []
        stages.append(StageRecord("D4", False, "no request was sent"))
        return await _finish(kernel, case_id, "NOT_EXECUTED", stages, notes)

    execution = None
    if final.get("executable"):
        try:
            confirmed = await kernel.call(
                "verify_tag",
                {
                    "url": final["url"],
                    "tag": final["tag"],
                    "payload": final["payload"],
                    "execute": True,
                    "execute_method": str(final["method"]).upper(),
                    "execute_fields": final["values"],
                },
            )
            execution = confirmed.get("execution")
        except ToolCallError:
            execution = None
    notes["attempts"] = attempts
    notes["payload"] = final.get("payload")
    notes["delivery"] = {"plan": template.to_dict(), "attempts": attempts}
    stages.append(StageRecord("D4", True, f"attempts={len(attempts)}"))

    sink_class = sink_class_for(str(raw.get("kind") or "Xss"))
    outcome = sink_class.accept(
        Observation(
            channel="attempts",
            marker_seen=any(item.get("found") for item in attempts),
            facts={"attempts": attempts, "execution": execution},
        ),
        context="",
    )
    verdict = trigger_verdict(outcome)
    notes["explanation"] = outcome.reason
    return await _finish(kernel, case_id, verdict, stages, notes)


def _entry_feedback(attempt: dict[str, Any]) -> str:
    """The raw request and the first lines of its answer, nothing else."""
    request = attempt.get("request") if isinstance(attempt.get("request"), dict) else {}
    response = attempt.get("verify") or {}
    excerpt = ""
    if isinstance(response, dict):
        occurrences = response.get("occurrences") or []
        excerpt = str(occurrences[0])[:300] if occurrences else ""
    trail = str((attempt.get("flow") or {}).get("trail") or "")
    return (
        "the answer above did not show the value this run sent"
        f"; request: {json.dumps(request, ensure_ascii=False)[:800]}"
        f"; status: {attempt.get('status')}"
        + (f"; page said: {excerpt}" if excerpt else "")
        + (f"; how the tag moved on that request:\n{trail}" if trail else "")
    )


_HINT = (
    "use the form fields the page shows and any extra field the source expects; "
    "put an HTML/JavaScript (XSS) payload containing the tag in the parameter that "
    "reaches the sink; never a SQL statement"
)


async def _finish(
    kernel: Kernel,
    case_id: str,
    verdict: str,
    stages: list[StageRecord],
    notes: dict[str, Any],
) -> TriggerResult:
    store = get_runtime().store
    store.set_case_verdict(case_id, verdict, ceiling="EXECUTABLE")
    record_case(store, {"sinkFile": str(notes.get("sink_file") or "")}, verdict, notes)
    notes["account"] = os.environ.get("TIA_ACCOUNT") or "anonymous (no login)"
    notes["usage"] = kernel.usage_report()
    store.merge_case_notes(case_id, notes)
    report = await kernel.report()
    store.set_case_report(case_id, report)
    write_case_report(store, case_id)
    stages.append(StageRecord("D6", True, "report generated"))
    with contextlib.suppress(Exception):
        cleanup_case_probes(case_id)
    return TriggerResult(
        case_id=case_id,
        verdict=verdict,
        residue=0,
        report=report,
        stages=stages,
        notes=notes,
        trace=kernel.trace,
    )


def _sink_of(raw: dict[str, Any]) -> tuple[str, int, str]:
    sink = raw.get("sink")
    if isinstance(sink, dict):
        return str(sink.get("file") or ""), int(sink.get("line") or 0), str(sink.get("code") or "")
    if isinstance(sink, str) and ":" in sink:
        head, _, rest = sink.partition(":")
        line_text, _, code = rest.partition(" ")
        return head, int(line_text) if line_text.isdigit() else 0, code
    return str(raw.get("sinkFile") or ""), int(raw.get("sinkLine") or 0), str(raw.get("sinkCode") or "")


async def _abandon(
    kernel: Kernel,
    case_id: str,
    notes: dict[str, Any],
    stages: list[StageRecord],
    stage: str,
) -> TriggerResult:
    """The model said the path cannot work; record that as unproven, not as safe."""
    notes["abandoned"] = {"stage": stage, "why": str(notes.get(f"{stage.lower()}_give_up") or "")}
    stages.append(StageRecord(stage, False, f"abandoned: {notes['abandoned']['why']}"))
    return await _finish(kernel, case_id, "INFEASIBLE", stages, notes)


async def _stage_d2_entry(
    kernel: Kernel,
    *,
    base_url: str,
    file: str,
    line: int,
    sink_code: str,
    params: list[str],
    slice_doc: dict[str, Any],
    notes: dict[str, Any],
    stages: list[StageRecord],
    feedback: str = "",
) -> RequestTemplate | None:
    """D2: the model names the request; local code only checks it can be sent."""
    if feedback and notes.get("d2_scanner_hint"):
        # The proved request was already tried and failed: use the model now.
        notes["d2_hint_failed"] = True
    if not notes.get("d2_hint_failed"):
        evidence = evidence_of(slice_doc)
        if evidence is not None:
            hinted = template_from_evidence(evidence)
            if hinted is not None:
                try:
                    parsed = parse_template(hinted, base_url=base_url, require_placeholder=True)
                except TemplateError as exc:
                    notes["d2_hint_error"] = str(exc)
                else:
                    notes["d2_scanner_hint"] = {"url": parsed.url, "method": parsed.method}
                    stages.append(
                        StageRecord("D2", True, f"scanner request {parsed.method} {parsed.url}")
                    )
                    return parsed
    model = LlmClient.from_env()
    if model is None:
        notes["d2_verdict"] = "ENV_ERROR"
        stages.append(StageRecord("D2", False, "no model configured for D2"))
        return None
    accounts = public_catalog(get_runtime().settings.accounts_path)
    accepted: list[RequestTemplate] = []

    def validate(reply: dict[str, Any]) -> tuple[bool, str]:
        if reply.get("give_up"):
            why = str(reply.get("why") or "").strip()
            if not why:
                return False, "give_up needs the evidence behind it"
            notes["d2_give_up"] = why
            return True, ""
        try:
            accepted.append(
                parse_template(reply, base_url=base_url, require_placeholder=True)
            )
        except TemplateError as exc:
            return False, str(exc)
        return True, ""

    view = slice_view(slice_doc)
    context = [
        f"site root: {base_url}",
        f"sink: {file}:{line}",
        f"sink code: {sink_code}",
        view or "slice: (none)",
        f"params named by the slice: {', '.join(params) or '(none)'}",
        f"accounts: {json.dumps(accounts, ensure_ascii=False)}",
    ]
    observed = candidate_lines(load_map(), file=file, line=line)
    if observed:
        context.append(observed)
    if feedback:
        context.insert(0, f"the last request failed: {feedback}")
    await run_investigation(
        model,
        kernel.call,
        agent="direct",
        stage="D2 request",
        task=(
            "Name the request a browser sends so that this sink prints the value. The "
            f"request must reach exactly {file}:{line}. Give the method, the base url, "
            "the query values, the body values and the account. Mark exactly one value "
            "with {{PAYLOAD}}, or with {{PAYLOAD_JSON}} when it sits inside a JSON "
            "string (use {{PAYLOAD_JSON}} only between quotes of a JSON value). "
            "Include every field you believe "
            "the server requires; extra fields are allowed. Do not assume the page shows "
            "a form: if it does not, send the request the server expects anyway. If the "
            "slice and the source already show that no request can reach this sink — for "
            "example the output is filtered before it is printed, the slice's data flow "
            "is broken, or the column cannot carry a value of this kind — answer "
            '{"give_up": true, "why": "<the evidence>"} and the case ends. A normal '
            "submit may be a guess; a give-up must be backed by concrete evidence. These "
            "are examples, not the only reasons. Reachability is decided at execution "
            "time: the harness sends the request and arms the probe, so do not give up "
            "merely because the path looks hard to reach in the source."
        ),
        context=chr(10).join(context),
        tools=[
            "source_read",
            "source_grep",
            "endpoint_search",
            "includer_trace",
            "form_parse",
            "flow_lookup",
            "trace_run",
        ],
        submit_schema=(
            '{"method": "GET|POST", "url": "http://host/path.php", '
            '"query": {"<get name>": "<value>"}, '
            '"params": {"<post field>": "{{PAYLOAD}} or {{PAYLOAD_JSON}}"}, '
            '"account": "<label or empty>", "why": "<what in the page reaches the sink>"} '
            'or {"give_up": true, "why": "<evidence that no request can reach the sink>"}'
        ),
        validate=validate,
        notes=notes,
        prior=prior_facts(notes),
    )
    if notes.get("d2_give_up"):
        stages.append(StageRecord("D2", False, f"the model gave up: {notes['d2_give_up']}"))
        return None
    if not accepted:
        notes["d2_verdict"] = "READ_NOT_REFLECTED"
        stages.append(StageRecord("D2", False, "the model did not name a request"))
        return None
    return accepted[-1]


async def _stage_d3_payload(
    kernel: Kernel,
    *,
    file: str,
    line: int,
    sink_code: str,
    template: RequestTemplate,
    previous: dict[str, Any],
    notes: dict[str, Any],
    stages: list[StageRecord],
    rebuild: bool = False,
) -> str | None:
    """D3: the model crafts the value; the framework attaches its own tag."""
    model = LlmClient.from_env()
    if model is None:
        stages.append(StageRecord("D3", False, "no model configured for D3"))
        return None
    accepted: list[str] = []

    def validate(reply: dict[str, Any]) -> tuple[bool, str]:
        if reply.get("give_up"):
            why = str(reply.get("why") or "").strip()
            if not why:
                return False, "give_up needs the evidence behind it"
            notes["d3_give_up"] = why
            accepted.append("")
            return True, ""
        if reply.get("cannot_fit"):
            accepted.append("")
            return True, ""
        payload = str(reply.get("payload") or "")
        if not payload.strip():
            return False, "payload is required, or answer cannot_fit"
        accepted.append(payload)
        return True, ""

    context = [
        f"sink: {file}:{line}",
        f"sink code: {sink_code}",
        f"request: {json.dumps(template.to_dict(), ensure_ascii=False)}",
        f"value the last round sent: {previous.get('payload')}",
        f"status of that round: {previous.get('status')}",
        f"why that round did not execute: {previous.get('reason') or '(not recorded)'}",
        f"context the last round rendered in: {previous.get('context_kind') or '(unknown)'}",
    ]
    if previous.get("chain_html"):
        context.append(f"markup around the value: {str(previous.get('chain_html'))[:800]}")
    await run_investigation(
        model,
        kernel.call,
        agent="direct",
        stage="D3 rebuild payload" if rebuild else "D3 payload",
        task=(
            "Craft the value that makes this sink execute in the page. The value must "
            "escapes only what the sink's real context requires: an HTML text position "
            "takes markup such as <script>alert(1)</script>, an attribute takes an event "
            "handler. The request above shows which field carries the value and how long "
            "the server accepts it; read the source when the context is unclear. If no "
            "value can fit, answer cannot_fit. If the slice and the source already "
            "show that no value can reach an executing sink — for example the output "
            "is filtered before it is printed, the slice's data flow is broken, or the "
            "column that carries the value is a string type that cannot hold markup — "
            "answer {\"give_up\": true, \"why\": \"<the evidence>\"}. These are "
            "examples, not the only reasons; use your own judgment. Reachability is "
            "decided at execution time: the harness sends the request and arms the "
            "probe, so do not give up merely because the path looks hard to reach in "
            "the source."
        ),
        context=chr(10).join(context),
        tools=[
            "source_read",
            "source_grep",
            "context_classify",
            "filter_analyze",
            "trace_run",
        ],
        submit_schema=(
            '{"payload": "<value to submit>"} or '
            '{"cannot_fit": true, "why": "<why no value fits>"} or '
            '{"give_up": true, "why": "<the evidence that the path cannot work>"}'
        ),
        validate=validate,
        notes=notes,
        prior=prior_facts(notes),
    )
    if notes.get("d3_give_up"):
        stages.append(StageRecord("D3", False, f"the model gave up: {notes['d3_give_up']}"))
        return None
    if not accepted:
        stages.append(StageRecord("D3", False, "no payload was crafted"))
        return None
    payload = accepted[-1]
    if not payload:
        notes["d3_verdict"] = "cannot_fit"
        stages.append(StageRecord("D3", False, "no value fits"))
        return None
    notes["payload_from_model"] = True
    stages.append(StageRecord("D3", True, "payload crafted"))
    return payload
