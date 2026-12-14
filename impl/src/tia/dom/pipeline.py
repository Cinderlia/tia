"""Pipeline: main-agent loop over trigger slices.

The main agent keeps leasing the highest-score trigger slice. For each one the
trigger agent proves it reachable; only then does the pairing agent match
injection slices for that single proven slice; only then does the inject agent
walk the candidate queue. A failed stage never runs its downstream stages, but
the loop moves on to the next trigger slice.

The loop ends when the trigger queue is exhausted or the run hits its wall-clock
timeout. Pairing/verdict failures are data for the report, not loop ends.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import sys
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from tia.cap.scoring import (
    CANDIDATE_PROMPT,
    CONFIRMED_SCORE,
    compact,
    score_records,
)
from tia.dom.direct import run_direct
from tia.dom.inject import run_inject
from tia.dom.lanes import publish_pairing, start_workers
from tia.dom.pairing_agent import (
    LlmPairingConfig,
    PairingConfig,
    build_llm_queue,
    build_pairing_queue,
    respond,
)
from tia.dom.rollback import classify_direct, classify_trigger, escalate
from tia.dom.trigger import normalize_slice, run_trigger
from tia.inf.findings import finding_db_only, finding_first_order, finding_second_order
from tia.inf.queue_probe import QUEUE_LOG_ENV, QueueProbe
from tia.inf.reports import RunReports
from tia.inf.runtime import get_runtime
from tia.orch.kernel import ToolCallError, ToolClient
from tia.orch.learning import hints_for
from tia.orch.slicing import slice_digest
from tia.schemas.envelope import ToolError
from tia.schemas.objects import CaseOutcome
from tia.sinks.registry import sink_class_for

_RETRYABLE_INJECT = frozenset(
    {"WRITE_NOT_REACHED", "WRITE_NOT_REACHED_ENV", "ENV_ERROR", "TIMEOUT", "PATH_UNREACHABLE"}
)
_RETRYABLE_TRIGGER = frozenset({"LOCK_TIMEOUT", "ENV_ERROR", "TIMEOUT"})


def _error_payload(exc: ToolCallError | ToolError) -> dict[str, Any]:
    """A JSON-safe error body for either error flavour."""
    envelope = getattr(exc, "envelope", None)
    if envelope is not None:
        return dict(envelope.model_dump())
    return {"code": exc.code.value, "message": exc.message}


def _settle_slice(
    store: Any, leased: dict[str, Any], verdict: str, *, case_id: str = ""
) -> bool:
    """Archive a finished slice; a retryable failure goes back to the queue.

    A table-lock race or a transient environment error is not a verdict about
    the site. Requeue it with a small penalty until it used its attempts; a
    slice that keeps losing the race is archived so the queue keeps moving.
    """
    slice_id = str(leased["id"])
    attempts = int(leased.get("attempts") or 0)
    if verdict in _RETRYABLE_TRIGGER:
        if attempts < 3:
            store.requeue_slice(slice_id, delta=-4)
            return False
        # The site was never judged: park it for a later run instead of
        # recording a verdict the case never proved.
        store.park_slice(slice_id, f"{verdict} after {attempts} attempts")
        return True
    store.archive_slice(slice_id, verdict, case_id=case_id)
    return True


def _should_retry_direct(verdict: str, *, writes_database: bool) -> bool:
    """An impossible path is a decision, not a failed attempt; never replay it."""

    return writes_database and verdict not in {"EXECUTED", "INFEASIBLE"}


def _default_scorer() -> Any | None:
    """The LLM that scores slices before they enter the queue; off with TIA_SLICE_SCORING=0."""
    if os.environ.get("TIA_SLICE_SCORING", "1").strip().lower() in {"0", "off", "false", "no"}:
        return None
    try:
        from tia.ad.llm import LlmClient

        return LlmClient.from_env()
    except Exception:  # noqa: BLE001 - a missing model only leaves the local prior
        return None


def _history_for(history: dict[str, list[str]], raw: dict[str, Any]) -> list[str]:
    digest = slice_digest(raw)
    key = f"{digest['sink']['file']}:{digest['sink']['line']}"
    return list(history.get(key, []))[:5]


def _already_ran(history: list[str]) -> bool:
    return any(verdict in {"EXECUTED", "EXECUTABLE"} for verdict in history)


def _slice_kind(raw: dict[str, Any]) -> str:
    """The vulnerability family a slice belongs to, for batch composition."""
    sink = raw.get("kind") or raw.get("sinkClass") or ""
    if sink:
        return str(sink)
    return str(slice_digest(raw).get("kind") or "unknown")


def _take_batch(
    pending: list[tuple[dict[str, Any], str]], *, limit: int = 25
) -> tuple[list[tuple[dict[str, Any], str]], list[tuple[dict[str, Any], str]]]:
    """Take a batch up to the count limit, cycling through the kinds.

    The count limit (and the character limit enforced by scoring.batches) decides
    how many slices one batch holds. Walking the kinds round-robin is only the
    in-batch selection preference: every kind gets represented early, so the
    model compares them on one baseline, but a single kind still fills the batch
    once the others run out.
    """
    groups: dict[str, list[tuple[dict[str, Any], str]]] = {}
    for item in pending:
        groups.setdefault(_slice_kind(item[0]), []).append(item)
    batch: list[tuple[dict[str, Any], str]] = []
    while len(batch) < limit:
        took = False
        for kind in list(groups):
            if len(batch) >= limit:
                break
            items = groups[kind]
            if items:
                batch.append(items.pop(0))
                took = True
        if not took:
            break
    chosen = {id(raw) for raw, _ in batch}
    rest = [item for item in pending if id(item[0]) not in chosen]
    return batch, rest


async def _produce_batch(
    store: Any,
    run_id: str,
    batch: list[tuple[dict[str, Any], str]],
    *,
    scorer: Any,
) -> tuple[int, list[tuple[dict[str, Any], str]]]:
    """Score one batch and enqueue only the slices the model actually scored."""
    history = store.verdict_history()
    records: list[dict[str, Any]] = []
    digests: dict[str, dict[str, Any]] = {}
    enqueued = 0
    for index, (raw, order_mode) in enumerate(batch):
        digest = slice_digest(raw)
        past = _history_for(history, raw)
        if _already_ran(past):
            store.enqueue_slice(
                run_id,
                raw,
                order_mode=order_mode,
                score=CONFIRMED_SCORE,
                reasons=["100 confirmed: this site already executed in an earlier run"],
                digest=digest,
                scored_by="history",
            )
            enqueued += 1
            continue
        slice_id = f"pending-{index}-{digest['sink']['file'].replace('/', '_')}-{digest['sink']['line']}"
        records.append(
            {
                "id": slice_id,
                "raw": raw,
                "order_mode": order_mode,
                "prompt": {
                    "slice_id": slice_id,
                    "order_mode": order_mode,
                    "kind": digest["kind"],
                    "slice": compact(raw),
                    "history": past,
                    "learning": hints_for(store, raw),
                },
            }
        )
        digests[slice_id] = digest
    if not records:
        return enqueued, []
    results = await score_records(scorer, records)
    retry: list[tuple[dict[str, Any], str]] = []
    for record in records:
        slice_id = str(record["id"])
        value = results.get(slice_id)
        if value is None:
            retry.append((record["raw"], record["order_mode"]))
            continue
        store.enqueue_slice(
            run_id,
            record["raw"],
            order_mode=str(record["order_mode"]),
            score=int(value["score"]),
            reasons=[f"{value['score']} ({value['band']}): {value['reason']}"],
            digest=digests[slice_id],
            scored_by="llm",
        )
        enqueued += 1
    return enqueued, retry


async def _produce_loop(
    store: Any,
    run_id: str,
    sources: list[tuple[dict[str, Any], str]],
    *,
    scorer: Any | None,
    stop: asyncio.Event,
    deadline: float,
    window: int = 25,
    done: asyncio.Event | None = None,
) -> int:
    """Score batches ahead of the consumers and enqueue only finished slices.

    The queue starts empty. Each batch (the kinds cycling inside it) is scored first and
    only then enqueued, so a consumer never leases an unscored row.
    """
    pending = list(sources)
    attempts: dict[int, int] = {}
    enqueued = 0
    if scorer is None:
        if done is not None:
            done.set()
        return 0
    while pending and not stop.is_set() and time.monotonic() < deadline:
        # Backpressure: keep the ready queue bounded.
        while store.count_pending(run_id) >= window and not stop.is_set():
            if time.monotonic() >= deadline:
                break
            await asyncio.sleep(0.5)
        if stop.is_set() or time.monotonic() >= deadline:
            break
        batch, pending = _take_batch(pending)
        if not batch:
            break
        try:
            count, retry = await _produce_batch(store, run_id, batch, scorer=scorer)
        except Exception as exc:  # noqa: BLE001 - production retries, never feeds a guess
            print(f"[score] batch failed: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
            count, retry = 0, list(batch)
        enqueued += count
        if count:
            print(f"[score] enqueued {count} ({enqueued} total)", file=sys.stderr, flush=True)
        if not retry:
            continue
        keep: list[tuple[dict[str, Any], str]] = []
        for raw, order_mode in retry:
            key = id(raw)
            tries = attempts.get(key, 0) + 1
            attempts[key] = tries
            if tries < 3:
                keep.append((raw, order_mode))
            else:
                print(
                    f"[score] drop {raw.get('sinkFile')}:{raw.get('sinkLine')} "
                    "(model returned no score three times)",
                    file=sys.stderr,
                    flush=True,
                )
        pending = keep + pending
        await asyncio.sleep(0.5)
    if done is not None:
        done.set()
    return enqueued


async def _score_pairing_candidates(
    store: Any,
    pairing: Any,
    proven_raw: dict[str, Any],
    *,
    scorer: Any | None = None,
) -> int:
    """Score (read slice + write slice) candidates before they enter the lanes."""
    if scorer is None or not getattr(pairing, "queue", None):
        return 0
    history = store.verdict_history()
    records: list[dict[str, Any]] = []
    items: dict[str, dict[str, Any]] = {}
    for index, item in enumerate(pairing.queue):
        candidate_id = str(item.get("item_id") or f"cand-{index}")
        write_row = store.get_slice(str(item.get("write_slice_id") or "")) or {}
        write_raw = dict(write_row.get("slice") or {})
        past = _history_for(history, write_raw)
        if _already_ran(past):
            item["score"] = CONFIRMED_SCORE
            item["reasons"] = list(item.get("reasons") or []) + ["100 confirmed: write site already ran"]
            continue
        records.append(
            {
                "id": candidate_id,
                "prompt": {
                    "candidate_id": candidate_id,
                    "read_slice": compact(proven_raw),
                    "write_slice": compact(write_raw),
                    "match": {
                        "table": item.get("table_name"),
                        "columns": item.get("columns"),
                        "confidence": item.get("confidence"),
                        "direction": item.get("direction"),
                        "reasons": list(item.get("reasons") or [])[:6],
                    },
                    "history": past,
                    "local_prior": {"score": item.get("score")},
                },
                "fallback": {"score": item.get("score") or 0, "reason": "model silent; pairing prior kept"},
            }
        )
        items[candidate_id] = item
    if not records:
        return 0
    results = await score_records(scorer, records, prompt=CANDIDATE_PROMPT)
    for candidate_id, value in results.items():
        item = items.get(candidate_id)
        if item is None:
            continue
        item["score"] = int(value["score"])
        item["reasons"] = list(item.get("reasons") or []) + [
            f"{value['score']} ({value['band']}): {value['reason']}"
        ]
    pairing.queue.sort(key=lambda entry: -int(entry.get("score") or 0))
    return len(results)




def _read_target(
    raw: dict[str, Any] | None,
    notes: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Return the (file, line) the trigger agent proved reachable, if known.

    The NAVI chain contract no longer ships the debug ``sqlProbe`` block, so the
    read line recorded by the trigger agent (``notes["read_line"]``) is the
    primary source; the debug hint stays as a fallback for old dumps.
    """

    if not raw:
        return None
    probe = raw.get("sqlProbe")
    probe_cfg = probe.get("extensionConfig") if isinstance(probe, dict) else None
    raw_sink = raw.get("sink")
    sink: dict[str, Any] = raw_sink if isinstance(raw_sink, dict) else {}
    file = str(raw.get("sinkFile") or sink.get("file") or "")
    line = int(raw.get("sinkLine") or sink.get("line") or 0)
    if not file and ":" in str(raw.get("sink") or ""):
        path, _, number = str(raw.get("sink")).rpartition(":")
        file = path
        line = int(number) if number.isdigit() else 0
    if not file:
        return None
    from_notes = int((notes or {}).get("read_line") or 0)
    if from_notes > 0:
        return {"file": file, "line": from_notes}
    if isinstance(probe_cfg, dict) and probe_cfg.get("line"):
        # The navi slice may carry the SQL read line; keep the app-relative file
        # from the slice because the analysis path is not mounted in the target.
        return {"file": file, "line": int(probe_cfg["line"])}
    if not line:
        return None
    return {"file": file, "line": line}


def _read_entry(
    reader: Callable[[str, int, int], list[tuple[int, str]]] | None,
    raw: dict[str, Any],
) -> dict[str, Any] | None:
    return None


@dataclass
class PipelineResult:
    rounds: list[dict[str, Any]] = field(default_factory=list)
    outcomes: list[CaseOutcome] = field(default_factory=list)
    stop_reason: str = "DONE"
    report: str = ""
    report_path: str = ""
    lending: dict[str, int] = field(default_factory=dict)


MODES = ("direct", "second", "direct-first", "second-first", "hybrid")


def pick_family(
    mode: str, direct_left: int, second_left: int, round_index: int
) -> str | None:
    """Choose which slice family to lease next.

    ``direct``/``second`` pin one family; the ``-first`` modes drain one family
    before touching the other; ``hybrid`` interleaves in proportion to what is
    still pending, so neither family starves while both have work.
    """
    if direct_left <= 0 and second_left <= 0:
        return None
    if mode == "direct":
        return "direct" if direct_left > 0 else None
    if mode == "second":
        return "second" if second_left > 0 else None
    if mode == "direct-first":
        return "direct" if direct_left > 0 else ("second" if second_left > 0 else None)
    if mode == "second-first":
        return "second" if second_left > 0 else ("direct" if direct_left > 0 else None)
    # hybrid: Bresenham-style proportional split of the remaining slices.
    if direct_left <= 0:
        return "second"
    if second_left <= 0:
        return "direct"
    total = direct_left + second_left
    before = (round_index * direct_left) // total
    after = ((round_index + 1) * direct_left) // total
    return "direct" if after > before else "second"


def _reader() -> Callable[[str, int, int], list[tuple[int, str]]] | None:
    try:
        from tia.ad.fs import FsAdapter

        adapter = FsAdapter(get_runtime().settings.app_root)
    except Exception:  # noqa: BLE001 - pairing degrades without the source tree
        return None

    def read(path: str, line_from: int, line_to: int) -> list[tuple[int, str]]:
        return list(adapter.read(path, line_from, line_to).lines)

    return read



async def _run_second_order_round(
    *,
    store: Any,
    result: PipelineResult,
    leased: dict[str, Any],
    write_slices: list[dict[str, Any]],
    trigger_run_id: str,
    base_url: str,
    payload_base: str,
    budget: int,
    queue_cap: int,
    trigger_client: ToolClient | None,
    published: dict[str, str],
    reports: RunReports,
    reader: Any,
    scorer: Any | None = None,
) -> None:
    """Trigger, second-order variant: prove the read, pair writes, publish a task."""

    round_index = len(result.rounds)
    raw = dict(leased["slice"])
    if os.environ.get("TIA_SKIP_DEBUG"):
        print(
            f"[skip-debug] trigger slice provenance={raw.get('provenance')!r} "
            f"evidence={type(raw.get('evidence')).__name__} keys={sorted(raw)}",
            file=sys.stderr,
            flush=True,
        )
    trigger_url = base_url
    try:
        trigger = await run_trigger(
            normalize_slice(raw),
            base_url=trigger_url,
            payload_base=payload_base,
            budget=min(budget, 40),
            client=trigger_client,
            slice_id=str(leased["id"]),
        )
    except (ToolCallError, ToolError) as exc:
        # A broken slice must not stop the loop: archive it and pick the next.
        store.archive_slice(str(leased["id"]), "ERROR")
        result.rounds.append(
            {
                "round": round_index,
                "trigger_slice": str(leased["id"]),
                "trigger_case": None,
                "trigger_verdict": "ERROR",
                "queue_items": 0,
                "injections": [],
                "stopped_at": "error",
                "error": _error_payload(exc),
            }
        )
        return
    rollback_note: dict[str, Any] | None = None
    if trigger.verdict != "EXECUTED" or (trigger.residue or 0) != 0:
        failure = classify_trigger(trigger)
        if failure is not None:
            try:
                retried = await run_trigger(
                    normalize_slice(raw),
                    base_url=trigger_url,
                    payload_base=payload_base,
                    budget=min(budget, 40),
                    client=trigger_client,
                    slice_id=str(leased["id"]),
                    feedback=failure.feedback(),
                    shape_hint=failure.shape_hint,
                )
            except ToolCallError:
                retried = None
            if retried is not None:
                rollback_note = {
                    "target": failure.stage,
                    "agent": failure.agent,
                    "reason": failure.reason,
                    "attempt": 1,
                    "shape_hint": failure.shape_hint,
                    "previous_verdict": trigger.verdict,
                    "retry_verdict": retried.verdict,
                    "feedback": failure.feedback(),
                }
                if retried.verdict == trigger.verdict:
                    # Doc §6.2: the same verdict twice forces a stage change.
                    forced = escalate(failure, trigger.verdict)
                    rollback_note["escalated_to"] = f"{forced.agent} {forced.stage}"
                    rollback_note["give_up"] = forced.give_up or True
                retried.notes["rollback"] = rollback_note
                trigger = retried
    if not _settle_slice(store, leased, trigger.verdict, case_id=trigger.case_id):
        result.rounds.append(
            {
                "round": round_index,
                "trigger_slice": str(leased["id"]),
                "trigger_case": trigger.case_id,
                "trigger_verdict": trigger.verdict,
                "queue_items": 0,
                "injections": [],
                "stopped_at": "retry",
                "error": trigger.notes.get("lock_error") or trigger.verdict,
            }
        )
        return
    result.outcomes.append(
        CaseOutcome(
            slice_id=str(leased["id"]),
            case_id=trigger.case_id,
            verdict=trigger.verdict,
            evidence_refs=[step.evidence_ref for step in trigger.trace if step.evidence_ref],
            residue=trigger.residue or 0,
            notes={"stage": "trigger"},
            duration_ms=0,
        )
    )
    reports.add(trigger.case_id, "trigger", trigger.verdict, _slice_label(raw))
    record: dict[str, Any] = {
        "round": round_index,
        "trigger_slice": str(leased["id"]),
        "trigger_case": trigger.case_id,
        "trigger_verdict": trigger.verdict,
        "queue_items": 0,
        "injections": [],
    }
    if trigger.verdict != "EXECUTED" or (trigger.residue or 0) != 0:
        # Not reachable: the rest of this chain is skipped, loop continues.
        record["stopped_at"] = "trigger"
        result.rounds.append(record)
        return

    pair_run_id = f"{trigger_run_id}-pair-{round_index}"
    proven = store.get_slice(str(leased["id"]))
    if scorer is not None:
        pairing = await build_llm_queue(
            store,
            pair_run_id,
            write_slices,
            [proven] if proven is not None else [],
            model=scorer,
            notes=trigger.notes,
            reader=reader,
            config=LlmPairingConfig(queue_cap=queue_cap),
        )
    else:
        pairing = build_pairing_queue(
            store,
            pair_run_id,
            write_slices,
            [proven] if proven is not None else [],
            reader=reader,
            config=PairingConfig(queue_cap=queue_cap),
        )
    record["queue_items"] = len(pairing.queue)
    if pairing.queue and scorer is None:
        proven_raw = dict((proven or {}).get("slice") or raw)
        await _score_pairing_candidates(store, pairing, proven_raw, scorer=scorer)
    if not pairing.queue:
        record["stopped_at"] = "pairing"
        finding_db_only(store, trigger.case_id)
        result.rounds.append(record)
        return

    task_id = pairing.run_id or f"task-{round_index}"
    notes = dict(trigger.notes or {})
    # The static constraint-plan entry is disabled on purpose: it guessed replay
    # URLs from source before inject opened any page, which duplicated the live
    # resolution inject already does in I5.5 (paired write page -> form -> POST).
    # if not notes.get("constraint_plan"):
    #     plan = await _constraint_plan_for(
    #         store,
    #         trigger_client or LocalToolClient("trigger"),
    #         raw,
    #         trigger=trigger,
    #         pair_run_id=pair_run_id,
    #         pairing=pairing,
    #         base_url=base_url,
    #         url_for=url_for,
    #     )
    #     if plan.get("constraints"):
    #         notes["constraint_plan"] = plan
    queue_items = publish_pairing(
        store,
        run_id=trigger_run_id,
        task_id=task_id,
        trigger_case=trigger.case_id,
        pairing=pairing,
        notes=notes,
        base_url=base_url,
        payload_base=payload_base,
    )
    published[task_id] = str(trigger.case_id or "")
    record["task_id"] = task_id
    record["queue_items"] = queue_items
    if not queue_items:
        record["stopped_at"] = "no_injection_candidate"
        result.stop_reason = "NO_INJECTION_CANDIDATE"
        result.rounds.append(record)
        return
    result.rounds.append(record)


async def run_trigger_round(
    *,
    store: Any,
    result: PipelineResult,
    leased: dict[str, Any],
    write_slices: list[dict[str, Any]],
    trigger_run_id: str,
    base_url: str,
    payload_base: str,
    budget: int,
    queue_cap: int,
    trigger_client: ToolClient | None,
    published: dict[str, str],
    reports: RunReports,
    reader: Any,
    scorer: Any | None = None,
) -> None:
    """Trigger consumer: the leased slice chooses which variant runs.

    The queue no longer knows "direct" as a separate agent. A first-order
    slice runs the request/direct variant (formerly the direct agent); a
    second-order slice runs the prove → pair → replay variant (formerly the
    trigger agent). Both are the same trigger consumer.
    """

    if str(leased.get("order_mode") or "second") == "direct":
        await _run_first_order_round(
            store,
            result,
            leased,
            base_url,
                reports,
            payload_base=payload_base,
            budget=budget,
            client=trigger_client,
        )
        return
    await _run_second_order_round(
        store=store,
        result=result,
        leased=leased,
        write_slices=write_slices,
        trigger_run_id=trigger_run_id,
        base_url=base_url,
        payload_base=payload_base,
        budget=budget,
        queue_cap=queue_cap,
        trigger_client=trigger_client,
        published=published,
        reports=reports,
        reader=reader,
        scorer=scorer,
    )


def _drain_timeout(soft_deadline: float, grace: float) -> float:
    """Wait until the soft deadline, then give the consumers `grace` seconds to finish.

    The old wait measured `grace` from the moment the consumers started, so a
    long run was cancelled a few minutes in and left a leased slice behind.
    """

    return max(soft_deadline - time.monotonic(), 0.0) + max(grace, 1.0)


async def _consume_rounds(
    *,
    store: Any,
    result: PipelineResult,
    trigger_run_id: str,
    write_slices: list[dict[str, Any]],
    base_url: str,
    payload_base: str,
    budget: int,
    queue_cap: int,
    trigger_client: ToolClient | None,
    deadline: float,
    max_slices: int,
    mode: str,
    published: dict[str, str],
    reports: RunReports,
    reader: Any,
    scorer: Any | None = None,
    once: bool = False,
    pool: _BorrowPool | None = None,
    borrowed: bool = False,
    producer_done: asyncio.Event | None = None,
) -> None:
    """Consume the slice queues until the budget or the slices run out."""

    while True:
        if borrowed and pool is not None and pool.take_credit():
            return
        if time.monotonic() >= deadline:
            result.stop_reason = "TIMEOUT"
            break
        if max_slices and len(result.rounds) >= max_slices:
            result.stop_reason = "SLICE_LIMIT"
            break
        # One global queue: the highest scoring slice wins, whatever its order.
        # The consumer then dispatches on the slice itself: a first-order slice
        # goes to direct/prover, a second-order slice goes to trigger+pairing.
        leased = store.next_slice(run_id=trigger_run_id)
        if leased is None:
            if once:
                return
            if producer_done is not None and not producer_done.is_set():
                # The producer is still scoring ahead; an empty queue is not the end.
                await asyncio.sleep(0.5)
                continue
            result.stop_reason = "EXHAUSTED" if result.rounds else "NO_TRIGGER_SLICE"
            break
        try:
            await run_trigger_round(
                store=store,
                result=result,
                leased=leased,
                write_slices=write_slices,
                trigger_run_id=trigger_run_id,
                base_url=base_url,
                payload_base=payload_base,
                budget=budget,
                queue_cap=queue_cap,
                trigger_client=trigger_client,
                published=published,
                reports=reports,
                reader=reader,
                scorer=scorer,
            )
        except Exception as exc:  # noqa: BLE001 - one bad case must not kill the lane
            with contextlib.suppress(Exception):
                store.archive_slice(str(leased["id"]), "ERROR")
            result.rounds.append(
                {
                    "round": len(result.rounds),
                    "trigger_slice": str(leased.get("id") or ""),
                    "trigger_case": None,
                    "trigger_verdict": "ERROR",
                    "queue_items": 0,
                    "injections": [],
                    "stopped_at": "exception",
                    "error": f"{type(exc).__name__}: {exc}",
                }
            )
        if pool is not None:
            pool.on_trigger_round_end()
        if once:
            return


class _BorrowPool:
    """Lend idle inject capacity to trigger as extra trigger consumers.

    A credit is lent only while inject has nothing queued. Any trigger round
    that ends asks one borrowed consumer to go back as soon as that consumer
    finishes its current round, so the quota moves back without cancelling work.
    """

    def __init__(
        self,
        *,
        store: Any,
        run_id: str,
        limit: int,
        factory: Callable[[], Awaitable[None]],
    ) -> None:
        self._store = store
        self._run_id = run_id
        self._limit = max(0, limit)
        self._factory = factory
        self._tasks: set[asyncio.Task[None]] = set()
        self._return_requested = 0
        self.lent = 0
        self.returned = 0
        self.peak = 0

    async def _invoke(self) -> None:
        await self._factory()

    def _inject_busy(self) -> bool:
        """Inject counts as busy even when every item is already leased.

        A running inject request still owns its worker; lending a second credit
        because the pending counter is zero would raise trigger concurrency
        while inject is at full stretch.
        """
        counter = getattr(self._store, "count_active_injections", None)
        if counter is not None:
            return bool(counter(self._run_id) > 0)
        return bool(self._store.count_pending_injections(self._run_id) > 0)

    def lend(self) -> bool:
        if len(self._tasks) >= self._limit or self._inject_busy():
            return False
        if bool(self._store.count_pending(self._run_id) == 0):
            return False
        task = asyncio.create_task(self._invoke())
        self._tasks.add(task)
        self.lent += 1
        self.peak = max(self.peak, len(self._tasks))
        return True

    async def run(self, stop: asyncio.Event) -> None:
        while not stop.is_set():
            for done in [task for task in self._tasks if task.done()]:
                self._tasks.discard(done)
            self.lend()
            await asyncio.sleep(0.5)

    def on_trigger_round_end(self) -> None:
        """A trigger round ended: give one credit back if inject is waiting."""
        if not self._inject_busy():
            return
        if self._return_requested < len(self._tasks):
            self._return_requested += 1
            self.returned += 1

    def take_credit(self) -> bool:
        """Called by a borrowed consumer; True means it should stop looping."""
        if self._return_requested <= 0:
            return False
        self._return_requested -= 1
        return True

    async def close(self) -> None:
        await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()

    def stats(self) -> dict[str, int]:
        return {
            "limit": self._limit,
            "borrowed": len(self._tasks),
            "lent": self.lent,
            "returned": self.returned,
            "peak": self.peak,
        }


async def run_pipeline(
    store: Any,
    trigger_run_id: str,
    trigger_slices: list[dict[str, Any]],
    write_slices: list[dict[str, Any]],
    base_url: str,
    *,
    timeout_sec: float = 600.0,
    max_slices: int = 0,
    payload_base: str = "<script>alert(1)</script>",
    budget: int = 120,
    queue_cap: int = 10,
    trigger_client: ToolClient | None = None,
    inject_client: ToolClient | None = None,
    direct_slices: list[dict[str, Any]] | None = None,
    mode: str = "second",
    inject_workers: int = 2,
    trigger_workers: int = 1,
    queue_log: str = "",
    scorer: Any | None = None,
    grace_sec: float = 300.0,
    resume: bool = False,
    pair_only: bool = False,
) -> PipelineResult:
    """Loop over trigger/direct slices until the queue is empty or the timeout expires."""
    if mode not in MODES:
        raise ValueError(f"unknown mode: {mode!r} (expected one of {MODES})")
    result = PipelineResult()
    reports = RunReports(store, trigger_run_id)
    sources: list[tuple[dict[str, Any], str]] = []
    if mode != "direct":
        sources.extend((raw, "second") for raw in trigger_slices)
    if mode != "second" and direct_slices:
        sources.extend((raw, "direct") for raw in direct_slices)
    scorer = scorer if scorer is not None else _default_scorer()
    # The queue starts empty; the producer enqueues a batch only after scoring it.
    producer_done = asyncio.Event()
    if resume:
        # The store already holds scored slices and pending injection items: take
        # them first and never score the same row twice.
        producer_done.set()
    elif scorer is None:
        # No model: enqueue the input order as a debug queue, not a scored one.
        for position, (raw, order_mode) in enumerate(sources):
            store.enqueue_slice(
                trigger_run_id,
                raw,
                order_mode=order_mode,
                score=1000 - position,
                reasons=["no model; input order"],
                digest=slice_digest(raw),
                scored_by="manual",
            )
        producer_done.set()
    deadline = time.monotonic() + max(timeout_sec, 0.0)
    # Stop taking new work this much before the wall clock, so whatever is in
    # flight has time to reach a stage boundary and close itself.
    grace = min(max(grace_sec, 0.0), max(timeout_sec, 0.0) * 0.1)
    soft_deadline = deadline - grace
    reader = _reader()
    published: dict[str, str] = {}

    async def run_borrowed_round() -> None:
        await _consume_rounds(
            borrowed=True,
            store=store,
            result=result,
            trigger_run_id=trigger_run_id,
            write_slices=write_slices,
            base_url=base_url,
            payload_base=payload_base,
            budget=budget,
            queue_cap=queue_cap,
            trigger_client=trigger_client,
            deadline=soft_deadline,
            max_slices=max_slices,
            mode=mode,
            published=published,
            reports=reports,
            reader=reader,
            scorer=scorer,
            pool=pool,
            producer_done=producer_done,
            once=True,
        )

    pool = _BorrowPool(
        store=store,
        run_id=trigger_run_id,
        limit=inject_workers // 2,
        factory=run_borrowed_round,
    )

    stop_lane = asyncio.Event()
    tasks: list[asyncio.Task[None]] = []
    if not pair_only:
        stop_lane, tasks = start_workers(
            store,
            trigger_run_id,
            workers=inject_workers,
            deadline=soft_deadline,
            base_url=base_url,
            payload_base=payload_base,
            budget=budget,
            inject_client=inject_client,
            reader=reader,
            reports=reports,
            outcomes=result.outcomes,
        )

    probe: QueueProbe | None = None
    probe_stop: asyncio.Event | None = None
    probe_task: asyncio.Task[None] | None = None
    log_path = queue_log or os.environ.get(QUEUE_LOG_ENV, "")
    if log_path:
        probe = QueueProbe(store, log_path, trigger_run_id)
        probe_stop = asyncio.Event()
        probe_task = asyncio.create_task(probe.run(probe_stop))
    worker_count = max(1, trigger_workers)
    consumers = [
        asyncio.create_task(
            _consume_rounds(
                store=store,
                result=result,
                trigger_run_id=trigger_run_id,
                write_slices=write_slices,
                base_url=base_url,
                payload_base=payload_base,
                budget=budget,
                queue_cap=queue_cap,
                trigger_client=trigger_client,
                deadline=soft_deadline,
                max_slices=max_slices,
                mode=mode,
                published=published,
                reports=reports,
                reader=reader,
                scorer=scorer,
                pool=pool,
                producer_done=producer_done,
            )
        )
        for _ in range(worker_count)
    ]
    pool_stop: asyncio.Event | None = None
    if not pair_only:
        pool_stop = asyncio.Event()
        pool_task = asyncio.create_task(pool.run(pool_stop))
    score_stop = asyncio.Event()
    score_task = asyncio.create_task(
        _produce_loop(
            store,
            trigger_run_id,
            sources,
            scorer=scorer,
            stop=score_stop,
            deadline=soft_deadline,
            window=max(25, 8 * max(1, trigger_workers)),
            done=producer_done,
        )
    ) if not resume else None
    drained = False
    if consumers:
        _done, still = await asyncio.wait(consumers, timeout=_drain_timeout(soft_deadline, grace))
        for task in still:
            drained = True
            task.cancel()
        outcomes = await asyncio.gather(*consumers, return_exceptions=True)
        for outcome in outcomes:
            if isinstance(outcome, BaseException) and not isinstance(
                outcome, asyncio.CancelledError
            ):
                print(
                    f"[pipeline] consumer stopped: {type(outcome).__name__}: {outcome}",
                    file=sys.stderr,
                    flush=True,
                )
    if drained:
        result.stop_reason = "DRAINED"
    if pair_only:
        # Only the pairing queue was asked for; nothing was injected.
        result.stop_reason = "PAIR_ONLY"
    if pool_stop is not None:
        pool_stop.set()
        await asyncio.gather(pool_task)
    await pool.close()
    result.lending = pool.stats()
    if probe_stop is not None and probe_task is not None:
        probe_stop.set()
        await asyncio.gather(probe_task)

    score_stop.set()
    if score_task is not None:
        await asyncio.gather(score_task)
    stop_lane.set()
    for outcome in await asyncio.gather(*tasks, return_exceptions=True):
        if isinstance(outcome, BaseException):
            print(
                f"[pipeline] inject worker stopped: {type(outcome).__name__}: {outcome}",
                file=sys.stderr,
                flush=True,
            )
    store.suspend_run(trigger_run_id, result.stop_reason or "finished")
    if not resume:
        _close_unproven_tasks(store, trigger_run_id, published)

    index = reports.finish(result.stop_reason, len(result.rounds), len(result.outcomes))
    result.report_path = str(index)
    result.report = _report(result)
    return result


async def _run_first_order_round(
    store: Any,
    result: PipelineResult,
    leased: dict[str, Any],
    base_url: str,
    reports: RunReports,
    *,
    payload_base: str = "<script>alert(1)</script>",
    budget: int = 120,
    client: ToolClient | None = None,
) -> None:
    """Trigger, first-order variant: the sink class decides how it is proved."""
    round_index = len(result.rounds)
    raw = dict(leased["slice"])
    page_url = base_url
    sink_class = sink_class_for(str(raw.get("kind") or "Xss"))
    try:
        if sink_class.writes_database():
            direct = await run_direct(
                normalize_slice(raw),
                base_url=page_url,
                payload_base=payload_base,
                budget=min(budget, 40),
                client=client,
                slice_id=str(leased["id"]),
            )
        else:
            from tia.dom.request_prover import run_request_prover

            direct = await run_request_prover(
                raw,
                base_url=page_url,
                payload_base=payload_base,
                budget=min(budget, 40),
                client=client,
                slice_id=str(leased["id"]),
            )
    except (ToolCallError, ToolError) as exc:
        store.archive_slice(str(leased["id"]), "ERROR")
        result.rounds.append(
            {
                "round": round_index,
                "stage": "direct",
                "trigger_slice": str(leased["id"]),
                "trigger_case": None,
                "trigger_verdict": "ERROR",
                "queue_items": 0,
                "injections": [],
                "stopped_at": "error",
                "error": _error_payload(exc),
            }
        )
        return
    rollback_note: dict[str, Any] | None = None
    if _should_retry_direct(direct.verdict, writes_database=sink_class.writes_database()):
        failure = classify_direct(direct)
        if failure is not None:
            try:
                retried = await run_direct(
                    normalize_slice(raw),
                    base_url=page_url,
                    payload_base=payload_base,
                    budget=min(budget, 40),
                    client=client,
                    slice_id=str(leased["id"]),
                    feedback=failure.feedback(),
                    shape_hint=failure.shape_hint,
                )
            except ToolCallError:
                retried = None
            if retried is not None:
                rollback_note = {
                    "target": failure.stage,
                    "agent": failure.agent,
                    "reason": failure.reason,
                    "attempt": 1,
                    "shape_hint": failure.shape_hint,
                    "previous_verdict": direct.verdict,
                    "retry_verdict": retried.verdict,
                    "feedback": failure.feedback(),
                }
                if retried.verdict == direct.verdict:
                    rollback_note["give_up"] = True
                retried.notes["rollback"] = rollback_note
                direct = retried
    if not _settle_slice(store, leased, direct.verdict, case_id=direct.case_id):
        result.rounds.append(
            {
                "round": round_index,
                "stage": "direct",
                "trigger_slice": str(leased["id"]),
                "trigger_case": direct.case_id,
                "trigger_verdict": direct.verdict,
                "queue_items": 0,
                "injections": [],
                "stopped_at": "retry",
                "error": direct.notes.get("lock_error") or direct.verdict,
            }
        )
        return
    reports.add(direct.case_id, "direct", direct.verdict, _slice_label(raw))
    if direct.verdict == "EXECUTED":
        finding_first_order(store, direct.case_id)
    result.outcomes.append(
        CaseOutcome(
            slice_id=str(leased["id"]),
            case_id=direct.case_id,
            verdict=direct.verdict,
            evidence_refs=[step.evidence_ref for step in direct.trace if step.evidence_ref],
            residue=direct.residue or 0,
            notes={"stage": "direct", "attempts": len(direct.notes.get("attempts") or [])},
            duration_ms=0,
        )
    )
    result.rounds.append(
        {
            "round": round_index,
            "stage": "direct",
            "trigger_slice": str(leased["id"]),
            "trigger_case": direct.case_id,
            "trigger_verdict": direct.verdict,
            "queue_items": 0,
            "injections": [],
            "stopped_at": None,
        }
    )



async def _prepare_constraints(
    store: Any,
    run_id: str,
    read_slice_id: str,
    plan: dict[str, Any] | None,
    base_url: str,
) -> dict[str, list[dict[str, Any]]]:
    """Ask the pairing agent for a write slice per database-branch condition."""
    constraints = list((plan or {}).get("constraints") or [])
    if not constraints:
        return {}
    requests: list[str] = []
    for constraint in constraints:
        request = store.add_pair_request(
            run_id=run_id,
            read_slice_id=read_slice_id,
            kind="constraint",
            table=str(constraint.get("table") or ""),
            column=str(constraint.get("column") or ""),
            op=str(constraint.get("op") or "set"),
            value=str(constraint.get("value") or ""),
            direction="payload_then_write",
        )
        requests.append(str(request))
    await respond(store, run_id)
    mapping: dict[str, list[dict[str, Any]]] = {}
    for constraint, request_id in zip(constraints, requests, strict=False):
        row = store.get_pair_request(request_id) or {}
        options: list[dict[str, Any]] = []
        for candidate in row.get("candidates") or []:
            option = dict(candidate)
            option["page_url"] = base_url
            options.append(option)
        mapping[str(constraint.get("constraint_id") or "")] = options
    return mapping


def _chain_with_raw(store: Any, item: dict[str, Any]) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    for step in item.get("chain") or []:
        row = store.get_slice(str(step.get("write_slice_id") or ""))
        if row is None:
            continue
        walked = dict(step)
        walked["raw"] = row["slice"]
        steps.append(walked)
    return steps


def _copy_paths_with_raw(store: Any, item: dict[str, Any]) -> list[dict[str, Any]]:
    """Attach each hop's slice payload and page URL to the queue's copy paths."""
    paths: list[dict[str, Any]] = []
    for path in (item.get("copy_paths") or [])[:2]:
        hops: list[dict[str, Any]] = []
        for hop in path.get("hops") or []:
            row = store.get_slice(str(hop.get("write_slice_id")))
            raw = dict(row["slice"]) if row is not None else {}
            hops.append(
                {
                    **hop,
                    "raw": raw,
                }
            )
        paths.append({**path, "hops": hops})
    return paths


async def walk_injection_queue(
    store: Any,
    pair_run_id: str,
    base_url: str,
    *,
    payload_base: str,
    budget: int,
    inject_client: ToolClient | None,
    reader: Callable[[str, int, int], list[tuple[int, str]]] | None = None,
    payload_constraints: dict[str, Any] | None = None,
    read_values: dict[str, str] | None = None,
    constraint_plan: dict[str, Any] | None = None,
    read_notes: dict[str, Any] | None = None,
) -> PipelineResult:
    """Inject every candidate in queue order; the read side is already proven."""
    result = PipelineResult()
    result = PipelineResult()
    while True:
        item = store.next_injection_item(pair_run_id)
        if item is None:
            break
        try:
            outcome = await _run_injection_item(
                store,
                item,
                pair_run_id=pair_run_id,
                base_url=base_url,
                payload_base=payload_base,
                budget=budget,
                inject_client=inject_client,
                reader=reader,
                payload_constraints=payload_constraints,
                read_values=read_values,
                constraint_plan=constraint_plan,
                read_notes=read_notes,
            )
        except Exception as exc:  # noqa: BLE001 - one bad case must not stop the queue
            print(f"[inject] {item['item_id']} raised: {exc!r}", flush=True)
            store.archive_injection_item(str(item["item_id"]), "ERROR")
            continue
        if outcome is not None:
            result.outcomes.append(outcome)
    return result


def _trigger_write(notes: dict[str, Any]) -> dict[str, Any]:
    """The statement the trigger executed, with its payload placeholder in place."""

    craft = notes.get("p4_craft") or {}
    return {
        "sql": str(notes.get("write_sql_template") or craft.get("sql") or ""),
        "table": str(notes.get("write_table") or ""),
        "column": str(notes.get("payload_column") or craft.get("column") or ""),
        "max_chars": craft.get("max_chars"),
    }


async def _run_injection_item(
    store: Any,
    item: dict[str, Any],
    *,
    pair_run_id: str,
    base_url: str,
    payload_base: str,
    budget: int,
    inject_client: ToolClient | None,
    reader: Callable[[str, int, int], list[tuple[int, str]]] | None = None,
    payload_constraints: dict[str, Any] | None = None,
    read_values: dict[str, str] | None = None,
    constraint_plan: dict[str, Any] | None = None,
    read_notes: dict[str, Any] | None = None,
) -> CaseOutcome | None:
    """Run one leased injection item and archive what it touched."""
    write_row = store.get_slice(str(item["write_slice_id"]))
    if write_row is None:
        store.archive_injection_item(str(item["item_id"]), "MISSING_SLICE")
        return None
    write_raw = dict(write_row["slice"])
    write_url = base_url
    read_row = store.get_slice(str(item["read_slice_id"]))
    read_raw = dict(read_row["slice"]) if read_row is not None else {}
    # The read page is the one the trigger agent proved it can render, not a URL
    # derived from the slice's file path.
    read_url = str((read_notes or {}).get("read_url") or base_url)
    entry = _read_entry(reader, read_raw) if read_raw else None
    pair_map = await _prepare_constraints(
        store,
        pair_run_id,
        str(item["read_slice_id"]),
        constraint_plan,
        read_url,
    )
    copy_paths = _copy_paths_with_raw(store, item)
    read_payload = str((read_notes or {}).get("payload") or "")
    hint = {
        "pair_id": item["pair_id"],
        "table": item["table"],
        "columns": item["columns"],
        "confidence": item["score"],
        "direction": item["direction"],
    }
    # Duplicate slices of the same site stay as alternates: if the primary
    # attempt fails before reaching the sink, one alternate gets a chance.
    hints = [hint]
    for alternate in (item.get("alternates") or [])[:1]:
        hints.append(
            {
                "pair_id": alternate.get("pair_id") or item["pair_id"],
                "table": item["table"],
                "columns": item["columns"],
                "confidence": alternate.get("score") or item["score"],
                "direction": item["direction"],
                "alternate_write_slice_id": alternate.get("write_slice_id"),
            }
        )
    inject = await run_inject(
        write_raw,
        base_url=write_url,
        payload_base=payload_base,
        budget=min(budget, 40),
        client=inject_client,
        pair_hints=hints[:1],
        verify_url=read_url,
        verify_entry=entry,
        verify_values=read_values,
        payload_constraints=payload_constraints,
        slice_id=str(item["write_slice_id"]),
        read_payload=read_payload,
        read_sql=(read_notes or {}).get("read_sql") or "",
        read_notes=read_notes,
        learning=hints_for(store, read_raw or write_raw),
        read_target=_read_target(read_raw, read_notes),
        constraint_plan=constraint_plan,
        pair_candidates=pair_map,
        copy_paths=copy_paths,
        trigger_write=_trigger_write(read_notes or {}),
        copy_only=item.get("kind") == "copy",
        chain_steps=(
            _chain_with_raw(store, item) if item.get("kind") == "chain" else None
        ),
        chain_only=item.get("kind") == "chain",
    )
    if (
        len(hints) > 1
        and inject.verdict in _RETRYABLE_INJECT
        and hints[1].get("alternate_write_slice_id")
    ):
        alternate_raw = store.get_slice(str(hints[1]["alternate_write_slice_id"]))
        if alternate_raw is not None:
            retry = await run_inject(
                dict(alternate_raw["slice"]),
                base_url=write_url,
                payload_base=payload_base,
                budget=min(budget, 40),
                client=inject_client,
                pair_hints=hints[1:],
                verify_url=read_url,
                verify_entry=entry,
                verify_values=read_values,
                payload_constraints=payload_constraints,
                slice_id=str(hints[1]["alternate_write_slice_id"]),
                read_payload=read_payload,
                read_sql=(read_notes or {}).get("read_sql") or "",
                read_notes=read_notes,
                learning=hints_for(store, read_raw or write_raw),
                read_target=_read_target(read_raw, read_notes),
                constraint_plan=constraint_plan,
                pair_candidates=pair_map,
                copy_paths=copy_paths,
                trigger_write=_trigger_write(read_notes or {}),
                copy_only=item.get("kind") == "copy",
                chain_steps=(
                    _chain_with_raw(store, item) if item.get("kind") == "chain" else None
                ),
                chain_only=item.get("kind") == "chain",
            )
            inject.notes["alternate_attempt"] = {
                "slice_id": hints[1]["alternate_write_slice_id"],
                "verdict": retry.verdict,
            }
            if retry.verdict in ("EXECUTABLE", "EXECUTED"):
                inject = retry
            store.archive_slice(
                str(hints[1]["alternate_write_slice_id"]), retry.verdict,
                case_id=retry.case_id,
            )
    read_sink = _slice_label(read_raw) if read_raw else ""
    extra = {
        "read_url": read_url,
        "read_sink": read_sink,
        "read_sink_code": str((read_raw.get("sink") or {}).get("code") or "")
        if isinstance(read_raw.get("sink"), dict)
        else str(read_raw.get("sinkCode") or ""),
    }
    inject.notes.update(extra)
    if inject.case_id:
        store.merge_case_notes(inject.case_id, extra)
    store.archive_injection_item(str(item["item_id"]), inject.verdict, case_id=inject.case_id)
    store.archive_slice(str(item["write_slice_id"]), inject.verdict, case_id=inject.case_id)
    _finalize_task_finding(store, item, inject)
    read_identity = str(item.get("read_identity") or "")
    write_identity = str(item.get("write_identity") or "")
    if inject.verdict in ("EXECUTABLE", "EXECUTED") and read_identity and write_identity:
        store.record_conclusion(read_identity, write_identity, inject.verdict, inject.case_id)
        store.close_identity_group(read_identity, inject.verdict, inject.case_id,
                                   keep=str(item["read_slice_id"]))
        store.close_identity_group(write_identity, inject.verdict, inject.case_id,
                                   keep=str(item["write_slice_id"]))
    return CaseOutcome(
            slice_id=str(item["item_id"]),
            case_id=inject.case_id,
            verdict=inject.verdict,
            evidence_refs=[step.evidence_ref for step in inject.trace if step.evidence_ref],
            residue=inject.residue or 0,
            notes={
                "stage": "inject",
                "pair_score": item["score"],
                "table": item["table"],
                "columns": item["columns"],
            },
        duration_ms=0,
    )


def _columns_label(value: Any) -> str:
    """Render a column set compactly (it may arrive as JSON text or a list)."""
    if isinstance(value, list):
        return ",".join(str(item) for item in value)
    text = str(value or "?")
    try:
        parsed = json.loads(text.replace("'", '"'))
    except (ValueError, TypeError):
        return text
    if isinstance(parsed, list):
        return ",".join(str(item) for item in parsed)
    return text


def _slice_label(raw: dict[str, Any]) -> str:
    """Short human label for a slice in the run index (``file:line``)."""
    sink = raw.get("sink")
    if isinstance(sink, dict):
        return f"{sink.get('file', '?')}:{sink.get('line', '?')}"
    file = str(raw.get("sinkFile") or raw.get("sink") or "?")
    line = raw.get("sinkLine")
    return f"{file}:{line}" if line else file


def _report(result: PipelineResult) -> str:
    lines = [
        "# TIA Pipeline Report",
        "",
        f"- Rounds: {len(result.rounds)}",
        f"- Stop reason: {result.stop_reason}",
        "",
        "| Stage | Slice | Verdict |",
        "| --- | --- | --- |",
    ]
    for item in result.outcomes:
        lines.append(f"| {item.notes.get('stage', '')} | {item.slice_id} | {item.verdict} |")
    return "\n".join(lines)


def _finalize_task_finding(store: Any, item: dict[str, Any], inject: Any) -> None:
    """Write the finding as soon as the task's last injection item is archived.

    A run that is killed at the wall clock never reaches the end-of-run sweep,
    so a trigger that was proven but whose injections were still queued would
    otherwise leave no report at all.
    """
    task_id = str(item.get("task_id") or "")
    if not task_id or store.task_has_open_items(task_id):
        return
    if store.task_has_success(task_id):
        case_id = str(item.get("case_id") or getattr(inject, "case_id", "") or "")
        if case_id:
            finding_second_order(store, case_id)
        return
    trigger_case = str(item.get("trigger_case") or "")
    if trigger_case:
        finding_db_only(store, trigger_case)


def _close_unproven_tasks(store: Any, run_id: str, published: dict[str, str]) -> None:
    """Write the db-only finding for every task whose slices all failed."""
    successes: set[str] = set()
    for item in store.list_injection_queue(run_id=run_id):
        if item.get("verdict") in ("EXECUTABLE", "EXECUTED"):
            successes.add(str(item.get("task_id") or ""))
    for task_id, trigger_case in published.items():
        if not trigger_case or task_id in successes:
            continue
        finding_db_only(store, trigger_case)
