"""Replay a saved trigger result into pairing and injection.

The normal pipeline spends most of its time proving the read page again.
During development that is wasted work: ``tia-agent trigger --result-out``
writes the proof (slice, verdict, notes) to JSON, and this module feeds it
straight to pairing and the inject workers.  It is a development back door,
not a second product path: the same build_pairing_queue and the same inject
worker handle the work, only the trigger step is skipped.
"""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Any

from tia.dom.lanes import publish_pairing, start_workers
from tia.dom.pairing_agent import (
    LlmPairingConfig,
    PairingConfig,
    build_llm_queue,
    build_pairing_queue,
)
from tia.inf.navi import split_sink_ref
from tia.inf.reports import RunReports


def load_saved(path: str | Path) -> dict[str, Any]:
    """Read and check a trigger result file written by ``trigger --result-out``."""

    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("trigger result file must be a JSON object")
    results = data.get("results")
    if not isinstance(results, list) or not results:
        raise ValueError("trigger result file needs a non-empty 'results' list")
    for index, item in enumerate(results):
        if not isinstance(item, dict) or not isinstance(item.get("slice"), dict):
            raise ValueError(f"results[{index}] needs a 'slice' object")
        if not str(item.get("verdict") or ""):
            raise ValueError(f"results[{index}] needs a 'verdict'")
    return data


async def run_saved_trigger(
    store: Any,
    saved: dict[str, Any],
    write_slices: list[dict[str, Any]],
    *,
    run_id: str,
    base_url: str,
    payload_base: str = "<script>alert(1)</script>",
    budget: int = 120,
    queue_cap: int = 10,
    inject_workers: int = 2,
    timeout_sec: float = 600.0,
    inject_client: Any | None = None,
    reader: Any | None = None,
    scorer: Any | None = None,
    pair_only: bool = False,
) -> dict[str, Any]:
    """Pair every saved proof with the write slices, then drain the inject queue."""

    from tia.dom.pipeline import _reader  # noqa: PLC0415

    reader = reader if reader is not None else _reader()
    reports = RunReports(store, run_id)
    outcomes: list[Any] = []
    queued = 0
    for index, item in enumerate(saved["results"]):
        verdict = str(item.get("verdict") or "")
        residue = item.get("residue")
        if verdict != "EXECUTED" or (residue or 0) != 0:
            raise ValueError(
                f"the saved trigger is not a clean proof: verdict={verdict} residue={residue}"
            )
        raw = dict(item["slice"])
        sink_ref = raw.get("sink")
        if isinstance(sink_ref, str) and sink_ref.strip() and not raw.get("sinkFile"):
            sink_file, sink_line, _code = split_sink_ref(sink_ref)
            raw["sinkFile"] = sink_file
            raw["sinkLine"] = sink_line
        ids = store.seed_slices(run_id, [raw], order_mode="second")
        if not ids:
            raise ValueError("the saved trigger slice could not be stored")
        slice_id = ids[0]
        case_id = str(item.get("case_id") or "")
        store.archive_slice(slice_id, "EXECUTED", case_id=case_id)
        proven = store.get_slice(slice_id)
        pair_run_id = f"{run_id}-pair-{index}"
        notes = dict(item.get("notes") or {})
        if scorer is not None:
            pairing = await build_llm_queue(
                store,
                pair_run_id,
                write_slices,
                [proven] if proven is not None else [],
                model=scorer,
                notes=notes,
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
        queued += publish_pairing(
            store,
            run_id=run_id,
            task_id=pair_run_id,
            trigger_case=case_id,
            pairing=pairing,
            notes=notes,
            base_url=base_url,
            payload_base=payload_base,
        )
    if not queued:
        return {"queue_items": 0, "outcomes": [], "stop_reason": "NO_INJECTION_CANDIDATE"}
    if pair_only:
        return {"queue_items": queued, "outcomes": [], "stop_reason": "PAIR_ONLY"}

    deadline = time.monotonic() + max(timeout_sec, 0.0)
    stop, tasks = start_workers(
        store,
        run_id,
        workers=inject_workers,
        deadline=deadline,
        base_url=base_url,
        payload_base=payload_base,
        budget=budget,
        inject_client=inject_client,
        reader=reader,
        reports=reports,
        outcomes=outcomes,
    )
    timed_out = True
    while time.monotonic() < deadline:
        if (
            store.count_pending_injections(run_id) == 0
            and store.count_active_injections(run_id) == 0
        ):
            timed_out = False
            break
        await asyncio.sleep(0.5)
    stop.set()
    await asyncio.gather(*tasks, return_exceptions=True)
    return {
        "queue_items": queued,
        "outcomes": outcomes,
        "stop_reason": "TIMEOUT" if timed_out else "DONE",
    }
