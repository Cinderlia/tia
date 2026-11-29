"""The score is the model's prior; the harness only pins confirmed sites."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest

from tia.cap.scoring import CONFIRMED_SCORE, band_of, batches, score_records
from tia.dom.pipeline import _score_loop, _score_seeded_slices


class FakeModel:
    def __init__(self, mapping: dict[str, Any] | None = None) -> None:
        self.mapping = mapping or {}
        self.calls = 0
        self.sizes: list[int] = []

    async def complete_json(self, system: str, user: str) -> dict[str, Any]:
        self.calls += 1
        payload = json.loads(user)
        candidates = payload["candidates"]
        self.sizes.append(len(candidates))
        scores = []
        for candidate in candidates:
            key = str(candidate.get("slice_id") or candidate.get("candidate_id") or "")
            if key in self.mapping:
                scores.append(
                    {
                        "slice_id": key,
                        "score": self.mapping[key],
                        "band": "likely",
                        "reason": "model reason",
                    }
                )
        return {"scores": scores}


class FakeStore:
    def __init__(self, rows: list[dict[str, Any]], history: dict[str, list[str]] | None = None) -> None:
        self.rows = rows
        self.history = history or {}
        self.scores: dict[str, tuple[int, list[str]]] = {}

    def list_slice_rows(self, run_id: str | None = None, **kwargs: Any) -> list[dict[str, Any]]:
        limit = int(kwargs.get("limit") or len(self.rows))
        return list(self.rows)[:limit]

    def verdict_history(self) -> dict[str, list[str]]:
        return dict(self.history)

    def learning_rows(self, key: str) -> list[dict[str, Any]]:
        return []

    def set_slice_score(
        self,
        slice_id: str,
        score: int,
        reasons: list[str],
        digest: dict[str, Any],
        *,
        scored_by: str = "",
    ) -> None:
        self.scores[slice_id] = (score, reasons)
        for row in self.rows:
            if row.get("id") == slice_id:
                row["scored_by"] = scored_by or "local"

    def get_slice(self, slice_id: str) -> dict[str, Any] | None:
        for row in self.rows:
            if row["id"] == slice_id:
                return row
        return None


class FakeQueueStore(FakeStore):
    """FakeStore with the two counters the bounded scoring loop needs."""

    def list_unscored_slices(self, run_id: str, *, limit: int = 25) -> list[dict[str, Any]]:
        return [
            row
            for row in self.rows
            if row.get("status") == "pending" and not row.get("scored_by")
        ][:limit]

    def count_pending_scores(self, run_id: str) -> tuple[int, int]:
        pending = [row for row in self.rows if row.get("status") == "pending"]
        scored = [row for row in pending if row.get("scored_by")]
        return len(scored), len(pending) - len(scored)


def _record(index: int, *, pad: int = 0) -> dict[str, Any]:
    prompt = {"slice_id": f"s{index}", "note": "x" * pad}
    return {
        "id": f"s{index}",
        "prompt": prompt,
        "fallback": {"score": 40, "reason": "prior"},
    }


def _raw(file: str = "a.php", line: int = 1) -> dict[str, Any]:
    return {
        "kind": "Xss",
        "sinkFile": file,
        "sinkLine": line,
        "sink": {"file": file, "line": line, "code": "echo $_GET['x'];"},
        "sources": [{"param": "x"}],
    }


def test_band_anchors() -> None:
    assert band_of(100) == "confirmed"
    assert band_of(85) == "likely"
    assert band_of(60) == "possible"
    assert band_of(35) == "weak"
    assert band_of(10) == "unlikely"


def test_batches_respect_item_and_char_limits() -> None:
    small = [_record(index) for index in range(30)]
    chunks = batches(small)
    assert [len(chunk) for chunk in chunks] == [25, 5]

    huge = _record(99, pad=31_000)
    chunks = batches([_record(1), huge, _record(2)])
    assert [len(chunk) for chunk in chunks] == [1, 1, 1]


@pytest.mark.asyncio
async def test_score_is_clamped_and_missing_ids_fall_back() -> None:
    model = FakeModel({"a": 140, "b": "not-a-number", "ghost": 50})
    records = [_record(1), _record(2), _record(3)]
    for record, key in zip(records, ["a", "b", "c"], strict=True):
        record["id"] = key
        record["prompt"]["slice_id"] = key
    results = await score_records(model, records)
    assert results["a"]["score"] == CONFIRMED_SCORE
    assert results["b"]["source"] == "local_prior"
    assert results["b"]["score"] == 40
    assert results["c"]["source"] == "local_prior"
    assert "ghost" not in results


@pytest.mark.asyncio
async def test_confirmed_site_is_pinned_without_a_model_call() -> None:
    store = FakeStore(
        [{"id": "s1", "slice": _raw("vulnerabilities/stored_xss/home.php", 61), "status": "pending", "order_mode": "second"}],
        {"vulnerabilities/stored_xss/home.php:61": ["EXECUTABLE"]},
    )
    model = FakeModel()
    scored = await _score_seeded_slices(store, "run-1", scorer=model)
    assert scored == 0
    assert model.calls == 0
    assert store.scores["s1"][0] == CONFIRMED_SCORE


@pytest.mark.asyncio
async def test_pending_slice_takes_the_model_score() -> None:
    store = FakeStore(
        [{"id": "s1", "slice": _raw(), "status": "pending", "order_mode": "second"}],
    )
    model = FakeModel({"s1": 77})
    scored = await _score_seeded_slices(store, "run-1", scorer=model)
    assert scored == 1
    assert model.calls == 1
    assert store.scores["s1"][0] == 77
    assert "77 (likely)" in store.scores["s1"][1][0]


@pytest.mark.asyncio
async def test_scoring_is_a_producer_not_a_prepass() -> None:
    rows = [
        {
            "id": f"s{index}",
            "slice": _raw(line=index + 1),
            "status": "pending",
            "order_mode": "second",
            "scored_by": "",
            "score": 50,
        }
        for index in range(3)
    ]
    store = FakeStore(rows)
    model = FakeModel({"s0": 70, "s1": 60, "s2": 50})
    first = await _score_seeded_slices(store, "run-1", scorer=model, limit=1)
    assert first == 1
    assert len(store.scores) == 1
    # unscored slices are still pending, so a consumer can lease them meanwhile
    assert all(row["status"] == "pending" for row in rows)
    second = await _score_seeded_slices(store, "run-1", scorer=model, limit=1)
    assert second == 1
    assert len(store.scores) == 2


async def test_scoring_loop_stops_at_its_lookahead_window() -> None:
    rows = [
        {
            "id": f"s{index}",
            "slice": _raw(line=index + 1),
            "status": "pending",
            "order_mode": "second",
            "scored_by": "",
            "score": 50,
        }
        for index in range(8)
    ]
    store = FakeQueueStore(rows)
    model = FakeModel({f"s{index}": 70 for index in range(8)})
    stop = asyncio.Event()
    task = asyncio.create_task(
        _score_loop(store, "run-1", model, stop, batch=2, window=2)
    )
    await asyncio.sleep(0.15)
    stop.set()
    await asyncio.wait_for(task, timeout=2)
    # One batch fills the window; the loop must not sprint through the queue.
    assert model.calls == 1
    assert len(store.scores) == 2
    scored, unscored = store.count_pending_scores("run-1")
    assert (scored, unscored) == (2, 6)

    # A consumer drains the head, which opens room for exactly one more batch.
    for row in rows[:2]:
        row["status"] = "executed"
    stop = asyncio.Event()
    task = asyncio.create_task(
        _score_loop(store, "run-1", model, stop, batch=2, window=2)
    )
    await asyncio.sleep(0.15)
    stop.set()
    await asyncio.wait_for(task, timeout=2)
    assert model.calls == 2
    assert len(store.scores) == 4


def test_rubric_scores_second_order_for_read_reachability() -> None:
    from tia.cap.scoring import RUBRIC

    flat = " ".join(RUBRIC.split())
    assert "reachability of the read side" in flat
    assert "never lower a second-order slice" in flat
