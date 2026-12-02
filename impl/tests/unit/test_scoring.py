"""The score is the model's prior; the harness only pins confirmed sites."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest

from tia.cap.scoring import (
    CONFIRMED_SCORE,
    DIRECT_PROMPT,
    SECOND_PROMPT,
    band_of,
    batches,
    prompt_for,
    score_records,
)
from tia.dom.pipeline import _produce_loop, _take_batch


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
async def test_score_is_clamped_and_a_silent_model_leaves_the_id_out() -> None:
    model = FakeModel({"a": 140, "b": "not-a-number", "ghost": 50})
    records = [_record(1), _record(2), _record(3)]
    for record, key in zip(records, ["a", "b", "c"], strict=True):
        record["id"] = key
        record["prompt"]["slice_id"] = key
        record.pop("fallback", None)
    results = await score_records(model, records)
    assert results["a"]["score"] == CONFIRMED_SCORE
    # No local fallback: an id the model never scored stays missing.
    assert "b" not in results
    assert "c" not in results
    assert "ghost" not in results


class FakeProducerStore:
    """The slice queue as the producer sees it: enqueue is the only write."""

    def __init__(self) -> None:
        self.rows: list[dict[str, Any]] = []
        self.history: dict[str, list[str]] = {}

    def verdict_history(self) -> dict[str, list[str]]:
        return dict(self.history)

    def learning_rows(self, key: str) -> list[dict[str, Any]]:
        return []

    def count_pending(self, run_id: str) -> int:
        return len(self.rows)

    def enqueue_slice(
        self,
        run_id: str,
        raw: dict[str, Any],
        *,
        order_mode: str,
        score: int,
        reasons: list[str],
        digest: dict[str, Any],
        scored_by: str = "llm",
    ) -> str:
        slice_id = f"enq-{len(self.rows)}"
        self.rows.append(
            {
                "id": slice_id,
                "slice": raw,
                "order_mode": order_mode,
                "score": score,
                "reasons": reasons,
                "scored_by": scored_by,
                "status": "pending",
            }
        )
        return slice_id


def _source(kind: str, line: int) -> tuple[dict[str, Any], str]:
    raw = _raw(line=line)
    raw["kind"] = kind
    return raw, "second"


@pytest.mark.asyncio
async def test_a_confirmed_site_is_enqueued_without_a_model_call() -> None:
    store = FakeProducerStore()
    store.history["a.php:1"] = ["EXECUTABLE"]
    model = FakeModel()

    enqueued = await _produce_loop(
        store,
        "run-1",
        [_source("Xss", 1)],
        scorer=model,
        stop=asyncio.Event(),
        deadline=float("inf"),
    )

    assert enqueued == 1
    assert model.calls == 0
    assert store.rows[0]["score"] == CONFIRMED_SCORE
    assert store.rows[0]["scored_by"] == "history"


@pytest.mark.asyncio
async def test_an_unscored_slice_never_enters_the_queue() -> None:
    store = FakeProducerStore()
    model = FakeModel()  # returns no scores at all

    enqueued = await _produce_loop(
        store,
        "run-1",
        [_source("Xss", 1)],
        scorer=model,
        stop=asyncio.Event(),
        deadline=float("inf"),
    )

    assert enqueued == 0
    assert store.rows == []
    assert model.calls == 3  # retried, then dropped


@pytest.mark.asyncio
async def test_a_scored_slice_is_enqueued_with_the_model_score() -> None:
    store = FakeProducerStore()
    model = FakeModel({"pending-0-a.php-1": 77})

    enqueued = await _produce_loop(
        store,
        "run-1",
        [_source("Xss", 1)],
        scorer=model,
        stop=asyncio.Event(),
        deadline=float("inf"),
    )

    assert enqueued == 1
    assert store.rows[0]["score"] == 77
    assert store.rows[0]["scored_by"] == "llm"


def test_a_batch_cycles_the_kinds_and_fills_the_count_limit() -> None:
    pending = [
        _source("Xss", 1),
        _source("SqlInjection", 2),
        _source("Xss", 3),
        _source("SqlRead", 4),
        _source("Xss", 5),
    ]

    batch, rest = _take_batch(pending, limit=5)

    assert [raw["sinkLine"] for raw, _ in batch] == [1, 2, 4, 3, 5]
    assert rest == []


def test_a_batch_stops_at_the_count_limit() -> None:
    pending = [_source("Xss", index) for index in range(40)]

    batch, rest = _take_batch(pending, limit=25)

    assert len(batch) == 25
    assert len(rest) == 15


def test_the_order_mode_selects_the_evidence_list_only() -> None:
    assert prompt_for({"order_mode": "second"}) is SECOND_PROMPT
    assert prompt_for({"order_mode": "direct"}) is DIRECT_PROMPT
    assert prompt_for({"order_mode": "second", "kind": "SqlRead"}) is SECOND_PROMPT
    assert prompt_for({"order_mode": "direct", "kind": "Xss"}) is DIRECT_PROMPT
    assert DIRECT_PROMPT != SECOND_PROMPT
