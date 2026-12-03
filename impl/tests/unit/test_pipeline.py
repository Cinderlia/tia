"""Pipeline loop: a failed chain stops downstream stages but not the main loop."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from tia.dom import pipeline as pipeline_mod
from tia.dom.pipeline import run_pipeline
from tia.inf.store import Store
from tia.orch.kernel import ToolCallError


class _StubScorer:
    """Scores every candidate so the producer has something to enqueue."""

    async def complete_json(self, system: str, user: str) -> dict[str, Any]:
        payload = json.loads(user)
        return {
            "scores": [
                {
                    "slice_id": candidate.get("slice_id"),
                    "score": 80,
                    "band": "likely",
                    "reason": "stub",
                }
                for candidate in payload.get("candidates", [])
            ]
        }


@pytest.fixture(autouse=True)
def _stub_scorer(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pipeline_mod, "_default_scorer", lambda: _StubScorer())


class _Result:
    def __init__(self, verdict: str, residue: int = 0) -> None:
        self.verdict = verdict
        self.residue = residue
        self.case_id = "case-1"
        self.trace: list[Any] = []
        self.stages: list[Any] = []
        self.notes: dict[str, Any] = {}


def _trigger_slices(n: int) -> list[dict[str, Any]]:
    return [
        {
            "kind": "xss",
            "sinkFile": "app/view.php",
            "sinkLine": 61 + index,
            "sinkCode": "select comment from comments",
            "params": ["msg"],
        }
        for index in range(n)
    ]


def _write_slices() -> list[dict[str, Any]]:
    return [
        {
            "kind": "xss",
            "sinkFile": "app/view.php",
            "sinkLine": 20,
            "sinkCode": "insert into comments (comment) values (:comment)",
            "params": ["msg"],
        }
    ]


@pytest.mark.asyncio
async def test_failed_trigger_skips_downstream_but_loop_continues(
    tmp_path: Path, monkeypatch: Any
) -> None:
    store = Store(tmp_path / "tia.db")
    verdicts = ["READ_NOT_REFLECTED", "EXECUTED", "EXECUTED"]
    injected: list[str] = []

    async def fake_trigger(raw: dict[str, Any], **kwargs: Any) -> _Result:
        if kwargs.get("feedback"):
            # A rollback retry keeps the same verdict here; the loop still moves on.
            return _Result("READ_NOT_REFLECTED")
        return _Result(verdicts.pop(0) if verdicts else "EXECUTED")

    async def fake_inject(raw: dict[str, Any], **kwargs: Any) -> _Result:
        injected.append("inject")
        return _Result("EXECUTABLE")

    monkeypatch.setattr(pipeline_mod, "run_trigger", fake_trigger)
    monkeypatch.setattr(pipeline_mod, "run_inject", fake_inject)

    result = await run_pipeline(
        store,
        trigger_run_id="run-1",
        trigger_slices=_trigger_slices(3),
        write_slices=_write_slices(),
        base_url="http://x/",
        timeout_sec=30,
        queue_cap=5,
    )

    assert result.stop_reason == "EXHAUSTED"
    # The failed round does not stop the loop; the next slice still runs, and
    # the two remaining slices of the same read site close with that success.
    assert len(result.rounds) == 3
    assert result.rounds[0]["stopped_at"] == "trigger"
    assert result.rounds[0]["injections"] == []
    # The inject lane is now async: all trigger slices are leased, and the
    # successful one publishes a task for the workers.
    assert injected
    assert any(round_["queue_items"] for round_ in result.rounds)


@pytest.mark.asyncio
async def test_timeout_stops_the_loop(tmp_path: Path, monkeypatch: Any) -> None:
    store = Store(tmp_path / "tia.db")

    async def fake_trigger(raw: dict[str, Any], **kwargs: Any) -> _Result:  # pragma: no cover
        raise AssertionError("trigger must not run when the budget is exhausted")

    monkeypatch.setattr(pipeline_mod, "run_trigger", fake_trigger)

    result = await run_pipeline(
        store,
        trigger_run_id="run-2",
        trigger_slices=_trigger_slices(2),
        write_slices=_write_slices(),
        base_url="http://x/",
        timeout_sec=0,
    )
    assert result.stop_reason == "TIMEOUT"
    assert result.rounds == []


@pytest.mark.asyncio
async def test_slice_error_is_recorded_and_skipped(tmp_path: Path, monkeypatch: Any) -> None:
    from tia.schemas.envelope import Envelope, ErrorBody, ErrorCode

    store = Store(tmp_path / "tia.db")
    calls = {"n": 0}

    async def fake_trigger(raw: dict[str, Any], **kwargs: Any) -> _Result:
        calls["n"] += 1
        if calls["n"] == 1:
            envelope = Envelope.failure(
                tool="db_schema",
                profile="main",
                error=ErrorBody(code=ErrorCode.NOT_FOUND, message="no table"),
            )
            raise ToolCallError("db_schema", envelope)
        return _Result("READ_NOT_REFLECTED")

    monkeypatch.setattr(pipeline_mod, "run_trigger", fake_trigger)

    result = await run_pipeline(
        store,
        trigger_run_id="run-3",
        trigger_slices=_trigger_slices(2),
        write_slices=_write_slices(),
        base_url="http://x/",
        timeout_sec=30,
    )
    assert result.stop_reason == "EXHAUSTED"
    assert result.rounds[0]["stopped_at"] == "error"
    assert result.rounds[1]["trigger_verdict"] == "READ_NOT_REFLECTED"



@pytest.mark.asyncio
async def test_direct_round_dispatches_a_sql_read_slice_to_the_prover(
    tmp_path: Path, monkeypatch: Any
) -> None:
    store = Store(tmp_path / "tia.db")
    calls: list[str] = []

    async def fake_prover(raw: dict[str, Any], **kwargs: Any) -> _Result:
        calls.append("prover")
        return _Result("EXECUTED")

    async def fake_direct(raw: dict[str, Any], **kwargs: Any) -> _Result:
        calls.append("direct")
        return _Result("EXECUTED")

    monkeypatch.setattr("tia.dom.request_prover.run_request_prover", fake_prover)
    monkeypatch.setattr(pipeline_mod, "run_direct", fake_direct)

    result = await run_pipeline(
        store,
        "run-sqlread",
        [],
        [],
        base_url="http://127.0.0.1/xvwa/",
        mode="direct",
        direct_slices=[
            {
                "kind": "SqlRead",
                "sinkFile": "vulnerabilities/sqli/home.php",
                "sinkLine": 61,
                "sinkCode": "select * from caffaine where itemid = :item",
                "params": ["item"],
            }
        ],
        timeout_sec=5,
    )

    assert calls == ["prover"]
    assert result.outcomes[0].verdict == "EXECUTED"


@pytest.mark.asyncio
async def test_lock_timeout_goes_back_to_the_slice_queue(
    tmp_path: Path, monkeypatch: Any
) -> None:
    store = Store(tmp_path / "tia.db")

    async def fake_trigger(raw: dict[str, Any], **kwargs: Any) -> _Result:
        return _Result("LOCK_TIMEOUT")

    monkeypatch.setattr(pipeline_mod, "run_trigger", fake_trigger)

    result = await run_pipeline(
        store,
        trigger_run_id="run-1",
        trigger_slices=_trigger_slices(1),
        write_slices=_write_slices(),
        base_url="http://x/",
        timeout_sec=30,
        max_slices=1,
    )
    rows = store.list_slice_rows(run_id="run-1")
    assert rows and rows[0]["status"] == "pending"
    assert result.outcomes == []
    assert result.rounds and result.rounds[0]["stopped_at"] == "retry"
    assert result.rounds[0]["trigger_verdict"] == "LOCK_TIMEOUT"


@pytest.mark.asyncio
async def test_a_crashing_round_does_not_kill_the_consumer(
    tmp_path: Path, monkeypatch: Any
) -> None:
    store = Store(tmp_path / "tia.db")
    calls = {"n": 0}

    async def fake_trigger(raw: dict[str, Any], **kwargs: Any) -> _Result:
        calls["n"] += 1
        if calls["n"] == 1:
            # Not a tool error: nothing below the consumer can classify it.
            raise RuntimeError("boom")
        return _Result("EXECUTED")

    monkeypatch.setattr(pipeline_mod, "run_trigger", fake_trigger)

    result = await run_pipeline(
        store,
        trigger_run_id="run-1",
        trigger_slices=_trigger_slices(2),
        write_slices=_write_slices(),
        base_url="http://x/",
        timeout_sec=30,
        max_slices=2,
    )
    assert calls["n"] >= 2
    assert any(row.get("stopped_at") == "exception" for row in result.rounds)
    assert [outcome.verdict for outcome in result.outcomes] == ["EXECUTED"]

@pytest.mark.asyncio
async def test_a_slice_that_kept_failing_is_parked_not_judged(tmp_path: Path) -> None:
    store = Store(tmp_path / "tia.db")
    from tia.dom.main import seed_queue

    seed_queue(store, "run-1", _trigger_slices(1), order_mode="second")
    leased = store.next_slice(run_id="run-1")
    assert leased is not None
    leased = dict(leased, attempts=3)

    pipeline_mod._settle_slice(store, leased, "LOCK_TIMEOUT")

    row = store.list_slice_rows(run_id="run-1")[0]
    assert row["status"] == "deferred"
    assert row["verdict"] == "PENDING"


def test_drain_timeout_covers_the_soft_deadline() -> None:
    import time

    from tia.dom.pipeline import _drain_timeout

    now = time.monotonic()
    assert _drain_timeout(now + 100.0, 5.0) >= 100.0
    parked = _drain_timeout(now - 50.0, 5.0)
    assert 5.0 <= parked < 6.5


def test_an_impossible_path_is_never_retried() -> None:
    from tia.dom.pipeline import _should_retry_direct

    assert _should_retry_direct("INFEASIBLE", writes_database=True) is False
    assert _should_retry_direct("REFLECTED_INERT", writes_database=True) is True
    assert _should_retry_direct("REFLECTED_INERT", writes_database=False) is False
