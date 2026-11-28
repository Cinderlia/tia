"""Idle inject capacity is lent to trigger and returned one credit at a time."""

from __future__ import annotations

import asyncio

import pytest

from tia.dom.pipeline import _BorrowPool


class FakeStore:
    def __init__(self, *, injections: int = 0, pending: int = 1) -> None:
        self.injections = injections
        self.pending = pending

    def count_pending_injections(self, run_id: str) -> int:
        return self.injections

    def count_active_injections(self, run_id: str) -> int:
        return self.injections

    def count_pending(self, run_id: str) -> int:
        return self.pending


def make_pool(store: FakeStore, *, limit: int = 2, gate: asyncio.Event | None = None,
              started: list[int] | None = None) -> _BorrowPool:
    async def factory() -> None:
        if started is not None:
            started.append(1)
        if gate is not None:
            await gate.wait()

    return _BorrowPool(store=store, run_id="run", limit=limit, factory=factory)


@pytest.mark.asyncio
async def test_lend_only_while_inject_is_idle() -> None:
    busy = make_pool(FakeStore(injections=1, pending=3))
    assert busy.lend() is False
    idle = make_pool(FakeStore(injections=0, pending=3))
    assert idle.lend() is True
    await idle.close()
    empty = make_pool(FakeStore(injections=0, pending=0))
    assert empty.lend() is False


@pytest.mark.asyncio
async def test_the_limit_caps_the_borrowed_consumers() -> None:
    gate = asyncio.Event()
    started: list[int] = []
    pool = make_pool(FakeStore(pending=9), limit=2, gate=gate, started=started)
    assert pool.lend() is True
    assert pool.lend() is True
    assert pool.lend() is False
    gate.set()
    await pool.close()
    assert len(started) == 2
    assert pool.stats()["peak"] == 2


@pytest.mark.asyncio
async def test_a_trigger_round_end_returns_one_credit() -> None:
    gate = asyncio.Event()
    store = FakeStore(injections=0, pending=5)
    pool = make_pool(store, limit=2, gate=gate)
    assert pool.lend() is True
    store.injections = 1
    pool.on_trigger_round_end()
    assert pool.stats()["returned"] == 1
    assert pool.take_credit() is True
    assert pool.take_credit() is False
    gate.set()
    await pool.close()


@pytest.mark.asyncio
async def test_only_one_credit_is_outstanding_per_round() -> None:
    gate = asyncio.Event()
    store = FakeStore(injections=0, pending=5)
    pool = make_pool(store, limit=2, gate=gate)
    assert pool.lend() is True
    store.injections = 1
    pool.on_trigger_round_end()
    pool.on_trigger_round_end()
    assert pool.stats()["returned"] == 1
    gate.set()
    await pool.close()


@pytest.mark.asyncio
async def test_nothing_is_returned_while_inject_is_idle() -> None:
    gate = asyncio.Event()
    pool = make_pool(FakeStore(injections=0, pending=5), limit=1, gate=gate)
    assert pool.lend() is True
    pool.on_trigger_round_end()
    assert pool.stats()["returned"] == 0
    gate.set()
    await pool.close()
