"""Idle inject capacity can run extra trigger consumers, but only half of it."""

from __future__ import annotations

import asyncio

import pytest

from tia.dom.pipeline import _LendingPool


class FakeStore:
    def __init__(self) -> None:
        self.injections = 0
        self.slices = 1

    def count_pending_injections(self, run_id: str | None = None) -> int:
        return self.injections

    def count_pending(self, run_id: str, order_mode: str | None = None) -> int:
        return self.slices


class Workers:
    def __init__(self) -> None:
        self.tasks: list[asyncio.Task[None]] = []
        self.release = asyncio.Event()

    def spawn(self) -> asyncio.Task[None]:
        async def work() -> None:
            await self.release.wait()

        task = asyncio.create_task(work())
        self.tasks.append(task)
        return task


@pytest.mark.asyncio
async def test_lends_half_of_the_inject_quota() -> None:
    store = FakeStore()
    workers = Workers()
    base = [asyncio.create_task(asyncio.sleep(30))]
    pool = _LendingPool(
        store=store,  # type: ignore[arg-type]
        run_id="run",
        base=base,
        spawn=workers.spawn,
        inject_workers=4,
    )
    running = asyncio.create_task(pool.run())
    await asyncio.sleep(1.2)
    assert pool.peak == 2
    assert len(workers.tasks) == 2
    workers.release.set()
    base[0].cancel()
    await asyncio.gather(running, return_exceptions=True)
    assert pool.returned == 2


@pytest.mark.asyncio
async def test_a_pending_injection_stops_new_lending_but_never_cancels() -> None:
    store = FakeStore()
    workers = Workers()
    base = [asyncio.create_task(asyncio.sleep(30))]
    pool = _LendingPool(
        store=store,  # type: ignore[arg-type]
        run_id="run",
        base=base,
        spawn=workers.spawn,
        inject_workers=4,
    )
    running = asyncio.create_task(pool.run())
    await asyncio.sleep(1.2)
    assert pool.active == 2
    store.injections = 1
    await asyncio.sleep(1.2)
    # The borrowed consumers are still working; nothing took them away.
    assert pool.active == 2
    assert not workers.tasks[0].cancelled()
    workers.release.set()
    await asyncio.sleep(0.8)
    assert pool.active == 0
    assert pool.returned == 2
    assert pool.lent == 2
    base[0].cancel()
    await asyncio.gather(running, return_exceptions=True)


@pytest.mark.asyncio
async def test_one_inject_worker_has_nothing_to_lend() -> None:
    store = FakeStore()
    workers = Workers()
    base = [asyncio.create_task(asyncio.sleep(30))]
    pool = _LendingPool(
        store=store,  # type: ignore[arg-type]
        run_id="run",
        base=base,
        spawn=workers.spawn,
        inject_workers=1,
    )
    running = asyncio.create_task(pool.run())
    await asyncio.sleep(1.2)
    assert pool.peak == 0
    assert workers.tasks == []
    base[0].cancel()
    await asyncio.gather(running, return_exceptions=True)
