"""The per-stage usage report survives a budget reset."""

from __future__ import annotations

from typing import Any

from tia.orch.kernel import Kernel
from tia.schemas.envelope import Envelope


class _Client:
    async def call(self, tool: str, arguments: dict[str, Any]) -> Envelope:
        return Envelope.success(tool=tool, profile="inject", data={})


async def test_usage_keeps_every_stage_across_a_reset() -> None:
    kernel = Kernel(profile="inject", budget=10, client=_Client())

    await kernel.call("source_read", {}, charge=True, stage="I2 locate write page")
    await kernel.call("source_grep", {}, charge=True, stage="I2 locate write page")
    kernel.reset_budget()
    await kernel.call("source_grep", {}, charge=True, stage="I0.5 extra constraints")

    report = kernel.usage_report()
    assert report["by_stage"] == {"I2 locate write page": 2, "I0.5 extra constraints": 1}
    assert report["total"] == 3
    assert report["phase_by_stage"] == {"I0.5 extra constraints": 1}
    assert report["used"] == 1
