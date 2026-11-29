"""The payload is designed by the model; the tag slot is checked locally."""

from __future__ import annotations

from typing import Any

import pytest

from tia.cap.payload_plan import chain_context, plan_payload
from tia.cap.tags import TAG_SLOT


class FakeModel:
    def __init__(self, reply: dict[str, Any]) -> None:
        self.reply = reply
        self.calls: list[tuple[str, str]] = []

    async def complete_json(self, system: str, user: str) -> dict[str, Any]:
        self.calls.append((system, user))
        return self.reply


@pytest.mark.asyncio
async def test_a_payload_with_the_slot_is_accepted() -> None:
    model = FakeModel({"payload": f"</a><script>alert('{TAG_SLOT}')</script>", "why": "close the anchor"})
    payload, reason = await plan_payload(
        model,  # type: ignore[arg-type]
        sink_code="echo $row['text']",
        context_kind="html_text",
        chain_html="<a href=\"/x\">out</a>",
        length_budget=120,
        failure="rendered inside an anchor attribute",
    )
    assert payload and TAG_SLOT in payload
    assert reason == "close the anchor"
    assert "rendered inside an anchor attribute" in model.calls[0][1]


@pytest.mark.asyncio
async def test_a_payload_without_the_slot_is_rejected() -> None:
    model = FakeModel({"payload": "<script>alert(1)</script>"})
    payload, reason = await plan_payload(model, sink_code="echo $x")  # type: ignore[arg-type]
    assert payload == ""
    assert "marker" in reason


@pytest.mark.asyncio
async def test_a_payload_over_the_budget_is_rejected() -> None:
    model = FakeModel({"payload": f"<script>alert('{TAG_SLOT}')</script>"})
    payload, _ = await plan_payload(
        model,  # type: ignore[arg-type]
        sink_code="echo $x",
        length_budget=10,
    )
    assert payload == ""


@pytest.mark.asyncio
async def test_no_model_means_no_plan() -> None:
    payload, reason = await plan_payload(None, sink_code="echo $x")
    assert payload == "" and reason


def test_chain_context_prefers_the_latest_snapshot() -> None:
    notes = {
        "read_snapshots": [{"chain_html": "<a>first</a>"}, {"chain_html": "<a>last</a>"}],
    }
    assert "last" in chain_context(notes)
