from __future__ import annotations

from typing import Any

import pytest

from tia.dom import inject as inject_mod
from tia.dom.trigger import StageRecord


class FakeKernel:
    async def call(self, tool: str, arguments: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        return {"status": 200, "body": ""}


@pytest.mark.anyio
async def test_constraint_chain_sends_the_template_values_verbatim(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, Any] = {}

    async def fake_i1(**kwargs: Any) -> tuple[dict[str, Any], list[str], str, str, dict[str, Any]]:
        return {}, [], "", "source text", {}

    async def fake_i2(**kwargs: Any) -> tuple[list[Any], list[str], dict[str, str], str, str]:
        kwargs["notes"]["request_template"] = {
            "method": "GET",
            "url": "http://app.test/admin/x.php",
            "query": {"action": "approve", "id": "57"},
            "params": {},
            "account": "admin",
        }
        return [], [], {}, "http://app.test/admin/x.php", ""

    async def fake_action(kernel: Any, **kwargs: Any) -> dict[str, Any]:
        seen["request"] = kwargs["request"]
        return {
            "executed": True,
            "queries": [
                {
                    "sql": "UPDATE t SET c = 1 WHERE id = 57",
                    "write": True,
                    "affected_rows": 1,
                }
            ],
            "response": {"status": 302, "final_url": "http://app.test/admin/x.php", "body": ""},
            "error": "",
            "feedback": "",
        }

    monkeypatch.setattr(inject_mod, "_stage_i1_write_path", fake_i1)
    monkeypatch.setattr(inject_mod, "_stage_i2_entry", fake_i2)
    monkeypatch.setattr(inject_mod, "_run_constraint_action", fake_action)

    notes: dict[str, Any] = {}
    stages: list[StageRecord] = []
    applied = await inject_mod._apply_constraint_via_entry(
        kernel=FakeKernel(),  # type: ignore[arg-type]
        case_id="case-1",
        base_url="http://app.test",
        constraint={
            "constraint_id": "i0.5-1",
            "table": "t",
            "column": "c",
            "value": "1",
            "requirement": "the row with id 57 must be approved",
        },
        read_point=None,
        target={},
        tag="tg",
        notes=notes,
        stages=stages,
        accounts=[],
        write_slice={
            "slice_id": "s1",
            "sinkFile": "admin/act.php",
            "sinkLine": 14,
            "params": ["action", "id"],
        },
    )

    assert applied["ok"] is True
    assert seen["request"]["params"] == {"action": "approve", "id": "57"}
    assert not [stage for stage in stages if stage.stage == "I3"]
    assert any(stage.stage == "I5" and stage.ok for stage in stages)


def test_constraint_brief_keeps_the_row_and_action_i0_5_wrote() -> None:
    brief = inject_mod._constraint_brief(
        {
            "requirement": "testimonials_status must equal 1 for the row",
            "table": "testimonials",
            "column": "testimonials_status",
            "wanted": "1",
            "why": "row 89 currently has testimonials_status='0'",
            "action": "GET admin/testimonials.php?action=set_flag&tID=89&flag=1",
        }
    )
    assert "requirement" not in brief
    assert "row 89 currently has" in brief
    assert "tID=89" in brief
