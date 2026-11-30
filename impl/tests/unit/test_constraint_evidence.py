"""The constraint action reports what ran, not just what the page answered."""

from __future__ import annotations

from typing import Any

from tia.dom.inject import _run_constraint_action


class _Kernel:
    def __init__(self, result: Any) -> None:
        self.result = result
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def call(self, tool: str, arguments: dict[str, Any]) -> Any:
        self.calls.append((tool, arguments))
        if tool == "probe_run":
            if isinstance(self.result, Exception):
                raise self.result
            return self.result
        return {}


async def test_a_reached_write_point_reports_its_statement() -> None:
    kernel = _Kernel(
        {
            "status": 200,
            "queries": [
                {
                    "sql": "UPDATE testimonials SET testimonials_status = 1 "
                    "WHERE testimonials_id = 56",
                    "write": {"table": "testimonials"},
                }
            ],
        }
    )

    evidence = await _run_constraint_action(
        kernel,
        case_id="case-1234",
        point={"file": "admin/set_flag.php", "line": 14},
        request={"method": "GET", "url": "http://site/admin.php", "params": {"flag": "1"}},
        notes={},
    )

    assert evidence["executed"] is True
    assert "UPDATE testimonials" in evidence["queries"][0]["sql"]
    tools = [name for name, _ in kernel.calls]
    assert tools == ["probe_arm", "probe_run", "probe_disarm"]
    assert kernel.calls[0][1]["targets"] == [
        {"file": "admin/set_flag.php", "line": 14}
    ]


async def test_a_missed_write_point_is_reported_as_not_executed() -> None:
    kernel = _Kernel({"status": 200, "final_url": "http://site/admin.php", "queries": []})

    evidence = await _run_constraint_action(
        kernel,
        case_id="case-1234",
        point={"file": "admin/set_flag.php", "line": 14},
        request={"method": "GET", "url": "http://site/admin.php", "params": {}},
        notes={},
    )

    assert evidence["executed"] is False
    assert evidence["queries"] == []
    assert evidence["error"] == ""


async def test_a_failed_probe_arms_and_disarms_anyway() -> None:
    from tia.schemas.envelope import ErrorCode, ToolError

    kernel = _Kernel(ToolError(ErrorCode.BAD_ARGS, "probe_run: bad url"))

    evidence = await _run_constraint_action(
        kernel,
        case_id="case-1234",
        point={"file": "admin/set_flag.php", "line": 14},
        request={"method": "GET", "url": "not-a-url"},
        notes={},
    )

    assert evidence["executed"] is False
    assert "action request failed" in evidence["error"]
    tools = [name for name, _ in kernel.calls]
    assert tools == ["probe_arm", "probe_run", "probe_disarm"]
