"""Constraint steps: a read predicate is replayed through the action that sets it."""

from __future__ import annotations

from typing import Any

import pytest

from tia.dom.constraint_steps import replay

pytestmark = pytest.mark.asyncio

READ_SRC = (
    "SELECT t.testimonials_id, t.date_added, td.testimonials_text FROM testimonials t "
    "LEFT JOIN testimonials_description td ON t.testimonials_id = td.testimonials_id "
    "WHERE t.testimonials_status = 1 ORDER BY t.date_added DESC"
)
WRITE_SRC = (
    "if (isset($_GET['tID'], $_GET['flag'])) {\n"
    "  $db->query(\"UPDATE testimonials SET testimonials_status = \" . (int)$_GET['flag']"
    " . \" WHERE testimonials_id = \" . (int)$_GET['tID']);\n"
    "}"
)


class FakeCall:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.status = "0"

    async def __call__(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        self.calls.append((name, arguments))
        if name == "source_grep":
            return {"hits": [{"file": "includes/modules/content/testimonials/cm_t_list.php", "line": 26}]}
        if name == "source_read":
            if "set_flag" in str(arguments.get("file")):
                return {
                    "lines": [
                        {"n": 12 + offset, "text": line}
                        for offset, line in enumerate(WRITE_SRC.splitlines())
                    ]
                }
            return {"lines": [{"n": 26, "text": READ_SRC}]}
        if name == "db_read":
            return {
                "rows": [
                    {
                        "testimonials_id": 7,
                        "testimonials_text": "ab12",
                        "testimonials_status": self.status,
                        "v": self.status,
                    }
                ]
            }
        if name == "probe_run":
            self.status = "1"
            return {"http": {"status": 302, "html": ""}, "queries": [{"affected_rows": 1}]}
        if name == "probe_arm":
            return {"armed": True}
        return {}


STEP = {
    "constraint_id": 1,
    "table": "testimonials",
    "column": "testimonials_status",
    "value": "1",
    "replay_url": "http://app.test/PhoenixCart/admin/includes/actions/testimonials/set_flag.php",
    "method": "GET",
    "value_params": ["flag"],
    "key_params": ["tID"],
    "write_file": "admin/includes/actions/testimonials/set_flag.php",
    "write_line": 13,
    "account": "",
}


async def test_replay_sets_the_value_through_the_action() -> None:
    call = FakeCall()
    result = await replay(
        call,
        case_id="case-1",
        step=STEP,
        payload_column="testimonials_text",
        tag="ab12",
    )
    assert result["confirmed"] is True
    assert result["observed"] == "1"
    run = next(args for name, args in call.calls if name == "probe_run")
    assert run["params"] == {"flag": "1", "tID": 7}
