from __future__ import annotations

import pytest

from tia.cap.extra_constraints import (
    accept_constraints,
    derive_constraints,
    frequent_files,
    trace_diff,
)


def test_trace_diff_reports_only_the_lines_that_diverged() -> None:
    left = {"entries": [{"file": "a.php", "line": 10}, {"file": "a.php", "line": 11}]}
    right = {"entries": [{"file": "a.php", "line": 10}, {"file": "b.php", "line": 3}]}
    diff = trace_diff(left, right)
    assert "a.php:11" in diff
    assert "b.php:3" in diff
    assert "a.php:10" not in diff


def test_trace_diff_says_when_both_runs_agree() -> None:
    same = {"entries": [{"file": "a.php", "line": 10}]}
    assert trace_diff(same, same) == "both traces executed the same lines"


def test_frequent_files_counts_the_slice_nodes() -> None:
    nodes = [
        {"file": "controller.php"},
        {"file": "controller.php"},
        {"file": "model.php"},
        {"file": "other.php"},
    ]
    assert frequent_files(nodes, limit=2) == ["controller.php", "model.php"]


def test_accept_constraints_keeps_a_sql_constraint_without_column_hints() -> None:
    accepted = accept_constraints(
        {
            "constraints": [
                {"kind": "sql", "constraint": "row approved", "table": "t", "column": "status", "wanted": "1"},
                {"kind": "sql", "constraint": "broken", "table": "t"},
                {"kind": "request", "constraint": "page=2", "action": "page=2"},
                {"kind": "nonsense", "constraint": "x"},
            ]
        }
    )
    assert [item["kind"] for item in accepted] == ["sql", "sql", "request"]
    assert accepted[0]["wanted"] == "1"
    assert accepted[1]["requirement"] == "broken"


@pytest.mark.asyncio
async def test_derive_constraints_asks_the_model() -> None:
    class FakeModel:
        def __init__(self) -> None:
            self.payload: dict[str, object] = {}

        async def complete_json(self, system: str, payload: dict[str, object]) -> dict[str, object]:
            self.payload = payload
            return {"constraints": [{"kind": "request", "constraint": "page=2"}]}

    model = FakeModel()
    found = await derive_constraints(
        model,
        sink_code="echo $row['text'];",
        read_sql="SELECT * FROM t WHERE status = 1",
        trigger_trace={"entries": [{"file": "a.php", "line": 1}]},
        inject_trace={"entries": [{"file": "a.php", "line": 2}]},
    )
    assert found and found[0]["kind"] == "request"
    assert "trace_diff" in model.payload
