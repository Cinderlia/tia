"""Failure analysis turns a final verdict into the stage the design points at."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from tia.dom.rollback import (
    classify_direct,
    classify_inject,
    classify_trigger,
    escape_shape,
    escalate,
)


@dataclass
class FakeResult:
    verdict: str
    notes: dict[str, Any] = field(default_factory=dict)


def test_attribute_context_rolls_back_the_payload() -> None:
    result = FakeResult(
        "NOT_EXECUTABLE",
        {
            "tag_in_db": True,
            "tag_in_page": True,
            "executable": False,
            "context_kind": "attr",
            "read_snapshots": [{"snapshot": '"><span title="abc123">'}],
            "verify_attempts": [{"found": True, "executable": False, "context_kind": "attr"}],
        },
    )
    report = classify_inject(result)
    assert report is not None
    assert (report.agent, report.stage) == ("inject", "I3")
    assert report.shape_hint == "attr_breakout"
    assert "shape" in report.reason
    assert "abc123" in report.detail


def test_stored_but_invisible_returns_to_the_trigger_agent() -> None:
    result = FakeResult(
        "WRITTEN_NOT_VISIBLE",
        {"tag_in_db": True, "tag_in_page": False, "executable": False},
    )
    report = classify_inject(result)
    assert report is not None
    assert (report.agent, report.stage) == ("trigger", "P5")
    assert report.needs == "read_selector"
    assert report.shape_hint == ""
    assert "read selector" in report.reason


def test_page_without_db_row_is_a_baseline_problem() -> None:
    report = classify_inject(
        FakeResult("BASELINE_DIRTY", {"tag_in_db": False, "tag_in_page": True})
    )
    assert report is not None
    assert (report.agent, report.stage) == ("trigger", "P6")


def test_write_probe_that_never_hit_points_at_the_entry() -> None:
    report = classify_inject(
        FakeResult(
            "WRITE_NOT_REACHED",
            {
                "tag_in_db": False,
                "tag_in_page": False,
                "write_attempts": [{"probe_hit": False, "status": 200}],
            },
        )
    )
    assert report is not None
    assert (report.agent, report.stage) == ("inject", "I2")
    assert report.needs == "entry"


def test_write_probe_hit_without_a_row_points_at_the_values() -> None:
    report = classify_inject(
        FakeResult(
            "CONSTRAINT_UNSAT",
            {
                "tag_in_db": False,
                "tag_in_page": False,
                "write_attempts": [{"probe_hit": True, "status": 200}],
            },
        )
    )
    assert report is not None
    assert (report.agent, report.stage) == ("inject", "I4")
    assert report.needs == "value_or_constraints"


def test_executable_needs_no_rollback() -> None:
    assert classify_inject(FakeResult("EXECUTABLE", {"tag_in_page": True})) is None


def test_environment_failure_is_not_retried() -> None:
    result = FakeResult("ENV_ERROR", {"tag_in_db": False, "tag_in_page": False})
    assert classify_inject(result) is None


def test_same_verdict_twice_forces_a_stage_change() -> None:
    report = classify_inject(
        FakeResult(
            "NOT_EXECUTABLE",
            {"tag_in_db": True, "tag_in_page": True, "executable": False,
             "context_kind": "html_text"},
        )
    )
    assert report is not None
    forced = escalate(report, "NOT_EXECUTABLE")
    assert (forced.agent, forced.stage) == ("inject", "I4")
    assert "same verdict twice" in forced.reason


def test_same_trigger_verdict_without_another_stage_stops() -> None:
    report = classify_trigger(FakeResult("NOT_EXECUTED", {}))
    assert report is not None
    forced = escalate(report, "NOT_EXECUTED")
    assert forced.give_up is True


def test_escape_shape_is_closed_over_known_contexts() -> None:
    assert escape_shape("attr") == "attr_breakout"
    assert escape_shape("script_string") == "script_string"
    assert escape_shape("html_text") == ""
    assert escape_shape(None) == ""


def test_direct_reflection_without_execution_is_a_payload_problem() -> None:
    result = FakeResult(
        "REFLECTED_INERT",
        {
            "attempts": [
                {
                    "found": True,
                    "executable": False,
                    "context_kind": "html_text",
                    "payload": "<b>tag</b>",
                }
            ],
            "delivery": {
                "attempts": [
                    {
                        "method": "POST",
                        "url": "http://127.0.0.1/x/",
                        "values": {"item": "<b>tag</b>"},
                        "status": 200,
                        "html": "<html><body><b>tag</b>...</body></html>",
                    }
                ]
            },
        },
    )
    report = classify_direct(result)
    assert report is not None
    assert report.stage == "D3"
    assert report.shape_hint == "html_tag"
    feedback = report.feedback()
    assert "request: POST http://127.0.0.1/x/" in feedback
    assert "response: 200 <html>" in feedback


def test_trigger_plan_error_rolls_back_to_the_write_stage() -> None:
    result = FakeResult(
        "NOT_EXECUTED",
        {
            "write_plan_error": (
                "BAD_ARGS: the model did not name the column that receives the payload"
            ),
            "read_sql": ["select user,comment,date from comments"],
            "read_rows": [{"id": 1}],
        },
    )
    report = classify_trigger(result)
    assert report is not None
    assert report.stage == "P4"
    assert "did not name the column" in report.error
    assert "executed read SQL" not in report.detail
    assert "read_sql: select user,comment,date from comments" in report.detail
    feedback = report.feedback()
    assert "stage=P4" in feedback
    assert "error: BAD_ARGS: the model did not name" in feedback


def test_read_empty_points_at_the_seed_stage() -> None:
    report = classify_trigger(FakeResult("READ_EMPTY", {"read_sql": ["select 1"]}))
    assert report is not None
    assert report.stage == "P3"


def test_missing_reflection_rolls_back_the_entry_choice() -> None:
    result = FakeResult(
        "READ_NOT_REFLECTED",
        {
            "attempts": [{"found": False, "executable": False}],
            "delivery": {"attempts": [{"method": "GET", "url": "http://x/", "status": 200}]},
        },
    )
    report = classify_direct(result)
    assert report is not None
    assert report.stage == "D2"
