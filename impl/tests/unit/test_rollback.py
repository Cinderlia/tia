"""Failure analysis turns a final verdict into the stage that should be redone."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from tia.dom.rollback import classify_direct, classify_inject, classify_trigger, escape_shape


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
    assert report.stage == "inject"
    assert report.shape_hint == "attr_breakout"
    assert "shape" in report.reason
    assert "abc123" in report.detail


def test_stored_but_invisible_rolls_back_the_read_request() -> None:
    result = FakeResult(
        "WRITTEN_NOT_VISIBLE",
        {"tag_in_db": True, "tag_in_page": False, "executable": False},
    )
    report = classify_inject(result)
    assert report is not None
    assert report.stage == "inject"
    assert report.shape_hint == ""


def test_executable_needs_no_rollback() -> None:
    assert classify_inject(FakeResult("EXECUTABLE", {"tag_in_page": True})) is None


def test_unrelated_failure_is_not_retried() -> None:
    result = FakeResult("ENV_ERROR", {"tag_in_db": False, "tag_in_page": False})
    assert classify_inject(result) is None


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
    assert report.stage == "payload"
    assert report.shape_hint == "html_tag"
    feedback = report.feedback()
    assert "request: POST http://127.0.0.1/x/" in feedback
    assert "response: 200 <html>" in feedback


def test_trigger_plan_error_rolls_back_to_the_sql_stage() -> None:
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
    assert report.stage == "sql"
    assert "did not name the column" in report.error
    assert "executed read SQL" in report.detail
    feedback = report.feedback()
    assert "stage=sql" in feedback
    assert "error: BAD_ARGS: the model did not name" in feedback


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
    assert report.stage == "entry"
