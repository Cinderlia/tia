"""A rejected request body is not a rejected style, and must not be retried blindly."""

from __future__ import annotations

import json
from pathlib import Path

from tia.cap.llm_errors import (
    CAPACITY,
    REQUEST,
    STYLE,
    classify_rejection,
    record_rejection,
)

ROLE_BODY = json.dumps(
    {
        "object": "error",
        "message": (
            "5 validation errors:\n"
            "  {'type': 'value_error', 'loc': ('body', 'messages', 1, 'role'), "
            "'msg': \"Value error, 'role' must be one of 'system', 'user', 'assistant'\"}"
        ),
    }
)


def test_capacity_is_retried_unchanged() -> None:
    assert classify_rejection(429, "rate limit exceeded") == CAPACITY
    assert classify_rejection(400, "concurrency limit reached") == CAPACITY


def test_unknown_style_is_degraded() -> None:
    assert classify_rejection(400, "extra fields not permitted: chat_template_kwargs") == STYLE
    assert classify_rejection(400, "unsupported parameter: reasoning_effort") == STYLE


def test_malformed_request_is_our_bug() -> None:
    assert classify_rejection(400, ROLE_BODY) == REQUEST
    invalid = json.dumps(
        {"error": {"type": "invalid_request_error", "message": "messages: field required"}}
    )
    assert classify_rejection(400, invalid) == REQUEST
    # A 400 with nothing recognisable is treated as our bug, never as a style.
    assert classify_rejection(400, "something else entirely") == REQUEST


def test_the_full_body_is_recorded(tmp_path: Path) -> None:
    path = tmp_path / "rejections.jsonl"
    where = record_rejection(
        model="m", status=400, kind=REQUEST, style={}, body=ROLE_BODY, path=path
    )
    assert where == str(path)
    entry = json.loads(path.read_text(encoding="utf-8").splitlines()[0])
    assert entry["kind"] == REQUEST
    assert entry["body"] == ROLE_BODY
    assert entry["model"] == "m"
