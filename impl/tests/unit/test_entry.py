"""entry_field normalisation and the payload constraints hand-off."""

from __future__ import annotations

from tia.cap.entry import derive_payload_constraints, entry_field


def test_entry_field_normalises_unknown_usage() -> None:
    field = entry_field({"name": "q", "usage": "bogus", "numeric": 1})
    assert field.usage == "unknown"
    assert field.numeric is True


def test_payload_constraints_carry_output_context() -> None:
    verify = {
        "best": {
            "context_kind": "html_text",
            "quoting": None,
            "executable": True,
            "executable_reason": "HTML_EXECUTABLE",
            "match_kind": "literal",
            "node_path": "html>body>p",
        }
    }
    constraints = derive_payload_constraints(
        verify, column="comment", column_length=100, payload="<script>alert(1)</script>abcd"
    )
    assert constraints["context_kind"] == "html_text"
    assert constraints["max_length"] == 100
    assert constraints["payload_length"] == 29
    assert constraints["requires_breakout"] is False
