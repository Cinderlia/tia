"""P4 writes the statement first, then a value that fits it."""

from __future__ import annotations

from tia.cap.tags import TAG_SLOT, roll_tag
from tia.dom.trigger import _p4_payload_accept, _p4_sql_accept, _render_write_sql, _with_tag


def _sql(sql: str, *, column: str = "comment", max_chars: int = 100) -> dict:
    return {"sql": sql, "column": column, "max_chars": max_chars, "reason": "x"}


def test_the_statement_keeps_a_bare_placeholder() -> None:
    ok, why = _p4_sql_accept(
        _sql("UPDATE comments SET comment = {{PAYLOAD}} WHERE comments_id = 1"),
        table="comments",
        columns=["comment", "user"],
    )
    assert ok, why


def test_inlining_the_value_in_the_statement_is_rejected() -> None:
    ok, why = _p4_sql_accept(
        _sql("UPDATE comments SET comment = '<script>alert(1)</script>' WHERE comments_id = 1"),
        table="comments",
        columns=["comment"],
    )
    assert not ok
    assert "{{PAYLOAD}}" in why


def test_quoting_the_placeholder_is_rejected() -> None:
    ok, why = _p4_sql_accept(
        _sql("UPDATE comments SET comment = '{{PAYLOAD}}' WHERE comments_id = 1"),
        table="comments",
        columns=["comment"],
    )
    assert not ok
    assert "bare" in why


def test_the_value_must_fit_the_budget() -> None:
    ok, why = _p4_payload_accept({"payload": "<script>alert(1)</script>"}, budget=10)
    assert not ok
    assert "at most 10" in why


def test_the_value_must_not_carry_a_marker() -> None:
    ok, why = _p4_payload_accept({"payload": f"<script>alert(1)</script>{TAG_SLOT}"}, budget=100)
    assert not ok


def test_the_rendered_statement_carries_the_tagged_value() -> None:
    tag = roll_tag()
    payload = _with_tag("<script>alert(1)</script>", tag)
    assert payload.endswith(tag)
    sql = _render_write_sql(
        "UPDATE comments SET comment = {{PAYLOAD}} WHERE comments_id = 1", payload
    )
    assert payload in sql
    assert "{{PAYLOAD}}" not in sql
