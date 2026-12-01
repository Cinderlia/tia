"""P4 submits the payload once and the statement refers to it."""

from __future__ import annotations

from tia.cap.tags import TAG_SLOT, attach_tag, roll_tag
from tia.dom.trigger import _p4_accept, _render_write_sql


def _reply(sql: str, payload: str = f"<script>alert(1)</script>{TAG_SLOT}") -> dict:
    return {"sql": sql, "payload": payload, "column": "comment", "reason": "x"}


def test_the_statement_refers_to_the_payload_placeholder() -> None:
    ok, why = _p4_accept(
        _reply("UPDATE comments SET comment = {{PAYLOAD}} WHERE comments_id = 1"),
        table="comments",
        columns=["comment", "user"],
    )
    assert ok, why


def test_inlining_the_payload_in_the_statement_is_rejected() -> None:
    ok, why = _p4_accept(
        _reply(f"UPDATE comments SET comment = '<script>alert(1)</script>{TAG_SLOT}' WHERE comments_id = 1"),
        table="comments",
        columns=["comment"],
    )
    assert not ok
    assert "{{PAYLOAD}}" in why


def test_the_rendered_statement_carries_the_tagged_payload() -> None:
    tag = roll_tag()
    payload = attach_tag(f"<script>alert(1)</script>{TAG_SLOT}", tag)
    sql = _render_write_sql(
        "UPDATE comments SET comment = {{PAYLOAD}} WHERE comments_id = 1", payload
    )
    assert payload in sql
    assert "{{PAYLOAD}}" not in sql
