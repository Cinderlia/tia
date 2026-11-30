from __future__ import annotations

import json

from tia.cap.placeholders import (
    PAYLOAD,
    PAYLOAD_JSON,
    count_marks,
    fill,
    has_placeholder,
    json_body,
)


def test_plain_mark_is_replaced_as_is() -> None:
    assert fill(f"a={PAYLOAD}", "<b>x</b>") == ("a=<b>x</b>", 1)


def test_json_mark_is_escaped_inside_a_json_string() -> None:
    template = '{"text": "' + PAYLOAD_JSON + '"}'
    text = json.loads(fill(template, 'a"b')[0])["text"]
    assert text == 'a"b'
    assert json_body('a"b') == 'a\\"b'


def test_both_marks_are_counted_across_the_value() -> None:
    assert count_marks(PAYLOAD) == 1
    assert count_marks(PAYLOAD_JSON) == 1
    assert count_marks(PAYLOAD + PAYLOAD_JSON) == 2
    assert has_placeholder(PAYLOAD_JSON)
    assert not has_placeholder("plain value")


def test_fill_reports_nothing_when_the_value_carries_no_mark() -> None:
    assert fill("plain", "x") == ("plain", 0)
