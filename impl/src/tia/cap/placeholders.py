"""The two placeholders a request template may carry.

The model (I2) decides *where* the payload goes; local code only performs the
fixed transformation the placeholder names.  There is no guessing here: a
plain ``{{PAYLOAD}}`` inserts the payload text as it is, and
``{{PAYLOAD_JSON}}`` inserts it escaped for a JSON string body.
"""

from __future__ import annotations

import json

PAYLOAD = "{{PAYLOAD}}"
PAYLOAD_JSON = "{{PAYLOAD_JSON}}"

MARKS = (PAYLOAD, PAYLOAD_JSON)


def count_marks(value: str) -> int:
    """Return how many payload placeholders the value carries."""
    return sum(1 for mark in MARKS if mark in value)


def json_body(payload: str) -> str:
    """Escape the payload so it can sit inside a JSON string."""
    dumped = json.dumps(payload, ensure_ascii=False)
    return dumped[1:-1]


def fill(value: str, payload: str) -> tuple[str, int]:
    """Replace every payload placeholder and return the count replaced."""
    replaced = 0
    if PAYLOAD_JSON in value:
        replaced += value.count(PAYLOAD_JSON)
        value = value.replace(PAYLOAD_JSON, json_body(payload))
    if PAYLOAD in value:
        replaced += value.count(PAYLOAD)
        value = value.replace(PAYLOAD, payload)
    return value, replaced


def has_placeholder(value: str) -> bool:
    """True when the value carries any payload placeholder."""
    return count_marks(value) > 0
