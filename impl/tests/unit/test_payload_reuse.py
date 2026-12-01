"""The payload trigger proved is reused as-is, with a tag slot if it has none."""

from __future__ import annotations

from tia.cap.tags import TAG_SLOT
from tia.dom.inject import _reuse_payload


def test_a_stored_value_without_a_slot_gets_one() -> None:
    assert _reuse_payload("<script>alert(1)</script>") == f"<script>alert(1)</script>{TAG_SLOT}"


def test_a_stored_value_with_a_slot_is_kept() -> None:
    value = f"<svg onload=alert(1)>{TAG_SLOT}"
    assert _reuse_payload(value) == value
