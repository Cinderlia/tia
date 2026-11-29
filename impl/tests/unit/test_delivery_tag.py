"""The identity tag is spliced in locally, once, just before the request goes out."""

from __future__ import annotations

from typing import Any

import pytest

from tia.cap.delivery import DeliveryAttempt, deliver
from tia.cap.forms import FormField, PageForm
from tia.cap.tags import TAG_SLOT


@pytest.mark.asyncio
async def test_the_slot_becomes_a_fresh_tag_just_before_sending() -> None:
    sent: list[dict[str, str]] = []

    async def send(
        method: str,
        values: dict[str, str],
        files: dict[str, dict[str, str]],
        account: str,
        url: str,
        headers: dict[str, str],
    ) -> dict[str, Any]:
        sent.append(dict(values))
        return {"status": 200, "body": "<pre>pong</pre>", "content_type": "text/html"}

    async def accept(attempt: DeliveryAttempt, page: dict[str, Any]) -> bool:
        return True

    delivery = await deliver(
        client=None,
        goal="submit the form so the page echoes the payload",
        page_url="http://127.0.0.1/xvwa/vulnerabilities/cmdi/",
        forms=[PageForm(action="http://127.0.0.1/xvwa/vulnerabilities/cmdi/", method="post", fields=[FormField(name="target")])],
        payload=f"<script>alert('{TAG_SLOT}')</script>",
        fallback_fields={"target": f"<script>alert('{TAG_SLOT}')</script>"},
        max_rounds=1,
        send=send,
        accept=accept,
    )

    assert sent, "the delivery never reached the send step"
    assert TAG_SLOT not in sent[0]["target"]
    assert delivery.tag
    assert delivery.tag in sent[0]["target"]
    assert delivery.attempts[0].tag == delivery.tag


@pytest.mark.asyncio
async def test_a_plain_payload_is_sent_untouched() -> None:
    sent: list[dict[str, str]] = []

    async def send(
        method: str,
        values: dict[str, str],
        files: dict[str, dict[str, str]],
        account: str,
        url: str,
        headers: dict[str, str],
    ) -> dict[str, Any]:
        sent.append(dict(values))
        return {"status": 200, "body": "ok", "content_type": "text/html"}

    async def accept(attempt: DeliveryAttempt, page: dict[str, Any]) -> bool:
        return True

    delivery = await deliver(
        client=None,
        goal="submit",
        page_url="http://127.0.0.1/xvwa/",
        forms=[],
        payload="plain",
        fallback_fields={"target": "plain"},
        max_rounds=1,
        send=send,
        accept=accept,
    )

    assert sent[0]["target"] == "plain"
    assert delivery.tag == ""
