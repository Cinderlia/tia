from __future__ import annotations

import json
from typing import Any

import pytest

from tia.cap.send import RequestTemplate, TemplateError, parse_template, send_request


class FakeKernel:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def call(self, tool: str, arguments: dict[str, Any], **_kwargs: Any) -> dict[str, Any]:
        self.calls.append((tool, arguments))
        if tool == "http_request":
            if str(arguments.get("method") or "GET").upper() == "GET":
                return {
                    "status": 200,
                    "body": '<form><input type="hidden" name="formid" value="tok-1"></form>',
                    "content_type": "text/html",
                }
            return {"status": 302, "body": "", "content_type": "text/html"}
        if tool == "probe_run":
            return {"hit": True, "queries": [{"sql": "UPDATE t SET c = 1", "write": {"rows": []}}]}
        return {}


def test_parse_template_rejects_a_foreign_origin() -> None:
    with pytest.raises(TemplateError):
        parse_template(
            {"method": "POST", "url": "http://evil.test/x.php", "params": {"a": "1"}},
            base_url="http://app.test/",
        )


def test_parse_template_requires_exactly_one_placeholder() -> None:
    base = "http://app.test/write.php"
    with pytest.raises(TemplateError):
        parse_template(
            {"method": "POST", "url": base, "params": {"a": "1"}},
            base_url=base,
            require_placeholder=True,
        )
    with pytest.raises(TemplateError):
        parse_template(
            {"method": "POST", "url": base, "params": {"a": "{{PAYLOAD}}", "b": "{{PAYLOAD}}"}},
            base_url=base,
            require_placeholder=True,
        )
    template = parse_template(
        {"method": "POST", "url": base, "params": {"text": "{{PAYLOAD_JSON}}"}},
        base_url=base,
        require_placeholder=True,
    )
    assert template.params["text"] == "{{PAYLOAD_JSON}}"


@pytest.mark.asyncio
async def test_send_request_fills_tokens_and_marks_the_payload() -> None:
    kernel = FakeKernel()
    template = RequestTemplate(
        method="POST",
        url="http://app.test/write.php",
        query={"action": "write"},
        params={"text": "{{PAYLOAD}}"},
        account="customer",
    )
    sent = await send_request(
        kernel,
        template,
        payload="<script>alert(1)</script>tia-tag-slot",
        target={"file": "write.php", "line": 7},
        case_id="case-1",
    )
    assert sent["executed"] is True
    assert sent["tokens_added"] == ["formid"]
    assert sent["values_params"]["formid"] == "tok-1"
    text = sent["values_params"]["text"]
    assert "<script>alert(1)</script>" in text
    assert sent["tag"] in text
    body = next(arg for tool, arg in kernel.calls if tool == "http_request" and arg.get("method") == "POST")["body"]
    assert "formid=tok-1" in body
    assert [tool for tool, _ in kernel.calls][-2:] == ["probe_run", "probe_disarm"]


@pytest.mark.asyncio
async def test_send_request_puts_get_values_in_the_query_string() -> None:
    kernel = FakeKernel()
    template = RequestTemplate(
        method="GET",
        url="http://app.test/read.php",
        query={"page": "{{PAYLOAD}}"},
    )
    sent = await send_request(
        kernel, template, payload="x'y tia-tag-slot", notes={}
    )
    assert sent["executed"] is False
    assert "x'y" in sent["values_query"]["page"]
    assert sent["tag"] in sent["values_query"]["page"]
    request = [arg for tool, arg in kernel.calls if tool == "http_request"][-1]
    assert request["params"]["page"] == sent["values_query"]["page"]
    assert json.dumps(sent["values_query"])
