"""Turn a model-authored request template into a real request.

The model names the method, the URL, the query values and the body values; it
marks the one value that carries the payload with ``{{PAYLOAD}}`` or
``{{PAYLOAD_JSON}}``.  This module only performs the fixed mechanics: same
origin, token pickup from the entry page, placeholder substitution, one tag per
request, and (when a write point is known) arming its probe around the request.
"""

from __future__ import annotations

import contextlib
import os
import re
import sys
from dataclasses import dataclass, field
from html import unescape
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

from tia.cap.placeholders import PAYLOAD, PAYLOAD_JSON, fill, has_placeholder
from tia.cap.tags import attach_tag, roll_tag
from tia.cap.trace import TraceProbe
from tia.inf.runtime import get_runtime
from tia.orch.kernel import Kernel, ToolCallError
from tia.schemas.envelope import ToolError


def _debug(message: str) -> None:
    """Write send diagnostics to stderr when TIA_DEBUG is set."""

    if os.environ.get("TIA_DEBUG"):
        print(f"[send] {message}", file=sys.stderr, flush=True)


TOKEN_NAMES = frozenset(
    {
        "formid",
        "csrf",
        "csrftoken",
        "csrf_token",
        "csrfmiddlewaretoken",
        "token",
        "nonce",
        "security",
        "authenticity",
        "authenticity_token",
        "_token",
        "requestverificationtoken",
    }
)

MAX_FIELDS = 40


class TemplateError(ValueError):
    """The reply cannot be turned into a request."""


@dataclass(frozen=True, slots=True)
class RequestTemplate:
    method: str
    url: str
    query: dict[str, str] = field(default_factory=dict)
    params: dict[str, str] = field(default_factory=dict)
    account: str = ""
    why: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "url": self.url,
            "query": dict(self.query),
            "params": dict(self.params),
            "account": self.account,
            "why": self.why,
        }


def is_token(name: str) -> bool:
    return name.strip().lower().replace("-", "_") in TOKEN_NAMES


def _origin(url: str) -> tuple[str, str]:
    parts = urlsplit(url)
    return parts.scheme.lower(), parts.netloc.lower()


def _values(raw: Any, label: str) -> dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise TemplateError(f"{label} must be an object of values")
    values: dict[str, str] = {}
    for name, value in raw.items():
        if not isinstance(name, str) or not name:
            raise TemplateError(f"{label} has a field without a usable name")
        if isinstance(value, (dict, list, tuple)):
            raise TemplateError(f"{label}.{name} must be a single value")
        values[name] = str(value)
    if len(values) > MAX_FIELDS:
        raise TemplateError(f"{label} has more than {MAX_FIELDS} fields")
    return values


def parse_template(
    reply: Any,
    *,
    base_url: str,
    require_placeholder: bool = False,
) -> RequestTemplate:
    """Validate the model reply and return the request it describes."""
    if not isinstance(reply, dict):
        raise TemplateError("the reply must be an object")
    method = str(reply.get("method") or "").upper()
    if method not in {"GET", "POST"}:
        raise TemplateError("method must be GET or POST")
    url = str(reply.get("url") or "").strip()
    if not url:
        raise TemplateError("url is empty")
    scheme, netloc = _origin(url)
    if scheme not in {"http", "https"}:
        raise TemplateError("url must be absolute http(s)")
    if netloc != _origin(base_url)[1]:
        raise TemplateError("url must stay on the target origin")
    query = _values(reply.get("query"), "query")
    params = _values(reply.get("params"), "params")
    marks = sum(
        value.count(PAYLOAD) + value.count(PAYLOAD_JSON)
        for value in {**query, **params}.values()
    )
    if require_placeholder and marks != 1:
        raise TemplateError(
            "exactly one value must carry {{PAYLOAD}} or {{PAYLOAD_JSON}}"
        )
    if marks > 1:
        raise TemplateError("only one value may carry the payload placeholder")
    return RequestTemplate(
        method=method,
        url=url,
        query=query,
        params=params,
        account=str(reply.get("account") or ""),
        why=str(reply.get("why") or ""),
    )


async def page_tokens(
    kernel: Kernel,
    *,
    url: str,
    account: str = "",
    params: dict[str, Any] | None = None,
) -> dict[str, str]:
    """Read the entry page with its GET values and copy the token it publishes."""
    arguments: dict[str, Any] = {"url": url, "method": "GET"}
    if params:
        arguments["params"] = dict(params)
    if account:
        arguments["account_label"] = account
    try:
        page = await kernel.call("http_request", arguments)
    except (ToolCallError, ToolError):
        return {}
    if int((page or {}).get("status") or 0) >= 400:
        return {}
    body = str((page or {}).get("body") or "")
    found: dict[str, str] = {}
    for tag in re.findall(r"<input\b[^>]*>", body, re.I):
        name_match = re.search(r'name="([^"]+)"', tag, re.I)
        value_match = re.search(r'value="([^"]*)"', tag, re.I)
        if name_match is None or value_match is None:
            continue
        name = unescape(name_match.group(1))
        if is_token(name):
            found.setdefault(name, unescape(value_match.group(1)))
    for href in re.findall(r'href="([^"]+)"', body, re.I):
        parsed = parse_qs(urlsplit(unescape(href)).query)
        for name, values in parsed.items():
            if values and is_token(name):
                found.setdefault(name, values[0])
    return found


def _combined(url: str, query: dict[str, str]) -> str:
    if not query:
        return url
    encoded = urlencode(query)
    return url + ("&" if "?" in url else "?") + encoded


async def send_request(
    kernel: Kernel,
    template: RequestTemplate,
    *,
    payload: str | None = None,
    target: dict[str, Any] | None = None,
    case_id: str = "",
    fill_tokens: bool = True,
    arm_probe: bool = True,
    trace_targets: list[dict[str, Any]] | None = None,
    notes: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Send the template once; arm the write point around it when known."""
    query = dict(template.query)
    params = dict(template.params)
    plain_query = {
        name: value for name, value in query.items() if not has_placeholder(value)
    }
    tokens_added: list[str] = []
    if fill_tokens:
        tokens = await page_tokens(
            kernel, url=template.url, account=template.account, params=plain_query
        )
        for name, token in tokens.items():
            if name in query or name in params:
                continue
            if template.method == "GET":
                query[name] = token
            else:
                params[name] = token
            tokens_added.append(name)
    tag = ""
    marked = ""
    if payload is not None:
        tag = roll_tag()
        marked = attach_tag(payload, tag)
        # The tag identifies this one request.  A payload that carries no slot
        # still gets it appended, otherwise the value written has no identity
        # and the read page cannot be tied back to this attempt.
        if tag not in marked:
            marked = f"{marked}{tag}"
    field_name = ""
    for bucket in (query, params):
        for name, value in bucket.items():
            if not has_placeholder(value):
                continue
            # The placeholder decides the encoding: a JSON placeholder encodes
            # the value first, then the tag replaces the slot inside that
            # escaped text, so the tag never breaks the JSON string.
            filled, _ = fill(value, marked)
            bucket[name] = attach_tag(filled, tag)
            if not field_name:
                field_name = name
    query = {name: attach_tag(value, tag) for name, value in query.items()}
    params = {name: attach_tag(value, tag) for name, value in params.items()}

    request: dict[str, Any] = {"method": template.method}
    if template.method == "GET":
        request["url"] = template.url
        values = {**query, **params}
        if values:
            request["params"] = values
        final_url = _combined(template.url, values)
    else:
        request["url"] = final_url = _combined(template.url, query)
        if params:
            request["body"] = urlencode(params)
            request["headers"] = {
                "Content-Type": "application/x-www-form-urlencoded"
            }
    account = template.account or get_runtime().settings.default_account
    if account:
        request["account_label"] = account
    evidence: dict[str, Any] = {
        "method": template.method,
        "url": final_url,
        "template_url": template.url,
        "account": account,
        "why": template.why,
        "values_query": query,
        "values_params": params,
        "field": field_name,
        "tag": tag,
        "payload": marked,
        "tokens_added": tokens_added,
        "response": {},
        "queries": [],
        "executed": False,
        "error": "",
        "feedback": "",
        "request": request,
    }
    if notes is not None:
        notes["request_sent"] = {
            key: evidence[key]
            for key in ("method", "url", "account", "values_query", "values_params", "tag")
        }
    probe: TraceProbe | None = None
    if trace_targets and case_id:
        probe = TraceProbe(case_id=case_id, targets=list(trace_targets))
        await probe.arm()
    probe_id = ""
    armed = False
    if arm_probe and target:
        try:
            armed_reply = await kernel.call(
                "probe_arm",
                {
                    "case_id": case_id,
                    "file": str(target.get("file") or ""),
                    "line": int(target.get("line") or 0),
                },
            )
            probe_id = str(armed_reply.get("probe_id") or "")
            armed = True
            _debug(f"armed probe={probe_id} target={target}")
        except (ToolCallError, ToolError) as exc:
            evidence["error"] = f"probe_arm: {getattr(exc, 'message', exc)}"
            _debug(f"probe_arm failed: {evidence['error']}")
    try:
        try:
            if armed:
                # The probe run is the request: it carries the probe header, so
                # the page executes once and the SQL it ran comes back with it.
                run = await kernel.call(
                    "probe_run",
                    {
                        "case_id": case_id,
                        "probe_id": probe_id,
                        "url": final_url,
                        "method": template.method,
                        "params": request.get("params") or {},
                        "body": request.get("body") or "",
                        "headers": request.get("headers") or {},
                        "account_label": account,
                        "allow_miss": True,
                        "capture_html": True,
                    },
                )
                response = (run or {}).get("http") or {}
            else:
                response = await kernel.call("http_request", request)
        except (ToolCallError, ToolError) as exc:
            evidence["error"] = (
                f"{getattr(exc, 'code', exc)}: {getattr(exc, 'message', exc)}"
            )
            evidence["feedback"] = evidence["error"]
            _debug(f"request failed: {evidence['error']}")
            return evidence
        evidence["response"] = response or {}
        _debug(
            f"response status={evidence['response'].get('status')} "
            f"queries={len((run or {}).get('queries') or []) if armed else 0}"
        )
        if armed:
            evidence["queries"] = (run or {}).get("queries") or []
            evidence["executed"] = bool(evidence["queries"])
            if not evidence["executed"]:
                evidence["error"] = "the statement did not run on this request"
                evidence["feedback"] = str((run or {}).get("warning") or "")
        return evidence
    finally:
        if armed:
            with contextlib.suppress(ToolCallError, ToolError):
                await kernel.call("probe_disarm", {"case_id": case_id, "probe_id": probe_id})
        if probe is not None:
            with contextlib.suppress(Exception):
                evidence["trace"] = await probe.finish()
            probe.disarm()
