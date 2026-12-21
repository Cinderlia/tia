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
from urllib.parse import parse_qs, urlencode, urljoin, urlsplit, urlunsplit

from tia.cap.flow import FlowProbe, parse_hits, render_trail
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
    form_page: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "url": self.url,
            "query": dict(self.query),
            "params": dict(self.params),
            "account": self.account,
            "why": self.why,
            "form_page": self.form_page,
        }


def is_token(name: str) -> bool:
    normalized = name.strip().lower().replace("-", "_")
    return normalized in TOKEN_NAMES or "nonce" in normalized


_TOKEN_SHAPE = re.compile(r"^(?:[A-Za-z0-9_\-\.]{20,128}|[a-f0-9]{8,16})$")


def looks_like_token(value: str) -> bool:
    """A value shaped like a nonce/token, not a name or a path."""

    text = value.strip()
    return bool(text) and bool(_TOKEN_SHAPE.match(text))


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
    form_page = str(reply.get("form_page") or "").strip()
    if form_page:
        if form_page.startswith("/"):
            base = urlsplit(base_url)
            form_page = f"{base.scheme}://{base.netloc}{form_page}"
        if _origin(form_page)[1] != _origin(url)[1]:
            raise TemplateError("form_page must stay on the target origin")
    return RequestTemplate(
        method=method,
        url=url,
        query=query,
        params=params,
        account=str(reply.get("account") or ""),
        why=str(reply.get("why") or ""),
        form_page=form_page,
    )


@dataclass(frozen=True, slots=True)
class TokenCandidate:
    """One token the page hands out, kept together with the request it serves."""

    name: str
    value: str
    source: str  # "form" or "link"
    action: str
    method: str
    fields: tuple[str, ...] = ()


def _page_token_candidates(body: str, page_url: str) -> list[TokenCandidate]:
    """Tokens of the page: form inputs first, then link query parameters."""
    found: list[TokenCandidate] = []
    seen: set[tuple[str, str, str, str]] = set()

    def add(candidate: TokenCandidate) -> None:
        key = (candidate.name, candidate.value, candidate.source, candidate.action)
        if key in seen:
            return
        seen.add(key)
        found.append(candidate)

    for form in re.findall(r"<form\b.*?</form>", body, re.I | re.S):
        opening = re.search(r"<form\b[^>]*>", form, re.I)
        attrs = _input_attrs(opening.group(0)) if opening else {}
        action = urljoin(page_url, unescape(attrs.get("action") or page_url))
        method = (attrs.get("method") or "get").upper()
        names: list[str] = []
        tokens: list[tuple[str, str]] = []
        for tag in re.findall(r"<input\b[^>]*>", form, re.I):
            tag_attrs = _input_attrs(tag)
            name = tag_attrs.get("name") or ""
            if not name:
                continue
            names.append(name)
            if is_token(name) and tag_attrs.get("value"):
                tokens.append((name, tag_attrs["value"]))
        for name, value in tokens:
            add(TokenCandidate(name, value, "form", action, method, tuple(names)))
    for tag in re.findall(r"<a\b[^>]*>", body, re.I):
        attrs = _input_attrs(tag)
        href = attrs.get("href") or ""
        if not href or href.startswith("#"):
            continue
        absolute = urljoin(page_url, unescape(href))
        parsed = parse_qs(urlsplit(absolute).query, keep_blank_values=True)
        link_names = tuple(parsed)
        for name, values in parsed.items():
            if values and is_token(name) and values[0]:
                add(TokenCandidate(name, values[0], "link", absolute, "GET", link_names))
    return found


def _url_path(url: str) -> str:
    try:
        return urlsplit(url).path.rstrip("/")
    except ValueError:
        return ""


def _form_summaries(body: str, page_url: str, *, limit: int = 40) -> list[dict[str, Any]]:
    """Every form the page renders: action path, method and field names.

    Token values are not copied; the caller only shows this list as feedback so
    the model can correct the page it named.
    """

    summaries: list[dict[str, Any]] = []
    for form in re.findall(r"<form\b.*?</form>", body, re.I | re.S):
        opening = re.search(r"<form\b[^>]*>", form, re.I)
        attrs = _input_attrs(opening.group(0)) if opening else {}
        action = urljoin(page_url, unescape(attrs.get("action") or page_url))
        method = (attrs.get("method") or "get").upper()
        names: list[str] = []
        tokens: list[str] = []
        for tag in re.findall(r"<input\b[^>]*>", form, re.I):
            tag_attrs = _input_attrs(tag)
            name = tag_attrs.get("name") or ""
            if not name:
                continue
            names.append(name)
            if is_token(name):
                tokens.append(name)
            if len(names) >= limit:
                break
        if not names:
            continue
        summaries.append(
            {
                "action": action,
                "action_path": urlsplit(action).path,
                "method": method,
                "fields": names,
                "token_fields": tokens,
            }
        )
    return summaries


def _select_tokens(
    candidates: list[TokenCandidate],
    *,
    template: RequestTemplate,
    method: str,
    query: dict[str, str],
    params: dict[str, str],
    exclude: set[tuple[str, str]] | None = None,
    names: set[str] | None = None,
) -> dict[str, str]:
    """Pick the token set of one form whose action path matches the request.

    A page may render several forms. Matching is by action path first, then by
    the overlap of the form's field names with the fields the model named, then
    by the request method, then by page order. Each call returns the token set
    of the highest-ranked form not yet tried; a rejection can call again with
    the tried pairs excluded, so forms are tried one at a time in that order.
    No matching form means no token is chosen: the request is sent without one
    and the refusal is reported back.
    """

    target_path = _url_path(template.url)
    if not target_path:
        return {}
    matching = [candidate for candidate in candidates if _url_path(candidate.action) == target_path]
    if not matching:
        return {}
    field_names = {name for name in (*query, *params)}
    ranked = sorted(
        enumerate(matching),
        key=lambda item: (
            -len(set(item[1].fields) & field_names),
            0 if item[1].method.upper() == method.upper() else 1,
            item[0],
        ),
    )
    ordered = [candidate for _index, candidate in ranked]
    skip = exclude or set()
    groups: dict[tuple[str, str, tuple[str, ...]], dict[str, str]] = {}
    group_order: list[tuple[str, str, tuple[str, ...]]] = []
    for candidate in ordered:
        if not candidate.value or (candidate.name, candidate.value) in skip:
            continue
        key = (candidate.action, candidate.method, candidate.fields)
        if key not in groups:
            groups[key] = {}
            group_order.append(key)
        groups[key].setdefault(candidate.name, candidate.value)
    wanted = names
    for key in group_order:
        group = groups[key]
        if wanted is not None:
            selected = {name: value for name, value in group.items() if name in wanted}
        else:
            selected = {
                name: value
                for name, value in group.items()
                if not name or is_token(name)
            }
        if selected:
            return selected
    return {}


async def page_token_candidates(
    kernel: Kernel,
    *,
    url: str,
    account: str = "",
    params: dict[str, Any] | None = None,
    expected_action: str = "",
    method: str = "",
    field_names: set[str] | None = None,
) -> tuple[
    list[TokenCandidate],
    dict[str, Any],
    list[str],
    list[dict[str, Any]],
    list[dict[str, Any]],
]:
    """Read the page; return token candidates, the best form, extras, all forms
    and the matching forms in token-picker order."""
    arguments: dict[str, Any] = {"url": url, "method": "GET"}
    if params:
        arguments["params"] = dict(params)
    if account:
        arguments["account_label"] = account
    try:
        page = await kernel.call("http_request", arguments)
    except (ToolCallError, ToolError):
        return [], {}, [], [], []
    if int((page or {}).get("status") or 0) >= 400:
        return [], {}, [], [], []
    body = str((page or {}).get("body") or "")
    extras: list[str] = []
    attributes = re.findall(
        r'(?:rel|data-nonce|data-security|data-token|data-csrf)\s*=\s*"([^"]{6,160})"',
        body,
        re.I,
    )
    for attribute in attributes:
        value = unescape(attribute).strip()
        if looks_like_token(value) and value not in extras:
            extras.append(value)
    matched = observed_forms(
        body,
        page_url=url,
        expected_action=expected_action,
        method=method,
        field_names=field_names,
    )
    return (
        _page_token_candidates(body, url),
        matched[0] if matched else {},
        extras,
        _form_summaries(body, url),
        matched,
    )


async def page_tokens(
    kernel: Kernel,
    *,
    url: str,
    account: str = "",
    params: dict[str, Any] | None = None,
    expected_action: str = "",
    method: str = "",
    query: dict[str, str] | None = None,
    target_params: dict[str, str] | None = None,
) -> tuple[
    dict[str, str],
    dict[str, Any],
    list[str],
    list[dict[str, Any]],
    list[dict[str, Any]],
]:
    """Read the entry page; return matched-form tokens, the best form, extras,
    all forms and the matching forms in token-picker order."""
    target_method = method or "GET"
    candidates, seen_form, extras, forms, matched = await page_token_candidates(
        kernel,
        url=url,
        account=account,
        params=params,
        expected_action=expected_action,
        method=target_method,
        field_names=set(query or {}) | set(target_params or {}),
    )
    template = RequestTemplate(
        method=target_method,
        url=expected_action or url,
        query=query or {},
        params=target_params or {},
    )
    tokens = _select_tokens(
        candidates,
        template=template,
        method=target_method,
        query=query or {},
        params=target_params or {},
    )
    return tokens, seen_form, extras, forms, matched


def observed_forms(
    body: str,
    *,
    page_url: str,
    expected_action: str = "",
    method: str = "",
    field_names: set[str] | None = None,
    limit: int = 40,
) -> list[dict[str, Any]]:
    """Every form whose action path matches the request, best match first.

    Ranking is the same one _select_tokens uses: action path, then the overlap
    of the form's field names with the fields the request carries, then the
    request method, then page order. That way the form handed back as feedback
    is the one the token picker would try first.
    """

    wanted = set(field_names or ())
    wanted_method = method.upper()
    ranked: list[tuple[tuple[int, int, int], dict[str, Any]]] = []
    for index, form in enumerate(re.findall(r"<form\b.*?</form>", body, re.I | re.S)):
        opening = re.search(r"<form\b[^>]*>", form, re.I)
        attrs = _input_attrs(opening.group(0)) if opening else {}
        action = attrs.get("action") or page_url
        form_method = (attrs.get("method") or "get").upper()
        absolute = urljoin(page_url, unescape(action))
        if expected_action and not _same_page(absolute, expected_action):
            continue
        fields: dict[str, str] = {}
        tokens: list[str] = []
        for tag in re.findall(r"<input\b[^>]*>", form, re.I):
            tag_attrs = _input_attrs(tag)
            name = tag_attrs.get("name") or ""
            if not name:
                continue
            value = tag_attrs.get("value", "")
            if is_token(name):
                tokens.append(name)
                value = "***"
            fields.setdefault(name, value)
            if len(fields) >= limit:
                break
        if not fields:
            continue
        overlap = len(set(fields) & wanted)
        mismatch = (
            0
            if wanted_method and form_method == wanted_method
            else (1 if wanted_method else 0)
        )
        candidate = {
            "page": page_url,
            "action": absolute,
            "action_path": urlsplit(absolute).path,
            "method": form_method,
            "fields": fields,
            "token_fields": tokens,
        }
        ranked.append(((-overlap, mismatch, index), candidate))
    ranked.sort(key=lambda item: item[0])
    return [candidate for _key, candidate in ranked[:limit]]


def observed_form(
    body: str,
    *,
    page_url: str,
    expected_action: str = "",
    method: str = "",
    field_names: set[str] | None = None,
    limit: int = 5,
) -> list[dict[str, Any]]:
    """Every matching form, best match first (at most five)."""
    return observed_forms(
        body,
        page_url=page_url,
        expected_action=expected_action,
        method=method,
        field_names=field_names,
        limit=limit,
    )


def _same_page(left: str, right: str) -> bool:
    try:
        a, b = urlsplit(left), urlsplit(right)
    except ValueError:
        return False
    return (a.scheme, a.netloc, a.path) == (b.scheme, b.netloc, b.path)



def _entry_page(url: str) -> str:
    """The page a form lives on: the request URL without its query."""
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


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
    """Send once; when the write point did not run, fetch fresh tokens and retry."""
    evidence = await _send_once(
        kernel,
        template,
        payload=payload,
        target=target,
        case_id=case_id,
        fill_tokens=fill_tokens,
        arm_probe=arm_probe,
        trace_targets=trace_targets,
        notes=notes,
    )
    response = evidence.get("response") or {}
    if evidence.get("executed") or not response.get("status") or not (arm_probe and target):
        return evidence
    page = template.form_page or _entry_page(template.url)
    tried: set[tuple[str, str]] = set()
    sent_values = {
        **(evidence.get("values_query") or {}),
        **(evidence.get("values_params") or {}),
    }
    for name, value in sent_values.items():
        if is_token(name) and value:
            tried.add((name, value))
    last = evidence
    for _attempt in range(5):
        candidates, seen_form, _, forms, matched = await page_token_candidates(
            kernel,
            url=page,
            account=template.account,
            expected_action=template.url,
            method=template.method,
            field_names=set(template.query)
            | set(template.params)
            | set(last.get("values_query") or {})
            | set(last.get("values_params") or {}),
        )
        fresh = _select_tokens(
            [c for c in candidates if (c.name, c.value) not in tried],
            template=template,
            method=template.method,
            query={**template.query, **(last.get("values_query") or {})},
            params={**template.params, **(last.get("values_params") or {})},
            exclude=tried,
        )
        fresh = {
            name: value
            for name, value in fresh.items()
            if value and (name, value) not in tried
        }
        if not fresh:
            break
        tried.update((name, value) for name, value in fresh.items())
        last = await _send_once(
            kernel,
            template,
            payload=payload,
            target=target,
            case_id=case_id,
            fill_tokens=False,
            arm_probe=arm_probe,
            trace_targets=trace_targets,
            notes=notes,
            token_override=fresh,
        )
        last["page_forms"] = forms
        last["observed_form"] = matched[:5] or ([seen_form] if seen_form else [])
        last["matched_forms"] = matched
        last["link_token_retry"] = {
            "tokens": sorted(fresh),
            "first_status": response.get("status"),
        }
        if last.get("executed"):
            break
        if not (last.get("response") or {}).get("status"):
            break
    return last


TOKEN_REFUSAL_MARKERS = (
    "are you sure you want to do this",
    "link you followed has expired",
    "invalid nonce",
    "nonce verification failed",
    "csrf token",
    "token mismatch",
    "security check failed",
)


def token_refused(status: int, body: str) -> bool:
    """The submission was rejected before it ran: a missing or stale token."""
    if status in (400, 403, 419, 422):
        text = body.lower()
        return any(marker in text for marker in TOKEN_REFUSAL_MARKERS) or (
            status in (403, 419) and "nonce" in text
        )
    text = body.lower()
    return any(marker in text for marker in TOKEN_REFUSAL_MARKERS)


def _combined(url: str, query: dict[str, str]) -> str:
    if not query:
        return url
    encoded = urlencode(query)
    return url + ("&" if "?" in url else "?") + encoded


async def fetch_page(
    kernel: Kernel,
    *,
    url: str,
    account: str = "",
) -> tuple[int, str]:
    """GET a page for its hidden inputs; return (status, body)."""

    arguments: dict[str, Any] = {"url": url, "method": "GET"}
    if account:
        arguments["account_label"] = account
    try:
        page = await kernel.call("http_request", arguments)
    except (ToolCallError, ToolError):
        return 0, ""
    data = page if isinstance(page, dict) else {}
    return int(data.get("status") or 0), str(data.get("body") or "")


def _input_attrs(tag: str) -> dict[str, str]:
    """Attributes of one tag, parsed without assuming a quote style."""

    attrs: dict[str, str] = {}
    quote = chr(34) + r"[^" + chr(34) + r"]*" + chr(34) + r"|" + chr(39) + r"[^" + chr(39) + r"]*" + chr(39)
    pattern = re.compile(r"([A-Za-z0-9_:-]+)\s*=\s*(" + quote + r")")
    for name, raw in pattern.findall(tag):
        value = raw[1:-1]
        attrs.setdefault(unescape(name.lower()), unescape(value))
    return attrs


def hidden_fields(
    body: str,
    *,
    limit: int = 20,
    match: dict[str, str] | None = None,
    page_url: str = "",
    target_url: str = "",
) -> dict[str, str]:
    """Hidden inputs of the form that posts the request.

    When ``page_url`` and ``target_url`` are given, only a form whose action
    posts to the target page is considered: a link action on a list page has no
    form of its own, and borrowing an unrelated form's fields would corrupt
    the request.
    """

    forms = re.findall(r"<form\b.*?</form>", body, re.I | re.S)
    wanted = match or {}
    fallback: dict[str, str] = {}
    for form in forms or [body]:
        opening = re.search(r"<form\b[^>]*>", form, re.I)
        attrs = _input_attrs(opening.group(0)) if opening else {}
        if page_url and target_url:
            action = urljoin(page_url, unescape(attrs.get("action") or page_url))
            if not _same_page(action, target_url):
                continue
        fields: dict[str, str] = {}
        for tag in re.findall(r"<input\b[^>]*>", form, re.I):
            tag_attrs = _input_attrs(tag)
            name = tag_attrs.get("name") or ""
            if not name or "value" not in tag_attrs:
                continue
            if "hidden" not in tag.lower() and not is_token(name):
                continue
            fields.setdefault(name, tag_attrs["value"])
            if len(fields) >= limit:
                break
        if not fields:
            continue
        if not fallback:
            fallback = fields
        if wanted and any(fields.get(key) != value for key, value in wanted.items()):
            continue
        return fields
    return fallback


def _carries_a_value(value: Any) -> bool:
    """True when the caller gave a real value, not a placeholder."""
    text = str(value or "").strip()
    if not text:
        return False
    lowered = text.lower()
    return not (
        lowered in {"placeholder", "todo", "nonce", "csrf", "token", "xxx"}
        or lowered.startswith("<")
    )


def _unset_token(value: Any) -> bool:
    """True when a token field holds nothing usable, only its name or a note."""
    text = str(value or "").strip()
    if not text or not _carries_a_value(text):
        return True
    if "{{payload" in text.lower():
        return True
    lowered = text.lower()
    if any(word in lowered for word in ("nonce", "csrf", "xsrf")):
        # A description of the token, not the token itself.
        return True
    return not looks_like_token(text)


async def _send_once(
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
    token_override: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Send the template once; arm the write point around it when known."""
    query = dict(template.query)
    params = dict(template.params)
    tokens_added: list[str] = []
    seen_form: dict[str, Any] = {}
    page_forms: list[dict[str, Any]] = []
    matched_forms: list[dict[str, Any]] = []
    for bucket in (query, params):
        for name in list(bucket):
            if is_token(name):
                # A token is observed at run time, never known to the model: a
                # placeholder or guessed value would be sent as a wrong token.
                # Clear it; a matching form fills the real value below.
                bucket[name] = ""
    if token_override is not None:
        # A retry with a freshly fetched set of tokens: replace the token fields
        # outright, never trust a value copied from an earlier page.
        for name, token in token_override.items():
            if not is_token(name) or not token:
                continue
            if name in query:
                query[name] = token
            elif name in params:
                params[name] = token
            elif template.method == "GET":
                query[name] = token
            else:
                params[name] = token
            tokens_added.append(name)
    elif fill_tokens and template.form_page:
        tokens, seen_form, _attribute_tokens, page_forms, matched_forms = await page_tokens(
            kernel,
            url=template.form_page,
            account=template.account,
            expected_action=template.url,
            method=template.method,
            query=query,
            target_params=params,
        )
        for name, token in tokens.items():
            if not token:
                continue
            # Token values always come from the freshly fetched page, even when
            # the template carries a value for the same name.
            if name in query:
                query[name] = token
            elif name in params:
                params[name] = token
            elif template.method == "GET":
                query[name] = token
            else:
                params[name] = token
            tokens_added.append(name)
    fields_added: list[str] = []
    pages: list[dict[str, Any]] = []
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
        "fields_added": fields_added,
        "form_pages": pages,
        "page_forms": page_forms,
        "matched_forms": matched_forms,
        "observed_form": matched_forms[:5] or ([seen_form] if seen_form else []),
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
    flow: FlowProbe | None = None
    if payload is not None and tag:
        try:
            flow = FlowProbe(tag=tag)
            flow.arm()
            headers = dict(request.get("headers") or {})
            headers.update(flow.headers())
            request["headers"] = headers
            evidence["request"]["headers"] = dict(headers)
        except Exception as exc:  # the flow probe is optional information
            evidence["flow_error"] = str(exc)
            flow = None
    probe: TraceProbe | None = None
    if trace_targets and case_id:
        probe = TraceProbe(case_id=case_id, targets=list(trace_targets))
        await probe.arm()
        if probe.probe_id:
            headers = dict(request.get("headers") or {})
            headers.update(probe.headers())
            request["headers"] = headers
            evidence["request"]["headers"] = dict(headers)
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
        if flow is not None:
            try:
                snapshot = flow.read()
                hits = parse_hits(snapshot.text)
                evidence["flow"] = {
                    "probe_id": snapshot.probe_id,
                    "summary": snapshot.summary,
                    "hits": len(hits),
                    "trail": render_trail(hits),
                }
                if notes is not None:
                    trails = notes.setdefault("flow_trails", [])
                    if isinstance(trails, list):
                        trails.append(
                            {
                                "tag": tag,
                                "url": final_url,
                                "trail": evidence["flow"]["trail"],
                            }
                        )
            except Exception as exc:  # the probe may not be loaded at all
                evidence["flow_error"] = str(exc)
            flow.disarm()
        if armed:
            with contextlib.suppress(ToolCallError, ToolError):
                await kernel.call("probe_disarm", {"case_id": case_id, "probe_id": probe_id})
        if probe is not None:
            with contextlib.suppress(Exception):
                evidence["trace"] = await probe.finish()
            probe.disarm()


def _page_view_summary(
    body: str, *, page_url: str, limit_links: int = 120
) -> dict[str, Any]:
    """Forms and links of a page; token values are masked."""
    title_match = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    title = (
        unescape(re.sub(r"\s+", " ", title_match.group(1)).strip())
        if title_match
        else ""
    )
    forms: list[dict[str, Any]] = []
    for form in re.findall(r"<form\b.*?</form>", body, re.I | re.S)[:20]:
        opening = re.search(r"<form\b[^>]*>", form, re.I)
        attrs = _input_attrs(opening.group(0)) if opening else {}
        action = urljoin(page_url, unescape(attrs.get("action") or page_url))
        method = (attrs.get("method") or "get").upper()
        fields: dict[str, str] = {}
        tokens: list[str] = []
        for tag in re.findall(r"<input\b[^>]*>", form, re.I):
            tag_attrs = _input_attrs(tag)
            name = tag_attrs.get("name") or ""
            if not name:
                continue
            value = tag_attrs.get("value", "")
            if is_token(name):
                tokens.append(name)
                value = "***"
            fields.setdefault(name, value)
            if len(fields) >= 40:
                break
        if fields:
            forms.append(
                {
                    "action": action,
                    "method": method,
                    "fields": fields,
                    "token_fields": tokens,
                }
            )
    links: list[dict[str, str]] = []
    for match in re.finditer(r"<a\b([^>]*)>(.*?)</a>", body, re.I | re.S):
        attrs = _input_attrs("<a " + match.group(1) + ">")
        href = attrs.get("href") or ""
        if not href or href.startswith("#"):
            continue
        absolute = urljoin(page_url, unescape(href))
        parts = urlsplit(absolute)
        pairs = parse_qs(parts.query, keep_blank_values=True)
        masked: list[tuple[str, str]] = []
        for name, values in pairs.items():
            value = values[0] if values else ""
            if is_token(name):
                value = "***"
            masked.append((name, value))
        query = urlencode(masked)
        masked_href = urlunsplit(
            (parts.scheme, parts.netloc, parts.path, query, parts.fragment)
        )
        text = unescape(re.sub(r"<[^>]+>", " ", match.group(2)))
        text = re.sub(r"\s+", " ", text).strip()[:80]
        links.append({"href": masked_href[:600], "text": text})
        if len(links) >= limit_links:
            break
    return {"title": title, "forms": forms, "links": links}


async def page_view(
    kernel: Kernel,
    *,
    url: str,
    params: dict[str, Any] | None = None,
    account: str = "",
    charge: bool = False,
    stage: str = "",
) -> dict[str, Any]:
    """GET one page exactly as the model asked and summarize its forms/links."""
    arguments: dict[str, Any] = {"url": url, "method": "GET"}
    if params:
        arguments["params"] = {str(k): str(v) for k, v in params.items()}
    if account:
        arguments["account_label"] = account
    extra: dict[str, Any] = {}
    if charge:
        extra["charge"] = True
    if stage:
        extra["stage"] = stage
    try:
        page = await kernel.call("http_request", arguments, **extra)
    except (ToolCallError, ToolError) as exc:
        return {"error": str(getattr(exc, "message", exc))}
    data = page if isinstance(page, dict) else {}
    body = str(data.get("body") or "")
    status = int(data.get("status") or 0)
    final_url = str(data.get("final_url") or data.get("url") or url)
    summary = _page_view_summary(body, page_url=final_url)
    return {
        "status": status,
        "url": url,
        "final_url": final_url,
        "title": summary["title"],
        "forms": summary["forms"],
        "links": summary["links"],
        "body_chars": len(body),
    }
