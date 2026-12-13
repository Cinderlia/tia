"""Let the model plan a request that reaches a specific code path.

Local rules can validate a request but they cannot know what a page needs to
enter a branch: required siblings, mutually exclusive fields, hidden flags.
That planning is the agent's job. This module asks the model for one concrete
request (URL, method, field values), validates it against the forms the page
actually exposes, and returns it. Execution decides whether the plan worked.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from tia.ad.llm import LlmClient, llm_stage
from tia.cap.forms import PageForm
from tia.cap.http import _file_fields
from tia.schemas.envelope import ToolError

MAX_FIELDS = 40
MAX_SOURCE = 4000
_ALWAYS_ALLOWED_HEADERS = {
    "content-type",
    "accept",
    "x-requested-with",
    "x-csrf-token",
    "x-xsrf-token",
}


def _header_allowed(name: str) -> bool:
    """Standard headers plus any application token header the source names."""
    lowered = name.lower()
    if lowered in _ALWAYS_ALLOWED_HEADERS:
        return True
    return lowered.startswith("x-") and ("csrf" in lowered or "nonce" in lowered)


@dataclass
class PlannedRequest:
    url: str
    method: str
    values: dict[str, str] = field(default_factory=dict)
    payload_field: str = ""
    files: dict[str, dict[str, str]] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    source: str = "llm"
    reason: str = ""
    rejection: str = ""
    warnings: list[str] = field(default_factory=list)
    payload: str = ""
    column: str = ""
    account: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "method": self.method,
            "model": self.values,
            "payload_field": self.payload_field,
            "files": self.files,
            "headers": self.headers,
            "source": self.source,
            "reason": self.reason,
            "rejection": self.rejection,
            "warnings": self.warnings,
            "payload": self.payload,
            "column": self.column,
            "account": self.account,
        }


_SYSTEM = f"""You plan HTTP requests for a web security agent. Plan one request to test whether normal application processing reaches the source location identified by the slice.

Treat the slice as a hypothesis. Read the supplied source to determine which route and HTTP method the application accepts, which inputs it reads, and which conditions guard the indicated location. Check any assumptions about stored state against the supplied database evidence. A schema can confirm that a column exists. Use observed records to establish whether a particular value or relationship exists. When the slice conflicts with the evidence, follow the source code for control flow and the database records for stored state. Use previous failed attempts and available traces to check which assumptions held and where observed execution diverged from the expected path.

Prefer field names from the given forms. If the source shows a field that the markup does not list, such as a JS-built field, a submit button, or a token, name it anyway and say why in reason. If a file input is required to enter the branch, name it in payload_field_file.

Reply with one JSON object only. Strings only, at most {MAX_FIELDS} fields. Always include "payload": the exact string you place in that field. It must contain the TAG verbatim. Use an ordinary test value appropriate to the data format at the indicated location.
"""


def _prompt(
    *,
    goal: str,
    page_url: str,
    forms: list[PageForm],
    source_text: str,
    payload: str,
    hint: str,
    observation: str = "",
    constraints: str = "",
    html: str = "",
    tag: str = "",
    sink: str = "",
    accounts: list[dict[str, Any]] | None = None,
    endpoints: list[Any] | None = None,
    trace: dict[str, Any] | None = None,
    trace_diff: dict[str, Any] | None = None,
    schema: str = "",
) -> str:
    shape = []
    for index, item in enumerate(forms):
        shape.append(
            {
                "index": index,
                "action": item.action,
                "method": item.method,
                "enctype": item.enctype,
                "fields": [
                    {
                        "name": entry.name,
                        "type": entry.type,
                        "value": entry.value,
                        "maxlength": entry.maxlength,
                        "required": entry.required,
                    }
                    for entry in item.fields
                ],
                "files": item.files,
            }
        )
    import json

    file_fields = sorted({name for form in forms for name in form.files})
    file_block = ""
    if file_fields:
        file_block = (
            "FILE FIELDS (submit as multipart parts; a plain string value is not "
            "enough): " + ", ".join(file_fields) + "\n"
            "For each file field return files.<name> = {\"filename\": ..., "
            "\"content_base64\": ..., \"content_type\": ...}. Use content_base64 only "
            "when the application stores or serves the uploaded bytes and the payload "
            "must ride inside the file; Base64-encode the exact bytes, never paste raw "
            "binary into a field. Otherwise give just a filename.\n"
        )
    users = ""
    if accounts:
        rows = [
            {
                "label": item.get("label"),
                "roles": item.get("roles") or [],
                "description": item.get("description") or "",
            }
            for item in accounts
        ]
        users = (
            "SWITCHABLE USERS (from the operator's account file; label + roles + "
            "what the person said it can do). Leave \"account\" empty for the current "
            "user, or name one when the page redirected to a login/denied page and "
            "this identity cannot finish the action:\n"
            f"{json.dumps(rows, ensure_ascii=False)[:2500]}\n"
        )
    endpoint_block = ""
    if endpoints:
        from tia.cap.requests import describe

        lines = [describe(item) for item in endpoints[:16]]
        endpoint_block = (
            "REQUEST ENDPOINTS (shapes this page, its scripts or its source expose; "
            "pick one or build on it; a form is not required):\n"
            + "\n".join(lines)
            + "\n"
        )
    trace_block = ""
    if trace and trace.get("entries"):
        from tia.cap.trace_view import render_trace

        trace_block = (
            "EXECUTED TRACE (directed and bounded: depth + function + file:line + opcode; "
            "this is what the target really ran for the last request):\n"
            f"{render_trace(trace)}\n"
        )
    diff_block = ""
    if trace_diff:
        from tia.cap.trace_view import render_diff

        diff_block = (
            "TRACE DIVERGENCE FROM THE BASELINE REQUEST (use it to see which branch "
            "the failed request missed):\n"
            f"{render_diff(trace_diff)}\n"
        )
    return (
        f"GOAL: {goal}\n"
        f"PAGE: {page_url}\n"
        f"{users}"
        f"HINT: {hint}\n"
        f"STORAGE COLUMNS: {constraints[:1200]}\n"
        f"SLICE SINK (build the payload for THIS context, not for any SQL nearby): {sink[:1500]}\n"
        f"{schema[:1800] + chr(10) if schema else ''}"
        f"{trace_block}"
        f"{diff_block}"
        f"LAST ATTEMPT OBSERVATION: {observation[:800]}\n"
        f"TAG: {tag}\n"
        f"PAYLOAD SEED: {payload!r}\n"
        "FORMS:\n"
        f"{json.dumps(shape, ensure_ascii=False)[:6000]}\n"
        + endpoint_block
        + "SINK SOURCE:\n"
        f"{source_text[:MAX_SOURCE]}\n"
        "PAGE HTML (trimmed):\n"
        f"{html[:6000]}\n"
        + file_block
        + "Return {\"url\", \"method\", \"fields\", \"payload_field\", "
        "\"payload_field_file\", \"files\", \"headers\", \"payload\", "
        "\"column\", \"account\", \"reason\"}. "
        "\"files\" is optional and maps a file field to its filename or spec. "
        "\"headers\" is optional and may only name Content-Type, Accept, "
        "X-Requested-With, or a CSRF/nonce header the application itself names (for "
        "example X-WP-Nonce on WordPress; use whichever token header this application "
        "names or documents). "
        "\"account\" is a label from SWITCHABLE USERS or empty. "
        "\"payload\" must contain the TAG verbatim and be built for the sink context; "
        "\"column\" is the storage column the payload should end up in, if known."
    )


def _same_origin(url: str, page_url: str) -> bool:
    left, right = urlparse(url), urlparse(page_url)
    return (left.scheme, left.netloc) == (right.scheme, right.netloc)


def _field_map(raw: Any) -> dict[str, str] | None:
    """Accept the several shapes a model uses for the plan's request fields."""

    if isinstance(raw, dict):
        return {
            str(name): "" if value is None else str(value)
            for name, value in raw.items()
            if str(name).strip()
        }
    if isinstance(raw, list):
        fields: dict[str, str] = {}
        for item in raw:
            name: Any = None
            value: Any = None
            if isinstance(item, dict):
                name = item.get("name") or item.get("field") or item.get("key")
                value = item.get("value")
            elif isinstance(item, (list, tuple)) and len(item) == 2:
                name, value = item
            elif isinstance(item, (str, int)):
                name, value = item, "tia"
            if isinstance(name, (str, int)) and str(name).strip():
                fields[str(name).strip()] = "" if value is None else str(value)
        return fields
    return None


async def plan_request(
    *,
    client: LlmClient | None,
    goal: str,
    page_url: str,
    forms: list[PageForm],
    source_text: str,
    payload: str = "",
    hint: str = "",
    observation: str = "",
    constraints: str = "",
    html: str = "",
    tag: str = "",
    sink: str = "",
    fallback_fields: dict[str, str] | None = None,
    fallback_method: str = "POST",
    accounts: list[dict[str, Any]] | None = None,
    endpoints: list[Any] | None = None,
    trace: dict[str, Any] | None = None,
    trace_diff: dict[str, Any] | None = None,
    schema: str = "",
    stage: str = "I2",
) -> PlannedRequest | None:
    """Ask the model for a request plan; validate it; fall back to a local fill."""
    allowed = {entry.name for form in forms for entry in form.fields}
    file_names = {name for form in forms for name in form.files}
    for endpoint in endpoints or []:
        names = getattr(endpoint, "names", None)
        if names:
            allowed |= set(names)
    if client is not None:
        with llm_stage(stage):
            reply = await client.complete_json(
                _SYSTEM,
            _prompt(
                goal=goal,
                page_url=page_url,
                forms=forms,
                source_text=source_text,
                payload=payload,
                hint=hint,
                observation=observation,
                constraints=constraints,
                html=html,
                tag=tag,
                accounts=accounts,
                endpoints=endpoints,
                trace=trace,
                trace_diff=trace_diff,
                schema=schema,
            ),
        )
        url = str(reply.get("url") or "")
        method = str(reply.get("method") or "POST").upper()
        payload_field = str(reply.get("payload_field") or "")
        raw_fields = reply.get("fields")
        file_field = str(reply.get("payload_field_file") or "")
        problems: list[str] = []
        warnings: list[str] = []
        if not url:
            problems.append("no url in the plan")
        elif not _same_origin(url, page_url):
            problems.append(f"url {url!r} is not same-origin with the page {page_url!r}")
        if method not in {"GET", "POST"}:
            problems.append(f"method {method!r} is not GET or POST")
        raw_fields = _field_map(raw_fields)
        if not raw_fields and payload_field and payload:
            # A plan that names its payload field but omits the mapping still
            # describes a usable request: the payload is the only value that matters.
            raw_fields = {payload_field: payload}
        if raw_fields is None or (not raw_fields and not payload_field):
            problems.append("the plan has no fields")
            raw_fields = {}
        if payload_field and payload_field not in raw_fields:
            problems.append(
                f"payload_field {payload_field!r} is not one of the submitted fields"
            )
        unknown = sorted(str(name) for name in raw_fields if str(name) not in allowed | file_names)
        if unknown:
            warnings.append(
                f"fields {unknown} are not present in the parsed form "
                f"(known fields: {sorted(allowed)}); the request is sent anyway"
            )
        limits = {entry.name: entry.maxlength for form in forms for entry in form.fields}
        too_long = []
        for name, value in raw_fields.items():
            limit = limits.get(str(name))
            if limit and len(str(value)) > int(limit):
                too_long.append(f"{name} (maxlength {limit}, got {len(str(value))})")
        if too_long:
            warnings.append(f"values exceed maxlength: {too_long}")
        if file_field and file_field not in file_names:
            warnings.append(
                f"file field {file_field!r} is not a parsed file input "
                f"(file inputs: {sorted(file_names)}); the upload is attempted anyway"
            )
        if problems:
            rejection = "; ".join(problems)
            return PlannedRequest(
                url=url,
                method=method,
                values={},
                payload_field="",
                files={},
                source="rejected",
                reason="the local validator rejected an unsafe or unusable plan",
                rejection=rejection,
            )
        planned_payload = str(reply.get("payload") or "").strip() or payload
        if tag and tag not in planned_payload:
            warnings.append(
                f"the planned payload {planned_payload!r} does not contain the tag {tag!r}; "
                f"using the seed payload instead"
            )
            planned_payload = payload
        planned_column = str(reply.get("column") or "").strip()
        known_columns = {
            part.split(":", 1)[0].strip()
            for part in constraints.split(",")
            if ":" in part
        }
        if planned_column and known_columns and planned_column not in known_columns:
            warnings.append(
                f"column {planned_column!r} is not in the storage columns "
                f"{sorted(known_columns)}; the local choice is kept"
            )
            planned_column = ""
        values = {
            str(name): "" if value is None else str(value)
            for name, value in raw_fields.items()
            if len(str(name)) <= 64
        }
        if payload_field in values:
            values[payload_field] = planned_payload
        files: dict[str, dict[str, str]] = {}
        raw_files = reply.get("files")
        if isinstance(raw_files, dict):
            for raw_name, raw_spec in raw_files.items():
                name = str(raw_name)
                if name not in file_names:
                    warnings.append(
                        f"file field {name!r} is not a parsed file input; dropped"
                    )
                    continue
                entry: dict[str, str] = {}
                if isinstance(raw_spec, dict):
                    filename = str(raw_spec.get("filename") or "").strip()
                    content = str(raw_spec.get("content_base64") or "").strip()
                    content_type = str(raw_spec.get("content_type") or "").strip()
                    if filename:
                        entry["filename"] = filename
                    if content:
                        entry["content_base64"] = content
                    if content_type:
                        entry["content_type"] = content_type[:100]
                elif isinstance(raw_spec, (str, int)):
                    entry["filename"] = str(raw_spec).strip()
                if not entry:
                    continue
                try:
                    _file_fields({name: entry})
                except ToolError as exc:
                    warnings.append(f"file {name!r} rejected: {exc.message}")
                    continue
                files[name] = entry
        if file_field and file_field not in files:
            files[file_field] = {"filename": "tia-upload.png"}
        headers: dict[str, str] = {}
        raw_headers = reply.get("headers")
        if isinstance(raw_headers, dict):
            for name, value in raw_headers.items():
                key = str(name).strip()
                text = str(value).strip()
                if len(headers) >= 4 or not key:
                    continue
                if not _header_allowed(key):
                    warnings.append(f"header {key!r} is not allowed; dropped")
                    continue
                if not text or len(text) > 300 or "\n" in text or "\r" in text:
                    continue
                headers[key] = text
        chosen_account = str(reply.get("account") or "").strip()
        if chosen_account:
            labels = {str(item.get("label") or "") for item in accounts or []}
            if chosen_account not in labels:
                warnings.append(
                    f"account {chosen_account!r} is not one of {sorted(labels)}; "
                    f"the current user is kept"
                )
                chosen_account = ""
        return PlannedRequest(
            url=url,
            method=method,
            values=values,
            payload_field=payload_field,
            files=files,
            headers=headers,
            source="llm",
            reason=str(reply.get("reason") or "")[:300],
            warnings=warnings,
            payload=planned_payload,
            column=planned_column,
            account=chosen_account,
        )
    if fallback_fields is None:
        return None
    values = dict(fallback_fields)
    return PlannedRequest(
        url=page_url,
        method=fallback_method,
        values=values,
        payload_field="",
        files={},
        source="local",
        reason="model unavailable or unusable; filled every form field",
    )
