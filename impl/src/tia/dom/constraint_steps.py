"""Read conditions -> ordered, legally replayable steps.

The read path decides which rows it shows with a SQL predicate. When that
predicate needs a column value a low-privileged user cannot produce, the flow is
not reachable until some other action sets it. This module finds the predicate,
pairs it with the write slice that can set the column, and replays that action
with a legal request (scraping the page token the action needs).
"""

from __future__ import annotations

import contextlib
import json
import re
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import urlencode

from tia.ad.llm import llm_stage
from tia.cap.conditions import Condition

Call = Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]]

_PARAM = re.compile(r"\$_(?:GET|POST|REQUEST)\[['\"](\w+)['\"]\]")
_SET_COLUMN = re.compile(r"\b(?:set|values)\b[^;]{0,300}", re.IGNORECASE)
_TOKEN = re.compile(r"formid=([A-Za-z0-9]+)")
_FORM_TOKEN = re.compile(
    r'name=["\']formid["\'][^>]*?value=["\']([^"\']+)', re.IGNORECASE
)
_FORM_TOKEN_REVERSED = re.compile(
    r'value=["\']([^"\']+)["\'][^>]*?name=["\']formid["\']', re.IGNORECASE
)


_PLAN_SYSTEM = """You plan HTTP requests against a running PHP web application.

A read path shows a row only when a database column holds a fixed value, and an
existing application action (an admin approval, a flag switch, a state change)
produces that value. You are given the executed read SQL, the predicate, the
source of the action that writes the column, the application root URL, and the
lines elsewhere in the code that reference this action.

Reply with ONE JSON object:
{"candidates": [{"url": "absolute URL", "method": "GET"|"POST"}, ...],
 "account": "label from the switchable users, or \"\"",
 "reason": "one sentence"}

Rules:
- Every URL must share the origin AND start with app_url.
- The action file path is relative to the application root. The action is
  included by a page, usually with a query parameter that selects it; read the
  reference lines to find that page and parameter name.
- List at most 4 candidates, most likely first.
- Do not put parameters the caller must supply (row IDs, the payload) into the
  URL; the caller fills every request variable the action reads.
- Pick the least privileged account that is allowed to act.
- Never answer with SQL; the application must perform the write.
"""


async def plan_action(
    planner: Any,
    *,
    read_sql: str,
    condition: Condition,
    writer_file: str,
    writer_code: str,
    base_url: str,
    accounts: list[dict[str, Any]] | None,
    route_evidence: list[dict[str, Any]] | None = None,
    app_url: str = "",
    action_stem: str = "",
    trace: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Let the model choose candidate action URLs; the caller validates them."""

    from urllib.parse import urlsplit

    users = [
        {
            "label": str(entry.get("label") or ""),
            "roles": list(entry.get("roles") or []),
            "description": str(entry.get("description") or ""),
        }
        for entry in accounts or []
    ]
    user = json.dumps(
        {
            "page_url": base_url,
            "app_url": app_url or base_url,
            "read_sql": read_sql,
            "condition": {
                "table": condition.table,
                "column": condition.column,
                "value": condition.value,
                "predicate": condition.predicate,
            },
            "action_file": writer_file,
            "action_stem": action_stem,
            "action_source": writer_code[-4000:],
            "route_evidence": route_evidence or [],
            "switchable_users": users,
            "executed_trace": trace or {},
        },
        ensure_ascii=False,
    )
    with llm_stage("I0.5"):
        reply = await planner.complete_json(_PLAN_SYSTEM, user)
    raw_candidates = reply.get("candidates") or []
    if not raw_candidates and reply.get("url"):
        raw_candidates = [{"url": reply.get("url"), "method": reply.get("method")}]
    base = urlsplit(base_url)
    prefix = base.path if base.path.endswith("/") else base.path.rsplit("/", 1)[0] + "/"
    urls: list[str] = []
    method = "GET"
    for item in raw_candidates[:4]:
        if not isinstance(item, dict):
            continue
        url = str(item.get("url") or "").strip()
        if not url:
            continue
        try:
            target = urlsplit(url)
        except ValueError:
            continue
        if (target.scheme, target.netloc) != (base.scheme, base.netloc):
            continue
        if not target.path.startswith(prefix):
            continue
        if url in urls:
            continue
        urls.append(url)
        if len(urls) == 1:
            candidate_method = str(item.get("method") or "GET").upper()
            method = candidate_method if candidate_method in {"GET", "POST"} else "GET"
    account = str(reply.get("account") or "").strip()
    labels = {str(entry.get("label") or "") for entry in accounts or []}
    if account and account not in labels:
        account = ""
    return {"urls": urls, "method": method, "account": account, "reason": reply.get("reason")}


def _token(page: str) -> str:
    match = _TOKEN.search(page or "")
    return match.group(1) if match else ""


def _form_token(page: str) -> str:
    """Read a CSRF token from a form field, in either attribute order."""

    for pattern in (_FORM_TOKEN, _FORM_TOKEN_REVERSED):
        match = pattern.search(page or "")
        if match:
            return match.group(1)
    return _token(page)


async def replay(
    call: Call,
    *,
    case_id: str,
    step: dict[str, Any],
    payload_column: str,
    tag: str,
) -> dict[str, Any]:
    """Replay one constraint through the action that sets the column."""

    table = str(step.get("table") or "")
    payload_table = str(step.get("payload_table") or table)
    column = str(step.get("column") or "")
    value = str(step.get("value") or "")
    urls = [str(item) for item in (step.get("replay_urls") or []) if str(item)]
    single = str(step.get("replay_url") or "")
    if not urls and single:
        urls = [single]
    out: dict[str, Any] = {"constraint_id": step.get("constraint_id"), "urls": urls}
    if not (table and column and urls and payload_column):
        out["error"] = "the step has no table, column, url or payload column"
        return out
    try:
        row = await call(
            "db_read",
            {
                "sql": f"SELECT * FROM `{payload_table}` WHERE `{payload_column}` LIKE '%{tag}%' LIMIT 1"
            },
        )
    except Exception as exc:  # noqa: BLE001
        out["error"] = f"db_read failed: {exc}"
        return out
    rows = row.get("rows") or []
    if not rows:
        out["error"] = "no stored row carries the tag"
        return out
    stored = rows[0]
    key_name, key_value = next(
        (
            (name, val)
            for name, val in stored.items()
            if name.lower().endswith("_id") or name.lower() == "id"
        ),
        ("", ""),
    )
    check_key = key_name
    try:
        schema = await call("db_schema", {"table": table})
        tables = schema.get("tables") or []
        primary = list((tables[0] if tables else {}).get("primary_key") or [])
        if primary:
            check_key = str(primary[0])
    except Exception:  # noqa: BLE001 - fall back to the payload table key
        pass
    account = str(step.get("account") or "")
    method = str(step.get("method") or "GET").upper()
    base_params: dict[str, Any] = {}
    for name in step.get("value_params") or []:
        base_params[str(name)] = value
    for name in step.get("key_params") or []:
        base_params[str(name)] = key_value
    armed = False
    probe_id = ""
    try:
        armed_reply = await call(
            "probe_arm",
            {
                "case_id": case_id,
                "targets": [{"file": step.get("write_file"), "line": step.get("write_line")}],
            },
        )
        probe_id = str(armed_reply.get("probe_id") or "")
        armed = True
    except Exception:  # noqa: BLE001 - replay still runs without probe evidence
        armed = False
    attempts: list[dict[str, Any]] = []
    confirmed = False
    for url in urls:
        params = dict(base_params)
        # The action page usually carries a CSRF token; fetch it first like a
        # browser would, then replay the action with the token attached.
        try:
            landing = await call(
                "http_request",
                {
                    "url": url,
                    "method": "GET",
                    "account_label": account,
                },
            )
            initial_token = _form_token(str(landing.get("body") or ""))
        except Exception:  # noqa: BLE001 - the action may not need a token
            initial_token = ""
        if initial_token:
            params["formid"] = initial_token
        for _attempt in range(2):
            request: dict[str, Any] = {
                "case_id": case_id,
                "url": url,
                "method": method,
                "capture_html": True,
                "account_label": account,
            }
            if method == "POST":
                request["body"] = urlencode(params)
                request["headers"] = {"Content-Type": "application/x-www-form-urlencoded"}
            else:
                request["params"] = params
            if armed:
                request["probe_id"] = probe_id
            try:
                page = await call("probe_run" if armed else "http_request", request)
            except Exception as exc:  # noqa: BLE001 - a branch that did not run is a fact
                attempts.append({"url": url, "params": dict(params), "error": str(exc)})
                break
            http = page.get("http") or {}
            attempts.append(
                {
                    "url": url,
                    "params": dict(params),
                    "status": http.get("status"),
                    "queries": len(page.get("queries") or []),
                }
            )
            try:
                check = await call(
                    "db_read",
                    {
                        "sql": (
                            f"SELECT `{column}` AS v FROM `{table}` "
                            f"WHERE `{check_key}` = '{key_value}' LIMIT 1"
                        )
                    },
                )
            except Exception:  # noqa: BLE001
                check = {}
            rows_check = check.get("rows") or []
            if rows_check and str(rows_check[0].get("v")) == value:
                confirmed = True
                out["observed"] = rows_check[0].get("v")
                out["url"] = url
                break
            token = _token(str(http.get("html") or ""))
            if not token:
                break
            params["formid"] = token
        if confirmed:
            break
    if armed:
        with contextlib.suppress(Exception):
            await call("probe_disarm", {"case_id": case_id, "probe_id": probe_id})
    out["attempts"] = attempts
    out["confirmed"] = confirmed
    return out
