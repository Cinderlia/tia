"""I0.7 write-action mapping and I2.1 parameter rewrite.

Reference: ``tia-design-kit/impl-docs/tia-i07-approval-hop.md``.

I0.6 could not change the record through a source write slice: a state
transition (approval, publish) may reach the database without a tag dataflow.
The scanner replayed every request without a tag and recorded the request ->
SQL write pairs in ``writes.jsonl`` and ``write_slices.jsonl``.  I0.7 lets the
pairing model pick the write-action slice matching the I0.5 constraint, maps
that slice back to its request instance, rebuilds the CSRF token (I2), lets the
model rewrite the data parameters (I2.1), sends the request and checks the
target column before/after.  Local code only indexes, sends and compares
values; every semantic choice stays with the model.
"""

from __future__ import annotations

import json
import os
from html import unescape
from pathlib import Path
from re import IGNORECASE as _IGNORECASE
from re import findall as _findall
from re import search as _search
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

from tia.ad.llm import LlmClient, llm_stage
from tia.orch.kernel import Kernel, ToolCallError

_TOKEN_NAMES = ("formid", "csrf", "token", "nonce", "security", "authenticity")

WRITE_ACTION_PROMPT = """You match a read-side SQL constraint to scanner write-action slices.

The payload is stored in the database but the read page does not show it yet:
I0.5 stated the SQL condition a state must satisfy, for example a record is
pending and must become published, or must be assigned to a page.

Each candidate is a real request the scanner replayed, the write SQL it
executed and the database field values it changed.  Candidates carry no source
code, no file:line and no dataflow; judge them only by the request, the SQL
and the changed fields.

"param" names the form field the scanner varied; the recorded SQL shows the
value that one scan instance wrote.  The scanner may have replayed an unfilled
checkbox or another instance value, so a slice whose request contains the
parameter controlling the target column can still set a different value later
(I2.1 rewrites data parameters).  Do not reject a slice only because the
recorded value differs; reject it when its request has no parameter that can
set the target column.

Return JSON only:
{"slices": [{"slice_id": "w-...", "score": 0-100, "target_value": "<value the target column should become when the slice sets it>", "reason": "<one line>"}], "why": "<one line when nothing matches>"}

Select only slices that can make the constraint true.  A slice writing a
different table or column, or one that cannot set the required value, must not
be selected.  Score >= 50 only for a slice that can satisfy the constraint.
"""

REWRITE_PROMPT = """You rewrite the data parameters of one real application request.

The task is a SQL constraint stated by I0.5.  The request below is a real
request the scanner executed, which produced the SQL write shown.  Its values
come from scanning one record; the record the constraint is about may be a
different row, so change data parameters such as record ids, status flags,
pages or names so that the request satisfies the constraint.

Never change token, nonce, csrf or referer parameters: the caller rebuilds
them.  You may set a parameter listed under extra_fields (a form field the
entry page publishes, with one default value the page shows); do not invent
any other parameter.  If no parameter change can make the request satisfy the
constraint, return {"give_up": true, "why": "..."}.

Return JSON only:
{"params": {"<name>": "<new value>"}, "why": "<one line>"}
"""


def _is_token(name: str) -> bool:
    low = name.lower()
    return any(key in low for key in _TOKEN_NAMES)


def mapping_dir(write_slices: str | None = None) -> Path | None:
    """Resolve the sweep directory holding ``writes.jsonl`` / ``write_slices.jsonl``."""

    override = (write_slices or os.environ.get("TIA_WRITE_SLICES", "")).strip()
    if override:
        path = Path(override).expanduser()
        base = path if path.is_dir() else path.parent
    else:
        from tia.cap.scanner import artifacts_root
        from tia.inf.reports import target_name

        base = artifacts_root() / target_name() / "sweep"
    if (base / "writes.jsonl").is_file() and (base / "write_slices.jsonl").is_file():
        return base
    return None


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return rows
    for line in lines:
        if line.strip():
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(item, dict):
                rows.append(item)
    return rows


def load_mapping(
    write_slices: str | None = None,
) -> tuple[list[dict[str, Any]], dict[int, dict[str, Any]], Path | None]:
    """Return (write_slices, writes_by_index, base_dir)."""

    base = mapping_dir(write_slices)
    if base is None:
        return [], {}, None
    slices = _read_jsonl(base / "write_slices.jsonl")
    writes = _read_jsonl(base / "writes.jsonl")
    by_index: dict[int, dict[str, Any]] = {}
    for item in writes:
        raw_index = item.get("index")
        if not isinstance(raw_index, (int, str)) or raw_index == "":
            continue
        try:
            index = int(raw_index)
        except (TypeError, ValueError):
            continue
        by_index.setdefault(index, item)
    return slices, by_index, base


def _constraint_payload(constraint: dict[str, Any]) -> dict[str, Any]:
    table = str(constraint.get("table") or "")
    column = str(constraint.get("column") or "")
    return {
        "requirement": str(
            constraint.get("requirement")
            or constraint.get("constraint")
            or constraint.get("predicate")
            or ""
        ),
        "table": table,
        "column": column,
        "wanted": str(constraint.get("wanted") or constraint.get("value") or ""),
        "read_point": constraint.get("read_point"),
        "sql": str(constraint.get("sql") or ""),
    }


async def _select_slices(
    model: Any,
    constraint: dict[str, Any],
    slices: list[dict[str, Any]],
    writes_by_index: dict[int, dict[str, Any]],
) -> list[dict[str, Any]]:
    """Ask the pairing model which write-action slice satisfies the constraint."""

    candidates: list[dict[str, Any]] = []
    for raw in slices:
        index = raw.get("index")
        instance = writes_by_index.get(int(index)) if isinstance(index, int) else None
        writes = raw.get("writes") or (instance or {}).get("writes") or []
        request = raw.get("request") or (instance or {}).get("request") or {}
        candidates.append(
            {
                "slice_id": str(raw.get("id") or ""),
                "method": request.get("method"),
                "url": request.get("url"),
                "param": request.get("param"),
                "params": request.get("params") or list(request.get("values") or {}),
                "writes": [
                    {
                        "statement": str(item.get("statement") or ""),
                        "table": str(item.get("table") or ""),
                        "set": item.get("set"),
                        "where": item.get("where"),
                        "affected_rows": item.get("affected_rows"),
                    }
                    for item in writes[:4]
                    if isinstance(item, dict)
                ],
                "changed_fields": [
                    f"{item.get('table')}.{name}"
                    for item in writes[:4]
                    if isinstance(item, dict)
                    for name in (item.get("set") or {})
                ],
            }
        )
    payload = {"task": _constraint_payload(constraint), "candidates": candidates}
    try:
        with llm_stage("pairing"):
            reply = await model.complete_json(
                WRITE_ACTION_PROMPT, json.dumps(payload, ensure_ascii=False)
            )
    except Exception:  # noqa: BLE001 - model failure is a no-path result
        return []
    entries = reply.get("slices") if isinstance(reply, dict) else None
    by_id = {str(raw.get("id") or ""): raw for raw in slices}
    chosen: list[dict[str, Any]] = []
    if isinstance(entries, list):
        scored: list[tuple[int, dict[str, Any]]] = []
        for item in entries:
            if not isinstance(item, dict):
                continue
            match = by_id.get(str(item.get("slice_id") or ""))
            if match is None:
                continue
            try:
                score = max(0, min(100, int(item.get("score") or 0)))
            except (TypeError, ValueError):
                continue
            if score < 50:
                continue
            copy = dict(match)
            copy["_score"] = score
            copy["_target_value"] = str(item.get("target_value") or "")
            copy["_reason"] = str(item.get("reason") or "")
            scored.append((score, copy))
        scored.sort(key=lambda pair: (-pair[0], str(pair[1].get("id") or "")))
        chosen = [item for _, item in scored[:3]]
    return chosen


def _page_tokens(body: str) -> dict[str, str]:
    """Copy CSRF-ish values from a page, same rule as the I2 entry helper."""

    found: dict[str, str] = {}
    for tag in _findall(r"<input\b[^>]*>", body, _IGNORECASE):
        name_match = _search(r'name="([^"]+)"', tag, _IGNORECASE)
        value_match = _search(r'value="([^"]*)"', tag, _IGNORECASE)
        if name_match is None or value_match is None:
            continue
        name = unescape(name_match.group(1))
        if _is_token(name):
            found.setdefault(name, unescape(value_match.group(1)))
    for href in _findall(r'href="([^"]+)"', body, _IGNORECASE):
        query = parse_qs(urlsplit(unescape(href)).query)
        for name, values in query.items():
            if values and _is_token(name):
                found.setdefault(name, values[0])
    return found


async def _fresh_tokens(
    kernel: Kernel, *, url: str, account: str, params: dict[str, Any] | None = None
) -> dict[str, str]:
    arguments: dict[str, Any] = {"url": url, "method": "GET"}
    if params:
        arguments["params"] = dict(params)
    if account:
        arguments["account_label"] = account
    try:
        page = await kernel.call("http_request", arguments)
    except (ToolCallError, Exception):  # noqa: BLE001 - a token read is best effort
        return {}
    if int((page or {}).get("status") or 0) >= 400:
        return {}
    body = str((page or {}).get("body") or "")
    return _page_tokens(body)


async def _fresh_form(
    kernel: Kernel, *, url: str, account: str, params: dict[str, Any] | None = None
) -> tuple[dict[str, str], dict[str, str]]:
    """Fresh CSRF tokens plus the form fields the page publishes (default values)."""

    arguments: dict[str, Any] = {"url": url, "method": "GET"}
    if params:
        arguments["params"] = dict(params)
    if account:
        arguments["account_label"] = account
    try:
        page = await kernel.call("http_request", arguments)
    except (ToolCallError, Exception):  # noqa: BLE001 - a token read is best effort
        return {}, {}
    if int((page or {}).get("status") or 0) >= 400:
        return {}, {}
    body = str((page or {}).get("body") or "")
    fields: dict[str, str] = {}
    for tag in _findall(r"<(?:input|select|textarea)\b[^>]*>", body, _IGNORECASE):
        name_match = _search(r'name="([^"]+)"', tag, _IGNORECASE)
        if name_match is None:
            continue
        name = unescape(name_match.group(1))
        value_match = _search(r'value="([^"]*)"', tag, _IGNORECASE)
        value = unescape(value_match.group(1)) if value_match is not None else ""
        if not value and _search(r'type="checkbox"', tag, _IGNORECASE) is not None:
            value = "1"
        fields.setdefault(name, value)
    return _page_tokens(body), fields


async def _rewrite_params(
    model: Any,
    constraint: dict[str, Any],
    raw_slice: dict[str, Any],
    instance: dict[str, Any],
    values: dict[str, str],
    feedback: str = "",
    allowed: set[str] | None = None,
    extra_fields: dict[str, str] | None = None,
) -> tuple[dict[str, str] | None, str]:
    """I2.1: let the model change data parameters only; local applies/validates."""

    safe_values = {
        name: ("<fresh token>" if _is_token(name) else value)
        for name, value in values.items()
    }
    payload = {
        "task": _constraint_payload(constraint),
        "request": {
            "method": instance.get("method"),
            "url": instance.get("url"),
            "params": list((instance.get("values") or {}).keys()) or safe_values,
            "values": safe_values,
        },
        "writes": raw_slice.get("writes") or instance.get("writes") or [],
        "extra_fields": {
            name: value
            for name, value in (extra_fields or {}).items()
            if name not in values and not _is_token(name)
        },
    }
    if feedback:
        payload["previous_failure"] = feedback
    try:
        with llm_stage("inject"):
            reply = await model.complete_json(
                REWRITE_PROMPT, json.dumps(payload, ensure_ascii=False)
            )
    except Exception as exc:  # noqa: BLE001 - report, let I0.5 decide
        return None, f"model call failed: {exc}"
    if not isinstance(reply, dict):
        return None, "model returned no object"
    if reply.get("give_up"):
        return None, "model gave up: " + str(reply.get("why") or "")
    overrides = reply.get("params")
    if not isinstance(overrides, dict) or not overrides:
        return None, "model returned no parameter changes"
    changed: dict[str, str] = {}
    allowed_names = set(values) | set(extra_fields or {})
    if allowed is not None:
        allowed_names |= set(allowed)
    for name, value in overrides.items():
        name = str(name)
        if name not in allowed_names:
            continue
        if _is_token(name):
            continue
        changed[name] = str(value)
    if not changed:
        return None, "model changes target no data parameter"
    return changed, str(reply.get("why") or "")


def _quote(value: str) -> str:
    return "'" + value.replace("\\", "\\\\").replace("'", "''") + "'"


async def _column_rows(
    kernel: Kernel, table: str, column: str, where: str
) -> list[dict[str, Any]]:
    sql = f"SELECT * FROM `{table}`" + (f" WHERE {where}" if where else "") + " LIMIT 20"
    try:
        data = await kernel.call("db_read", {"sql": sql})
    except (ToolCallError, Exception):  # noqa: BLE001 - verification is best effort
        return []
    rows = data.get("rows") if isinstance(data, dict) else None
    if isinstance(rows, list):
        return [row for row in rows if isinstance(row, dict)]
    return []


def _row_value(rows: list[dict[str, Any]], column: str) -> Any:
    for row in rows:
        if column in row:
            return row.get(column)
    return None


async def _send_request(
    kernel: Kernel,
    *,
    method: str,
    url: str,
    values: dict[str, str],
    account: str,
) -> dict[str, Any]:
    request: dict[str, Any] = {"method": method, "url": url}
    if account:
        request["account_label"] = account
    if method.upper() == "GET":
        request["params"] = dict(values)
    else:
        request["body"] = urlencode(values)
        request["headers"] = {"Content-Type": "application/x-www-form-urlencoded"}
    data = await kernel.call("http_request", request)
    return data if isinstance(data, dict) else {"raw": data}


async def stage_i0_7_write_action(
    *,
    kernel: Kernel,
    constraint: dict[str, Any],
    read_point: dict[str, Any] | None,
    base_url: str,
    accounts: list[dict[str, Any]],
    notes: dict[str, Any],
    stages: list[Any],
    write_slices: str | None = None,
) -> dict[str, Any]:
    """I0.7 -> I2 -> I2.1 -> send -> DB field flip; returns {"ok", "info", "attempted"}."""

    del read_point, base_url, accounts  # kept in the signature for symmetry

    def stage(name: str, ok: bool, note: str) -> None:
        stages.append(_stage_record(name, ok, note))

    table = str(constraint.get("table") or "")
    column = str(constraint.get("column") or "")
    wanted = str(constraint.get("wanted") or constraint.get("value") or "")
    info: dict[str, Any] = {
        "constraint_id": constraint.get("constraint_id"),
        "table": table,
        "column": column,
        "value": wanted,
        "i0_7": True,
    }
    slices, writes_by_index, base = load_mapping(write_slices)
    if base is None or not slices:
        stage("I0.7", False, "no write-action mapping (write_slices.jsonl/writes.jsonl) found")
        info["error"] = "no write-action mapping found"
        return {"ok": False, "info": info, "attempted": False}
    info["mapping_dir"] = str(base)
    try:
        model = LlmClient.from_env()
    except Exception as exc:  # noqa: BLE001 - report instead of a silent skip
        stage("I0.7", False, f"no model for write-action pairing: {exc}")
        info["error"] = str(exc)
        return {"ok": False, "info": info, "attempted": True}

    chosen = await _select_slices(model, constraint, slices, writes_by_index)
    if not chosen:
        stage("I0.7", False, f"no write-action slice matched {table}.{column}")
        info["error"] = "no write-action slice matched the constraint"
        return {"ok": False, "info": info, "attempted": True}
    info["matched_slices"] = [
        {
            "slice_id": str(item.get("id") or ""),
            "score": item.get("_score"),
            "reason": item.get("_reason"),
            "target_value": item.get("_target_value"),
        }
        for item in chosen
    ]
    stage(
        "I0.7",
        True,
        f"pairing picked {len(chosen)} write-action slice(s): "
        + ", ".join(str(item.get("id") or "") for item in chosen),
    )
    notes.setdefault("i0_7_slices", []).extend(info["matched_slices"])

    notes_errors: list[str] = []
    for raw_slice in chosen:
        slice_id = str(raw_slice.get("id") or "")
        index = raw_slice.get("index")
        instance = writes_by_index.get(int(index)) if isinstance(index, int) else None
        if instance is None:
            notes_errors.append(f"{slice_id}: no request instance in writes.jsonl")
            continue
        request = instance.get("request") or {}
        method = str(request.get("method") or "GET").upper()
        url = str(request.get("url") or "")
        account = str(request.get("account") or "")
        if not url:
            notes_errors.append(f"{slice_id}: request has no url")
            continue
        values = {str(k): str(v) for k, v in (request.get("values") or {}).items()}
        # I2: rebuild the CSRF token from the page; never trust the scanned one.
        fresh, page_fields = await _fresh_form(
            kernel,
            url=url,
            account=account,
            params=values if method == "GET" else None,
        )
        for name, token in fresh.items():
            if name in values:
                values[name] = token
        allowed_fields = set(page_fields) | set(values) | {
            str(name) for name in raw_slice.get("params") or []
        }
        info["entry_page"] = url
        info["account"] = account

        # I2.1: rewrite data parameters only.
        changed, why = await _rewrite_params(
            model,
            constraint,
            raw_slice,
            instance,
            values,
            allowed=allowed_fields,
            extra_fields=page_fields,
        )
        if changed is None:
            notes_errors.append(f"{slice_id}: I2.1 {why}")
            stage("I2.1", False, why)
            continue
        values.update(changed)
        info["rewritten"] = changed
        info["rewrite_why"] = why
        stage(
            "I2.1",
            True,
            "params changed: " + ", ".join(f"{k}={v}" for k, v in changed.items()),
        )

        # DB pre-image, send, post-image.
        writes = raw_slice.get("writes") or instance.get("writes") or []
        write_row = next((item for item in writes if isinstance(item, dict)), {})
        where = str(write_row.get("where") or "")
        pre_rows = await _column_rows(kernel, table, column, where)
        pre_value = _row_value(pre_rows, column)
        info["pre_image"] = {column: pre_value}
        try:
            response = await _send_request(
                kernel, method=method, url=url, values=values, account=account
            )
        except (ToolCallError, Exception) as exc:  # noqa: BLE001 - keep the loop alive
            notes_errors.append(f"{slice_id}: send failed: {exc}")
            continue
        info["request"] = {
            "method": method,
            "url": url,
            "values": {k: ("***" if _is_token(k) else v) for k, v in values.items()},
            "account": account,
        }
        info["response"] = {
            "status": response.get("status"),
            "final_url": response.get("final_url"),
        }
        post_rows = await _column_rows(kernel, table, column, where)
        post_value = _row_value(post_rows, column)
        info["post_image"] = {column: post_value}
        flipped = str(post_value) != str(pre_value)
        wanted_ok = True
        if wanted:
            wanted_ok = str(post_value).strip().lower() == wanted.strip().lower()
        info["flipped"] = flipped
        info["wanted_met"] = wanted_ok
        if flipped and wanted_ok:
            stage(
                "I0.7",
                True,
                f"{table}.{column}: {pre_value!r} -> {post_value!r} via {slice_id}",
            )
            info["write_slice_id"] = slice_id
            info["ok"] = True
            return {"ok": True, "info": info, "attempted": True}
        notes_errors.append(
            f"{slice_id}: {table}.{column} stayed {post_value!r} (pre {pre_value!r}, wanted {wanted!r})"
        )
    info["error"] = "; ".join(notes_errors) or "I0.7 produced no change"
    info["ok"] = False
    return {"ok": False, "info": info, "attempted": True}


def _stage_record(name: str, ok: bool, note: str) -> Any:
    from tia.dom.trigger import StageRecord

    return StageRecord(stage=name, ok=ok, note=note)
