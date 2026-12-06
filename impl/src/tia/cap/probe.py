"""Probe tools: arm, run and disarm the observation probe of the target runtime.

The probe itself lives in the target PHP runtime (the ``sqlquery`` extension).
This module is the only place that knows the extension's file contract: a
per-request header ``X-TIA-Probe: <probe_id>`` selects one arm, and every
matching request writes its own result file under that arm's directory.

Composition lives here, not in another tool (H7): ``probe_run`` issues the HTTP
request and reads the captured results in one step.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from tia.ad.http import HttpClient
from tia.ad.sqlprobe import (
    ProbeConfigError,
    SqlProbeAdapter,
    roll_probe_id,
)
from tia.cap.http import _file_fields
from tia.cap.policy import require_case
from tia.cap.registry import ToolOutput
from tia.cap.session import looks_like_login, renew_session, resolve_session
from tia.inf.navi import NaviContractError, read_points, sink_point
from tia.inf.runtime import get_runtime
from tia.inf.store import now_iso
from tia.schemas.envelope import ErrorCode, ToolError

MAX_WAIT_MS = 2000
PROBE_HEADER = "X-TIA-Probe"
ARM_ATTEMPTS = 5
MAX_TARGETS = 16
MAX_EXTRA_TARGETS = 8


def _debug(message: str) -> None:
    """Write probe diagnostics to stderr when TIA_DEBUG is set."""

    if os.environ.get("TIA_DEBUG"):
        print(f"[probe] {message}", file=sys.stderr, flush=True)


def _bad(message: str, hint: str = "") -> ToolError:
    return ToolError(ErrorCode.BAD_ARGS, message, hint=hint)


def _validate(model: type[BaseModel], arguments: dict[str, Any]) -> Any:
    try:
        return model.model_validate(arguments)
    except ValidationError as exc:
        raise _bad(f"Invalid parameter: {exc.errors()[0]['msg']}") from exc


def _target_file(raw: str) -> str:
    """Resolve the target file and keep it inside the application root."""

    rt = get_runtime()
    root = Path(rt.settings.app_root).resolve()
    candidate = Path(raw)
    if not candidate.is_absolute():
        candidate = root / candidate
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise _bad(f"Target file does not exist: {raw}") from exc
    if not resolved.is_relative_to(root):
        raise ToolError(
            ErrorCode.POLICY_DENIED,
            f"Target file is outside the application root: {resolved}",
            hint=f"Application root: {root}",
        )
    return str(resolved)


_SQL_ERROR_HINTS = (
    "sql syntax",
    "sqlstate[",
    "you have an error in your sql",
    "mysqli_sql_exception",
    "pdoexception",
    "uncaught mysqli",
    "uncaught pdoexception",
    "unknown column",
    "fatal error:",
    "syntax error at or near",
)


def _sql_error(body: str) -> str:
    """Best-effort SQL error text from the response, for the agent's diagnosis."""
    lowered = body.lower()
    for hint in _SQL_ERROR_HINTS:
        index = lowered.find(hint)
        if index >= 0:
            snippet = " ".join(body[max(0, index - 80) : index + 240].split())
            return snippet[:400]
    return ""


def _by_target(queries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Group captures by the target that matched them."""

    groups: dict[int, dict[str, Any]] = {}
    for query in queries:
        raw = query.get("target_index")
        key = int(raw) if isinstance(raw, int) else -1
        group = groups.setdefault(key, {
            "target_index": key,
            "target_file": str(query.get("target_file") or ""),
            "target_line": int(query.get("target_line") or 0),
            "queries": 0,
            "rows": 0,
        })
        group["queries"] += 1
        group["rows"] += int(query.get("row_count") or 0)
    return [groups[key] for key in sorted(groups)]


def _target_groups(
    config_targets: list[dict[str, Any]], queries: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """One row per armed target, with what the request did there.

    ``default_targets`` and ``extra_targets`` are views of the same list; the
    caller sees what the slice declared and what was added explicitly.
    """

    by_index: dict[int, list[dict[str, Any]]] = {}
    for query in queries:
        raw = query.get("target_index")
        key = int(raw) if isinstance(raw, int) else -1
        by_index.setdefault(key, []).append(query)
    groups: list[dict[str, Any]] = []
    for index, target in enumerate(config_targets):
        hits = by_index.get(index, [])
        rows = 0
        for hit in hits:
            rows += max(int(hit.get("row_count") or 0), len(hit.get("rows") or []))
        groups.append(
            {
                "file": target["file"],
                "line": target["line"],
                "origin": target.get("origin") or "default",
                "role": target.get("role"),
                "hit": bool(hits),
                "queries": len(hits),
                "rows": rows,
            }
        )
    return groups


def _merge_queries(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Merge the queries of every request result.

    One target line can execute several statements (the same call site runs a
    different query per WP_Query instance); keep every distinct statement, and
    only drop exact repeats that a redirect chain captured twice.
    """

    merged: list[dict[str, Any]] = []
    seen: set[tuple[int, str]] = set()
    for result in results:
        for query in result.get("queries") or []:
            if not isinstance(query, dict):
                continue
            raw = query.get("target_index")
            key = int(raw) if isinstance(raw, int) else -1
            mark = (key, str(query.get("sql") or ""))
            if key >= 0:
                if mark in seen:
                    continue
                seen.add(mark)
            merged.append(query)
    return merged


def cleanup_case_probes(case_id: str) -> int:
    """Remove every probe directory of a case (best effort, never raises)."""

    try:
        return SqlProbeAdapter().cleanup_case(case_id)
    except OSError:
        return 0


class ProbeTargetInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file: str
    line: int = Field(ge=1)


class ProbeArmInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str
    file: str | None = None
    line: int | None = Field(default=None, ge=1)
    targets: list[ProbeTargetInput] = Field(default_factory=list)
    extra_targets: list[ProbeTargetInput] = Field(default_factory=list)
    match: str = "line"


def _declared_targets(store: Any, case_id: str) -> list[dict[str, Any]]:
    """The read points and sink point the slice declares, as probe targets."""

    case = store.get_case(case_id) or {}
    try:
        slice_doc = json.loads(str(case.get("slice_json") or "{}"))
    except json.JSONDecodeError as exc:
        raise _bad(f"the case slice is not valid JSON: {exc}") from exc
    if not isinstance(slice_doc, dict) or not slice_doc:
        raise _bad(
            "the case has no slice",
            "Pass targets explicitly when the case does not carry a slice",
        )
    try:
        sink = sink_point(slice_doc)
        if str(case.get("agent") or "") == "inject":
            return [{**sink, "origin": "default"}]
        points = read_points(slice_doc)
    except NaviContractError as exc:
        raise _bad(str(exc), "The slice must carry role-tagged nodes") from exc
    return [{**item, "origin": "default"} for item in points] + [
        {**sink, "origin": "default"}
    ]


async def probe_arm(arguments: dict[str, Any]) -> ToolOutput:
    params = _validate(ProbeArmInput, arguments)
    rt = get_runtime()
    require_case(rt.store, params.case_id)
    default_input: list[ProbeTargetInput] = list(params.targets)
    if params.file is not None or params.line is not None:
        if params.file is None or params.line is None:
            raise _bad("file and line must be given together")
        default_input.append(ProbeTargetInput(file=params.file, line=params.line))
    if default_input:
        defaults = [
            {"file": _target_file(item.file), "line": item.line, "origin": "default"}
            for item in default_input
        ]
    else:
        defaults = [
            {**item, "file": _target_file(str(item["file"]))}
            for item in _declared_targets(rt.store, params.case_id)
        ]
    extras = [
        {"file": _target_file(item.file), "line": item.line, "origin": "extra"}
        for item in params.extra_targets
    ]
    if len(extras) > MAX_EXTRA_TARGETS:
        raise _bad(
            f"at most {MAX_EXTRA_TARGETS} extra targets are accepted",
            "A line outside the slice must be added one by one",
        )
    targets: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    for item in defaults + extras:
        key = (str(item["file"]), int(item["line"]))
        if key in seen:
            continue
        seen.add(key)
        targets.append(item)
    if len(targets) > MAX_TARGETS:
        raise _bad(
            f"at most {MAX_TARGETS} probe targets are accepted",
            "This slice declares more read points than the probe can watch",
        )
    adapter = SqlProbeAdapter()
    probe_id = ""
    spec_path: Path | None = None
    for _ in range(ARM_ATTEMPTS):
        candidate = roll_probe_id()
        try:
            spec_path = adapter.arm(candidate, params.case_id, targets, now_iso())
        except ProbeConfigError:
            continue
        probe_id = candidate
        break
    if spec_path is None:
        raise ToolError(
            ErrorCode.CONFLICT,
            "Could not allocate a probe id",
            hint=f"Every rolled id already existed under {adapter.base}",
        )
    target_list = [{**item, "match": params.match} for item in targets]
    _debug(
        f"arm probe_id={probe_id} spec={spec_path} targets="
        + ", ".join(
            f"{item['file']}:{item['line']}({item.get('origin')},{item.get('role') or '-'})"
            for item in target_list
        )
    )
    rt.store.add_probe(
        params.case_id,
        probe_id=probe_id,
        mode="read",
        target={"targets": target_list},
        status="armed",
        body={"probe_id": probe_id, "targets": target_list},
    )
    return ToolOutput(
        data={
            "probe_id": probe_id,
            "targets": target_list,
            "default_targets": [item for item in target_list if item.get("origin") == "default"],
            "extra_targets": [item for item in target_list if item.get("origin") == "extra"],
            "target": target_list[0],
            "spec_path": str(spec_path),
            "armed_at": now_iso(),
        }
    )


class ProbeRunInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str
    probe_id: str
    url: str
    method: str = "GET"
    params: dict[str, Any] = Field(default_factory=dict)
    body: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    wait_ms: int = Field(default=0, ge=0, le=MAX_WAIT_MS)
    capture_html: bool = False
    files: dict[str, Any] = Field(default_factory=dict)
    session_id: str | None = None
    account_label: str = ""
    allow_miss: bool = False


async def probe_run(arguments: dict[str, Any]) -> ToolOutput:
    params = _validate(ProbeRunInput, arguments)
    rt = get_runtime()
    require_case(rt.store, params.case_id)
    if not params.url.startswith(("http://", "https://")):
        raise _bad("url must be an absolute http(s) address")
    adapter = SqlProbeAdapter()
    spec = adapter.read_spec(params.probe_id)
    if spec is None:
        raise ToolError(
            ErrorCode.CONFLICT,
            "The probe is not armed",
            hint="Call probe_arm, then pass its probe_id to probe_run",
        )
    raw_targets = spec.get("targets") or []
    config_targets = [
        {
            "file": str(item.get("file") or ""),
            "line": int(item.get("line") or 0),
            "origin": str(item.get("origin") or "default"),
            "role": item.get("role"),
        }
        for item in raw_targets
        if isinstance(item, dict)
    ]
    if not config_targets:
        raise ToolError(ErrorCode.CONFLICT, "The armed probe has no targets")

    headers = dict(params.headers)
    headers = {key: value for key, value in headers.items() if key.lower() != PROBE_HEADER.lower()}
    headers[PROBE_HEADER] = params.probe_id
    if params.method.upper() != "GET" and params.body and not any(
        key.lower() == "content-type" for key in headers
    ):
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    session_id, cookies, warnings = await resolve_session(
        params.session_id, params.url, params.account_label
    )
    started = time.time()
    _debug(
        f"run probe_id={params.probe_id} {params.method.upper()} {params.url} "
        f"targets={len(config_targets)} session={'yes' if session_id else 'no'}"
    )
    result = HttpClient().fetch(
        params.method,
        params.url,
        params=params.params or None,
        body=params.body,
        headers=headers,
        cookies=cookies,
        files=_file_fields(params.files),
    )
    if session_id and looks_like_login(
        result.status, result.headers.get("location", ""), result.body
    ):
        session_id, cookies = await renew_session(session_id)
        warnings.append("SESSION_RENEWED")
        result = HttpClient().fetch(
            params.method,
            params.url,
            params=params.params or None,
            body=params.body,
            headers=headers,
            cookies=cookies,
        )
    if params.wait_ms:
        time.sleep(params.wait_ms / 1000)
    http_ms = round(float(getattr(result, "elapsed_ms", 0.0)), 2)
    capture_started = time.perf_counter()
    results = adapter.read_results(params.probe_id, since=started)
    capture_ms = round((time.perf_counter() - capture_started) * 1000.0, 1)
    _debug(
        f"run done probe_id={params.probe_id} http={result.status} "
        f"results={len(results)} capture_ms={capture_ms}"
    )
    missed = not results
    if missed and not params.allow_miss:
        raise ToolError(
            ErrorCode.NOT_FOUND,
            "The probe produced no output for this request",
            hint=(
                "The configured line did not execute, the header was not forwarded, "
                "or the spec was already removed; check that the probe id is still armed"
            ),
        )
    queries = _merge_queries(results)
    _debug(
        f"capture probe_id={params.probe_id} queries={len(queries)}"
        + (
            f" first={str(queries[0].get('sql'))[:110]!r}"
            if queries and isinstance(queries[0], dict)
            else ""
        )
    )
    if missed:
        warnings.append("PROBE_NO_MATCH")
    if not queries:
        warnings.append("PROBE_NO_MATCH")
    elif len(config_targets) > 1:
        matched = {int(query["target_index"]) for query in queries
                   if isinstance(query.get("target_index"), int)}
        missing = [index for index in range(len(config_targets)) if index not in matched]
        if missing:
            warnings.append("PROBE_TARGET_UNMATCHED")

    mode = "write" if any(query.get("affected_rows") or query.get("write") for query in queries) else "read"
    first_line = config_targets[0]["line"] if config_targets else 0
    groups = _target_groups(config_targets, queries)
    return ToolOutput(
        data={
            "probe_id": params.probe_id,
            "session_id": session_id,
            "mode": mode,
            "targets": config_targets,
            "default_targets": [item for item in groups if item["origin"] == "default"],
            "extra_targets": [item for item in groups if item["origin"] == "extra"],
            "target": config_targets[0] if config_targets else {"file": "", "line": first_line},
            "hit": bool(queries),
            "by_target": _by_target(queries),
            "queries": queries,
            "http": {
                "status": result.status,
                "content_type": result.content_type,
                "redirect_chain": result.redirect_chain,
                "bytes": result.body_bytes,
                "elapsed_ms": round(float(getattr(result, "elapsed_ms", 0.0)), 2),
                **({"html": result.body} if params.capture_html else {}),
            },
            "timing": {
                "http_ms": http_ms,
                "capture_read_ms": capture_ms,
                "total_ms": round(http_ms + capture_ms, 1),
            },
            "error": _sql_error(result.body),
            "observed_at": now_iso(),
        },
        warnings=sorted(set(warnings)),
    )


class ProbeDisarmInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str
    probe_id: str


async def probe_disarm(arguments: dict[str, Any]) -> ToolOutput:
    params = _validate(ProbeDisarmInput, arguments)
    require_case(get_runtime().store, params.case_id)
    adapter = SqlProbeAdapter()
    existing = adapter.read_spec(params.probe_id)
    disarmed = adapter.disarm(params.probe_id)
    return ToolOutput(
        data={
            "probe_id": params.probe_id,
            "disarmed": disarmed,
            "existed": existing is not None,
        }
    )
