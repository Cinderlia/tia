"""Blind SQL injection: accept only after a behavioural differential.

The probe already tells us whether a payload entered an executed statement; that
is the diagnosis step.  When the page shows nothing (blind injection) the class
cannot claim success from the statement alone, so this module sends a
true/false pair (or a delayed request) and compares the responses.  Two gates
must both hold before a blind finding is accepted:

* diagnosis — the probe saw the marker in an executed statement, or the request
  produced a database error (the injection reached the engine);
* differential — the true branch and the false branch (or the delayed read)
  behave differently, so the engine actually evaluated the injected predicate.
"""

from __future__ import annotations

import contextlib
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode

from tia.cap.sql_escape import compare_arms
from tia.orch.kernel import Kernel, ToolCallError

#: A boolean pair must move the response by at least this many bytes, or change
#: its status/error text; anything smaller is treated as page noise.
BLIND_BOOLEAN_DELTA = 8
#: A time payload asks the engine for BLIND_DELAY_S; we accept half of it because
#: the HTTP round trip and page rendering add their own few milliseconds.
BLIND_DELAY_S = 2.0
BLIND_TIME_DELTA_MS = 1100.0


@dataclass
class BlindResult:
    kind: str = ""
    confirmed: bool = False
    diagnosis: bool = False
    detail: dict[str, Any] = field(default_factory=dict)


def _arguments(url: str, method: str, values: dict[str, str]) -> dict[str, Any]:
    arguments: dict[str, Any] = {"url": url, "method": method.upper()}
    if method.upper() == "POST":
        arguments["body"] = urlencode(values)
        arguments["headers"] = {"Content-Type": "application/x-www-form-urlencoded"}
    else:
        arguments["params"] = values
    return arguments


async def _send(
    kernel: Kernel,
    case_id: str,
    probe_id: str,
    url: str,
    method: str,
    values: dict[str, str],
) -> dict[str, Any]:
    arguments = _arguments(url, method, values)
    arguments["case_id"] = case_id
    arguments["probe_id"] = probe_id
    run: dict[str, Any] = await kernel.call("probe_run", arguments)
    return run


def _response(run: dict[str, Any]) -> dict[str, Any]:
    http = run.get("http") or {}
    queries = run.get("queries") or []
    statements = [str(item.get("sql") or "") for item in queries if isinstance(item, dict)]
    return {
        "status": int(http.get("status") or 0),
        "bytes": int(http.get("bytes") or 0),
        "elapsed_ms": float(http.get("elapsed_ms") or 0.0),
        "error": str(run.get("error") or ""),
        "statements": statements,
    }


def _diagnosis(responses: list[dict[str, Any]], tag: str) -> bool:
    for response in responses:
        if any(tag in statement for statement in response["statements"]):
            return True
        if response["error"]:
            return True
    return False


_READ_ONLY = re.compile(r"^\s*(?:SELECT|WITH|SHOW|DESCRIBE|EXPLAIN)\b", re.IGNORECASE)


def _reads_something(statements: list[str]) -> bool:
    """A blind differential only means something when the query reads data.

    A page that differs between two INSERT payloads is noise: the predicate is
    never evaluated as a boolean condition, the row is just written.
    """

    return any(_READ_ONLY.match(statement) for statement in statements)


async def blind_check(
    kernel: Kernel,
    *,
    case_id: str,
    file: str,
    line: int,
    url: str,
    method: str,
    field: str,
    base_values: dict[str, str],
    pairs: list[tuple[str, str, str]],
    tag: str,
) -> BlindResult:
    """Try the class's blind pairs; the first confirmed one wins.

    Each pair is self-contained: the true branch and its false (or undelayed)
    control are compared against each other, so no separate baseline request is
    needed.  A pair only counts when the probe saw the marker (or the page
    produced a database error) *and* the two branches behave differently.
    """
    result = BlindResult()
    if not field or not file or not line or not pairs:
        return result
    armed = False
    probe_id = ""
    try:
        armed_reply = await kernel.call(
            "probe_arm",
            {
                "case_id": case_id,
                "file": file,
                "line": line,
            },
        )
        probe_id = str(armed_reply.get("probe_id") or "")
        armed = True
        for kind, true_payload, false_payload in pairs:
            try:
                truthy_run = await _send(
                    kernel, case_id, probe_id, url, method, {**base_values, field: true_payload}
                )
                falsy_run = await _send(
                    kernel, case_id, probe_id, url, method, {**base_values, field: false_payload}
                )
                truthy = _response(truthy_run)
                falsy = _response(falsy_run)
            except ToolCallError as exc:
                result.detail.setdefault("errors", []).append(exc.code.value)
                continue
            statements = truthy["statements"] + falsy["statements"]
            if statements and not _reads_something(statements):
                result.detail.setdefault("skipped", []).append("the statement is a write")
                continue
            diagnosis = _diagnosis([truthy, falsy], tag)
            if kind == "time":
                delta = truthy["elapsed_ms"] - falsy["elapsed_ms"]
                confirmed = diagnosis and delta >= BLIND_TIME_DELTA_MS
                result.detail["time"] = {
                    "control_ms": falsy["elapsed_ms"],
                    "delayed_ms": truthy["elapsed_ms"],
                    "delta_ms": round(delta, 2),
                    "diagnosis": diagnosis,
                    "confirmed": confirmed,
                    "statements": truthy["statements"][:2],
                }
            else:
                bytes_delta = abs(truthy["bytes"] - falsy["bytes"])
                status_delta = truthy["status"] != falsy["status"]
                escape = compare_arms(truthy_run, falsy_run, marker=tag)
                level = str(escape.get("level") or "")
                # The probe's rows/affected rows are the engine's own answer and
                # win over page heuristics; the response delta only covers apps
                # whose result set the probe cannot see.
                confirmed = diagnosis and (
                    level in {"CONFIRMED", "ERROR_DIFFERENTIAL"}
                    or (
                        level == "NO_DIFFERENTIAL"
                        and (bytes_delta >= BLIND_BOOLEAN_DELTA or status_delta)
                    )
                )
                result.detail["boolean"] = {
                    "bytes": [truthy["bytes"], falsy["bytes"]],
                    "status": [truthy["status"], falsy["status"]],
                    "bytes_delta": bytes_delta,
                    "diagnosis": diagnosis,
                    "confirmed": confirmed,
                    "escape": escape,
                    "true_payload": true_payload,
                    "statements": truthy["statements"][:2],
                }
            if confirmed:
                result.kind = kind
                result.confirmed = True
                result.diagnosis = diagnosis
                return result
    finally:
        if armed:
            with contextlib.suppress(ToolCallError):
                await kernel.call("probe_disarm", {"case_id": case_id, "probe_id": probe_id})
    return result
