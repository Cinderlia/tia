"""Directed opcode trace tools: run one request under a directed tracer, and
diff two recorded traces.

A full opcode trace of a real request is far too large for an agent (tens of
thousands to millions of lines), so every trace is directed by file, line range,
function and depth on the tracer side, then adjacent duplicates are collapsed
and the result is bounded before it leaves this module.

The tracer lives in the target PHP runtime (``impl/probe-php/opcode-tracer``).
This module writes its config, issues the request and reads the produced file
(H7: the composition lives in the handler, not in another tool).
"""

from __future__ import annotations

import contextlib
import difflib
import hashlib
import json
import os
import random
import re
import string
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from tia.ad.http import HttpClient, HttpResult
from tia.ad.opcode_trace import (
    PROBE_HEADER,
    PROBE_ID_LEN,
    OpcodeTraceAdapter,
    TraceConfigError,
    TraceRequest,
    TraceTarget,
)
from tia.cap.policy import require_case
from tia.cap.registry import ToolOutput
from tia.cap.session import looks_like_login, renew_session, resolve_session
from tia.inf.runtime import get_runtime
from tia.inf.store import now_iso
from tia.schemas.envelope import ErrorCode, ToolError

MAX_ENTRIES = 300
MAX_TRACE_LINES = 200_000


def _unique_output(prefix: str, case_id: str) -> str:
    """A trace name two requests in the same millisecond cannot share."""

    now = time.time_ns()
    case = "".join(ch if ch.isalnum() else "-" for ch in case_id[-6:])
    return f"{prefix}-{now // 1_000_000}-{now % 1_000_000:06d}-{os.getpid()}-{case}"

def _roll_probe_id() -> str:
    """One header value that names this trace request only."""

    return "".join(random.choices(string.ascii_lowercase + string.digits, k=PROBE_ID_LEN))


_LINE_RE = re.compile(r"^(?P<file>.*?):(?P<line>\d+) \| op=(?P<op>[A-Za-z0-9_]+)(?P<rest>.*)$")
_PC_RE = re.compile(r" \| pc=(-?\d+)")
_DEPTH_RE = re.compile(r" \| depth=(\d+)")
_FUNC_RE = re.compile(r" \| func=([^|]*)")
_TARGET_RE = re.compile(r" \| target=(-?\d+)")
_OPERAND_RES = {
    name: re.compile(rf" \| {name}=([^|]*)")
    for name in ("o1", "o2", "res", "bpc", "branch")
}


class TraceTargetInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file: str
    line_from: int = 0
    line_to: int = 0
    function: str = ""


class TraceRunInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str
    url: str
    file: str | None = None
    line_from: int = 0
    line_to: int = 0
    function: str = ""
    targets: list[TraceTargetInput] = Field(default_factory=list)
    max_depth: int = 0
    max_lines: int = Field(default=20000, ge=1, le=MAX_TRACE_LINES)
    method: str = "GET"
    params: dict[str, str] = Field(default_factory=dict)
    body: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    output: str | None = None
    max_entries: int = Field(default=MAX_ENTRIES, ge=1, le=MAX_ENTRIES)
    dedupe: bool = True
    session_id: str | None = None
    account_label: str = ""


class TraceDiffInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str
    trace_a: str
    trace_b: str
    max_regions: int = Field(default=20, ge=1, le=100)


@dataclass(frozen=True)
class TraceEntry:
    file: str
    line: int
    op: str
    pc: int | None
    depth: int | None
    func: str | None
    raw: str
    target: int | None = None

    @property
    def signature(self) -> str:
        return f"{self.file}:{self.line}|{self.op}|{self.func or '-'}|d{self.depth or 0}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "file": self.file,
            "line": self.line,
            "op": self.op,
            "pc": self.pc,
            "depth": self.depth,
            "func": self.func,
            "target": self.target,
            "raw": self.raw,
        }


def _bad(message: str, hint: str = "") -> ToolError:
    return ToolError(ErrorCode.BAD_ARGS, message, hint=hint)


def _validate(model: type[BaseModel], arguments: dict[str, Any]) -> Any:
    try:
        return model.model_validate(arguments)
    except ValidationError as exc:
        raise _bad(f"Invalid parameter: {exc.errors()[0]['msg']}") from exc


def _target_file(raw: str) -> str:
    """Resolve the traced file and keep it inside the application root."""

    rt = get_runtime()
    root = Path(rt.settings.app_root).resolve()
    candidate = Path(raw)
    if not candidate.is_absolute():
        candidate = root / candidate
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise _bad(f"Traced file does not exist: {raw}") from exc
    if not resolved.is_relative_to(root):
        raise ToolError(
            ErrorCode.POLICY_DENIED,
            f"Traced file is outside the application root: {resolved}",
            hint=f"Application root: {root}",
        )
    return str(resolved)


def parse_trace(text: str) -> tuple[list[TraceEntry], list[str]]:
    """Parse trace lines; return entries plus the tracer's marker lines."""

    entries: list[TraceEntry] = []
    markers: list[str] = []
    for raw in text.splitlines():
        if not raw or raw.startswith("#"):
            if raw:
                markers.append(raw)
            continue
        match = _LINE_RE.match(raw)
        if match is None:
            continue
        rest = match.group("rest")
        pc = _PC_RE.search(rest)
        depth = _DEPTH_RE.search(rest)
        func = _FUNC_RE.search(rest)
        target = _TARGET_RE.search(rest)
        entries.append(
            TraceEntry(
                file=match.group("file"),
                line=int(match.group("line")),
                op=match.group("op"),
                pc=int(pc.group(1)) if pc else None,
                depth=int(depth.group(1)) if depth else None,
                func=func.group(1).strip() if func and func.group(1).strip() else None,
                target=int(target.group(1)) if target else None,
                raw=raw,
            )
        )
    return entries, markers


def operands(entry: TraceEntry) -> dict[str, str]:
    """Operand view of one opcode, for LLM reading only (never for diffing)."""

    values: dict[str, str] = {"op": entry.op}
    for name, pattern in _OPERAND_RES.items():
        found = pattern.search(entry.raw)
        if found and found.group(1).strip():
            values[name] = found.group(1).strip()
    return values


def dedupe_adjacent(entries: list[TraceEntry]) -> list[TraceEntry]:
    """Collapse consecutive entries that describe the same execution point."""

    result: list[TraceEntry] = []
    previous: str | None = None
    for entry in entries:
        signature = entry.signature
        if signature == previous:
            continue
        result.append(entry)
        previous = signature
    return result


def summarize(entries: list[TraceEntry], markers: list[str]) -> dict[str, Any]:
    ops: dict[str, int] = {}
    files: dict[str, int] = {}
    functions: dict[str, int] = {}
    for entry in entries:
        ops[entry.op] = ops.get(entry.op, 0) + 1
        files[entry.file] = files.get(entry.file, 0) + 1
        if entry.func:
            functions[entry.func] = functions.get(entry.func, 0) + 1
    by_target: dict[str, int] = {}
    for entry in entries:
        if entry.target is not None:
            key = str(entry.target)
            by_target[key] = by_target.get(key, 0) + 1
    top_ops = sorted(ops.items(), key=lambda item: (-item[1], item[0]))[:10]
    top_functions = sorted(functions.items(), key=lambda item: (-item[1], item[0]))[:10]
    return {
        "entry_count": len(entries),
        "files": files,
        "opcodes": dict(top_ops),
        "functions": dict(top_functions),
        "by_target": by_target,
        "first": entries[0].to_dict() if entries else None,
        "last": entries[-1].to_dict() if entries else None,
        "markers": markers,
    }


def _trace_dir(case_id: str) -> Path:
    rt = get_runtime()
    return Path(rt.store.path).parent / "traces" / "opcode" / case_id


async def _fetch(
    url: str,
    method: str,
    params: dict[str, str],
    body: str | None,
    headers: dict[str, str],
    cookies: dict[str, str] | None = None,
) -> HttpResult:
    client = HttpClient()
    return client.fetch(
        method,
        url,
        params=params or None,
        body=body,
        headers=headers or None,
        cookies=cookies,
        follow_redirects=False,
    )


def _method_name(raw: str) -> str:
    method = raw.strip().upper()
    if method not in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"}:
        raise _bad(f"Unsupported method: {raw}")
    return method


async def trace_run(arguments: dict[str, Any]) -> ToolOutput:
    """Run one request under a directed opcode trace, then bound the result."""

    params = _validate(TraceRunInput, arguments)
    rt = get_runtime()
    require_case(rt.store, params.case_id)
    url = params.url.strip()
    if not (url.startswith("http://") or url.startswith("https://")):
        raise _bad("url must be an absolute http(s) URL")
    method = _method_name(params.method)
    requested: list[TraceTargetInput] = list(params.targets)
    if params.file is not None:
        requested.append(
            TraceTargetInput(
                file=params.file,
                line_from=params.line_from,
                line_to=params.line_to,
                function=params.function,
            )
        )
    if not requested:
        raise _bad("give at least one target", "Pass targets: [{file, line_from, line_to}]")
    resolved: list[TraceTarget] = []
    seen: set[tuple[str, int, int, str]] = set()
    for item in requested:
        if item.line_from and item.line_to and item.line_from > item.line_to:
            raise _bad("line_from must not be greater than line_to")
        target_file = _target_file(item.file)
        key = (target_file, item.line_from, item.line_to, item.function)
        if key in seen:
            continue
        seen.add(key)
        resolved.append(
            TraceTarget(
                file=target_file,
                line_from=item.line_from,
                line_to=item.line_to,
                function=item.function,
            )
        )
    target = resolved[0].file

    adapter = OpcodeTraceAdapter()
    probe_id = _roll_probe_id()
    try:
        config = adapter.arm_probe(
            probe_id,
            TraceRequest(
                output="",
                targets=tuple(resolved),
                max_depth=params.max_depth,
                max_lines=params.max_lines,
            ),
        )
    except TraceConfigError as exc:
        raise ToolError(ErrorCode.ENV_ERROR, str(exc), hint="Check /tmp write access") from exc
    request_params = dict(params.params)
    request_body = params.body
    request_headers = dict(params.headers)
    request_headers[PROBE_HEADER] = probe_id
    if method != "GET" and request_body is None and request_params:
        request_body = urlencode(request_params)
        request_params = {}
        request_headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
    session_id, cookies, warnings = await resolve_session(
        params.session_id, url, params.account_label
    )
    started = time.monotonic()
    try:
        http = await _fetch(url, method, request_params, request_body, request_headers, cookies)
        if session_id and looks_like_login(
            http.status, http.headers.get("location", ""), http.body
        ):
            session_id, cookies = await renew_session(session_id)
            warnings.append("SESSION_RENEWED")
            http = await _fetch(url, method, request_params, request_body, request_headers, cookies)
        text = adapter.read_probe(probe_id).text
    finally:
        adapter.disarm_probe(probe_id)
    elapsed_ms = int((time.monotonic() - started) * 1000)
    if text is None:
        raise ToolError(
            ErrorCode.NOT_FOUND,
            "The tracer produced no output for this request",
            hint=(
                "Check that opcode_tracer is loaded in the target PHP runtime, that the "
                "traced file matches a request-handling script, and that the request "
                "reached that file"
            ),
        )

    entries, markers = parse_trace(text)
    if params.dedupe:
        entries = dedupe_adjacent(entries)
    truncated = bool(markers) or http.truncated
    summary = summarize(entries, markers)
    observed_at = now_iso()
    trace_id = "tr-" + hashlib.sha1(
        f"{params.case_id}|{probe_id}|{observed_at}".encode()
    ).hexdigest()[:12]
    directory = _trace_dir(params.case_id)
    directory.mkdir(parents=True, exist_ok=True)
    raw_path = directory / f"{trace_id}.jsonl"
    body_lines = [json.dumps(entry.to_dict(), ensure_ascii=False) for entry in entries]
    raw_path.write_text("\n".join(body_lines) + ("\n" if body_lines else ""), encoding="utf-8")
    rt.store.add_trace(
        trace_id=trace_id,
        case_id=params.case_id,
        file=target,
        line_from=resolved[0].line_from,
        line_to=resolved[0].line_to,
        function=resolved[0].function,
        method=method,
        url=url,
        output=probe_id,
        raw_path=str(raw_path),
        sha256=hashlib.sha256(text.encode()).hexdigest(),
        total_lines=len(entries),
        unique_lines=len(entries),
        truncated=truncated,
        summary=summary,
        observed_at=observed_at,
    )
    if truncated:
        warnings.append("TRACE_TRUNCATED")
    seen_targets = {entry.target for entry in entries if entry.target is not None}
    if len(resolved) > 1 and len(seen_targets) < len(resolved):
        warnings.append("TRACE_TARGET_UNMATCHED")
    if http.status >= 400:
        warnings.append(f"HTTP_STATUS_{http.status}")
    data = {
        "trace_id": trace_id,
        "session_id": session_id,
        "targets": [item.to_config() for item in resolved],
        "target_count": len(resolved),
        "file": target,
        "line_from": resolved[0].line_from,
        "line_to": resolved[0].line_to,
        "function": resolved[0].function,
        "method": method,
        "url": url,
        "status": http.status,
        "content_type": http.content_type,
        "total_lines": len(entries),
        "truncated": truncated,
        "summary": summary,
        "entries": [entry.to_dict() for entry in entries[: params.max_entries]],
        "config": config,
        "cost_ms": elapsed_ms,
        "observed_at": observed_at,
    }
    return ToolOutput(data=data, warnings=warnings)



class TraceProbe:
    """A directed tracer armed around one request the caller already sends."""

    def __init__(self, *, case_id: str, targets: list[dict[str, Any]], max_lines: int = 2000) -> None:
        self.case_id = case_id
        self.targets = targets
        self.max_lines = max_lines
        self.output = ""
        self.probe_id = ""
        self._adapter: OpcodeTraceAdapter | None = None
        self._entries: list[TraceEntry] = []

    async def arm(self) -> bool:
        try:
            require_case(get_runtime().store, self.case_id)
        except (ToolError, ValueError):
            return False
        try:
            self._adapter = OpcodeTraceAdapter()
            resolved = [
                TraceTarget(
                    file=str(item.get("file") or ""),
                    line_from=int(item.get("line_from") or 0),
                    line_to=int(item.get("line_to") or 0),
                    function=str(item.get("function") or ""),
                )
                for item in self.targets
            ]
            self.probe_id = _roll_probe_id()
            self._adapter.arm_probe(
                self.probe_id,
                TraceRequest(
                    output="",
                    targets=tuple(resolved),
                    max_lines=self.max_lines,
                ),
            )
            self.output = self.probe_id
            return True
        except (TraceConfigError, OSError, ValueError):
            self._adapter = None
            return False

    def headers(self) -> dict[str, str]:
        return {PROBE_HEADER: self.probe_id} if self.probe_id else {}

    async def finish(self) -> dict[str, Any]:
        if self._adapter is None or not self.output:
            return {}
        try:
            text = self._adapter.read_probe(self.probe_id).text
        except (TraceConfigError, OSError):
            text = None
        if not text:
            return {}
        entries, markers = parse_trace(text)
        entries = dedupe_adjacent(entries)
        observed_at = now_iso()
        trace_id = "tr-" + hashlib.sha1(
            f"{self.case_id}|{self.output}|{observed_at}".encode()
        ).hexdigest()[:12]
        directory = _trace_dir(self.case_id)
        directory.mkdir(parents=True, exist_ok=True)
        raw_path = directory / f"{trace_id}.jsonl"
        raw_path.write_text(
            "\n".join(json.dumps(entry.to_dict(), ensure_ascii=False) for entry in entries)
            + ("\n" if entries else ""),
            encoding="utf-8",
        )
        first = self.targets[0] if self.targets else {}
        with contextlib.suppress(OSError, ValueError):
            get_runtime().store.add_trace(
                trace_id=trace_id,
                case_id=self.case_id,
                file=str(first.get("file") or ""),
                line_from=int(first.get("line_from") or 0),
                line_to=int(first.get("line_to") or 0),
                function=str(first.get("function") or ""),
                method="",
                url="",
                output=self.output,
                raw_path=str(raw_path),
                sha256=hashlib.sha256(text.encode()).hexdigest(),
                total_lines=len(entries),
                unique_lines=len(entries),
                truncated=bool(markers),
                summary=summarize(entries, markers),
                observed_at=observed_at,
            )
        self._entries = entries
        return {
            "trace_id": trace_id,
            "entries": [entry.to_dict() for entry in entries[:MAX_ENTRIES]],
            "total_lines": len(entries),
            "truncated": bool(markers) or len(entries) > MAX_ENTRIES,
            "summary": summarize(entries, markers),
            "targets": self.targets,
        }

    def disarm(self) -> None:
        if self._adapter is not None:
            with contextlib.suppress(TraceConfigError, OSError):
                self._adapter.disarm_probe(self.probe_id)
            self._adapter = None


def _node_file(node: Any) -> str:
    """A navi node names its file either as ``file`` or as ``at`` (``file:line``)."""

    if not isinstance(node, dict):
        return ""
    name = str(node.get("file") or "")
    if name:
        return name
    at = str(node.get("at") or "")
    head, _, tail = at.rpartition(":")
    if head and tail.isdigit():
        return head
    return at

def _node_line(node: Any) -> int:
    """The line a navi node names, from ``line`` or the tail of ``at``."""

    if not isinstance(node, dict):
        return 0
    line = node.get("line")
    try:
        if line:
            return int(line)
    except (TypeError, ValueError):
        pass
    at = str(node.get("at") or "")
    _head, _, tail = at.rpartition(":")
    return int(tail) if tail.isdigit() else 0


def trace_targets(
    sink_file: str, nodes: list[Any], *, window: int = 0, max_files: int = 5
) -> list[dict[str, Any]]:
    """The sink file plus the exact line each slice node names.

    Watching a whole file lets one busy include eat the entry budget before the
    read point runs, so only the line each node names is watched.
    """
    targets: list[dict[str, Any]] = []
    seen: set[tuple[str, int, int]] = set()

    def add(file_name: str, line: int) -> None:
        if not file_name or len(targets) >= 16:
            return
        line_from = max(0, line - window)
        line_to = line + window if line else 0
        key = (file_name, line_from, line_to)
        if key in seen:
            return
        seen.add(key)
        targets.append({"file": file_name, "line_from": line_from, "line_to": line_to})

    for node in nodes:
        file_name = _node_file(node)
        line = _node_line(node)
        if file_name and line:
            add(file_name, line)
    if not targets and sink_file:
        add(sink_file, 0)
    return targets

def _load_trace_entries(trace_id: str) -> tuple[dict[str, Any], list[TraceEntry]]:
    rt = get_runtime()
    row = rt.store.get_trace(trace_id)
    if row is None:
        raise ToolError(ErrorCode.NOT_FOUND, f"Unknown trace: {trace_id}")
    path = Path(row["raw_path"])
    if not row["raw_path"] or not path.is_file():
        raise ToolError(
            ErrorCode.NOT_FOUND,
            f"Trace payload is gone: {trace_id}",
            hint="Re-run trace_run for this case",
        )
    entries: list[TraceEntry] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        entries.append(
            TraceEntry(
                file=str(item.get("file", "")),
                line=int(item.get("line", 0)),
                op=str(item.get("op", "")),
                pc=item.get("pc"),
                depth=item.get("depth"),
                func=item.get("func"),
                raw=str(item.get("raw", "")),
            )
        )
    return row, entries


def diff_entries(
    before: list[TraceEntry],
    after: list[TraceEntry],
    max_regions: int = 20,
) -> dict[str, Any]:
    """Diff two traces by execution point (file, line, opcode, function, depth)."""

    a = [entry.signature for entry in before]
    b = [entry.signature for entry in after]
    matcher = difflib.SequenceMatcher(a=a, b=b, autojunk=False)
    regions: list[dict[str, Any]] = []
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue
        regions.append(
            {
                "kind": tag,
                "a_start": i1,
                "a_count": i2 - i1,
                "b_start": j1,
                "b_count": j2 - j1,
                "a_sample": [entry.to_dict() for entry in before[i1 : min(i2, i1 + 3)]],
                "b_sample": [entry.to_dict() for entry in after[j1 : min(j2, j1 + 3)]],
                "a_operands": [operands(entry) for entry in before[i1 : min(i2, i1 + 3)]],
                "b_operands": [operands(entry) for entry in after[j1 : min(j2, j1 + 3)]],
            }
        )
    counts = {
        "only_before": sum(1 for entry in a if entry not in b),
        "only_after": sum(1 for entry in b if entry not in a),
        "before_total": len(a),
        "after_total": len(b),
    }
    return {
        "regions": regions[:max_regions],
        "region_count": len(regions),
        "counts": counts,
        "operands_note": "Operands are provided as reference for the model; "
                         "they never affect region kinds or counts.",
    }


async def trace_diff(arguments: dict[str, Any]) -> ToolOutput:
    """Compare two recorded traces and report the first diverging regions."""

    params = _validate(TraceDiffInput, arguments)
    rt = get_runtime()
    require_case(rt.store, params.case_id)
    row_a, before = _load_trace_entries(params.trace_a)
    row_b, after = _load_trace_entries(params.trace_b)
    for row in (row_a, row_b):
        if row["case_id"] != params.case_id:
            raise ToolError(
                ErrorCode.CONFLICT,
                f"Trace {row['id']} belongs to another case",
            )
    diff = diff_entries(before, after, params.max_regions)
    warnings: list[str] = []
    if diff["region_count"] > params.max_regions:
        warnings.append("TRACE_DIFF_TRUNCATED")
    data = {
        "trace_a": params.trace_a,
        "trace_b": params.trace_b,
        "file_a": row_a["file"],
        "file_b": row_b["file"],
        "observed_a": row_a["observed_at"],
        "observed_b": row_b["observed_at"],
        **diff,
    }
    return ToolOutput(data=data, warnings=warnings)
