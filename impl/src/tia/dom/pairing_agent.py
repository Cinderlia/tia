"""Pairing agent: model database operations, pair read/write slices, rank the injection queue.

Structure mirrors the main agent (staged, budgeted, one run id), and the
matching step follows STaint's "Match Database Operations" idea: a database
operation is modelled as a ``(table, column)`` key and reads are matched
against writes on the same key (Ji, Cao, He; ASE 2025 NIER track).

Differences from STaint, on purpose:

* modelling is static first (SQL literals, bind parameters, bounded source
  windows) and the LLM modeler is optional, off by default, and only used for
  entries the static pass could not resolve;
* pairing is a *prior*, not a verdict: it ranks injection candidates and the
  runtime probe plus ``verify_tag`` decide whether a pair holds;
* everything is bounded so the stage survives 200–2000 slices: slice cap,
  source-read budget, per-write fan-out cap, queue cap.

Stages: R0 load → R1 static extract → R2 model (source window / optional LLM)
→ R3 pair and score → R4 rank and persist the injection queue.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import Any, Protocol

from tia.ad.llm import LlmClient, llm_stage
from tia.cap.scoring import (
    PAIRING_PROMPT,
    PAIRING_RECURSIVE_PROMPT,
    PAIRING_TIE_PROMPT,
    judge_records,
)
from tia.inf.pair_cache import PairCache, fingerprint
from tia.orch.identity import identity_of
from tia.orch.identity import write_identity as write_identity_of
from tia.orch.pairing import (
    DbOp,
    Reader,
    SliceEntry,
    build_pairs,
    build_write_index,
    extract_ops,
    group_by_slice,
    merge_ops,
    pair_id_for,
    path_stats,
    resolve_entry,
    resolve_paths,
)

#: Request parameters that usually identify the row a later hop needs.
_ID_PARAM = re.compile(
    r"(?:^id$|_id$|^(?:post|item|entry|record|comment|message|pid|tid)$)", re.I
)


_SUCCESS_VERDICTS = frozenset({"EXECUTABLE", "EXECUTED"})

Modeler = Callable[[str], list[DbOp]]


class DbOpModeler(Protocol):
    """Optional LLM modeler: source window text in, database operations out."""

    def __call__(self, window: str) -> list[DbOp]: ...


@dataclass(frozen=True)
class PairingConfig:
    """Bounds for one pairing run; defaults keep a 2000-slice input tractable."""

    max_slices: int = 2000
    source_window: int = 60
    max_source_reads: int = 400
    min_confidence: int = 20
    per_write_fanout: int = 3
    queue_cap: int = 10
    llm_batch: int = 20
    quality_threshold: int = 55
    allow_column_only: bool = False


@dataclass
class PairingStage:
    stage: str
    ok: bool
    note: str


@dataclass
class PairingResult:
    run_id: str
    stages: list[PairingStage] = field(default_factory=list)
    n_slices: int = 0
    n_modeled: int = 0
    n_source_reads: int = 0
    n_pairs: int = 0
    queue: list[dict[str, Any]] = field(default_factory=list)
    seeded_ids: list[str] = field(default_factory=list)
    capped: bool = False
    paths: list[dict[str, Any]] = field(default_factory=list)
    notes: dict[str, Any] = field(default_factory=dict)


def _entry_text(raw: dict[str, Any]) -> str:
    chunks: list[str] = []
    for key in ("sinkCode", "sink"):
        value = raw.get(key)
        if isinstance(value, str):
            chunks.append(value)
    for node in raw.get("nodes") or []:
        if isinstance(node, dict) and isinstance(node.get("code"), str):
            chunks.append(str(node["code"]))
    return "\n".join(chunks)


def _needs_modelling(entry: SliceEntry) -> bool:
    """Entries with no ops, an unknown table, or no columns need source context.

    A write slice often carries only its ``bindParam`` line inline; the table
    lives in a nearby ``INSERT`` statement that the source window supplies.
    """
    if not entry.ops:
        return True
    if any(not op.table for op in entry.ops):
        return True
    return all(not op.columns for op in entry.ops)


def _has_sink(raw: dict[str, Any]) -> bool:
    sink = raw.get("sink")
    return bool(
        str(raw.get("sinkFile") or (sink.get("file") if isinstance(sink, dict) else "") or "").strip()
    )



def _is_scanner_proven(raw: dict[str, Any]) -> bool:
    """The scanner proved this slice's hop: it carries the fact and the request."""

    evidence = raw.get("evidence")
    return str(raw.get("provenance") or "") == "scanner" and isinstance(evidence, dict) and bool(
        evidence.get("request")
    )


def _sink_targets(entry: SliceEntry) -> list[tuple[str, str]]:
    """Columns a proven read slice renders, i.e. the targets a copy path must reach."""
    targets: list[tuple[str, str]] = []
    for op in entry.ops:
        if op.op != "select" or not op.table:
            continue
        for column in op.columns:
            key = (op.table, column)
            if key not in targets:
                targets.append(key)
    return targets


def _ops_payload(ops: list[DbOp]) -> list[dict[str, Any]]:
    return [
        {
            "op": op.op,
            "table": op.table,
            "columns": list(op.columns),
            "has_where": op.has_where,
            "sql": op.sql,
        }
        for op in ops
    ]


def _ops_from_payload(items: Any) -> list[DbOp]:
    ops: list[DbOp] = []
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict):
            continue
        ops.append(
            DbOp(
                op=str(item.get("op") or ""),
                table=str(item.get("table") or ""),
                columns=tuple(str(c) for c in item.get("columns") or ()),
                has_where=bool(item.get("has_where")),
                sql=str(item.get("sql") or ""),
            )
        )
    return ops


CONSTRAINT_SCORE_PROMPT = """You rank write slices for one extra SQL condition.

The goal is that one row ends up with COLUMN = VALUE in TABLE, so that the read
page shows the row that carries the payload marker. A candidate is one write
slice of the application: the file and line where it writes, the write
operations parsed from that slice, and a window of the surrounding source.

Judge every candidate from the SQL and the source you are given:
  90-100 the slice writes that column and its statement assigns VALUE
  70-89  the slice writes that column and the value comes from the request
  50-69  the slice writes that table, but not clearly that column
  30-49  the slice writes a related table (a description or child row)
  0-29   unrelated, or it cannot set the column at all

VALUE may be an integer, a string or a boolean; the application may pass it
through the request, a cast or a default. Do not reward a slice just because it
mentions the table.

This request is not about carrying the payload through a request field: a
filter, escape, validation or cast on an input must not lower a score here.
The only question is whether the slice can set TABLE.COLUMN to VALUE.

Drop a candidate only when the statement clearly writes a different column:
that is a mismatch you can prove. When the table or column cannot be read
because the names are assembled dynamically, passed through variables, or the
statement is not in the window, that is not a mismatch: keep the candidate and
score it lower (40-69). Never require a candidate to prove its column. Reply
with JSON only:
{"scores": [{"candidate_id": "...", "score": 0-100,
"reason": "one sentence: the statement that settles it, or the link that is missing"}]}
"""


def _dbop_material(op: DbOp) -> dict[str, Any]:
    return {
        "op": op.op,
        "table": op.table,
        "columns": list(op.columns[:12]),
        "has_where": op.has_where,
        "sql": (op.sql or "")[:600],
    }


def _source_window(reader: Reader | None, file_: str, line: int) -> str:
    if reader is None or not file_ or line <= 0:
        return ""
    try:
        rows = reader(file_, max(1, line - 8), line + 20)
    except Exception:  # noqa: BLE001 - the score degrades to the prior
        return ""
    return "\n".join(f"{number}: {text}" for number, text in rows)[:1200]


async def _score_constraint_candidates(
    model: Any,
    request: dict[str, Any],
    candidates: list[dict[str, Any]],
    entries: dict[str, SliceEntry],
    reader: Reader | None,
) -> None:
    """Let the model rank the candidates from the raw slices; local sorts."""
    payload = {
        "condition": {
            "table": str(request.get("table_name") or ""),
            "column": str(request.get("column_name") or ""),
            "value": str(request.get("value") or ""),
            "read_point": str(request.get("read_point") or ""),
        },
        "candidates": [
            {
                "candidate_id": item["write_slice_id"],
                "file": entries[item["write_slice_id"]].file,
                "line": entries[item["write_slice_id"]].line,
                "params": list(entries[item["write_slice_id"]].params),
                "writes": [
                    _dbop_material(op) for op in entries[item["write_slice_id"]].ops[:8]
                ],
                "source": _source_window(
                    reader,
                    entries[item["write_slice_id"]].file,
                    entries[item["write_slice_id"]].line,
                ),
            }
            for item in candidates
            if item["write_slice_id"] in entries
        ],
    }
    try:
        with llm_stage("pairing"):
            reply = await model.complete_json(
                CONSTRAINT_SCORE_PROMPT, json.dumps(payload, ensure_ascii=False)
            )
    except Exception:  # noqa: BLE001 - a score is a hint, the queue still works
        return
    scores = reply.get("scores") if isinstance(reply, dict) else None
    by_id = (
        {str(item.get("candidate_id") or ""): item for item in scores if isinstance(item, dict)}
        if isinstance(scores, list)
        else {}
    )
    for item in candidates:
        found = by_id.get(str(item["write_slice_id"]))
        if not found:
            continue
        raw = found.get("score")
        if not isinstance(raw, (int, str)):
            continue
        try:
            score = max(0, min(100, int(raw)))
        except (TypeError, ValueError):
            continue
        item["score"] = score
        reason = str(found.get("reason") or "").strip()
        if reason:
            item["reasons"] = [f"model: {reason}"] + list(item["reasons"])


def _pair_candidates(
    store: Any,
    request: dict[str, Any],
    *,
    entries: list[SliceEntry] | None = None,
    limit: int = 5,
) -> list[dict[str, Any]]:
    """Rank seeded write slices that can rewrite the requested column."""
    table = str(request.get("table_name") or "").strip().lower()
    column = str(request.get("column_name") or "").strip().lower()
    write_entries = entries or []
    if not write_entries:
        write_entries = []
        for row in store.list_slice_rows(run_id=str(request.get("run_id") or ""), limit=2000):
            raw = row.get("slice")
            if isinstance(raw, dict):
                entry = resolve_entry(raw, 0, reader=None)
                write_entries.append(replace(entry, slice_id=str(row["id"])))
    candidates: list[dict[str, Any]] = []
    for entry in write_entries:
        if entry.slice_id == str(request.get("read_slice_id") or ""):
            continue
        tables = {op.table.strip().lower() for op in entry.ops if op.table}
        if table and table not in tables:
            continue
        columns = [
            op
            for op in entry.ops
            if op.op in {"insert", "update"}
            and (not table or op.table.strip().lower() == table)
        ]
        score = 60
        if column and any(column in [name.strip().lower() for name in op.columns] for op in columns):
            score += 20
        reasons = [f"write slice reaches {entry.file}:{entry.line}"]
        if column:
            reasons.append(f"column {column}")
        candidates.append(
            {
                "write_slice_id": entry.slice_id,
                "score": score,
                "table": table,
                "columns": [name for op in columns for name in op.columns],
                "reasons": reasons,
            }
        )
    candidates.sort(key=lambda item: (-int(item["score"]), str(item["write_slice_id"])))
    return candidates[:limit]


def _source_reader() -> Reader | None:
    """Read-only source window from ``app_root``; scoring degrades without it."""
    try:
        from tia.ad.fs import FsAdapter
        from tia.inf.runtime import get_runtime

        adapter = FsAdapter(get_runtime().settings.app_root)
    except Exception:  # noqa: BLE001 - the queue still works
        return None

    def read(path: str, line_from: int, line_to: int) -> list[tuple[int, str]]:
        return adapter.read(path, line_from, line_to).lines

    return read


async def respond(
    store: Any, run_id: str, *, limit: int = 20, reader: Reader | None = None
) -> dict[str, Any]:
    """Answer pending pair requests with ranked write slices (inject asks, pairing answers)."""
    requests = store.list_pair_requests(run_id=run_id, status="pending", limit=limit)
    if not requests:
        return {"answered": 0, "no_path": 0, "requests": []}
    writes: list[SliceEntry] = []
    for row in store.list_slice_rows(run_id=run_id, limit=2000):
        raw = row.get("slice")
        if isinstance(raw, dict):
            writes.append(replace(resolve_entry(raw, 0, reader=reader), slice_id=str(row["id"])))
    results: list[dict[str, Any]] = []
    answered = 0
    no_path = 0
    model = None
    if any(str(item.get("kind") or "") == "constraint" for item in requests):
        try:
            model = LlmClient.from_env()
        except Exception:  # noqa: BLE001 - scoring degrades to the local prior
            model = None
    reader = _source_reader() if model is not None else None
    entries = {entry.slice_id: entry for entry in writes}
    for request in requests:
        candidates = _pair_candidates(
            store,
            request,
            entries=writes,
            limit=12 if str(request.get("kind") or "") == "constraint" else 5,
        )
        if (
            model is not None
            and str(request.get("kind") or "") == "constraint"
            and candidates
        ):
            await _score_constraint_candidates(
                model, request, candidates, entries, reader
            )
            candidates.sort(
                key=lambda item: (-int(item["score"]), str(item["write_slice_id"]))
            )
        request_id = str(request["request_id"])
        if candidates:
            store.respond_pair_request(
                request_id,
                candidates=candidates,
                reason=f"{len(candidates)} write slice(s) can reach "
                f"{request.get('table_name')}.{request.get('column_name')}",
            )
            answered += 1
            status = "answered"
        else:
            store.respond_pair_request(
                request_id,
                candidates=[],
                reason=(
                    f"no write slice reaches {request.get('table_name')}."
                    f"{request.get('column_name')}"
                ),
                status="no_path",
            )
            no_path += 1
            status = "no_path"
        results.append({"request_id": request_id, "status": status, "candidates": candidates})
    return {"answered": answered, "no_path": no_path, "requests": results}


def build_pairing_queue(
    store: Any,
    run_id: str,
    write_slices: list[dict[str, Any]],
    proven_reads: list[dict[str, Any]],
    *,
    reader: Reader | None = None,
    modeler: DbOpModeler | None = None,
    config: PairingConfig | None = None,
    cache: PairCache | None = None,
) -> PairingResult:
    """Pair proven trigger slices with injection slices; persists a ranked queue.

    The read side is what the trigger agent already proved reachable: pairing
    never takes the cartesian product of every trigger slice and every
    injection slice. ``proven_reads`` are full slice rows produced by the
    trigger stage; their ids are reused so evidence stays linked.
    """
    cfg = config or PairingConfig()
    cache = cache or PairCache(store)
    result = PairingResult(run_id=run_id)

    # R0: the trigger proof is the precondition; no proof means no queue.
    if not proven_reads:
        store.replace_injection_queue(run_id, [])
        result.stages.append(
            PairingStage("R0", False, "no trigger slice proved reachable; queue left empty")
        )
        return result
    usable = [raw for raw in write_slices if _has_sink(raw)][: cfg.max_slices]
    result.capped = len(write_slices) > cfg.max_slices
    seeded_ids = store.seed_slices(run_id, usable)
    result.n_slices = len(seeded_ids)
    result.seeded_ids = list(seeded_ids)
    result.stages.append(
        PairingStage(
            "R0",
            True,
            f"trigger proof {len(proven_reads)}, injection slices {len(usable)}"
            + (f" (capped at {cfg.max_slices})" if result.capped else ""),
        )
    )

    # R1: static extraction; read ids come from the trigger run, write ids from this run.
    entries: list[SliceEntry] = []
    for error_index, row in enumerate(proven_reads):
        entry = resolve_entry(dict(row["slice"]), error_index, reader=None)
        entry.slice_id = str(row["id"])
        entries.append(entry)
    read_count = len(entries)
    for index, raw in enumerate(usable):
        entry = resolve_entry(raw, index, reader=None)
        entries.append(entry)
    for slice_id, entry in zip(seeded_ids, entries[read_count:], strict=False):
        entry.slice_id = slice_id
    static_hits = sum(1 for entry in entries if entry.ops)
    result.stages.append(
        PairingStage(
            "R1",
            True,
            f"static pass resolved {static_hits}/{len(entries)} entries"
            f" ({read_count} proven reads, {len(entries) - read_count} writes)",
        )
    )

    # R2: bounded source windows, then the optional LLM modeler for what is left.
    if reader is not None and entries:
        pending = [entry for entry in entries if _needs_modelling(entry)]
        budget = min(len(pending), cfg.max_source_reads)
        modelled = 0
        for entry in pending[:budget]:
            if not entry.file or entry.line <= 0:
                continue
            window = reader(entry.file, max(1, entry.line - cfg.source_window), entry.line + 10)
            result.n_source_reads += 1
            if not window:
                continue
            text = "\n".join(line for _, line in window)
            window_key = fingerprint(text)
            cached = cache.get("window", window_key)
            if cached is not None:
                ops = _ops_from_payload(cached)
            else:
                ops = extract_ops(text)
                if not ops and modeler is not None:
                    try:
                        ops = list(modeler(text))
                    except Exception:  # noqa: BLE001 - the modeler is best-effort
                        ops = []
                cache.put("window", window_key, _ops_payload(ops))
            if ops:
                entry.ops = merge_ops(ops, entry.ops)
                modelled += 1
        result.n_modeled = modelled
        skipped = len(pending) - budget
        note = f"source windows {result.n_source_reads}, modelled {modelled}"
        if skipped > 0:
            note += f", {skipped} deferred by the read budget"
        if modeler is not None:
            note += ", LLM fallback enabled"
        result.stages.append(PairingStage("R2", True, note))
    else:
        result.stages.append(PairingStage("R2", True, "no source reader; static ops only"))

    # R3: bidirectional pairing and slice scores.
    pairs = build_pairs(
        entries,
        min_confidence=cfg.min_confidence,
        allow_column_only=cfg.allow_column_only,
    )
    # The proven read must pair with table-compatible writes even when the
    # generic ops extraction missed one side (e.g. select * spans files).
    known = {(str(item["read_slice_id"]), str(item["write_slice_id"])) for item in pairs}
    for read_entry in entries[:read_count]:
        read_tables = {op.table for op in read_entry.ops if op.op == "select" and op.table}
        if not read_tables:
            continue
        for write_entry in entries[read_count:]:
            write_tables = {
                op.table for op in write_entry.ops if op.op in {"insert", "update"} and op.table
            }
            shared_tables = read_tables & write_tables
            if not shared_tables:
                continue
            fallback_key = (read_entry.slice_id, write_entry.slice_id)
            if fallback_key in known:
                continue
            known.add(fallback_key)
            table = sorted(shared_tables)[0]
            pairs.append(
                {
                    "pair_id": pair_id_for(read_entry.slice_id, write_entry.slice_id),
                    "read_slice_id": read_entry.slice_id,
                    "write_slice_id": write_entry.slice_id,
                    "table": table,
                    "columns": [],
                    "confidence": 45 + (8 if read_entry.probe else 0),
                    "direction": (
                        "write_then_read" if write_entry.line <= read_entry.line else "read_then_write"
                    ),
                    "reasons": [f"proven read table {table} matched a write to the same table"],
                }
            )
    result.n_pairs = len(pairs)
    grouped = group_by_slice(pairs)
    result.stages.append(
        PairingStage(
            "R3",
            True,
            f"{len(pairs)} pairs across {len(grouped)} slices"
            f" (min confidence {cfg.min_confidence})",
        )
    )

    # R3.5: copy paths, expanded on demand for the proven read columns only.
    # A copy edge whose write was already proven does not consume a hop, so a
    # previously proven entry path is reused for free.
    write_index = build_write_index(entries)
    copy_paths: list[dict[str, Any]] = []
    seen_paths: set[tuple[str, ...]] = set()
    for read_entry in entries[:read_count]:
        for target in _sink_targets(read_entry):
            for path in resolve_paths(write_index, target[0], target[1]):
                copy_hops = [edge for edge in path if edge.is_copy]
                if len(path) < 2 or not copy_hops:
                    continue
                signature = tuple(edge.edge_id for edge in path)
                if signature in seen_paths:
                    continue
                seen_paths.add(signature)
                score, unverified, copies = path_stats(path)
                ordered = list(reversed(path))  # entry first, then the copy hops
                steps: list[dict[str, Any]] = []
                for index, edge in enumerate(ordered):
                    needs: dict[str, str] = {}
                    if index > 0:
                        for param in edge.entry.params:
                            if _ID_PARAM.search(param):
                                needs[param] = f"step-{index - 1}.id"
                    steps.append(
                        {
                            "write_slice_id": edge.entry.slice_id,
                            "table": edge.table,
                            "columns": [edge.column],
                            "payload": index == 0,
                            "needs": needs,
                            "is_copy": edge.is_copy,
                            "read_table": edge.read_table,
                            "read_columns": list(edge.read_columns),
                        }
                    )
                copy_paths.append(
                    {
                        "path_id": "cp-" + hashlib.sha1("|".join(signature).encode()).hexdigest()[:10],
                        "table": target[0],
                        "column": target[1],
                        "read_slice_id": read_entry.slice_id,
                        "score": score,
                        "unverified_hops": unverified,
                        "copy_hops": copies,
                        "chain": steps,
                        "hops": steps,
                    }
                )
    copy_paths.sort(key=lambda item: (-int(item["score"]), int(item["unverified_hops"]), item["path_id"]))
    result.paths = copy_paths[:10]

    # R4: fold duplicate slices into one candidate each, keep the rest as
    # alternates, then rank and cap the queue.
    write_identity: dict[str, str] = {}
    write_raw: dict[str, dict[str, Any]] = {}
    for slice_id, raw in zip(seeded_ids, usable, strict=False):
        write_identity[slice_id] = identity_of(raw, "second")
        write_raw[slice_id] = raw
    read_identity: dict[str, str] = {}
    read_raw_by_id: dict[str, dict[str, Any]] = {}
    for row in proven_reads:
        slice_id = str(row.get("id") or "")
        raw_value = row.get("slice")
        read_raw: dict[str, Any] = raw_value if isinstance(raw_value, dict) else row
        if slice_id:
            read_identity[slice_id] = identity_of(read_raw, "second")
            read_raw_by_id[slice_id] = read_raw

    groups: dict[str, dict[str, Any]] = {}
    skipped_concluded = 0
    for pair in pairs:
        write_id = str(pair["write_slice_id"])
        read_id = str(pair["read_slice_id"])
        # Only a proven trigger slice may stand on the read side, and only a
        # seeded injection slice on the write side.
        if read_id not in read_identity or write_id not in write_identity:
            continue
        rid = read_identity.get(read_id) or identity_of(
            read_raw_by_id.get(read_id, {}), "second"
        )
        wid = write_identity.get(write_id) or write_identity_of(
            write_raw.get(write_id, {"sinkFile": write_id})
        )
        key = f"{rid}||{wid}"
        candidate = {
            "pair_id": str(pair["pair_id"]),
            "read_slice_id": read_id,
            "write_slice_id": write_id,
            "table": str(pair.get("table") or ""),
            "columns": list(pair.get("columns") or []),
            "score": int(pair.get("confidence") or 0),
            "direction": str(pair.get("direction") or ""),
            "reasons": list(pair.get("reasons") or []),
        }
        existing = groups.get(key)
        if existing is None:
            conclusion = store.get_conclusion(rid, wid)
            if conclusion is not None and str(conclusion.get("verdict")) in _SUCCESS_VERDICTS:
                skipped_concluded += 1
                continue
            groups[key] = {"primary": candidate, "alternates": [], "read_identity": rid,
                           "write_identity": wid}
        else:
            if candidate["score"] > existing["primary"]["score"]:
                existing["alternates"].append(existing["primary"])
                existing["primary"] = candidate
            else:
                existing["alternates"].append(candidate)

    ranked: list[dict[str, Any]] = []
    per_write: dict[str, int] = {}
    for key, group in groups.items():
        primary = group["primary"]
        write_id = str(primary["write_slice_id"])
        if per_write.get(write_id, 0) >= cfg.per_write_fanout:
            continue
        per_write[write_id] = per_write.get(write_id, 0) + 1
        digest = hashlib.sha1(f"{run_id}|{key}".encode()).hexdigest()[:10]
        item_paths = [
            path
            for path in result.paths
            if str(path.get("table")) == str(primary["table"])
            and str(path.get("column")) in {str(column) for column in primary["columns"]}
        ][:3]
        ranked.append(
            {
                "item_id": f"iq-{digest}",
                "write_slice_id": write_id,
                "read_slice_id": str(primary["read_slice_id"]),
                "pair_id": str(primary["pair_id"]),
                "table": str(primary["table"]),
                "columns": list(primary["columns"]),
                "score": int(primary["score"]),
                "direction": str(primary["direction"]),
                "reasons": list(primary["reasons"]),
                "read_identity": group["read_identity"],
                "write_identity": group["write_identity"],
                "copy_paths": item_paths,
                "alternates": [
                    {
                        "read_slice_id": alt["read_slice_id"],
                        "write_slice_id": alt["write_slice_id"],
                        "pair_id": alt["pair_id"],
                        "score": alt["score"],
                    }
                    for alt in group["alternates"][:5]
                ],
            }
        )
    # A copy chain is a candidate in its own right, not a fallback: the same
    # sink can be reached through several injection methods, and a successful
    # direct write must not hide the copy route.  The direct score is capped so
    # that it cannot crowd the copies out of the window.
    for copy_path in result.paths:
        hops = list(copy_path.get("chain") or copy_path.get("hops") or [])
        entry_slice = str(hops[0].get("write_slice_id") or "") if hops else ""
        if not entry_slice:
            continue
        digest = hashlib.sha1(
            f"{run_id}|copy|{copy_path.get('path_id')}|{entry_slice}".encode()
        ).hexdigest()[:10]
        ranked.append(
            {
                "item_id": f"iq-cp-{digest}",
                "kind": "chain",
                "write_slice_id": entry_slice,
                "read_slice_id": str(copy_path.get("read_slice_id") or ""),
                "pair_id": str(copy_path.get("path_id") or ""),
                "table": str(copy_path.get("table") or ""),
                "columns": [str(copy_path.get("column") or "")],
                "score": int(copy_path.get("score") or 60),
                "direction": "copy_path",
                "reasons": [
                    f"chain of {len(hops)} write slice(s)"
                    f", {copy_path.get('unverified_hops')} unverified copy hop(s)"
                ],
                "chain": hops,
                "copy_paths": [],
                "alternates": [],
            }
        )
    for item in ranked:
        if item.get("kind") != "chain":
            item["kind"] = "direct"
            item["score"] = min(int(item["score"]), 74)
    ranked.sort(key=lambda item: (-int(item["score"]), item["item_id"]))
    # Adaptive bar: with plenty of good candidates the queue keeps only
    # confident pairs; when the supply is thin, lower-scored pairs are kept
    # rather than leaving the inject agent with an empty queue.
    qualified = [item for item in ranked if int(item["score"]) >= cfg.quality_threshold]
    floor = max(2, cfg.queue_cap // 2)
    if len(qualified) >= floor:
        queue = qualified[: cfg.queue_cap]
        basis = "quality"
    else:
        queue = ranked[: cfg.queue_cap]
        basis = "relative"
    dropped = max(0, len(ranked) - len(queue))
    store.replace_injection_queue(run_id, queue)
    result.queue = queue
    result.stages.append(
        PairingStage(
            "R4",
            True,
            f"queued {len(queue)} injection candidates"
            + (f"; {dropped} below the {basis} bar of {cfg.queue_cap}" if dropped else ""),
        )
    )
    result.notes = {
        "capped": result.capped,
        "dropped": dropped,
        "queue_basis": basis,
        "source_reads": result.n_source_reads,
        "modeled": result.n_modeled,
        "deduped_pairs": len(pairs) - len(groups),
        "skipped_concluded": skipped_concluded,
        "pair_cache": cache.stats(),
        "copy_paths": len(result.paths),
    }
    return result


# ---------------------------------------------------------------------------
# LLM pairing: one call decides "exclude or score" for every write candidate.
#
# The static stages above remain as the no-model fallback.  When a model is
# available this is the whole pairing step: the model reads the proven read
# evidence and each candidate write slice, drops the ones that clearly cannot
# carry the payload, and scores the rest.  Pairing stays a prior: the inject
# agent verifies every candidate for real, so a false positive costs a retry.


@dataclass(frozen=True)
class LlmPairingConfig:
    """Bounds for the model-driven queue; one call per proven read, plus recursion."""

    queue_cap: int = 10
    max_candidates: int = 60
    max_depth: int = 1
    max_chains: int = 2
    min_keep_score: int = 50


def _declared_sql(raw: dict[str, Any]) -> list[dict[str, str]]:
    """The SQL-ish lines a slice declares (sqlText / sqlRead), kept as evidence."""
    lines: list[dict[str, str]] = []
    for node in raw.get("nodes") or []:
        if not isinstance(node, dict):
            continue
        role = str(node.get("role") or "")
        if role not in {"sqlText", "sqlRead"}:
            continue
        lines.append(
            {
                "role": role,
                "at": str(node.get("at") or ""),
                "code": str(node.get("code") or "")[:300],
            }
        )
    return lines[:8]


def _sink_location(raw: dict[str, Any]) -> tuple[str, int]:
    """The file and line of the slice sink, from the role tag or the sink text."""
    for node in raw.get("nodes") or []:
        if not isinstance(node, dict) or str(node.get("role") or "") != "sink":
            continue
        at = str(node.get("at") or "")
        if ":" in at:
            path, _, number = at.rpartition(":")
            try:
                return path, int(number)
            except ValueError:
                continue
    file_ = str(raw.get("sinkFile") or "")
    line = int(raw.get("sinkLine") or 0)
    if file_ and line:
        return file_, line
    head = str(raw.get("sink") or raw.get("sinkFile") or "").strip().split("  ")[0]
    if ":" in head:
        path, _, number = head.rpartition(":")
        try:
            return path, int(number)
        except ValueError:
            return "", 0
    return "", 0


def _slice_source_window(
    reader: Reader | None, raw: dict[str, Any], *, above: int = 10, below: int = 5
) -> str:
    """The source around the sink, for a slice that declares no SQL."""
    if reader is None:
        return ""
    path, line = _sink_location(raw)
    if not path or line <= 0:
        return ""
    try:
        rows = reader(path, max(1, line - above), line + below)
    except Exception:  # noqa: BLE001 - a missing window only leaves the packet smaller
        return ""
    return "\n".join(f"{number}: {text}" for number, text in rows)[:2000]


_FLOW_EDGE_KINDS = frozenset({"data", "return", "field", "sql"})


def _node_at(node: dict[str, Any]) -> str:
    at = str(node.get("at") or "")
    if at:
        return at
    file_ = str(node.get("file") or "")
    line = node.get("line")
    return f"{file_}:{line}" if file_ else ""


def _flow_item(node: dict[str, Any]) -> dict[str, str]:
    return {
        "at": _node_at(node),
        "role": str(node.get("role") or ""),
        "code": str(node.get("code") or "")[:220],
    }


def _flow_parts(
    raw: dict[str, Any],
) -> tuple[dict[str, dict[str, Any]], list[dict[str, list[str]]], set[str]]:
    """Index a slice's nodes, two adjacency maps (restricted then all edges), sink ids."""
    nodes = [node for node in (raw.get("nodes") or []) if isinstance(node, dict)]
    by_id = {str(node.get("id") or ""): node for node in nodes}
    sink_ids = [
        str(node.get("id") or "")
        for node in nodes
        if str(node.get("role") or "") == "sink"
    ]
    if not sink_ids:
        file_ = str(raw.get("sinkFile") or "")
        line = raw.get("sinkLine")
        at = f"{file_}:{line}" if file_ and line is not None else ""
        if at:
            sink_ids = [
                str(node.get("id") or "")
                for node in nodes
                if _node_at(node) == at
            ]
        if not sink_ids and file_:
            sink_ids = [
                str(node.get("id") or "")
                for node in nodes
                if _node_at(node).startswith(file_ + ":")
            ]
    edges = [edge for edge in (raw.get("edges") or []) if isinstance(edge, dict)]
    adjacencies: list[dict[str, list[str]]] = []
    for kinds in (_FLOW_EDGE_KINDS, None):
        adjacency: dict[str, list[str]] = {}
        for edge in edges:
            if kinds is not None and str(edge.get("kind") or "") not in kinds:
                continue
            adjacency.setdefault(str(edge.get("from") or ""), []).append(
                str(edge.get("to") or "")
            )
        adjacencies.append(adjacency)
    return by_id, adjacencies, set(sink_ids)


def _flow_path(
    start: str, adjacencies: list[dict[str, list[str]]], sinks: set[str]
) -> list[str] | None:
    for adjacency in adjacencies:
        queue = deque([[start]])
        seen = {start}
        while queue:
            current = queue.popleft()
            if current[-1] in sinks:
                return current
            for nxt in adjacency.get(current[-1], []):
                if nxt not in seen:
                    seen.add(nxt)
                    queue.append(current + [nxt])
    return None


def _slice_flow(
    raw: dict[str, Any], *, max_starts: int = 8, max_nodes: int = 32
) -> list[dict[str, str]]:
    """The dataflow from a slice's sqlRead (or source) nodes to its sink.

    A database-read-to-write tail is judged by where its read value ends up;
    the generic first nodes of a big slice often belong to another source that
    merges into the same sink.  Follow only data/return edges from each sqlRead
    node to the sink so the judge sees the column the write consumes.  Slices
    without a sqlRead fall back to their request source nodes.
    """
    by_id, adjacencies, sinks = _flow_parts(raw)
    if not by_id or not sinks:
        return []
    nodes = list(by_id.values())
    reads = [
        str(node.get("id") or "")
        for node in nodes
        if str(node.get("role") or "") == "sqlRead"
    ]
    starts = reads or [
        str(node.get("id") or "")
        for node in nodes
        if str(node.get("role") or "") == "source"
    ]
    ordered: list[str] = []
    seen_nodes: set[str] = set()
    for start in starts[:max_starts]:
        path = _flow_path(start, adjacencies, sinks)
        if not path:
            continue
        for node_id in path:
            if node_id in seen_nodes:
                continue
            if by_id.get(node_id) is None:
                continue
            seen_nodes.add(node_id)
            ordered.append(node_id)
        if len(ordered) >= max_nodes:
            break
    result: list[dict[str, str]] = []
    for node_id in ordered[:max_nodes]:
        node = by_id.get(node_id)
        if node is not None:
            result.append(_flow_item(node))
    return result


def _read_flows(
    raw: dict[str, Any], *, max_flows: int = 8, max_nodes: int = 40
) -> list[dict[str, Any]]:
    """Each SQL read a slice performs together with the dataflow path it takes to the sink."""
    by_id, adjacencies, sinks = _flow_parts(raw)
    if not by_id or not sinks:
        return []
    flows: list[dict[str, Any]] = []
    for node in by_id.values():
        if str(node.get("role") or "") != "sqlRead":
            continue
        path = _flow_path(str(node.get("id") or ""), adjacencies, sinks)
        if not path:
            continue
        flows.append(
            {
                "at": _node_at(node),
                "sql": str(node.get("code") or "")[:300],
                "path": [
                    _flow_item(by_id[node_id])
                    for node_id in path[:max_nodes]
                    if node_id in by_id
                ],
            }
        )
        if len(flows) >= max_flows:
            break
    return flows


def _candidate_packet(
    raw: dict[str, Any], slice_id: str = "", reader: Reader | None = None
) -> dict[str, Any]:
    """The evidence one candidate write slice shows the model."""
    packet: dict[str, Any] = {
        "slice_id": slice_id or str(raw.get("id") or ""),
        "chain": str(raw.get("chain") or ""),
        "kind": str(raw.get("kind") or ""),
        "sink": str(raw.get("sinkCode") or raw.get("sink") or "")[:400],
        "params": list(raw.get("params") or [])[:8],
        "sql_lines": _declared_sql(raw),
    }
    flow = _slice_flow(raw)
    if flow:
        # The dataflow that carries the read value to the sink: without it a
        # copy slice looks like it only takes a request parameter.
        packet["dataflow"] = flow
    else:
        nodes = [
            _flow_item(node)
            for node in (raw.get("nodes") or [])
            if isinstance(node, dict) and str(node.get("code") or "").strip()
        ]
        if nodes:
            packet["dataflow"] = nodes[:32]
    if not packet["sql_lines"]:
        window = _slice_source_window(reader, raw)
        if window:
            packet["source_window"] = window
    read_flows = _read_flows(raw)
    if read_flows:
        # One entry per SQL read: its statement and the path that read takes to
        # the sink, so a slice that reads several tables shows each source apart.
        packet["read_flows"] = read_flows
    return packet


def _read_packet(raw: dict[str, Any], notes: dict[str, Any] | None) -> dict[str, Any]:
    """What the trigger proved: the executed SQL, the columns, a few real rows."""
    notes = notes or {}
    reads = list((notes.get("read_evidence") or {}).get("reads") or [])
    sql: list[str] = []
    columns: list[str] = []
    samples: list[list[Any]] = []
    for read in reads[:6]:
        if not isinstance(read, dict):
            continue
        text = str(read.get("sql") or "")
        if text:
            sql.append(text[:600])
        for column in read.get("columns") or []:
            name = str(column)
            if name and name not in columns:
                columns.append(name)
        rows = read.get("rows")
        if isinstance(rows, list) and not samples:
            samples = [list(row)[:8] for row in rows[:2] if isinstance(row, (list, dict))]
    packet: dict[str, Any] = {
        "read_slice": {
            "chain": str(raw.get("chain") or ""),
            "kind": str(raw.get("kind") or ""),
            "sink": str(raw.get("sinkCode") or raw.get("sink") or "")[:400],
        },
        "executed_sql": sql,
        "returned_columns": columns[:24],
        "row_samples": samples,
        "read_notes": str(notes.get("read_url") or "")[:200],
        "payload_position": "the column(s) this read page renders: "
        + (", ".join(columns[:8]) or "the rendered column"),
    }
    if sql:
        # The row the trigger proved is not a constraint on the write: trigger
        # UPDATE then inject INSERT is the normal shape.
        packet["read_note"] = (
            "the proven row is evidence, not a constraint: the trigger updated it "
            "because it was reachable, and the injection agent may INSERT a new row "
            "that sets the same rendered column. Never downrank a candidate for "
            "targeting a different or new row."
        )
    if not sql:
        packet["declared_sql"] = _declared_sql(raw)
    return packet


def _reads_from_database(raw: dict[str, Any]) -> bool:
    """A slice whose write value comes from a database read (needs a predecessor).

    The tail of a write chain is the slice whose own dataflow carries a sqlRead
    node; the chain name is not the test (a sqlwrite-second-order slice with
    sqlRead nodes has the same read-to-write semantics as the read-to-write chain).
    """
    return any(
        isinstance(node, dict) and str(node.get("role") or "") == "sqlRead"
        for node in raw.get("nodes") or []
    )


def _db_read_packet(
    raw: dict[str, Any],
    *,
    payload_position: str = "",
    chain_so_far: list[dict[str, Any]] | None = None,
    previous_slice: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """The read side of a database-read-to-write slice, for the recursive call."""
    lines = _declared_sql(raw)
    sql = [line["code"] for line in lines if line["role"] == "sqlRead"]
    note = (
        "This is a read-to-write slice: it reads the SQL above and writes "
        + str(raw.get("sinkCode") or raw.get("sink") or "the sink")[:300]
        + ". previous_slice is the actual slice; its dataflow nodes show where the payload enters "
        "and which field it ends in"
        + (
            ", and payload_position is the previous judge's transcription of that data flow: a "
            "hint, not the authority - trust previous_slice and executed_sql when they disagree."
            if payload_position
            else "."
        )
        + " Match a write slice that can put the payload into the field the data flow shows. "
        "Exclude a candidate that clearly writes a different table or field: a slice that writes "
        "a post column cannot fill the plugin's settings option."
    )
    return {
        "read_slice": {
            "chain": str(raw.get("chain") or ""),
            "kind": str(raw.get("kind") or ""),
            "sink": str(raw.get("sinkCode") or raw.get("sink") or "")[:400],
        },
        "payload_position": payload_position,
        "previous_slice": dict(previous_slice or {}),
        "chain_so_far": list(chain_so_far or []),
        "executed_sql": [text[:600] for text in sql[:4]],
        "declared_sql": lines,
        "returned_columns": [],
        "row_samples": [],
        "note": note,
    }


def _pair_key(
    read_raw: dict[str, Any], write_raw: dict[str, Any], depth: int, hint: str = ""
) -> str:
    return fingerprint(
        "llm-pair-v3",
        depth,
        identity_of(read_raw, "second"),
        identity_of(write_raw, "second"),
        hint,
    )


def _chain_step(
    raw: dict[str, Any], *, payload: bool, payload_position: str = ""
) -> dict[str, Any]:
    return {
        "write_slice_id": str(raw.get("id") or ""),
        "payload": payload,
        "payload_position": payload_position,
        "needs": {},
        "raw": raw,
    }


async def _refine_ties(
    model: Any,
    kept: list[tuple[int, str, dict[str, Any]]],
    records: list[dict[str, Any]],
    read_packet: dict[str, Any] | None,
    reader: Reader | None = None,
) -> list[tuple[int, str, dict[str, Any]]]:
    """Ask the model once more only when several candidates scored the same.

    A tie is not evidence of equality: the second pass gets each tied slice's
    own statement and its source window, so the model can tell an escaped or
    bound write apart from one that concatenates the request value.
    """

    if model is None:
        return kept
    by_id = {str(record.get("id") or ""): record for record in records}
    groups: dict[int, list[tuple[int, str, dict[str, Any]]]] = {}
    for item in kept:
        groups.setdefault(item[0], []).append(item)
    refined: list[tuple[int, str, dict[str, Any]]] = []
    for score, items in groups.items():
        if len(items) < 2:
            refined.extend(items)
            continue
        lines: list[dict[str, Any]] = []
        for _score, slice_id, value in items:
            record = by_id.get(slice_id) or {}
            raw = record.get("raw") or {}
            lines.append(
                {
                    "candidate_id": slice_id,
                    "read": read_packet or {},
                    "candidate": record.get("candidate_write") or {},
                    "source_window": _slice_source_window(reader, raw),
                    "first_score": score,
                    "first_reason": str(value.get("reason") or ""),
                }
            )
        judged = await judge_records(
            model,
            [
                {"id": str(line["candidate_id"]), "prompt": line}
                for line in lines
            ],
            prompt=PAIRING_TIE_PROMPT,
            cache=None,
        )
        for _score, slice_id, value in items:
            new = judged.get(slice_id)
            if new is None or new.get("decision") != "keep":
                refined.append((_score, slice_id, value))
                continue
            new_score = int(new.get("score") or _score)
            reason = str(value.get("reason") or "")
            extra = str(new.get("reason") or "")
            refined.append(
                (
                    new_score,
                    slice_id,
                    {
                        **value,
                        "reason": (reason + " | tie-break: " + extra).strip(" |"),
                    },
                )
            )
    refined.sort(key=lambda item: -item[0])
    return refined


async def build_llm_queue(
    store: Any,
    run_id: str,
    write_slices: list[dict[str, Any]],
    proven_reads: list[dict[str, Any]],
    *,
    model: Any,
    notes: dict[str, Any] | None = None,
    read_packet: dict[str, Any] | None = None,
    reader: Reader | None = None,
    config: LlmPairingConfig | None = None,
    cache: PairCache | None = None,
    depth: int = 0,
    seen: set[str] | None = None,
) -> PairingResult:
    """Ask the model to exclude or score every write candidate for one proven read.

    One call (batched by the scoring module's token limits) covers all
    candidates; a database-read-to-write candidate triggers one recursive
    call so its source table gets its own write candidate, producing a chain.
    Nothing is built ahead of time: a read that was never proven costs zero.
    """
    cfg = config or LlmPairingConfig()
    cache = cache or PairCache(store)
    seen = seen if seen is not None else set()
    result = PairingResult(run_id=run_id)

    if not proven_reads or model is None:
        store.replace_injection_queue(run_id, [])
        result.stages.append(PairingStage("R0", False, "no proven read or no model; queue left empty"))
        return result

    usable_all = [raw for raw in write_slices if _has_sink(raw)]
    usable = usable_all[: cfg.max_candidates]
    seeded_ids = store.seed_slices(run_id, usable)
    proven_row = proven_reads[0]
    read_raw = dict(proven_row.get("slice") or {})
    read_id = str(proven_row.get("id") or "")
    if not read_id:
        store.replace_injection_queue(run_id, [])
        result.stages.append(PairingStage("R0", False, "the proven read carries no id"))
        return result
    packet = read_packet or _read_packet(read_raw, notes)
    payload_position = str(packet.get("payload_position") or "")
    chain_so_far = list(packet.get("chain_so_far") or [])
    result.n_slices = len(seeded_ids)

    records: list[dict[str, Any]] = []
    rows_by_id: dict[str, dict[str, Any]] = {}
    for slice_id, raw in zip(seeded_ids, usable, strict=False):
        hint = payload_position + "|" + "|".join(
            str(step.get("slice_id") or "") for step in chain_so_far
        )
        key = _pair_key(read_raw, raw, depth, hint)
        cached = cache.get("judge", key)
        if isinstance(cached, dict) and cached.get("decision") == "exclude":
            continue
        rows_by_id[slice_id] = raw
        records.append(
            {
                "id": slice_id,
                "prompt": {
                    "proven_read": packet,
                    "candidate_write": _candidate_packet(raw, slice_id, reader),
                    "depth": depth,
                },
                "raw": raw,
                "_key": key,
            }
        )

    judge_prompt = PAIRING_RECURSIVE_PROMPT if depth else PAIRING_PROMPT
    judged = await judge_records(model, records, prompt=judge_prompt, cache=cache)
    kept: list[tuple[int, str, dict[str, Any]]] = []
    excluded = 0
    for record in records:
        slice_id = str(record["id"])
        value = judged.get(slice_id)
        if value is None or value.get("decision") != "keep":
            excluded += 1
            continue
        score = int(value.get("score") or 0)
        if _is_scanner_proven(rows_by_id.get(slice_id, {})):
            # A slice the scanner already proved (its evidence carries the exact
            # request and tag position) starts at 85: the model still ranks it,
            # but cannot throw away the hop the facts confirmed.
            score = max(score, 85)
        if score < cfg.min_keep_score:
            excluded += 1
            continue
        kept.append((score, slice_id, value))
    kept.sort(key=lambda item: -item[0])
    kept = await _refine_ties(model, kept, records, read_packet, reader)

    queue: list[dict[str, Any]] = []
    for score, slice_id, value in kept[: cfg.queue_cap]:
        raw = rows_by_id.get(slice_id, {})
        if _reads_from_database(raw):
            # A slice whose value comes from a database read cannot take the
            # payload from the request: only a chain hop can consume it.
            continue
        digest = hashlib.sha1(f"{run_id}|{read_id}|{slice_id}".encode()).hexdigest()[:10]
        queue.append(
            {
                "item_id": f"iq-{digest}",
                "kind": "direct",
                "write_slice_id": slice_id,
                "read_slice_id": read_id,
                "pair_id": f"llm-{digest}",
                "table": "",
                "columns": [],
                "score": score,
                "direction": str(raw.get("chain") or ""),
                "reasons": [str(value.get("reason") or "")],
                "payload_position": str(value.get("payload_field") or ""),
                "consumes": str(value.get("consumes") or ""),
                "read_identity": identity_of(read_raw, "second"),
                "write_identity": identity_of(raw, "second"),
                "copy_paths": [],
                "alternates": [],
            }
        )

    # One recursion step: a write that itself reads from the database needs a
    # predecessor write that fills its source table.  Breadth is capped; the
    # recursion is the only place a chain is built.
    if depth < cfg.max_depth and usable_all:
        chains = 0
        for score, slice_id, _value in kept:
            if chains >= cfg.max_chains:
                break
            raw = rows_by_id.get(slice_id, {})
            if not _reads_from_database(raw):
                # Only a slice that reads from the database can be the tail of a chain.
                continue
            seen_key = f"{depth}:{slice_id}"
            if seen_key in seen:
                continue
            seen.add(seen_key)
            # The previous judge's transcription of where the payload sits can
            # name the copy slice's source row instead of the field that
            # actually carries it. Do not pass that prose down: the next judge
            # gets the previous slice itself and reads its dataflow.
            position = str(_value.get("consumes") or "")
            child = await build_llm_queue(
                store,
                run_id,
                [item for item in usable_all if item is not raw],
                [{"id": slice_id, "slice": raw}],
                model=model,
                read_packet=_db_read_packet(
                    raw,
                    payload_position="",
                    previous_slice=_candidate_packet(raw, slice_id),
                    chain_so_far=chain_so_far
                    + [
                        {
                            "slice_id": slice_id,
                            "reason": str(_value.get("reason") or ""),
                        }
                    ],
                ),
                reader=reader,
                config=cfg,
                cache=cache,
                depth=depth + 1,
                seen=seen,
            )
            for item in (child.queue or [])[:1]:
                predecessor = str(item.get("write_slice_id") or "")
                if not predecessor:
                    continue
                digest = hashlib.sha1(
                    f"{run_id}|chain|{read_id}|{predecessor}|{slice_id}".encode()
                ).hexdigest()[:10]
                pred_row = store.get_slice(predecessor)
                pred_raw = dict(pred_row["slice"]) if pred_row is not None else {"id": predecessor}
                if _reads_from_database(pred_raw):
                    # The chain entry must take the payload from a request;
                    # a database-read predecessor would make it appear from
                    # nowhere.
                    continue
                queue.append(
                    {
                        "item_id": f"iq-cp-{digest}",
                        "kind": "chain",
                        "write_slice_id": predecessor,
                        "read_slice_id": read_id,
                        "pair_id": f"llm-chain-{digest}",
                        "table": "",
                        "columns": [],
                        "score": max(1, score - 5),
                        "direction": "chain",
                        "payload_position": position,
                        "reasons": [
                            (
                                f"write {predecessor} fills the column {position} that {slice_id} reads, "
                                f"then {slice_id} writes the read page"
                                if position
                                else f"write {predecessor} fills the source {slice_id} reads, "
                                f"then {slice_id} writes the read page"
                            ),
                            str(item.get("reasons") and item["reasons"][0] or ""),
                        ],
                        "chain": [
                            _chain_step(
                                {**pred_raw, "id": predecessor},
                                payload=True,
                                payload_position=str(item.get("payload_position") or ""),
                            ),
                            _chain_step(
                                {**raw, "id": slice_id},
                                payload=False,
                                payload_position=position,
                            ),
                        ],
                        "read_identity": identity_of(read_raw, "second"),
                        "write_identity": identity_of(raw, "second"),
                        "copy_paths": [],
                        "alternates": [],
                    }
                )
                chains += 1

    queue = [item for item in queue if int(item.get("score") or 0) >= 50]
    queue.sort(key=lambda item: -int(item.get("score") or 0))
    store.replace_injection_queue(run_id, queue[: cfg.queue_cap])
    result.queue = queue[: cfg.queue_cap]
    result.notes = {
        "llm_candidates": len(records),
        "llm_excluded": excluded,
        "llm_kept": len(kept),
        "llm_chains": sum(1 for item in result.queue if item.get("kind") == "chain"),
        "depth": depth,
        "pair_cache": cache.stats(),
    }
    result.stages.append(
        PairingStage(
            "R-LLM",
            True,
            f"model kept {len(kept)}/{len(records)} candidates, excluded {excluded},"
            f" queued {len(result.queue)}",
        )
    )
    return result
