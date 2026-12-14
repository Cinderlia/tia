"""Generate TIA-consumable slices from the NAVI sink graphs.

NAVI's WordPress graphs carry the taint path but no role tags, so TIA cannot
declare a read point from them.  This module enriches every sink graph with the
roles TIA needs (``source``/``sqlRead``/``sqlText``/``sink``), folds the extra
WordPress chain variants back into the six-chain contract, and writes the result
into a separate root in NAVI's layout, so ``tia.inf.navi.load_chain`` can
consume it unchanged.

Role assignment is structural, not a semantic guess:

* the sink line is ``sink``;
* a node whose code reads a PHP superglobal is ``source`` (the chain entry);
* in a SQL chain the statement node is ``sqlText``; a ``SqlRead`` statement is
  also ``sqlRead``;
* when a chain declares no superglobal read at all, its first node is treated
  as the entry (``source``) and the guess is marked ``role_guess``.

Chains outside the six-chain contract are folded in:

* ``wp-object`` / ``wp-table-xss`` are stored-data reads echoed back, i.e. the
  second-order XSS chain.

Usage::

    python -m tia.cap.slice_gen \
        --from /home/so/share/wp-final2 \
        --out  /home/so/share/wp-unmatched-slices
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

from tia.cap.merge import MIN_SIMILARITY, SliceNode, is_non_traceable, lcs_pairs, path_match

GRAPH_NAME = "taint-analysis-graphs.json"
SLICES_NAME = "taint-analysis-slices.json"

#: The six-chain contract (``tia.inf.navi.NAVI_CHAINS``).
CHAINS = (
    "xss-direct",
    "xss-second-order",
    "sqlwrite-direct",
    "read-to-write",
    "sqlread-direct",
    "sqlwrite-second-order",
)

#: Extra WordPress variants folded into a contract chain.
CHAIN_ALIASES = {
    "wp-object": "xss-second-order",
    "wp-table-xss": "xss-second-order",
}

KIND_MAP = {
    "Xss": "Xss",
    "SqlRead": "SqlRead",
    "SqlWrite": "SqlWriteLoose",
    "SqlWriteLoose": "SqlWriteLoose",
    "SqlInjection": "SqlInjection",
}

SQL_CHAINS = {"sqlwrite-direct", "read-to-write", "sqlread-direct", "sqlwrite-second-order"}

_SUPERGLOBAL = re.compile(r"\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)\b")
_SQL = re.compile(r"\$wpdb\s*->|\b(SELECT|INSERT|UPDATE|DELETE|REPLACE|ALTER)\b", re.I)
_LOC = re.compile(r"^(?P<file>.+?):(?P<line>\d+)(?:\s{1,2}(?P<code>.*))?$")


def split_loc(text: str) -> tuple[str, int, str]:
    """Split ``"<file>:<line>"`` and ``"<file>:<line>  <code>"``."""

    raw = str(text or "").strip()
    match = _LOC.match(raw)
    if not match:
        return "", 0, raw
    return match.group("file"), int(match.group("line")), match.group("code") or ""


def _node_at(node: dict[str, Any]) -> tuple[str, int, str]:
    file, line, code = split_loc(node.get("at") or "")
    return file, line, str(node.get("code") or code)


def _walk_nodes(
    sink: dict[str, Any],
    sink_file: str,
    sink_line: int,
    kind: str,
    sql_chain: bool,
) -> list[dict[str, Any]]:
    nodes: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    for node in sink.get("nodes") or []:
        if not isinstance(node, dict):
            continue
        file, line, code = _node_at(node)
        if not file or line <= 0 or (file, line) in seen:
            continue
        seen.add((file, line))
        nodes.append({"id": str(node.get("id") or ""), "file": file, "line": line, "code": code})
    if not any(node["file"] == sink_file and node["line"] == sink_line for node in nodes):
        nodes.append({"id": "sink", "file": sink_file, "line": sink_line, "code": ""})

    source_seen = False
    extras: list[dict[str, Any]] = []
    for node in nodes:
        is_sink = node["file"] == sink_file and node["line"] == sink_line
        if is_sink:
            node["role"] = "sink"
            if kind == "SqlRead":
                node["role"] = "sqlRead"
            if sql_chain and _SQL.search(node["code"]):
                node["sqlText"] = True
                extras.append(
                    {
                        "id": "sql",
                        "file": node["file"],
                        "line": node["line"],
                        "code": node["code"],
                        "role": "sqlText",
                    }
                )
            continue
        if _SUPERGLOBAL.search(node["code"]):
            node["role"] = "source"
            source_seen = True
        elif sql_chain and _SQL.search(node["code"]):
            node["role"] = "sqlText"

    if not source_seen:
        for first in nodes:
            if not first.get("role"):
                first["role"] = "source"
                first["role_guess"] = True
                source_seen = True
                break
    if not source_seen:
        # A sink-only graph still needs a read point; duplicate the sink as a
        # guessed entry so the chain stays consumable, and flag the guess.
        nodes.append(
            {
                "id": "source",
                "file": sink_file,
                "line": sink_line,
                "code": nodes[0]["code"] if nodes else "",
                "role": "source",
                "role_guess": True,
            }
        )
    nodes.extend(extras)
    return nodes


def _edges(sink: dict[str, Any]) -> list[dict[str, Any]]:
    edges = []
    for edge in sink.get("edges") or []:
        if isinstance(edge, dict) and "from" in edge and "to" in edge:
            edges.append({"from": edge.get("from"), "to": edge.get("to"), "kind": str(edge.get("kind") or "data")})
    return edges


def _make_slice(chain: str, raw: dict[str, Any]) -> dict[str, Any] | None:
    file, line, code = split_loc(str(raw.get("sink") or ""))
    if not file or line <= 0:
        return None
    kind = KIND_MAP.get(str(raw.get("kind") or ""), "Xss")
    nodes = _walk_nodes(raw, file, line, kind, chain in SQL_CHAINS)
    return {
        "kind": kind,
        "chain": chain,
        "sink": {"file": file, "line": line, "code": code},
        "sinkFile": file,
        "sinkLine": line,
        "sinkCode": code,
        "params": [str(item) for item in raw.get("params") or [] if str(item)],
        "nodes": nodes,
        "edges": _edges(raw),
        "optionalGuards": [str(item) for item in raw.get("optionalGuards") or [] if str(item)],
        "nodeCount": len(nodes),
    }


def _chain_graphs(root: Path) -> dict[str, Path]:
    found: dict[str, Path] = {}
    for path in sorted(root.glob(f"**/{GRAPH_NAME}")):
        found[path.parent.name] = path
    return found


def _graph_shape(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "kind": item["kind"],
        "sink": f'{item["sinkFile"]}:{item["sinkLine"]}  {item["sinkCode"]}',
        "params": item["params"],
        "nodes": [
            {
                "id": node["id"],
                "at": f'{node["file"]}:{node["line"]}',
                "code": node["code"],
                "role": node.get("role"),
                **({"role_guess": True} if node.get("role_guess") else {}),
                **({"sqlText": True} if node.get("sqlText") else {}),
            }
            for node in item["nodes"]
        ],
        "edges": item["edges"],
        "optionalGuards": item["optionalGuards"],
    }


def _write(collected: dict[str, list[dict[str, Any]]], out: Path) -> dict[str, int]:
    """Write the six-chain root (graphs + slices + aggregate)."""

    out.mkdir(parents=True, exist_ok=True)
    counts: dict[str, int] = {}
    all_slices: list[dict[str, Any]] = []
    for chain in CHAINS:
        items = collected.get(chain) or []
        target = out / "navi" / chain
        target.mkdir(parents=True, exist_ok=True)
        (target / GRAPH_NAME).write_text(
            json.dumps(
                {"sinkSize": len(items), "sinks": [_graph_shape(item) for item in items]},
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
        (target / SLICES_NAME).write_text(
            json.dumps({"sliceSize": len(items), "slices": items}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        counts[chain] = len(items)
        all_slices.extend(items)
    (out / SLICES_NAME).write_text(
        json.dumps({"sliceSize": len(all_slices), "slices": all_slices}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return counts


def _row_to_raw(row: dict[str, Any]) -> dict[str, Any]:
    """A merge payload row -> the graph sink shape ``_make_slice`` reads."""

    file_name = str(row.get("sinkFile") or "")
    line = int(row.get("sinkLine") or 0)
    code = str(row.get("sinkCode") or "")
    if (not file_name or line <= 0) and row.get("slice_sink"):
        file_name, line, code = split_loc(str(row["slice_sink"]))
    nodes = []
    for node in row.get("nodes") or []:
        nodes.append(
            {
                "id": str(node.get("id") or ""),
                "at": f'{node.get("file")}:{int(node.get("line") or 0)}',
                "code": str(node.get("code") or ""),
            }
        )
    edges = [
        {"from": edge.get("src"), "to": edge.get("dst"), "kind": str(edge.get("kind") or "data")}
        for edge in row.get("edges") or []
    ]
    return {
        "kind": row.get("kind"),
        "sink": f"{file_name}:{line}  {code}",
        "params": row.get("params") or [],
        "nodes": nodes,
        "edges": edges,
        "optionalGuards": row.get("optionalGuards") or [],
    }


def combine(
    slice_root: Path,
    facts_path: Path,
    out: Path,
    *,
    min_similarity: float = 0.8,
    require_evidence: bool = False,
) -> dict[str, int]:
    """Merge executed windows in, generate the rest, split everything by chain.

    One root holds both: a slice with dataflow above the floor keeps its merged
    nodes (``matched: true``), every other slice is regenerated with TIA roles.
    """

    from tia.cap.merge import merge_dir

    out.mkdir(parents=True, exist_ok=True)
    rows = merge_dir(slice_root, facts_path, out / "merged-raw.json", min_similarity=min_similarity)
    facts = _load_facts(facts_path)
    collected: dict[str, list[dict[str, Any]]] = {chain: [] for chain in CHAINS}
    dropped: list[dict[str, Any]] = []
    for row in rows:
        chain = CHAIN_ALIASES.get(str(row.get("chain") or ""), str(row.get("chain") or ""))
        if chain not in collected:
            continue
        if require_evidence and not row.get("matched") and not _row_sink_hit(row, facts):
            # A slice the scanner never proved (no tag echo, no statement hit at
            # its sink) is not generated at all: its evidence is the only thing
            # that makes the quick path safe.
            dropped.append(
                {
                    "chain": chain,
                    "sink": str(row.get("sink") or ""),
                    "reason": "no tag echo and no statement at the sink in the scanner facts",
                }
            )
            continue
        item = _make_slice(chain, _row_to_raw(row))
        if item is None:
            continue
        item["matched"] = bool(row.get("matched"))
        item["similarity"] = float(row.get("similarity") or 0.0)
        item["fact_tag"] = str(row.get("fact_tag") or "")
        collected[chain].append(item)
    counts = _write(collected, out)
    dropped_path = out / "dropped_slices.json"
    if dropped:
        dropped_path.write_text(
            json.dumps(dropped, indent=1, ensure_ascii=False), encoding="utf-8"
        )
    else:
        dropped_path.unlink(missing_ok=True)
    counts["_matched"] = sum(1 for items in collected.values() for item in items if item.get("matched"))
    counts["_dropped"] = len(dropped)
    return counts


def _load_facts(path: Path) -> list[dict[str, Any]]:
    facts: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                fact = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(fact, dict):
                facts.append(fact)
    return facts


def _row_sink_hit(row: dict[str, Any], facts: list[dict[str, Any]]) -> bool:
    from tia.cap.slice_source import fact_hits_sink

    sink = str(row.get("sinkFile") or "")
    line = int(row.get("sinkLine") or 0)
    if not sink or not line:
        match = re.match(r"^(.*):(\d+)", str(row.get("sink") or ""))
        if not match:
            return False
        sink, line = match.group(1), int(match.group(2))
    kind = str(row.get("kind") or row.get("chain") or "")
    return any(fact_hits_sink(fact, sink, line, kind) for fact in facts)


_SQL_WRITE = re.compile(r"^\s*(INSERT|UPDATE|DELETE|REPLACE)\b", re.I)


def _read_line(file_name: str, line: int) -> str:
    try:
        rows = Path(file_name).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    if 1 <= line <= len(rows):
        return rows[line - 1].strip()[:300]
    return ""


def _trace_nodes(fact: dict[str, Any]) -> list[dict[str, Any]]:
    trace = fact.get("trace") or {}
    raw_nodes = (trace.get("window") or {}).get("nodes") or trace.get("nodes") or []
    nodes: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    for loc in raw_nodes:
        file_name, line, code = split_loc(str(loc))
        if not file_name or line <= 0 or (file_name, line) in seen:
            continue
        seen.add((file_name, line))
        nodes.append(
            {
                "id": f"n{len(nodes) + 1}",
                "file": file_name,
                "line": line,
                "code": code or _read_line(file_name, line),
            }
        )
    return nodes


_VENDOR_MARKERS = ("/vendor/", "/var/cache/")


def _frame_loc(frame: Any) -> tuple[str, int]:
    body = str(frame).rpartition("@")[2]
    file_name, _, raw_line = body.rpartition(":")
    if not file_name or not raw_line.isdigit():
        return "", 0
    return file_name, int(raw_line)


def _app_frame(stack: Any) -> tuple[str, int, str] | None:
    """First frame the application owns, skipping vendor and compiled cache."""

    for frame in stack or []:
        file_name, line = _frame_loc(frame)
        if not file_name or line <= 0 or any(marker in file_name for marker in _VENDOR_MARKERS):
            continue
        if file_name.endswith(("autoload_runtime.php", "/public/index.php")):
            continue
        return file_name, line, _read_line(file_name, line)
    return None


def _sql_app_frame(fact: dict[str, Any], sink_file: str) -> tuple[str, int, str] | None:
    base = sink_file.rsplit("/", 1)[-1]
    for hit in fact.get("flow_hits") or []:
        stack = hit.get("stack") or []
        for frame in stack:
            file_name, _line = _frame_loc(frame)
            if not file_name:
                continue
            if file_name.rsplit("/", 1)[-1] == base or "/doctrine/dbal/" in file_name:
                found = _app_frame(stack)
                if found is not None:
                    return found
    return None


def _echo_sink(fact: dict[str, Any]) -> tuple[str, int, str] | None:
    tag = str(fact.get("tag") or "")
    for hit in fact.get("flow_hits") or []:
        if str(hit.get("kind") or "") != "echo":
            continue
        value = str(hit.get("value") or "")
        if tag and tag not in value:
            continue
        stack = hit.get("stack") or []
        app = _app_frame(stack)
        if app is not None:
            return app
        for frame in stack:
            file_name, line, code = split_loc(str(frame).rpartition("@")[2])
            if file_name and line > 0:
                return file_name, line, code or _read_line(file_name, line)
    return None


def _sql_sinks(fact: dict[str, Any]) -> list[tuple[str, int, str, bool]]:
    found: list[tuple[str, int, str, bool]] = []
    for item in fact.get("sql") or []:
        if not isinstance(item, dict) or not item.get("tag_in_statement"):
            continue
        file_name, line, code = split_loc(str(item.get("file") or ""))
        if not file_name or line <= 0:
            continue
        statement = str(item.get("statement") or "")
        head = statement.splitlines()[0][:200] if statement else code
        app = _sql_app_frame(fact, file_name)
        if app is not None:
            file_name, line, code = app
        found.append((file_name, line, head or code, bool(_SQL_WRITE.match(statement))))
    return found


def _raw_row(
    chain: str,
    kind: str,
    file_name: str,
    line: int,
    code: str,
    nodes: list[dict[str, Any]],
    fact: dict[str, Any],
) -> dict[str, Any]:
    nodes = [dict(node) for node in nodes]
    if not any(node["file"] == file_name and node["line"] == line for node in nodes):
        nodes.append({"id": f"n{len(nodes) + 1}", "file": file_name, "line": line, "code": code})
    edges = [
        {"from": nodes[index]["id"], "to": nodes[index + 1]["id"], "kind": "data"}
        for index in range(len(nodes) - 1)
    ]
    request = fact.get("request") or {}
    param = str(request.get("param") or "")
    return {
        "kind": kind,
        "sink": f"{file_name}:{line}  {code}",
        "params": [param] if param else [],
        "nodes": [{"id": node["id"], "at": f"{node['file']}:{node['line']}", "code": node["code"]} for node in nodes],
        "edges": edges,
        "optionalGuards": [],
    }


def _slice_nodes_of(item: dict[str, Any]) -> list[SliceNode]:
    nodes: list[SliceNode] = []
    for index, node in enumerate(item.get("nodes") or []):
        file_name, line, code = split_loc(str(node.get("at") or ""))
        if not file_name or line <= 0:
            continue
        nodes.append(SliceNode(index=index, file=file_name, line=line, code=str(node.get("code") or code)))
    return nodes


def _path_similarity(left_item: dict[str, Any], right_item: dict[str, Any]) -> float:
    """Reuse the merge LCS path matching to tell paths to the same sink apart."""

    left = [node for node in _slice_nodes_of(left_item) if not is_non_traceable(node.code)]
    right = [node for node in _slice_nodes_of(right_item) if not is_non_traceable(node.code)]
    if not left or not right:
        return 0.0
    pairs = lcs_pairs(
        left,
        right,
        lambda a, b: abs(a.line - b.line) <= 1 and path_match(a.file, b.file),
    )
    return len(pairs) / min(len(left), len(right))


def _request_signature(fact: dict[str, Any]) -> tuple[str, str, str]:
    request = fact.get("request") or {}
    url = str(request.get("url") or "")
    return (
        str(request.get("method") or "").upper(),
        url.split("?", 1)[0],
        str(request.get("param") or ""),
    )


def _second_read_nodes(fact: dict[str, Any]) -> list[tuple[str, int]]:
    """Locations of the read statements that returned the stored tag."""

    tag = str(fact.get("tag") or "")
    found: list[tuple[str, int]] = []
    for item in fact.get("sql") or []:
        if not isinstance(item, dict) or _SQL_WRITE.match(str(item.get("statement") or "")):
            continue
        rows = json.dumps(item.get("rows") or [], ensure_ascii=False)
        if not tag or tag not in rows:
            continue
        file_name, _line, _code = split_loc(str(item.get("file") or ""))
        line = int(item.get("line") or 0)
        if file_name and line > 0:
            found.append((file_name, line))
    return found


def _mark_sql_read(item: dict[str, Any], read_nodes: list[tuple[str, int]]) -> None:
    """Give the slice a sqlRead node so the second-order chain is declarable."""

    if not read_nodes:
        return
    file_name, line = read_nodes[0]
    nodes = item.get("nodes") or []
    for node in nodes:
        if node.get("file") == file_name and node.get("line") == line:
            node["role"] = "sqlRead"
            return
    nodes.append({"id": "sqlRead", "file": file_name, "line": line, "code": "", "role": "sqlRead"})
    item["nodeCount"] = len(nodes)


def from_facts(facts_path: Path, out: Path) -> dict[str, int]:
    """Generate contract slices from scanner facts alone (no static slices).

    Every sink the sweep actually proved becomes one slice: an echoed tag for
    XSS (second-order when the same request also wrote the tag through SQL) or
    a statement carrying the tag for SQL chains.  Nodes are the executed
    trace window with the sink appended; no middle nodes are invented.
    """

    collected: dict[str, list[dict[str, Any]]] = {chain: [] for chain in CHAINS}
    groups: dict[tuple[str, str, str, str, str, int], list[dict[str, Any]]] = {}

    def _keep(chain: str, item: dict[str, Any], signature: tuple[str, str, str]) -> None:
        """Keep a slice unless the same chain/request/sink already has this path."""

        item["origin"] = "scanner"
        key = (chain, signature[0], signature[1], signature[2], str(item["sinkFile"]), int(item["sinkLine"]))
        for kept in groups.get(key, []):
            if _path_similarity(kept, item) >= MIN_SIMILARITY:
                return
        groups.setdefault(key, []).append(item)
        collected[chain].append(item)

    second_path = facts_path.parent / "second_order.jsonl"
    second_facts = _load_facts(second_path) if second_path.exists() else []
    for fact in _load_facts(facts_path) + second_facts:
        nodes = _trace_nodes(fact)
        sql_sinks = _sql_sinks(fact)
        wrote = any(write for _, _, _, write in sql_sinks)
        signature = _request_signature(fact)
        echo = _echo_sink(fact)
        if fact.get("second_order"):
            read_nodes = _second_read_nodes(fact)
            if echo is not None:
                file_name, line, code = echo
                item = _make_slice(
                    "xss-second-order",
                    _raw_row("xss-second-order", "Xss", file_name, line, code, nodes, fact),
                )
                if item is not None:
                    _mark_sql_read(item, read_nodes)
                    _keep("xss-second-order", item, signature)
            for file_name, line, code, write in sql_sinks:
                if not write:
                    continue
                item = _make_slice(
                    "sqlwrite-second-order",
                    _raw_row("sqlwrite-second-order", "SqlWriteLoose", file_name, line, code, nodes, fact),
                )
                if item is not None:
                    _mark_sql_read(item, read_nodes)
                    _keep("sqlwrite-second-order", item, signature)
            continue
        if echo is not None:
            file_name, line, code = echo
            chain = "xss-second-order" if wrote else "xss-direct"
            item = _make_slice(chain, _raw_row(chain, "Xss", file_name, line, code, nodes, fact))
            if item is not None:
                _keep(chain, item, signature)
        for file_name, line, code, write in sql_sinks:
            chain = "sqlwrite-direct" if write else "sqlread-direct"
            kind = "SqlWriteLoose" if write else "SqlRead"
            item = _make_slice(chain, _raw_row(chain, kind, file_name, line, code, nodes, fact))
            if item is not None:
                _keep(chain, item, signature)
    return _write(collected, out)


def write_slices(writes_path: Path, out_path: Path) -> dict[str, int]:
    """Turn the second pass request-write rows into write-action slices.

    A write-action slice is a request plus the SQL writes it executed and the
    column changes those writes carry.  It has no code location and no trace
    window: pairing matches it on the SQL text and the request fields alone.
    """

    slices: list[dict[str, Any]] = []
    for line in writes_path.read_text(encoding="utf-8").splitlines():
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(row, dict):
            continue
        writes = [write for write in (row.get("writes") or []) if isinstance(write, dict)]
        statements = [str(write.get("statement") or "") for write in writes if write.get("statement")]
        if not statements:
            continue
        request = row.get("request") or {}
        values = request.get("values") or {}
        key = json.dumps(
            [statements, request.get("method"), request.get("url")], sort_keys=True
        )
        digest = hashlib.sha1(key.encode("utf-8")).hexdigest()[:12]
        slices.append(
            {
                "id": f"w-{digest}",
                "chain": "state",
                "kind": "write-action",
                "sinkCode": statements[0][:1200],
                "sinkFile": "",
                "sinkLine": 0,
                "sql_lines": [
                    {"role": "sqlWrite", "code": text[:1200]} for text in statements[:8]
                ],
                "nodes": [
                    {"role": "sqlWrite", "code": text[:600], "at": ""}
                    for text in statements[:6]
                ],
                "edges": [],
                "params": [str(name) for name in values][:12],
                "request": {
                    "kind": request.get("kind"),
                    "method": request.get("method"),
                    "url": request.get("url"),
                    "values": values,
                },
                "writes": [
                    {
                        "statement": write.get("statement"),
                        "kind": write.get("kind"),
                        "table": write.get("table"),
                        "set": write.get("set"),
                        "where": write.get("where"),
                        "parameters": write.get("parameters"),
                        "affected_rows": write.get("affected_rows"),
                    }
                    for write in writes
                ],
                "index": row.get("index"),
            }
        )
    body = "\n".join(json.dumps(item, ensure_ascii=False) for item in slices)
    out_path.write_text(body + ("\n" if body else ""), encoding="utf-8")
    return {"write_slices": len(slices)}


def generate(root: Path, out: Path) -> dict[str, int]:
    """Write every contract chain of ``root`` under ``out`` (NAVI layout)."""

    collected: dict[str, list[dict[str, Any]]] = {chain: [] for chain in CHAINS}
    for chain, path in _chain_graphs(root).items():
        target = CHAIN_ALIASES.get(chain, chain)
        if target not in collected:
            print(f"skip unknown chain: {chain}", file=sys.stderr)
            continue
        graph = json.loads(path.read_text(encoding="utf-8"))
        for raw in graph.get("sinks") or []:
            if not isinstance(raw, dict):
                continue
            item = _make_slice(target, raw)
            if item is not None:
                collected[target].append(item)
    return _write(collected, out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate TIA slices from NAVI sink graphs.")
    parser.add_argument("--from", dest="source", required=True, help="NAVI root with <chain>/taint-analysis-graphs.json")
    parser.add_argument("--out", required=True, help="output root (a new folder)")
    args = parser.parse_args(argv)
    counts = generate(Path(args.source), Path(args.out))
    print(json.dumps({"chains": counts, "slices": sum(counts.values()), "out": args.out}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
