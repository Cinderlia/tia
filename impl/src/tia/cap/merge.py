"""Merge a NAVI slice with one executed dataflow window.

The slice is the skeleton (it carries control-flow statements the trace does
not execute); the trace supplies the proven runtime order and the nodes the
slice is missing.  Dataflow direction wins; slice-only nodes are kept.

See ``tia-design-kit/impl-docs/slice-merge.md`` for the full design.
"""

from __future__ import annotations

import argparse
import json
import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

MIN_SIMILARITY = 0.8

CONTROL_PREFIXES = (
    "if ",
    "if(",
    "else",
    "elseif",
    "foreach",
    "for ",
    "for(",
    "while",
    "switch",
    "case ",
    "default:",
    "return",
    "break",
    "continue",
    "try",
    "catch",
    "throw",
    "goto",
)


def _parts(path: str) -> list[str]:
    return [part for part in path.replace("\\", "/").split("/") if part and part != "."]


def _suffix_len(left: str, right: str) -> int:
    a, b = _parts(left), _parts(right)
    count = 0
    while count < len(a) and count < len(b) and a[-1 - count] == b[-1 - count]:
        count += 1
    return count


def path_match(slice_file: str, flow_file: str) -> bool:
    """True when the two paths name the same file in different roots."""

    a, b = _parts(slice_file), _parts(flow_file)
    if not a or not b or a[-1] != b[-1]:
        return False
    return _suffix_len(slice_file, flow_file) >= min(2, len(a))


FUNCTION_DECLARATION = re.compile(r"^\s*(?:(?:abstract|final|public|private|protected|static)\s+)*function\b")


def is_non_traceable(code: str) -> bool:
    """Lines a per-request opcode trace never executes: parameter bindings and
    function declarations.  They are part of the slice shape but not of the
    runtime dataflow, so they must not count against coverage."""

    text = code.strip()
    return text.startswith("param ") or bool(FUNCTION_DECLARATION.match(text))


def is_control(code: str) -> bool:
    text = code.strip().lower()
    return any(text.startswith(prefix) for prefix in CONTROL_PREFIXES) or text.endswith("{") and text.startswith(("if", "else", "for", "while", "foreach"))


@dataclass(frozen=True)
class SliceNode:
    index: int
    file: str
    line: int
    code: str

    @property
    def control(self) -> bool:
        return is_control(self.code)

    @property
    def exempt(self) -> bool:
        return is_non_traceable(self.code)


@dataclass
class MergedNode:
    id: str
    file: str
    line: int
    code: str
    origin: str  # "slice" | "flow"
    index: int | None = None
    pos: int | None = None
    control: bool = False
    unmatched: bool = False
    exempt: bool = False


@dataclass(frozen=True)
class MergedEdge:
    src: str
    dst: str
    kind: str  # "data" | "control"
    origin: str
    corrected: bool = False


@dataclass
class MergeResult:
    slice_index: int
    slice_sink: str
    fact_tag: str
    similarity: float
    matched: int
    slice_nodes: int
    injected: int
    unmatched: int
    corrected: int
    nodes: list[MergedNode] = field(default_factory=list)
    edges: list[MergedEdge] = field(default_factory=list)


def lcs_pairs(
    left: Sequence[Any],
    right: Sequence[Any],
    match: Callable[[Any, Any], bool],
) -> list[tuple[int, int]]:
    """Longest common subsequence as monotonic index pairs."""

    n, m = len(left), len(right)
    dp = [[0] * (m + 1) for _ in range(n + 1)]
    for i in range(n - 1, -1, -1):
        for j in range(m - 1, -1, -1):
            if match(left[i], right[j]):
                dp[i][j] = dp[i + 1][j + 1] + 1
            else:
                dp[i][j] = max(dp[i + 1][j], dp[i][j + 1])
    pairs: list[tuple[int, int]] = []
    i = j = 0
    while i < n and j < m:
        if match(left[i], right[j]) and dp[i][j] == dp[i + 1][j + 1] + 1:
            pairs.append((i, j))
            i += 1
            j += 1
        elif dp[i + 1][j] >= dp[i][j + 1]:
            i += 1
        else:
            j += 1
    return pairs


def _flow_parts(anchor: str) -> tuple[str, int]:
    file_name, _, raw_line = anchor.rpartition(":")
    return file_name, int(raw_line)


def _node_match(slice_node: SliceNode, flow_anchor: str) -> bool:
    file_name, line = _flow_parts(flow_anchor)
    return abs(line - slice_node.line) <= 1 and path_match(slice_node.file, file_name)


def match_pairs(nodes: Sequence[SliceNode], flow: Sequence[str]) -> list[tuple[int, int]]:
    """Match slice nodes to flow anchors by identity, ignoring order.

    A slice graph is static (the caller line comes before the callee), while
    the runtime trace can record the callee before the caller return line.
    Requiring a monotonic subsequence drops one of two lines that both ran,
    so matching is order-insensitive; the flow position only picks which
    duplicate anchor to consume.
    """

    by_key: dict[tuple[str, int], list[int]] = {}
    for index, anchor in enumerate(flow):
        try:
            file_name, line = _flow_parts(anchor)
        except ValueError:
            continue
        by_key.setdefault((file_name.rsplit("/", 1)[-1], line), []).append(index)
    used: set[int] = set()
    matched: list[tuple[int, int]] = []
    last = -1
    for node in nodes:
        name = node.file.rsplit("/", 1)[-1]
        candidates: list[int] = []
        for delta in (0, -1, 1):
            for index in by_key.get((name, node.line + delta), []):
                if index in used:
                    continue
                if path_match(node.file, _flow_parts(flow[index])[0]):
                    candidates.append(index)
        if not candidates:
            continue
        forward = [index for index in candidates if index > last]
        chosen = forward[0] if forward else max(candidates)
        used.add(chosen)
        last = max(last, chosen)
        matched.append((node.index, chosen))
    return matched


def merge(
    slice_doc: dict[str, Any],
    fact: dict[str, Any],
    *,
    min_similarity: float = MIN_SIMILARITY,
    slice_index: int = 0,
) -> MergeResult | None:
    """Merge one slice with one fact window; None below the similarity floor."""

    raw_nodes = slice_doc.get("nodes") or []
    if not raw_nodes:
        return None
    window = fact.get("trace", {}).get("window", {})
    flow: list[str] = list(window.get("nodes") or [])
    if not flow:
        return None
    nodes = [
        SliceNode(index=index, file=str(item.get("file") or ""), line=int(item.get("line") or 0), code=str(item.get("code") or ""))
        for index, item in enumerate(raw_nodes)
    ]
    traceable = [node for node in nodes if not node.exempt]
    pairs = match_pairs(traceable, flow)
    similarity = len(pairs) / len(traceable) if traceable else 0.0
    if similarity < min_similarity:
        return None
    slice_edges: dict[tuple[int, int], str] = {}
    for edge in slice_doc.get("edges") or []:
        try:
            src, dst = int(edge.get("src")), int(edge.get("dst"))
        except (TypeError, ValueError):
            continue
        slice_edges[(src, dst)] = str(edge.get("kind") or "data")

    merged: list[MergedNode] = []
    edge_kinds: list[str] = []
    corrected = 0
    prev_flow = -1
    matched_by_index = dict(pairs)
    matched_flow = set(matched_by_index.values())
    injected_flow: set[int] = set()

    def inject(flow_index: int) -> None:
        if flow_index in matched_flow or flow_index in injected_flow:
            return
        injected_flow.add(flow_index)
        file_name, line = _flow_parts(flow[flow_index])
        merged.append(
            MergedNode(
                id=f"d{flow_index}",
                file=file_name,
                line=line,
                code="",
                origin="flow",
            )
        )
        edge_kinds.append("data")

    for node in nodes:
        flow_index = matched_by_index.get(node.index)
        if flow_index is None:
            merged.append(
                MergedNode(
                    id=f"n{node.index + 1}",
                    file=node.file,
                    line=node.line,
                    code=node.code,
                    origin="slice",
                    index=node.index,
                    control=node.control,
                    unmatched=not node.exempt,
                    exempt=node.exempt,
                )
            )
            edge_kinds.append("control")
            continue
        if flow_index <= prev_flow:
            corrected += 1
        else:
            for injected_index in range(prev_flow + 1, flow_index):
                inject(injected_index)
            prev_flow = flow_index
        merged.append(
            MergedNode(
                id=f"n{node.index + 1}",
                file=node.file,
                line=node.line,
                code=node.code,
                origin="slice",
                index=node.index,
                pos=flow_index,
                control=node.control,
            )
        )
        edge_kinds.append("control" if node.control else "data")

    for injected_index in range(prev_flow + 1, len(flow)):
        inject(injected_index)

    edges: list[MergedEdge] = []
    for index in range(len(merged) - 1):
        left, right = merged[index], merged[index + 1]
        kind = ""
        if left.index is not None and right.index is not None:
            kind = slice_edges.get((left.index, right.index), "")
        if not kind:
            kind = "data"
        edges.append(MergedEdge(src=left.id, dst=right.id, kind=kind, origin="merge"))

    return MergeResult(
        slice_index=slice_index,
        slice_sink=str(slice_doc.get("sinkFile") or "") + ":" + str(slice_doc.get("sinkLine") or ""),
        fact_tag=str(fact.get("tag") or ""),
        similarity=round(similarity, 3),
        matched=len(pairs),
        slice_nodes=len(nodes),
        injected=sum(1 for node in merged if node.origin == "flow"),
        unmatched=sum(1 for node in merged if node.unmatched and not node.exempt),
        corrected=corrected,
        nodes=merged,
        edges=edges,
    )


def _split_anchor(anchor: str) -> tuple[str, int]:
    file_name, _, raw_line = anchor.rpartition(":")
    try:
        return file_name, int(raw_line)
    except ValueError:
        return anchor, 0


def _normalize_sink(entry: dict[str, Any]) -> dict[str, Any]:
    """One NAVI sink graph -> the slice shape ``merge`` expects."""

    sink_text = str(entry.get("sink") or "")
    head, _, code = sink_text.partition(" ")
    file_name, line = _split_anchor(head)
    nodes = [
        {"file": _split_anchor(str(item.get("at") or ""))[0], "line": _split_anchor(str(item.get("at") or ""))[1], "code": str(item.get("code") or "")}
        for item in entry.get("nodes") or []
    ]
    edges: list[dict[str, Any]] = []
    for edge in entry.get("edges") or []:
        try:
            src = int(str(edge.get("from") or "").lstrip("n")) - 1
            dst = int(str(edge.get("to") or "").lstrip("n")) - 1
        except ValueError:
            continue
        edges.append({"src": src, "dst": dst, "kind": str(edge.get("kind") or "data")})
    return {
        "kind": entry.get("kind"),
        "sinkFile": file_name,
        "sinkLine": line,
        "sinkCode": code,
        "nodes": nodes,
        "edges": edges,
        "optionalGuards": entry.get("optionalGuards") or [],
    }


def load_slices(path: Path) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict) and data.get("slices"):
        return list(data["slices"])
    if isinstance(data, dict) and data.get("sinks"):
        return [_normalize_sink(entry) for entry in data["sinks"]]
    if isinstance(data, dict):
        return []
    return list(data)


def load_facts(path: Path) -> list[dict[str, Any]]:
    with path.open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def best_per_slice(slices: Iterable[dict[str, Any]], facts: Iterable[dict[str, Any]], min_similarity: float) -> list[MergeResult]:
    fact_list = list(facts)
    results: list[MergeResult] = []
    for index, slice_doc in enumerate(slices):
        candidates = [
            result
            for fact in fact_list
            if (result := merge(slice_doc, fact, min_similarity=min_similarity, slice_index=index)) is not None
        ]
        candidates.sort(key=lambda result: (result.similarity, result.matched), reverse=True)
        if candidates:
            results.append(candidates[0])
    return results


def load_slice_dir(path: Path) -> list[tuple[str, dict[str, Any]]]:
    """Every slice under a directory, tagged with its chain directory name."""

    slices: list[tuple[str, dict[str, Any]]] = []
    for file in sorted(path.rglob("taint-analysis-graphs.json")):
        for doc in load_slices(file):
            slices.append((file.parent.name, doc))
    return slices


def slice_structure(doc: dict[str, Any]) -> MergeResult:
    """The slice as it stands, without any dataflow: keeps the chain shape."""

    nodes: list[MergedNode] = []
    for index, item in enumerate(doc.get("nodes") or []):
        nodes.append(
            MergedNode(
                id=f"n{index + 1}",
                file=str(item.get("file") or ""),
                line=int(item.get("line") or 0),
                code=str(item.get("code") or ""),
                origin="slice",
                index=index,
                control=is_control(str(item.get("code") or "")),
                exempt=is_non_traceable(str(item.get("code") or "")),
            )
        )
    edges: list[MergedEdge] = []
    raw_edges = list(doc.get("edges") or [])
    if raw_edges:
        for edge in raw_edges:
            try:
                src, dst = int(edge.get("src")), int(edge.get("dst"))
            except (TypeError, ValueError):
                continue
            edges.append(
                MergedEdge(
                    src=f"n{src + 1}",
                    dst=f"n{dst + 1}",
                    kind=str(edge.get("kind") or "data"),
                    origin="slice",
                )
            )
    else:
        for index in range(len(nodes) - 1):
            edges.append(
                MergedEdge(
                    src=nodes[index].id,
                    dst=nodes[index + 1].id,
                    kind="control" if (nodes[index].control or nodes[index + 1].control) else "data",
                    origin="slice",
                )
            )
    return MergeResult(
        slice_index=0,
        slice_sink=str(doc.get("sinkFile") or "") + ":" + str(doc.get("sinkLine") or ""),
        fact_tag="",
        similarity=0.0,
        matched=0,
        slice_nodes=len(nodes),
        injected=0,
        unmatched=0,
        corrected=0,
        nodes=nodes,
        edges=edges,
    )


def merge_dir(
    slices_dir: Path,
    facts_path: Path,
    out_path: Path,
    *,
    min_similarity: float = MIN_SIMILARITY,
) -> list[dict[str, Any]]:
    """Best merge per slice; writes the merged graphs to ``out_path``.

    Every slice is kept: one that has no dataflow above the floor is written
    with its original chain structure and ``matched: false``.
    """

    facts = load_facts(facts_path)
    payload: list[dict[str, Any]] = []
    for chain, doc in load_slice_dir(slices_dir):
        candidates = [
            result
            for fact in facts
            if (result := merge(doc, fact, min_similarity=min_similarity)) is not None
        ]
        candidates.sort(key=lambda result: (result.similarity, result.matched), reverse=True)
        best = candidates[0] if candidates else slice_structure(doc)
        payload.append(
            {
                "chain": chain,
                "kind": doc.get("kind"),
                "params": list(doc.get("params") or []),
                "optionalGuards": list(doc.get("optionalGuards") or []),
                "sinkFile": doc.get("sinkFile"),
                "sinkLine": doc.get("sinkLine"),
                "sinkCode": doc.get("sinkCode"),
                "slice_sink": best.slice_sink,
                "matched": bool(candidates),
                "fact_tag": best.fact_tag,
                "similarity": best.similarity,
                "matched_nodes": best.matched,
                "slice_nodes": best.slice_nodes,
                "injected": best.injected,
                "unmatched": best.unmatched,
                "corrected": best.corrected,
                "nodes": [vars(node) for node in best.nodes],
                "edges": [vars(edge) for edge in best.edges],
            }
        )
    out_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return payload


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m tia.cap.merge")
    parser.add_argument("--slices", type=Path, required=True)
    parser.add_argument("--facts", type=Path, required=True)
    parser.add_argument("--min", dest="min_similarity", type=float, default=MIN_SIMILARITY)
    parser.add_argument("--top", type=int, default=20)
    parser.add_argument("--dump", type=Path)
    args = parser.parse_args(argv)

    slices_path: Path = args.slices
    if slices_path.is_dir():
        if not args.dump:
            parser.error("--dump is required when --slices is a directory")
        payload = merge_dir(slices_path, args.facts, args.dump, min_similarity=args.min_similarity)
        for row in payload[: args.top]:
            print(
                f"sim={row['similarity']:.2f} matched={row['matched']}/{row['slice_nodes']} "
                f"injected={row['injected']} unmatched={row['unmatched']} corrected={row['corrected']} "
                f"chain={row['chain']} sink={row['slice_sink']} fact={row['fact_tag']}"
            )
        print(f"{len(payload)} slice(s) merged -> {args.dump}")
        return 0

    slices = load_slices(slices_path)
    facts = load_facts(args.facts)
    results = best_per_slice(slices, facts, args.min_similarity)
    results.sort(key=lambda result: result.similarity, reverse=True)
    for result in results[: args.top]:
        print(
            f"sim={result.similarity:.2f} matched={result.matched}/{result.slice_nodes} "
            f"injected={result.injected} unmatched={result.unmatched} corrected={result.corrected} "
            f"sink={result.slice_sink} fact={result.fact_tag}"
        )
    if not results:
        print("no slice reached the similarity floor")
    if args.dump:
        payload = [
            {
                "slice_index": result.slice_index,
                "slice_sink": result.slice_sink,
                "fact_tag": result.fact_tag,
                "similarity": result.similarity,
                "matched": result.matched,
                "slice_nodes": result.slice_nodes,
                "injected": result.injected,
                "unmatched": result.unmatched,
                "corrected": result.corrected,
                "nodes": [vars(node) for node in result.nodes],
                "edges": [vars(edge) for edge in result.edges],
            }
            for result in results
        ]
        args.dump.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
