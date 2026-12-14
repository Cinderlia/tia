"""Load slices from both sources: the zipper chain tree and the scanner sweep.

A scanner slice carries the evidence that produced it (the request whose tag
echoed or reached a statement, the placement of that tag).  The two sources
overlap on the same sink line; the scanner copy wins because it keeps the
evidence, and the zipper copy is dropped by the dedup key.  The zipper copy is
kept when the scanner never saw that sink.

Nothing here interprets the sink: a slice is the same slice in either source,
only its provenance and evidence differ.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tia.inf.navi import NAVI_CHAINS, NaviContractError, load_chain, split_sink_ref


@dataclass(frozen=True, slots=True)
class Evidence:
    """What the scanner saw for one slice: which request put the tag there."""

    fact_tag: str
    request: dict[str, Any]
    placement: dict[str, Any]
    response: dict[str, Any] = field(default_factory=dict)
    sql: tuple[dict[str, Any], ...] = ()
    executed: tuple[str, ...] = ()
    hop_index: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "fact_tag": self.fact_tag,
            "request": self.request,
            "placement": self.placement,
            "response": self.response,
            "sql": list(self.sql),
            "executed": list(self.executed),
            "hop_index": self.hop_index,
        }


def _sink_file_line(slice_doc: dict[str, Any]) -> tuple[str, int]:
    sink = slice_doc.get("sink")
    if isinstance(sink, dict):
        return str(sink.get("file") or ""), sink.get("line") or 0
    if isinstance(sink, str):
        file_, line, _ = split_sink_ref(sink)
        return file_, line
    return "", 0


def slice_hash(slice_doc: dict[str, Any]) -> str:
    """Stable identity of a slice body (nodes + edges + sink code)."""

    nodes = [
        [str(n.get("file") or ""), n.get("line"), str(n.get("code") or "")]
        for n in (slice_doc.get("nodes") or [])
        if isinstance(n, dict)
    ]
    edges = [
        [str(e.get("from") or ""), str(e.get("to") or ""), str(e.get("kind") or "")]
        for e in (slice_doc.get("edges") or [])
        if isinstance(e, dict)
    ]
    file_, line = _sink_file_line(slice_doc)
    body = json.dumps(
        {"nodes": nodes, "edges": edges, "sink": [file_, line]},
        sort_keys=True,
        ensure_ascii=False,
    )
    return hashlib.sha1(body.encode("utf-8")).hexdigest()[:16]


def sink_ref(slice_doc: dict[str, Any]) -> tuple[str, int]:
    """The ``(file, line)`` of a slice's sink, in the shapes the six chains use."""

    file_, line = _sink_file_line(slice_doc)
    file_ = str(sink_doc_file(slice_doc) or file_ or slice_doc.get("sinkFile") or "")
    line = line or slice_doc.get("sinkLine") or 0
    try:
        return file_, int(line)
    except (TypeError, ValueError):
        return file_, 0


def sink_doc_file(slice_doc: dict[str, Any]) -> str:
    sinks = slice_doc.get("sinks") or []
    if isinstance(sinks, list) and sinks and isinstance(sinks[0], dict):
        return str(sinks[0].get("file") or "")
    return ""


def dedup_key(chain: str, slice_doc: dict[str, Any]) -> tuple[str, str, int, str]:
    file_, line = sink_ref(slice_doc)
    return (chain, file_, line, slice_hash(slice_doc))


def _same_ref(ref: str, file_: str, line: int) -> bool:
    """A traced ``"…/file.php:12"`` reference names the slice sink."""

    text = str(ref or "")
    if ":" not in text:
        return False
    ref_file, ref_line = text.rsplit(":", 1)
    try:
        ref_line_i = int(ref_line)
    except ValueError:
        return False
    if ref_line_i != line:
        return False
    return Path(ref_file).name == Path(file_).name


def _sql_hits(sql: Any, file_: str, line: int) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for row in sql or []:
        if not isinstance(row, dict):
            continue
        if _same_ref(f"{row.get('file')}:{row.get('line')}", file_, line):
            hits.append(row)
    return hits


def _file_in_trace(fact: dict[str, Any], file_: str) -> bool:
    """The page that echoed the tag also executed code from this file."""

    name = Path(file_).name
    for ref in (fact.get("trace") or {}).get("nodes") or []:
        text = str(ref)
        if ":" not in text:
            continue
        if Path(text.rsplit(":", 1)[0]).name == name:
            return True
    return False


def fact_hits_sink(fact: dict[str, Any], file_: str, line: int, kind: str = "") -> bool:
    """The fact proves this slice: an echoed tag for XSS, a statement hit for SQL.

    XSS is a page property: the response carries the tag and the page executed
    the sink file, whatever line the echo came from.  SQL is a statement
    property at the slice's own sink line.
    """

    if "xss" in str(kind).lower():
        echoed = bool((fact.get("response") or {}).get("tag_in_response"))
        return echoed and _file_in_trace(fact, file_)
    return any(row.get("tag_in_statement") for row in _sql_hits(fact.get("sql"), file_, line))


def _placement(request: dict[str, Any], tag: str) -> dict[str, Any]:
    param = str(request.get("param") or "")
    kind = str(request.get("kind") or "page")
    values = request.get("values") or {}
    original = values.get(param) if isinstance(values, dict) else None
    if original is None or original == tag:
        original = ""
    return {
        "param": param,
        "location": "body" if kind != "page" else "query",
        "encoding": "plain",
        "original_value": original,
        "template_url": str(request.get("url") or ""),
        "template_method": str(request.get("method") or "GET"),
    }


def _evidence(fact: dict[str, Any], file_: str, line: int) -> Evidence:
    request = dict(fact.get("request") or {})
    final_url = str((fact.get("response") or {}).get("final_url") or "")
    if final_url:
        request.setdefault("original_url", request.get("url"))
        request["url"] = final_url
    tag = str(fact.get("tag") or "")
    response = {
        key: value
        for key, value in (fact.get("response") or {}).items()
        if key in {"status", "bytes", "tag_in_response", "final_url"}
    }
    sql = tuple(_sql_hits(fact.get("sql"), file_, line))
    trace = fact.get("trace") or {}
    executed = tuple(str(ref) for ref in (trace.get("nodes") or [])[:64])
    return Evidence(
        fact_tag=tag,
        request=request,
        placement=_placement(request, tag),
        response=response,
        sql=sql,
        executed=executed,
    )


def load_facts(path: Path) -> list[dict[str, Any]]:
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


def _line_in_trace(fact: dict[str, Any], file_: str, line: int) -> bool:
    """The page executed exactly this sink line (a stronger match than the file)."""

    name = Path(file_).name
    for ref in (fact.get("trace") or {}).get("nodes") or []:
        text = str(ref)
        if ":" not in text:
            continue
        path, _, num = text.rpartition(":")
        if Path(path).name == name and num.strip() == str(line):
            return True
    return False


def _best_fact(
    facts: list[dict[str, Any]], file_: str, line: int, kind: str = ""
) -> dict[str, Any] | None:
    matched = [fact for fact in facts if fact_hits_sink(fact, file_, line, kind)]
    if not matched:
        return None
    if "xss" in str(kind).lower():
        # the scanner proves the page, but several pages may execute the sink
        # file; prefer the one that reached the sink line itself
        for fact in matched:
            if _line_in_trace(fact, file_, line):
                return fact
    return matched[0]


def iter_chains(root: Path):
    """Yield ``(chain, sinks)`` for every chain file that exists.

    A NAVI root may carry only some chains; a missing chain is an empty chain
    there, not a contract violation.
    """

    for chain in NAVI_CHAINS:
        try:
            sinks = load_chain(root, chain)
        except NaviContractError as exc:
            if "missing chain file" in str(exc):
                continue
            raise
        yield chain, sinks


def load_zipper(root: Path) -> list[tuple[str, dict[str, Any]]]:
    """Every contract chain under ``root/navi``, in contract order."""

    loaded: list[tuple[str, dict[str, Any]]] = []
    for chain, sinks in iter_chains(root):
        for slice_doc in sinks:
            loaded.append((chain, slice_doc))
    return loaded


def load_scanner(
    root: Path, facts_path: Path
) -> list[tuple[str, dict[str, Any], Evidence | None]]:
    """Scanner slices, each with the evidence that reached its sink."""

    facts = load_facts(facts_path)
    loaded: list[tuple[str, dict[str, Any], Evidence | None]] = []
    for chain, sinks in iter_chains(root):
        for slice_doc in sinks:
            file_, line = sink_ref(slice_doc)
            kind = str(slice_doc.get("kind") or chain)
            fact = _best_fact(facts, file_, line, kind) if file_ and line else None
            loaded.append((chain, slice_doc, _evidence(fact, file_, line) if fact else None))
    return loaded


def attach(slice_doc: dict[str, Any], provenance: str, evidence: Evidence | None) -> dict[str, Any]:
    """Copy the slice and record where it came from (never mutate the source)."""

    out = dict(slice_doc)
    out["provenance"] = provenance
    if evidence is not None:
        out["evidence"] = evidence.as_dict()
    return out


def load_sources(zipper_root: Path, scanner_root: Path, facts_path: Path) -> list[dict[str, Any]]:
    """Zipper slices plus scanner slices, deduplicated in that order.

    The scanner copy wins: it carries the evidence.  A zipper slice that the
    scanner never saw stays, with its original semantics.
    """

    sources: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int, str]] = set()
    for chain, slice_doc, evidence in load_scanner(scanner_root, facts_path):
        key = dedup_key(chain, slice_doc)
        if key in seen:
            continue
        seen.add(key)
        sources.append(attach(slice_doc, "scanner", evidence))
    for chain, slice_doc in load_zipper(zipper_root):
        key = dedup_key(chain, slice_doc)
        if key in seen:
            continue
        seen.add(key)
        sources.append(attach(slice_doc, "zipper", None))
    return sources


def attach_evidence(
    slices: list[dict[str, Any]], facts_path: str | Path
) -> int:
    """Attach the scanner's proof to loaded slices in place; returns the count."""

    facts = load_facts(Path(facts_path))
    marked = 0
    for slice_doc in slices:
        try:
            file_, line = sink_ref(slice_doc)
        except ValueError:
            continue
        if not file_ or not line:
            continue
        fact = _best_fact(
            facts,
            file_,
            line,
            str(slice_doc.get("kind") or slice_doc.get("chain") or ""),
        )
        if fact is None:
            slice_doc.setdefault("provenance", "zipper")
            continue
        copy = attach(slice_doc, "scanner", _evidence(fact, file_, line))
        slice_doc.update(copy)
        marked += 1
    return marked


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Load slices from both chain sources")
    parser.add_argument("--zipper", required=True, type=Path)
    parser.add_argument("--scanner", required=True, type=Path)
    parser.add_argument("--facts", required=True, type=Path)
    args = parser.parse_args(argv)
    sources = load_sources(args.zipper, args.scanner, args.facts)
    by_chain: dict[str, int] = {}
    with_evidence = 0
    for item in sources:
        by_chain[str(item.get("chain") or "")] = by_chain.get(str(item.get("chain") or ""), 0) + 1
        if item.get("evidence"):
            with_evidence += 1
    print(json.dumps({"total": len(sources), "evidence": with_evidence, "by_chain": by_chain}, ensure_ascii=False))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
