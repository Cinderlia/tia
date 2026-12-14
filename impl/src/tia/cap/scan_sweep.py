"""Tag sweep: send each discovered page/form with one tagged parameter.

For every request the sweep arms three per-request probes and records what the
application did with the tag:

* ``tia_flow``  - where the tag travelled (call/return/echo hops, with stacks);
* ``sqlquery``  - every SQL statement the request executed, with ``file:line``;
* ``opcode``    - which slice nodes (file:line) executed.

The facts are written to ``artifacts/<target>/sweep/facts.jsonl`` and are
aligned by tag, so a slice can be checked against real execution later.
"""

from __future__ import annotations

import argparse
import json
import random
import string
from pathlib import Path
from typing import Any

import httpx

from tia.ad.login import login
from tia.ad.opcode_trace import OpcodeTraceAdapter, TraceRequest, TraceTarget
from tia.ad.sqlprobe import SqlProbeAdapter
from tia.cap import domscan, trace_dataflow
from tia.cap.flow import FlowProbe, summarize_hits
from tia.cap.scanner import Target, load_targets, repo_root, target_dir
from tia.inf.accounts import load_accounts

MAX_PARAMS = 3
MAX_TARGETS = 16




def _tag_context(response: httpx.Response | None, tag: str) -> dict[str, Any]:
    """The element chain that holds the tag: node path, ancestor names, fragment."""

    if response is None or tag not in response.text:
        return {}
    if not domscan.is_html_content_type(response.headers.get("content-type", "")):
        return {}
    html = response.text
    pos = html.find(tag)
    document = domscan.parse(html)
    node = document.node_at(pos)
    if node is None:
        return {}
    fragment, truncated = domscan.chain_html(html, node, pos, pos + len(tag))
    return {
        "offset": pos,
        "node_path": domscan.node_path(node),
        "ancestors": domscan.dom_ancestors(node),
        "fragment": fragment,
        "truncated": truncated,
    }


def roll_tag() -> str:
    letters = string.ascii_lowercase + string.digits
    return "z" + "".join(random.choices(letters, k=4))


def _slice_targets(
    slices: Path, source: str, param: str = "", prefer: str = ""
) -> tuple[TraceTarget, ...]:
    found: dict[str, TraceTarget] = {}
    for path in sorted(slices.rglob("*.json")):
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(document, dict):
            continue
        def where_of(item: Any) -> tuple[str, int]:
            if isinstance(item, str):
                where = item.partition(" ")[0]
            elif isinstance(item, dict):
                where = str(item.get("sink") or "").partition(" ")[0]
                if not where:
                    where = f"{item.get('file') or ''}:{item.get('line') or 0}"
                if not where or where == ":":
                    where = str(item.get("at") or "")
            else:
                return "", 0
            name, _, raw = where.rpartition(":")
            if name and not name.startswith("/"):
                name = f"{source.rstrip('/')}/{name}"
            try:
                return name, int(raw)
            except ValueError:
                return name, 0

        for sink in document.get("sinks") or []:
            if param and isinstance(sink, dict):
                names = [str(item) for item in sink.get("params") or []]
                if names and param not in names:
                    continue
            name, line = where_of(sink)
            if name and line > 0:
                found[f"{name}:{line}"] = TraceTarget(file=name, line_from=line, line_to=line)
        for sink in document.get("sinks") or []:
            if isinstance(sink, dict):
                for node in sink.get("nodes") or []:
                    name, line = where_of(node)
                    if name and line > 0:
                        found[f"{name}:{line}"] = TraceTarget(file=name, line_from=line, line_to=line)
    ordered = list(found.values())
    if prefer:
        preferred = [item for item in ordered if item.file.endswith(prefer)]
        ordered = preferred + [item for item in ordered if item not in preferred]
    return tuple(ordered[:MAX_TARGETS])


def _sample(params: dict[str, Any]) -> dict[str, str]:
    values: dict[str, str] = {}
    for name, spec in (params or {}).items():
        samples = (spec or {}).get("samples") or []
        values[str(name)] = str(samples[0]) if samples else "1"
    return values


def _requests(manifest: dict[str, Any], limit: int, grep: str = "") -> list[dict[str, Any]]:
    """One request per (page|form, visible parameter) pair."""
    out: list[dict[str, Any]] = []
    for page in manifest.get("pages") or []:
        url = str(page.get("url") or "")
        params = page.get("params") or {}
        base = _sample(params)
        for name in list(base)[:MAX_PARAMS]:
            out.append({"kind": "page", "method": "GET", "url": url, "param": name, "values": base})
    for form in manifest.get("forms") or []:
        action = str(form.get("action") or "")
        params = form.get("params") or {}
        base = _sample(params)
        method = str(form.get("method") or "POST").upper()
        for name in list(base)[:MAX_PARAMS]:
            out.append(
                {
                    "kind": "form",
                    "method": method,
                    "url": action,
                    "param": name,
                    "values": base,
                }
            )
    if grep:
        out = [item for item in out if grep in item["url"]]
    return out[:limit]


def _arm_sql(adapter: SqlProbeAdapter, probe_id: str) -> str:
    directory = adapter.probe_dir(probe_id)
    directory.mkdir(parents=True, exist_ok=True)
    directory.chmod(0o777)
    spec = {
        "probe_id": probe_id,
        "case_id": "sweep",
        "all": True,
    }
    (directory / "spec.json").write_text(json.dumps(spec), encoding="utf-8")
    (directory / "spec.json").chmod(0o644)
    return probe_id


def sweep(
    target: Target,
    *,
    slices: Path,
    limit: int = 60,
    grep: str = "",
    timeout: float = 15.0,
    out: str = "",
) -> dict[str, Any]:
    workdir = Path(out) if out else target_dir(target.name) / "sweep"
    workdir.mkdir(parents=True, exist_ok=True)
    manifest = json.loads((target_dir(target.name) / "manifest.json").read_text(encoding="utf-8"))
    account = None
    accounts_path = Path(target.accounts)
    if not accounts_path.is_absolute():
        accounts_path = repo_root() / accounts_path
    for candidate in load_accounts(accounts_path):
        if candidate.label == target.account:
            account = candidate
            break
    if account is None:
        raise RuntimeError(f"account {target.account!r} not found")
    session = login(account)

    sql = SqlProbeAdapter()
    trace = OpcodeTraceAdapter()
    requests = _requests(manifest, limit, grep)
    facts_path = workdir / "facts.jsonl"
    dropped_path = workdir / "dropped.jsonl"
    written = 0
    discarded = 0
    node_total = 0
    node_max = 0
    trimmed_total = 0
    with httpx.Client(cookies=session.cookies, follow_redirects=True, timeout=timeout) as client, \
            facts_path.open("w", encoding="utf-8") as sink, \
            dropped_path.open("w", encoding="utf-8") as dropped:
        for index, item in enumerate(requests, start=1):
            tag = roll_tag()
            values = dict(item["values"])
            values[item["param"]] = tag
            flow = FlowProbe(tag=tag)
            flow.arm()
            probe_id = "".join(random.choices(string.ascii_lowercase + string.digits, k=12))
            _arm_sql(sql, probe_id)
            trace_id = "".join(random.choices(string.ascii_lowercase + string.digits, k=12))
            try:
                trace.arm_probe(
                    trace_id,
                    TraceRequest(output=trace_id, all_mode=True, tag=tag, max_lines=0),
                )
                headers = {
                    "X-TIA-Flow": flow.probe_id,
                    "X-TIA-Probe": probe_id,
                    "X-TIA-Trace": trace_id,
                }
                error = ""
                try:
                    if item["method"] == "GET":
                        response = client.get(item["url"], params=values, headers=headers)
                    else:
                        response = client.post(item["url"], data=values, headers=headers)
                except httpx.HTTPError as exc:
                    response = None
                    error = f"{type(exc).__name__}: {exc}"
                flow.read()
                hits = flow.hits()
                results = sql.read_results(probe_id)
                statements = []
                queries: list[dict[str, Any]] = []
                for result in results:
                    for query in result.get("queries") or []:
                        if isinstance(query, dict):
                            queries.append(query)
                for query in queries:
                    text = str(query.get("sql") or "")
                    file_name = str(query.get("target_file") or "")
                    line_no = query.get("target_line") or 0
                    if not file_name:
                        stack = str(query.get("call_stack") or "").splitlines()
                        for frame in stack:
                            head, _, _rest = frame.partition(" | ")
                            name, _, raw = head.rpartition(":")
                            try:
                                file_name, line_no = name, int(raw)
                            except ValueError:
                                continue
                            break
                    if "|" in file_name:
                        frames = [part for part in file_name.split("|") if part]
                        file_name = frames[0] if frames else file_name
                    offset = text.find(tag) if tag else -1
                    snippet = (
                        text[max(0, offset - 80): offset + len(tag) + 80] if offset >= 0 else ""
                    )
                    statements.append(
                        {
                            "file": file_name or None,
                            "line": line_no or None,
                            "statement": text[:2000],
                            "tag_in_statement": offset >= 0,
                            "tag_offset": offset,
                            "snippet": snippet,
                            "rows": query.get("rows"),
                        }
                    )
                trace_snapshot = trace.read_probe(trace_id)
                trace_text = trace_snapshot.text or ""
                trace_hits = trace_dataflow.extract(trace_text, tag)
                source_hits = trace_dataflow.extract_sources(trace_text)
                tag_in_response = tag in response.text if response is not None else False
                nodes = trace_dataflow.nodes(trace_hits)
                tag_in_sql = any(s["tag_in_statement"] for s in statements)
                sql_sinks = [s for s in statements if s["tag_in_statement"]]
                output_sinks = [
                    hit.to_dict()
                    for hit in hits
                    if hit.kind == "echo" or (hit.kind == "call" and hit.func in trace_dataflow.OUTPUT_FUNCS)
                ]
                tag_context = _tag_context(response, tag)
                extra_sink_keys = [
                    f"{s['file']}:{s['line']}"
                    for s in sql_sinks
                    if s.get("file") and s.get("line")
                ]
                window = trace_dataflow.trim(
                    trace_text,
                    tag,
                    extra_sink_keys,
                )
                raw_dir = workdir / "raw" / tag
                raw_dir.mkdir(parents=True, exist_ok=True)
                (raw_dir / "request.json").write_text(
                    json.dumps(
                        {
                            "kind": item["kind"],
                            "method": item["method"],
                            "url": item["url"],
                            "param": item["param"],
                            "values": values,
                            "account": target.account,
                            "request_headers": dict(response.request.headers) if response is not None else {},
                        },
                        ensure_ascii=False,
                        indent=2,
                    ),
                    encoding="utf-8",
                )
                if response is not None:
                    head = "\n".join(f"{k}: {v}" for k, v in response.headers.items())
                    (raw_dir / "response.http").write_text(
                        f"# status {response.status_code}\n{head}\n\n{response.text}", encoding="utf-8"
                    )
                (raw_dir / "trace.log").write_text(trace_text, encoding="utf-8")
                fact = {
                    "tag": tag,
                    "request": {
                        "kind": item["kind"],
                        "method": item["method"],
                        "url": item["url"],
                        "param": item["param"],
                        "values": values,
                        "account": target.account,
                    },
                    "response": {
                        "status": response.status_code if response is not None else 0,
                        "final_url": str(response.url) if response is not None else "",
                        "bytes": len(response.content) if response is not None else 0,
                        "content_type": response.headers.get("content-type", "") if response is not None else "",
                        "tag_in_response": tag_in_response,
                        "tag_context": tag_context,
                        "error": error,
                    },
                    "flow": summarize_hits(hits),
                    "flow_hits": [hit.to_dict() for hit in hits[:50]],
                    "sinks": {"xss": output_sinks, "sql": sql_sinks},
                    "sources": [
                        {
                            "file": hit.file,
                            "line": hit.line,
                            "op": hit.op,
                            "func": hit.func,
                            "name": hit.name,
                        }
                        for hit in source_hits
                    ],
                    "sql": statements,
                    "tag_in_sql": tag_in_sql,
                    "trace": {
                        "chars": len(trace_text),
                        "lines": len(trace_text.splitlines()),
                        "hits": len(trace_hits),
                        "sources": len(source_hits),
                        "nodes": nodes,
                        "window": {
                            "start_seq": window.start_seq,
                            "first_source": window.first_source,
                            "last_sink": window.last_sink,
                            "kept": window.kept,
                            "kept_raw": window.kept_raw,
                            "internal_dropped": window.internal_dropped,
                            "total": window.total,
                            "nodes": window.nodes,
                        },
                        "sequence": trace_dataflow.summarize(trace_hits, 40),
                        "raw": str(raw_dir / "trace.log"),
                    },
                    "raw_dir": str(raw_dir),
                }
                if tag_in_response or tag_in_sql:
                    node_total += len(nodes)
                    node_max = max(node_max, len(nodes))
                    trimmed_total += len(window.nodes)
                    sink.write(json.dumps(fact, ensure_ascii=False) + "\n")
                    written += 1
                else:
                    dropped.write(json.dumps(fact, ensure_ascii=False) + "\n")
                    discarded += 1
            finally:
                flow.disarm()
                sql.disarm(probe_id)
                trace.disarm_probe(trace_id)
            print(f"[sweep] {index}/{len(requests)} {item['method']} {item['url']} {item['param']} tag={tag}")
    summary = {
        "target": target.name,
        "requests": written,
        "dropped": discarded,
        "nodes_avg": round(node_total / written, 1) if written else 0,
        "nodes_max": node_max,
        "nodes_trimmed_avg": round(trimmed_total / written, 1) if written else 0,
        "facts": str(facts_path),
        "dropped_facts": str(dropped_path),
    }
    (workdir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--targets", type=Path, help="targets yaml (default impl/config/targets.yaml)")
    parser.add_argument("--slices", type=Path, required=True, help="directory with taint-analysis-graphs.json files")
    parser.add_argument("--limit", type=int, default=60)
    parser.add_argument("--grep", default="", help="only requests whose URL contains this text")
    parser.add_argument("--out", default="", help="output directory (default artifacts/<target>/sweep)")
    args = parser.parse_args(argv)
    targets = load_targets(args.targets)
    if args.target not in targets:
        raise SystemExit(f"unknown target {args.target!r}")
    summary = sweep(
        targets[args.target], slices=args.slices, limit=args.limit, grep=args.grep, out=args.out
    )
    print(json.dumps(summary, indent=2))
    out_dir = Path(summary["facts"]).parent if summary.get("facts") else Path(args.out)
    facts_path = out_dir / "facts.jsonl"
    if facts_path.exists() and any(args.slices.rglob("taint-analysis-graphs.json")):
        from tia.cap.slice_gen import combine

        slices_dir = out_dir / "slices"
        counts = combine(args.slices, facts_path, slices_dir)
        matched = counts.pop("_matched", 0)
        print(
            f"slices {sum(counts.values())} ({matched} matched, "
            f"{sum(counts.values()) - matched} generated) -> {slices_dir}/navi"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
