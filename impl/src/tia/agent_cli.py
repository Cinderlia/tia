"""``tia-agent`` entry point: trigger / inject / main.

The three subcommands share the same profile / config loading; stage logs go to stderr, result JSON goes to stdout.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import os
import signal
import sys
import time
from pathlib import Path
from typing import Any

from tia import __version__
from tia.cap.registry import dispatch as registry_dispatch
from tia.dom.inject import InjectResult, run_inject
from tia.dom.main import MainResult, run_injection_queue, run_main, run_queue, seed_queue
from tia.dom.pairing_agent import PairingConfig, build_pairing_queue
from tia.dom.trigger import TriggerResult, run_trigger
from tia.inf.config import Settings
from tia.inf.runtime import configure, get_runtime
from tia.orch.kernel import ToolCallError

PROFILES = ("trigger", "inject", "main")


def _add_common(parser: argparse.ArgumentParser, *, base_url_required: bool) -> None:
    parser.add_argument("--slice", required=True, help="Slice JSON file (navi sink/slice or Slice)")
    parser.add_argument("--index", type=int, default=0, help="Index when the file is an array/multiple sinks")
    parser.add_argument("--base-url", required=base_url_required, help="Target page URL (use 127.0.0.1 inside container)")
    parser.add_argument("--payload", default="<script>alert(1)</script>", help="Base payload")
    parser.add_argument("--budget", type=int, default=40)
    parser.add_argument("--db-name", default=None, help="Target database name (defaults to reading TIA_DB_NAME)")
    parser.add_argument("--db-user", default=None)
    parser.add_argument("--db-password", default=None)
    parser.add_argument("--store", default=None, help="sqlite path (defaults to impl/var/tia.db)")
    parser.add_argument(
        "--account",
        default="",
        help="Account label pinned for this run (defaults to the first account matching the URL)",
    )
    parser.add_argument("--json", action="store_true", help="stdout outputs only result JSON")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="tia-agent", description="TIA agent")
    parser.add_argument("--version", action="store_true")
    parser.add_argument(
        "--llm-profile",
        default=None,
        help="Model profile from config/local/llm.yaml (default: its active profile)",
    )
    parser.add_argument(
        "--tool-log",
        default=None,
        help="Append every tool call (agent, tool, time, args, first 40 chars of the result) to this file",
    )
    sub = parser.add_subparsers(dest="command")

    trigger = sub.add_parser("trigger", help="Execute P0–P6 trigger forensics on the slice")
    _add_common(trigger, base_url_required=True)
    trigger.add_argument(
        "--result-out",
        default=None,
        help="Write the proof (slice, verdict, notes) to this JSON file for 'pipeline --trigger-result'",
    )

    inject = sub.add_parser("inject", help="Execute I0–I7 injection forensics on the slice")
    _add_common(inject, base_url_required=True)
    inject.add_argument("--no-cleanup", action="store_true", help="Retain written data, do not delete")

    main_cmd = sub.add_parser("main", help="Schedule multiple slices: trigger → inject → archive")
    main_cmd.add_argument("--slices", required=True, help="Slice JSON file (array/object containing sinks|slices)")
    main_cmd.add_argument("--base-url", required=True)
    main_cmd.add_argument("--limit", type=int, default=1, help="Max number of slices to schedule this round")
    main_cmd.add_argument("--payload", default="<script>alert(1)</script>")
    main_cmd.add_argument("--budget", type=int, default=120)
    main_cmd.add_argument("--db-name", default=None)
    main_cmd.add_argument("--db-user", default=None)
    main_cmd.add_argument("--db-password", default=None)
    main_cmd.add_argument("--store", default=None)
    main_cmd.add_argument("--run-id", default=None, help="Queue run id; slices are seeded under it")
    main_cmd.add_argument(
        "--queue",
        action="store_true",
        help="Seed the slices into the persistent queue and schedule from it (M0-M6)",
    )
    main_cmd.add_argument(
        "--inject-queue",
        action="store_true",
        help="Build the pairing queue (read/write pairs) and walk it with trigger+inject",
    )
    main_cmd.add_argument("--cap", type=int, default=10, help="Injection queue cap (time control)")
    main_cmd.add_argument("--trigger-only", action="store_true", help="Run trigger only, no inject")
    main_cmd.add_argument("--write-slices", default=None, help="Write-side slices for the pairing queue")
    main_cmd.add_argument(
        "--scanner-facts",
        default=None,
        help="Scanner facts.jsonl; slices it proved carry their evidence (dual source)",
    )
    main_cmd.add_argument("--json", action="store_true")

    pairing = sub.add_parser("pairing", help="Match read/write slices and rank the injection queue")
    pairing.add_argument(
        "--write-slices", required=True, help="Injection slices (navi inject 1-write)"
    )
    pairing.add_argument(
        "--read-run-id", required=True, help="Trigger run whose proven slices form the read side"
    )
    pairing.add_argument("--run-id", default=None)
    pairing.add_argument("--cap", type=int, default=10, help="Queue cap (time control)")
    pairing.add_argument("--max-slices", type=int, default=2000)
    pairing.add_argument("--max-source-reads", type=int, default=400)
    pairing.add_argument("--no-source", action="store_true", help="Static ops only")
    pairing.add_argument("--db-name", default=None)
    pairing.add_argument("--db-user", default=None)
    pairing.add_argument("--db-password", default=None)
    pairing.add_argument("--store", default=None)
    pairing.add_argument("--json", action="store_true")

    direct = sub.add_parser("direct", help="First-order agent: deliver a payload, verify the page")
    direct.add_argument("--slice", required=True, help="Navi direct slice file")
    direct.add_argument("--index", type=int, default=0)
    direct.add_argument("--base-url", required=True)
    direct.add_argument("--budget", type=int, default=40)
    direct.add_argument("--db-name", default=None)
    direct.add_argument("--db-user", default=None)
    direct.add_argument("--db-password", default=None)
    direct.add_argument("--store", default=None)
    direct.add_argument("--json", action="store_true")
    accounts = sub.add_parser("accounts", help="List configured accounts (never prints passwords)")
    accounts.add_argument("--accounts", default=None, help="accounts.yaml path")
    accounts.add_argument("--store", default=None)
    accounts.add_argument("--json", action="store_true")

    login = sub.add_parser("login", help="Bind one account over HTTP and store its session cookies")
    login.add_argument("--label", default="", help="Account label")
    login.add_argument("--roles", default="", help="Comma separated required roles")
    login.add_argument("--base-url", default="", help="Restrict the account to this application URL")
    login.add_argument("--case-id", default=None)
    login.add_argument("--accounts", default=None, help="accounts.yaml path")
    login.add_argument("--store", default=None)
    login.add_argument(
        "--browser",
        action="store_true",
        help="Skip the HTTP attempt and log in through Chrome",
    )
    login.add_argument("--json", action="store_true")

    browser_install = sub.add_parser(
        "browser-install", help="Download Chrome for Testing used by execution confirmation"
    )
    browser_install.add_argument("--version", default=None, help="Chrome version (default: pinned build)")
    browser_install.add_argument("--force", action="store_true", help="Re-download even when present")
    browser_install.add_argument("--json", action="store_true")

    browser_check = sub.add_parser(
        "browser-check", help="Show which Chrome the execution confirmation would use"
    )
    browser_check.add_argument("--json", action="store_true")

    score = sub.add_parser(
        "score-slices",
        help="Debug: score every slice with the main agent only",
    )
    score.add_argument("--slices", required=True)
    score.add_argument(
        "--family",
        default="all",
        choices=["all", "second", "direct"],
        help="Which chain family to score (all = second + direct)",
    )
    score.add_argument("--run-id", default="")
    score.add_argument("--store", default=None)
    score.add_argument("--db-name", default=None)
    score.add_argument("--db-user", default=None)
    score.add_argument("--db-password", default=None)
    score.add_argument("--gt", default="", help="Comma separated sink substrings to mark")
    pipeline = sub.add_parser(
        "pipeline",
        help="Main → trigger proof → pairing → injection queue (one stage failure stops downstream)",
    )
    pipeline.add_argument(
        "--slices",
        default=None,
        help="Second-order trigger slices (navi trigger/joined); optional in direct-only runs",
    )
    pipeline.add_argument(
        "--direct-slices",
        default=None,
        help="First-order slices (navi direct/1-output); not inferred, the tree decides",
    )
    pipeline.add_argument(
        "--write-slices",
        default=None,
        help="Injection slices (navi inject/1-write); only needed for second-order rounds",
    )
    pipeline.add_argument(
        "--mode",
        default="second",
        choices=["direct", "second", "direct-first", "second-first", "hybrid"],
        help="Slice consumption policy",
    )
    pipeline.add_argument("--base-url", required=True)
    pipeline.add_argument("--timeout", type=float, default=600.0, help="Wall-clock budget in seconds")
    pipeline.add_argument("--limit", type=int, default=0, help="Max trigger slices (0 = until timeout/exhaustion)")
    pipeline.add_argument("--cap", type=int, default=10, help="Injection queue cap")
    pipeline.add_argument("--payload", default="<script>alert(1)</script>")
    pipeline.add_argument("--budget", type=int, default=120)
    pipeline.add_argument("--db-name", default=None)
    pipeline.add_argument("--db-user", default=None)
    pipeline.add_argument("--db-password", default=None)
    pipeline.add_argument("--store", default=None)
    pipeline.add_argument("--run-id", default=None)
    pipeline.add_argument(
        "--reports",
        default=None,
        help="Report directory for this run (default: <store dir>/reports)",
    )
    pipeline.add_argument(
        "--flow-queue",
        action="store_true",
        help="Schedule attack flows (target site + writers) instead of single slices",
    )
    pipeline.add_argument(
        "--max-minutes",
        type=float,
        default=0.0,
        help="Stop leasing once this many minutes have passed (0 = no limit)",
    )
    pipeline.add_argument(
        "--trigger-workers",
        type=int,
        default=1,
        help="Number of trigger/direct consumers sharing the slice queue",
    )
    pipeline.add_argument(
        "--queue-log",
        default="",
        help="Append queue lengths with timestamps to this file (TIA_QUEUE_LOG)",
    )
    pipeline.add_argument(
        "--inject-workers",
        type=int,
        default=2,
        help="Inject consumers draining the global write-slice queue",
    )
    pipeline.add_argument(
        "--pair-only",
        action="store_true",
        help="Publish the pairing queue and stop before any injection worker starts",
    )
    pipeline.add_argument(
        "--batch-size",
        type=int,
        default=25,
        help="Slices scored per producer batch in the flow queue",
    )
    pipeline.add_argument(
        "--db-snapshot",
        default=None,
        help="Dump the target database to this file before the run and restore it afterwards",
    )
    pipeline.add_argument(
        "--resume",
        action="store_true",
        help="Take the scored slices and pending injection items already in the store",
    )
    pipeline.add_argument("--json", action="store_true")
    pipeline.add_argument(
        "--trigger-result",
        default=None,
        help="Skip trigger: replay a proof JSON written by 'trigger --result-out' into pairing/inject",
    )

    db_restore = sub.add_parser(
        "db-restore",
        help="Restore a snapshot a killed run left behind and clear its pending marker",
    )
    db_restore.add_argument("--db-name", default=None)
    db_restore.add_argument("--db-user", default=None)
    db_restore.add_argument("--db-password", default=None)
    db_restore.add_argument("--store", default=None)
    db_restore.add_argument("--snapshot", required=True, help="Dump written before the run")
    db_restore.add_argument("--json", action="store_true")

    llm = sub.add_parser("llm", help="List model profiles from config/local/llm.yaml")
    llm.add_argument("--json", action="store_true")
    llm.add_argument(
        "--probe",
        action="store_true",
        help="Send one tiny request per thinking style and report which is accepted",
    )
    return parser


def _load_slice(path: str, index: int) -> dict[str, Any]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    candidates: Any = raw
    if isinstance(raw, dict):
        for key in ("sinks", "slices"):
            if key in raw and isinstance(raw[key], list):
                candidates = raw[key]
                break
    if isinstance(candidates, list):
        if not candidates:
            raise SystemExit("No entries in slice file")
        return dict(candidates[index])
    if isinstance(raw, dict):
        return raw
    raise SystemExit("Slice file must be an object or array")


def _load_slices(path: str, family: str | None = None) -> list[dict[str, Any]]:
    """Load slices from a JSON file (legacy) or a NAVI chain output directory.

    A directory is resolved with the NAVI chain contract: one graph file per
    chain, ``xss-direct`` feeding the direct family and ``xss-second-order``
    the second family.  Files keep the legacy ``{sinks|slices: [...]}`` shape.
    """

    target = Path(path)
    if target.is_dir():
        try:
            if family is None:
                from tia.inf.navi import load_navi

                grouped = load_navi(target)
                return _with_scanner(grouped["direct"] + grouped["second"])
            from tia.inf.navi import family_slices, present_chains

            found = family_slices(target, family)
        except Exception as exc:  # pragma: no cover - reported to the operator
            raise SystemExit(str(exc)) from exc
        if not found:
            chains = ", ".join(present_chains(target)) or "none"
            print(
                f"warning: no {family} slices in {target} (chains present: {chains})",
                file=sys.stderr,
            )
        return _with_scanner(found)
    raw = json.loads(target.read_text(encoding="utf-8"))
    if isinstance(raw, list):
        return _with_scanner([dict(item) for item in raw])
    if isinstance(raw, dict):
        for key in ("sinks", "slices"):
            if isinstance(raw.get(key), list):
                return _with_scanner([dict(item) for item in raw[key]])
        return _with_scanner([dict(raw)])
    raise SystemExit("Slice file must be an object or array")


_SCANNER_FACTS = ""


def _with_scanner(slices: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Attach the scanner proof when the run was configured with its facts."""

    if not _SCANNER_FACTS or not slices:
        return slices
    from tia.cap.slice_source import attach_evidence

    attach_evidence(slices, _SCANNER_FACTS)
    return slices


def _load_write_slices(path: str) -> list[dict[str, Any]]:
    """Load write slices from one path or a comma-separated list of paths.

    A replay run often takes hand-written slices that live in separate chain
    directories; a live run still uses the NAVI chain tree.
    """

    slices: list[dict[str, Any]] = []
    for part in (item.strip() for item in str(path).split(",")):
        if part:
            slices.extend(_load_slices(part, family="write"))
    if not slices:
        raise SystemExit(f"no write slices in {path}")
    return slices


def _print_stages(stages: list[Any]) -> None:
    for stage in stages:
        mark = "ok" if stage.ok else "!!"
        print(f"[{stage.stage}] {mark} {stage.note}", file=sys.stderr)


def _configure(args: argparse.Namespace, profile: str) -> Settings:
    settings = Settings.load(
        profile,
        db_name=args.db_name,
        db_user=args.db_user,
        db_password=args.db_password,
        store_path=Path(args.store) if args.store else None,
    )
    configure(settings)
    return settings


def _fail(exc: ToolCallError) -> int:
    payload = {
        "ok": False,
        "tool": exc.tool,
        "error": exc.envelope.error.model_dump() if exc.envelope.error else None,
    }
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 2


def _run_trigger(args: argparse.Namespace) -> int:
    _configure(args, "trigger")
    slice_doc = _load_slice(args.slice, args.index)
    try:
        result: TriggerResult = asyncio.run(
            run_trigger(slice_doc, base_url=args.base_url, payload_base=args.payload, budget=args.budget)
        )
    except ToolCallError as exc:
        return _fail(exc)
    _print_stages(result.stages)
    if getattr(args, "result_out", None):
        payload = {
            "run_id": f"trigger-{result.case_id}",
            "base_url": args.base_url,
            "payload_base": args.payload,
            "results": [
                {
                    "slice": slice_doc,
                    "slice_id": str(args.slice),
                    "case_id": result.case_id,
                    "verdict": result.verdict,
                    "residue": result.residue,
                    "notes": result.notes,
                }
            ],
        }
        Path(args.result_out).expanduser().write_text(
            json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
        )
    summary = {
        "ok": True,
        "agent": "trigger",
        "case_id": result.case_id,
        "verdict": result.verdict,
        "residue": result.residue,
        "table": result.notes.get("table"),
        "tag": result.notes.get("tag"),
        "occurrence_count": result.notes.get("occurrence_count"),
        "change_id": result.notes.get("change_id"),
        "payload_constraints": result.notes.get("payload_constraints"),
        "execution": result.notes.get("execution"),
        "explanation": result.notes.get("explanation"),
        "tool_calls": len(result.trace),
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    if result.verdict == "EXECUTED":
        from tia.inf.findings import finding_db_only

        finding_db_only(get_runtime().store, result.case_id)
    if not args.json:
        print(result.report)
    return 0


def _run_inject(args: argparse.Namespace) -> int:
    _configure(args, "inject")
    slice_doc = _load_slice(args.slice, args.index)
    try:
        result: InjectResult = asyncio.run(
            run_inject(
                slice_doc,
                base_url=args.base_url,
                payload_base=args.payload,
                budget=args.budget,
                cleanup=not args.no_cleanup,
            )
        )
    except ToolCallError as exc:
        return _fail(exc)
    _print_stages(result.stages)
    summary = {
        "ok": True,
        "agent": "inject",
        "case_id": result.case_id,
        "verdict": result.verdict,
        "residue": result.residue,
        "tag": result.notes.get("tag"),
        "target": result.notes.get("target"),
        "tag_in_db": result.notes.get("tag_in_db"),
        "tag_in_page": result.notes.get("tag_in_page"),
        "context_kind": result.notes.get("context_kind"),
        "explanation": result.notes.get("explanation"),
        "tool_calls": len(result.trace),
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    if not args.json:
        print(result.report)
    return 0


def _run_main(args: argparse.Namespace) -> int:
    _configure(args, "main")
    slices = _load_slices(args.slices, family="second")
    if getattr(args, "write_slices", None):
        slices = slices + _load_slices(args.write_slices, family="write")
    run_id = args.run_id or f"run-{int(time.time())}"
    result: MainResult
    try:
        if args.inject_queue:
            store = get_runtime().store
            result = asyncio.run(
                run_injection_queue(
                    store,
                    base_url=args.base_url,
                    run_id=run_id,
                    limit=args.cap,
                    payload_base=args.payload,
                    budget=args.budget,
                )
            )
        elif args.queue:
            store = get_runtime().store
            seed_queue(store, run_id, slices)
            result = asyncio.run(
                run_queue(
                    store,
                    base_url=args.base_url,
                    run_id=run_id,
                    limit=args.limit,
                    payload_base=args.payload,
                    budget=args.budget,
                    trigger_only=args.trigger_only,
                )
            )
        else:
            result = asyncio.run(
                run_main(
                    slices,
                    base_url=args.base_url,
                    limit=args.limit,
                    payload_base=args.payload,
                    budget=args.budget,
                )
            )
    except ToolCallError as exc:
        return _fail(exc)
    for item in result.outcomes:
        print(f"[{item.slice_id}] {item.verdict}", file=sys.stderr)
    summary = {
        "ok": True,
        "agent": "main",
        "attempted": len(result.outcomes),
        "stop_reason": result.stop_reason,
        "run_id": run_id if args.queue else None,
        "outcomes": [item.model_dump() for item in result.outcomes],
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    if not args.json:
        print(result.report)
    return 0


def _run_pairing(args: argparse.Namespace) -> int:
    from tia.ad.fs import FsAdapter

    _configure(args, "main")
    store = get_runtime().store
    writes = _load_slices(args.write_slices, family="write")
    proven = store.list_slice_rows(args.read_run_id, verdicts=("EXECUTED", "EXECUTABLE"))
    run_id = args.run_id or f"pair-{int(time.time())}"

    reader = None
    if not args.no_source:
        adapter = FsAdapter(get_runtime().settings.app_root)

        def reader(path: str, line_from: int, line_to: int) -> list[tuple[int, str]]:
            return adapter.read(path, line_from, line_to).lines

    result = build_pairing_queue(
        store,
        run_id,
        writes,
        proven,
        reader=reader,
        config=PairingConfig(
            max_slices=args.max_slices,
            max_source_reads=args.max_source_reads,
            queue_cap=args.cap,
        ),
    )
    for stage in result.stages:
        print(f"[{stage.stage}] {'ok' if stage.ok else '!!'} {stage.note}", file=sys.stderr)
    summary = {
        "ok": True,
        "agent": "pairing",
        "run_id": run_id,
        "slices": result.n_slices,
        "proven_reads": len(proven),
        "pairs": result.n_pairs,
        "queued": len(result.queue),
        "notes": result.notes,
        "queue": [
            {
                "item_id": item["item_id"],
                "score": item["score"],
                "write": item["write_slice_id"],
                "read": item["read_slice_id"],
                "table": item["table"],
                "columns": item["columns"],
            }
            for item in result.queue[:20]
        ],
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


def _run_direct(args: argparse.Namespace) -> int:
    from tia.dom.direct import run_direct

    _configure(args, "inject")
    raw = _load_slice(args.slice, args.index)
    result = asyncio.run(
        run_direct(
            raw,
            base_url=args.base_url,
            budget=args.budget,
        )
    )
    for stage in result.stages:
        print(f"[{stage.stage}] {stage.note}", file=sys.stderr)
    print(result.verdict, file=sys.stderr)
    summary = {
        "ok": True,
        "agent": "direct",
        "case_id": result.case_id,
        "verdict": result.verdict,
        "stage": [[stage.stage, stage.ok, stage.note] for stage in result.stages],
        "notes": result.notes,
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    if result.verdict == "EXECUTED":
        from tia.inf.findings import finding_first_order

        finding_first_order(get_runtime().store, result.case_id)
    if not args.json:
        print(result.report)
    return 0 if result.verdict == "EXECUTED" else 1


def _run_score_slices(args: argparse.Namespace) -> int:
    """Debug backdoor: run only the main agent's rubric over every slice.

    Uses the same producer as a real run: score a batch first, enqueue it after,
    and keep the queue sorted by score.
    """
    import time as _time

    from tia.dom.pipeline import _default_scorer, _produce_loop

    _configure(args, "main")
    store = get_runtime().store
    run_id = args.run_id or f"score-{int(_time.time())}"
    scorer = _default_scorer()
    if scorer is None:
        print("error: no model profile; nothing scored", file=sys.stderr)
        return 2

    families = ["second", "direct"] if args.family == "all" else [args.family]
    for family in families:
        slices = _load_slices(args.slices, family=family)
        if not slices:
            continue
        order_mode = "direct" if family == "direct" else "second"
        sources = [(raw, order_mode) for raw in slices]
        print(f"[score] {family}: {len(sources)} slices", file=sys.stderr, flush=True)

        async def run(batch: list[tuple[dict[str, Any], str]] = sources) -> int:
            stop = asyncio.Event()
            return await _produce_loop(
                store,
                run_id,
                batch,
                scorer=scorer,
                stop=stop,
                deadline=float("inf"),
                window=10**9,
            )

        print(f"[score] {family}: {asyncio.run(run())} enqueued", file=sys.stderr, flush=True)

    rows = store.list_slice_rows(run_id=run_id, limit=5000)
    rows.sort(key=lambda row: (-int(row.get("score") or 0), str(row.get("created_at") or "")))
    ground_truth = [item for item in (args.gt or "").split(",") if item]
    for rank, row in enumerate(rows, start=1):
        raw = row.get("slice") or {}
        sink = raw.get("sink") or {}
        location = f"{sink.get('file') or ''}:{sink.get('line') or ''}"
        mark = "  <== GT" if any(item in location for item in ground_truth) else ""
        print(
            f"{rank}\t{row.get('score')}\t{row.get('scored_by') or 'local'}\t"
            f"{row.get('order_mode') or ''}\t{location}{mark}"
        )
    return 0


def _run_pipeline(args: argparse.Namespace) -> int:
    from tia.dom.pipeline import run_pipeline

    if args.mode == "direct" and not args.direct_slices:
        raise SystemExit("--mode direct needs --direct-slices")
    if args.mode != "direct" and not args.slices and not args.trigger_result:
        raise SystemExit(f"--mode {args.mode} needs --slices (second-order trigger slices)")
    if args.mode != "direct" and not args.write_slices:
        raise SystemExit(f"--mode {args.mode} needs --write-slices (injection slices)")

    if args.reports:
        os.environ["TIA_REPORTS"] = args.reports
    _configure(args, "main")
    store = get_runtime().store
    trigger_slices = _load_slices(args.slices, family="second") if args.slices else []
    write_slices = _load_slices(args.write_slices, family="write") if args.write_slices else []
    direct_slices = _load_slices(args.direct_slices, family="direct") if args.direct_slices else []
    run_id = args.run_id or f"pipe-{int(time.time())}"

    if args.trigger_result:
        from tia.dom.chain import load_saved, run_saved_trigger
        from tia.dom.pipeline import _default_scorer, _reader

        saved = load_saved(args.trigger_result)
        write_slices = _load_write_slices(args.write_slices)
        run_id = args.run_id or f"chain-{int(time.time())}"
        chain_result = asyncio.run(
            run_saved_trigger(
                store,
                saved,
                write_slices,
                run_id=run_id,
                base_url=args.base_url,
                payload_base=args.payload,
                budget=args.budget,
                queue_cap=args.cap,
                inject_workers=args.inject_workers,
                timeout_sec=args.timeout,
                reader=_reader(),
                scorer=_default_scorer(),
                pair_only=args.pair_only,
            )
        )
        chain_summary = {
            "ok": True,
            "agent": "chain",
            "run_id": run_id,
            "stop_reason": chain_result["stop_reason"],
            "queue_items": chain_result["queue_items"],
            "outcomes": [item.model_dump() for item in chain_result["outcomes"]],
        }
        print(json.dumps(chain_summary, ensure_ascii=False, indent=2))
        for item in chain_result["outcomes"]:
            print(f"[chain] [{item.slice_id}] {item.verdict}", file=sys.stderr)
        return 0

    if args.flow_queue:
        from tia.dom.flow_main import SiteProducer, run_flow_queue
        from tia.dom.pipeline import _reader

        family = "direct" if args.mode == "direct" else "second"
        read_slices = direct_slices if family == "direct" else trigger_slices
        sites = [
            {"raw": raw, "family": family, "role": "read"} for raw in read_slices
        ] + [{"raw": raw, "family": "second", "role": "write"} for raw in write_slices]
        reader = _reader()
        # Producer/consumer: score and seed in batches while the consumer
        # leases; the pending tail is left in the store for a later run.
        producer = SiteProducer(
            store,
            run_id,
            sites,
            family=family,
            reader=reader,
            batch_size=args.batch_size,
            manual=True,
        )
        snapshot_path = Path(args.db_snapshot) if args.db_snapshot else None
        if snapshot_path is not None:
            from tia.inf.snapshot import restore_pending, snapshot_database

            leftover = restore_pending(get_runtime().settings.db, snapshot_path)
            if leftover is not None:
                print(
                    f"[db] WARNING: a previous run did not restore its snapshot "
                    f"({leftover['created_at'] or 'unknown time'}); restored it first: "
                    f"{snapshot_path}",
                    file=sys.stderr,
                )
            snapshot_database(get_runtime().settings.db, snapshot_path)
            print(f"[db] snapshot {snapshot_path}", file=sys.stderr)
        try:
            flow_result = asyncio.run(
                run_flow_queue(
                    store,
                    args.base_url,
                    run_id,
                    limit=args.limit or 1000,
                    payload_base=args.payload,
                    budget=args.budget,
                    reader=reader,
                    producer=producer,
                    max_minutes=args.max_minutes or None,
                )
            )
        finally:
            if snapshot_path is not None:
                from tia.inf.snapshot import restore_database

                restore_database(get_runtime().settings.db, snapshot_path)
                print(f"[db] restored {snapshot_path}", file=sys.stderr)
        for item in flow_result.outcomes:
            print(f"[flow] [{item.slice_id}] {item.verdict}", file=sys.stderr)
        summary = {
            "ok": True,
            "agent": "pipeline",
            "mode": args.mode,
            "queue": "flow",
            "run_id": run_id,
            "sites": len(sites),
            "flows": store.count_pending_flows(run_id) + len(flow_result.outcomes),
            "batches": producer.batches,
            "stop_reason": flow_result.stop_reason,
            "outcomes": [item.model_dump() for item in flow_result.outcomes],
        }
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        if not args.json:
            print(flow_result.report)
        return 0
    snapshot_path = Path(args.db_snapshot) if args.db_snapshot else None
    if snapshot_path is not None:
        from tia.inf.snapshot import restore_pending, snapshot_database

        leftover = restore_pending(get_runtime().settings.db, snapshot_path)
        if leftover is not None:
            print(
                f"[db] WARNING: a previous run did not restore its snapshot "
                f"({leftover['created_at'] or 'unknown time'}); restored it first: "
                f"{snapshot_path}",
                file=sys.stderr,
            )
        snapshot_database(get_runtime().settings.db, snapshot_path)
        print(f"[db] snapshot {snapshot_path}", file=sys.stderr)
    def _on_signal(signum: int, _frame: object) -> None:
        # Park the queues synchronously; the snapshot keeps the database safe.
        raise SystemExit(128 + signum)

    previous_term = signal.signal(signal.SIGTERM, _on_signal)
    try:
        result = asyncio.run(
            run_pipeline(
                store,
                trigger_run_id=run_id,
                trigger_slices=trigger_slices,
                write_slices=write_slices,
                base_url=args.base_url,
                timeout_sec=args.timeout,
                max_slices=args.limit,
                payload_base=args.payload,
                budget=args.budget,
                queue_cap=args.cap,
                direct_slices=direct_slices,
                mode=args.mode,
                inject_workers=args.inject_workers,
                trigger_workers=args.trigger_workers,
                queue_log=args.queue_log,
                resume=args.resume,
                pair_only=args.pair_only,
            )
        )
    finally:
        signal.signal(signal.SIGTERM, previous_term)
        with contextlib.suppress(Exception):
            store.suspend_run(run_id, "stopped")
        if snapshot_path is not None:
            from tia.inf.snapshot import restore_database

            restore_database(get_runtime().settings.db, snapshot_path)
            print(f"[db] restored {snapshot_path}", file=sys.stderr)
    for item in result.outcomes:
        print(f"[{item.notes.get('stage', '')}] [{item.slice_id}] {item.verdict}", file=sys.stderr)
    summary = {
        "ok": True,
        "agent": "pipeline",
        "mode": args.mode,
        "run_id": run_id,
        "stop_reason": result.stop_reason,
        "rounds": result.rounds,
        "outcomes": [item.model_dump() for item in result.outcomes],
        "report_path": result.report_path,
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    print(f"[report] {result.report_path}", file=sys.stderr)
    if not args.json:
        print(result.report)
    return 0


def _prepare_env(args: argparse.Namespace, profile: str = "trigger") -> None:
    if getattr(args, "accounts", None):
        os.environ["TIA_ACCOUNTS"] = args.accounts
    if getattr(args, "account", ""):
        os.environ["TIA_ACCOUNT"] = args.account
    settings = Settings.load(profile, store_path=args.store)
    configure(settings)


def _dispatch_session(payload: dict[str, Any]) -> dict[str, Any]:
    envelope = asyncio.run(registry_dispatch("trigger", "session_bind", payload))
    if not envelope.ok:
        error = envelope.error
        raise SystemExit(
            json.dumps(
                {"ok": False, "tool": "session_bind", "error": error.model_dump() if error else None},
                ensure_ascii=False,
            )
        )
    return dict(envelope.data) if isinstance(envelope.data, dict) else {}


def _run_accounts(args: argparse.Namespace) -> int:
    _prepare_env(args)
    data = _dispatch_session({})
    if args.json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return 0
    for account in data.get("accounts", []):
        roles = ",".join(account.get("roles") or []) or "-"
        print(
            f"{account.get('label')}\t{account.get('base_url')}\troles={roles}"
            f"\t{account.get('description', '')}"
        )
    return 0


def _run_login(args: argparse.Namespace) -> int:
    if getattr(args, "browser", False):
        os.environ["TIA_LOGIN_BROWSER"] = "1"
    _prepare_env(args, "trigger")
    roles = [item.strip() for item in args.roles.split(",") if item.strip()]
    data = _dispatch_session(
        {
            "account_label": args.label,
            "roles": roles,
            "base_url": args.base_url,
            "case_id": args.case_id,
        }
    )
    if args.json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return 0
    print(
        f"session {data.get('session_id')} label={data.get('label')}"
        f" roles={','.join(data.get('roles') or []) or '-'}"
        f" cookies={data.get('cookie_count')} reused={data.get('reused')}"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if getattr(args, "llm_profile", None):
        os.environ["TIA_LLM_PROFILE"] = args.llm_profile
    if getattr(args, "tool_log", None):
        os.environ["TIA_TOOL_LOG"] = args.tool_log
    if getattr(args, "scanner_facts", None):
        global _SCANNER_FACTS
        _SCANNER_FACTS = str(args.scanner_facts)
    if args.version:
        print(f"tia-agent {__version__}")
        return 0
    if args.command is None:
        parser.error(
            "Subcommand required: direct | trigger | inject | main | pairing | pipeline"
            " | db-restore"
            " | accounts | login | browser-install | browser-check"
        )
    handlers = {
        "direct": _run_direct,
        "trigger": _run_trigger,
        "inject": _run_inject,
        "main": _run_main,
        "pairing": _run_pairing,
        "pipeline": _run_pipeline,
        "accounts": _run_accounts,
        "login": _run_login,
        "browser-install": _run_browser_install,
        "browser-check": _run_browser_check,
        "llm": _run_llm,
        "db-restore": _run_db_restore,
        "score-slices": _run_score_slices,
    }
    return handlers[args.command](args)


def _run_db_restore(args: argparse.Namespace) -> int:
    from tia.inf.snapshot import pending_restore, restore_database

    settings = _configure(args, "pipeline")
    path = Path(args.snapshot)
    if not path.is_file():
        raise SystemExit(f"No snapshot at {path}")
    pending = pending_restore(path)
    restore_database(settings.db, path)
    data = {
        "ok": True,
        "snapshot": str(path),
        "pending": pending,
        "restored": True,
    }
    if args.json:
        print(json.dumps(data, ensure_ascii=False))
    else:
        when = (pending or {}).get("created_at") or "-"
        print(f"restored {path} (pending marker from {when})")
    return 0


def _run_llm(args: argparse.Namespace) -> int:
    from tia.ad.llm import LlmClient
    from tia.inf.settings import active_llm_profile, config_dir, load_llm_profiles

    if args.probe:
        client = LlmClient.from_env()
        if client is None:
            print(json.dumps({"ok": False, "error": "no model endpoint configured"}))
            return 1
        print(json.dumps(asyncio.run(client.probe_thinking()), indent=2))
        return 0

    profiles = load_llm_profiles()
    payload = {
        "active": active_llm_profile(),
        "config_dir": str(config_dir()),
        "profiles": [profiles[name].public() for name in sorted(profiles)],
        "client_ready": LlmClient.from_env() is not None,
    }
    print(json.dumps(payload, indent=2))
    return 0 if payload["client_ready"] else 1


def _run_browser_install(args: argparse.Namespace) -> int:
    from tia.inf.browser_setup import BrowserSetupError, install_chrome

    try:
        result = install_chrome(args.version, force=args.force)
    except BrowserSetupError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0


def _run_browser_check(args: argparse.Namespace) -> int:
    from tia.inf import browser_setup

    status = browser_setup.status()
    print(json.dumps(status, indent=2))
    return 0 if status.get("available") else 1
