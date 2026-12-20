"""LLM prior for ordering work in the queues.

The local code does not decide a score by itself. It extracts the facts the
model needs (the full slice plus history, learning and what the pairing step
matched), batches them under a token budget, validates the answer and clamps
it. A confirmed-executable identity is the only score the harness sets on its
own: that site really ran, so it gets 100 and never costs a model call.

Execution feedback adjusts scores later (see ``apply_feedback``); a score is a
prior for the queue, never a verdict.
"""

from __future__ import annotations

import json
from typing import Any

from tia.ad.llm import llm_stage
from tia.inf.pair_cache import fingerprint

RUBRIC_VERSION = "slice-score-v5"
MAX_ITEMS = 25
MAX_CHARS = 30_000
MAX_RECORD_CHARS = 6_000
MAX_STRING = 400
MAX_LIST = 12
MAX_NODES = 200
MAX_EDGES = 200
NODE_CHARS = 200
MAX_REASON = 300

BANDS: tuple[tuple[int, str], ...] = (
    (90, "confirmed"),
    (70, "likely"),
    (50, "possible"),
    (30, "weak"),
    (0, "unlikely"),
)

CONFIRMED_SCORE = 100

RUBRIC = """You score vulnerability-verification slices for an automated queue.

The score is a prior in 0-100. It orders work; it is never a verdict.

Anchors (the same meaning for every slice, whatever its class or order mode):
- 90-100: with the evidence at hand, running this slice is almost certain to confirm it.
- 75-89: likely; one unproven link remains.
- 60-74: possible; an obvious unknown, branch, or indirect step remains.
- 40-59: weak; a filter or encoding on the path, or an incomplete data flow.
- 0-39: unlikely; the sink is unreachable or the data flow is not established.

Rules:
- Judge only the evidence in the slice and the context supplied; never invent context.
- This is a white-box tool and working accounts exist: a login or session requirement is not
  a prerequisite and must not lower a score. Only a role or credential you cannot obtain, or
  human approval, counts as a prerequisite.
- Encoding or templating alone does not lower reachability; an encoded value can still render.
- Do not adjust a score by vulnerability class. The order mode only selects which evidence
  list below applies, never a bonus or a penalty.
"""

DIRECT_PROMPT = """Score every first-order slice below. Reply with JSON only:
{"scores":[{"slice_id":"...","score":0,"band":"confirmed|likely|possible|weak|unlikely","reason":"one short sentence"}]}

A first-order slice is confirmed by one request path that reaches the sink with attacker input.
Weigh, from the slice and the context:
- the request source (GET/POST/COOKIE/header) and whether it survives to the sink;
- the sink itself (page output, SQL execution, command execution, file write);
- filters, escaping or casts on the path;
- branches, guards or states that must hold for the sink to run;
- whether the entry page and its parameters are already known.
"""

SECOND_PROMPT = """Score every second-order slice below. Reply with JSON only:
{"scores":[{"slice_id":"...","score":0,"band":"confirmed|likely|possible|weak|unlikely","reason":"one short sentence"}]}

A second-order slice is confirmed by the read site: it must fetch stored data and then render or
execute that value. Weigh, from the slice and the context:
- whether the slice shows a complete stored-data path (fetch/query -> row -> output or SQL);
- whether the value is rendered or executed without a sanitizer or escaping on that path;
- whether the read page is reachable (login is not a prerequisite);
- branches or guards that must hold for the read site to run.

The column's name, type, length or meaning is not read-side evidence. A stored value that reaches
the output is rendered whatever the column is (a date, an int, a short varchar): do not lower the
score because of the column. Whether the value can carry a payload belongs to the write side and
is judged later, never here.

Do not consider how the value was written, whether a write path exists, whether a pairing
candidate exists, or whether the current request carries parameters; those belong to later stages.
"""

SLICE_PROMPT = """Score every slice below. Reply with JSON only:
{"scores":[{"slice_id":"...","score":0,"band":"confirmed|likely|possible|weak|unlikely","reason":"one short sentence"}]}
Use the full slice and the context given; do not invent context.
"""

CANDIDATE_PROMPT = """Score every pairing candidate below: one proven read slice plus the write
slice or chain that could carry the payload into it. Reply with JSON only:
{"scores":[{"candidate_id":"...","score":0,"band":"confirmed|likely|possible|weak|unlikely","reason":"one short sentence"}]}
A candidate is strong when the write path accepts the payload and the read path renders it.
Judge evidence, not run order.
"""


def prompt_for(record: dict[str, Any]) -> str:
    """Pick the evidence list by order mode: direct differs from second, nothing else."""
    return SECOND_PROMPT if str(record.get("order_mode") or "") == "second" else DIRECT_PROMPT


def band_of(score: int) -> str:
    """Map a 0-100 score onto the anchor bands."""
    for floor, name in BANDS:
        if score >= floor:
            return name
    return "unlikely"


def clamp_score(value: Any) -> int | None:
    """Accept an int/float in range; anything else is not a score."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return max(0, min(CONFIRMED_SCORE, int(round(value))))


def _graph(value: dict[str, Any]) -> dict[str, Any]:
    """Keep the graph as code lines: a path is the only evidence a slice carries."""
    nodes = [item for item in value.get("nodes") or [] if isinstance(item, dict)]
    lines = [
        {
            "id": str(item.get("id") or ""),
            "code": str(item.get("code") or "")[:NODE_CHARS],
        }
        for item in nodes[:MAX_NODES]
    ]
    edges = [
        f"{item.get('from')}->{item.get('to')} {item.get('kind') or ''}".strip()
        for item in (value.get("edges") or [])[:MAX_EDGES]
        if isinstance(item, dict)
    ]
    out: dict[str, Any] = {
        key: compact(item, depth=1)
        for key, item in value.items()
        if key not in {"nodes", "edges"}
    }
    out["nodes"] = lines
    if len(nodes) > MAX_NODES:
        out["nodes"].append(f"… {len(nodes) - MAX_NODES} more")
    out["edges"] = edges
    if len(value.get("edges") or []) > MAX_EDGES:
        out["edges"].append(f"… {len(value.get('edges') or []) - MAX_EDGES} more")
    return out


def compact(value: Any, *, depth: int = 0) -> Any:
    """Shrink a raw slice for the prompt without inventing or dropping context kind."""
    if depth > 6:
        return "…"
    if isinstance(value, str):
        return value if len(value) <= MAX_STRING else value[:MAX_STRING] + "…"
    if isinstance(value, list):
        head = [compact(item, depth=depth + 1) for item in value[:MAX_LIST]]
        if len(value) > MAX_LIST:
            head.append(f"… {len(value) - MAX_LIST} more")
        return head
    if isinstance(value, dict):
        if "nodes" in value and "edges" in value:
            return _graph(value)
        return {str(key): compact(item, depth=depth + 1) for key, item in value.items()}
    return value


def record_chars(record: dict[str, Any]) -> int:
    return len(json.dumps(record, ensure_ascii=False))


def batches(records: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    """Split on both limits: at most MAX_ITEMS and MAX_CHARS of prompt JSON."""
    out: list[list[dict[str, Any]]] = []
    current: list[dict[str, Any]] = []
    size = 0
    for record in records:
        cost = record_chars(record)
        if current and (len(current) >= MAX_ITEMS or size + cost > MAX_CHARS):
            out.append(current)
            current = []
            size = 0
        current.append(record)
        size += cost
    if current:
        out.append(current)
    return out


def _confirmed(history: list[str]) -> bool:
    return any(verdict in {"EXECUTED", "EXECUTABLE"} for verdict in history)


async def score_records(
    model: Any,
    records: list[dict[str, Any]],
    *,
    prompt: str | None = None,
    cache: Any | None = None,
) -> dict[str, dict[str, Any]]:
    """Ask the model for a score per record; validated, clamped, cached.

    ``records`` entries carry ``id``, ``order_mode`` and ``prompt`` (the payload
    shown to the model). Without an explicit ``prompt`` the evidence list is
    chosen by order mode (direct vs second). A record without a ``fallback``
    stays missing when the model is silent, so the caller can retry it instead
    of freezing a local guess.
    Returns a map ``id -> {score, band, reason, source}``.
    """
    results: dict[str, dict[str, Any]] = {}
    grouped: dict[str, list[tuple[dict[str, Any], str]]] = {}
    for record in records:
        record_id = str(record.get("id") or "")
        if not record_id:
            continue
        chosen = prompt or prompt_for(record)
        key = fingerprint(
            RUBRIC_VERSION,
            chosen,
            record_chars(record),
            json.dumps(record["prompt"], sort_keys=True, ensure_ascii=False),
        )
        if cache is not None:
            cached = cache.get("score", key)
            if isinstance(cached, dict) and "score" in cached:
                results[record_id] = dict(cached)
                continue
        record["_key"] = key
        grouped.setdefault(chosen, []).append((record, key))

    for chosen, entries in grouped.items():
        for chunk in batches([record for record, _ in entries]):
            payload = {
                "rubric_version": RUBRIC_VERSION,
                "candidates": [record["prompt"] for record in chunk],
            }
            try:
                with llm_stage("scoring"):
                    data = await model.complete_json(RUBRIC + "\n" + chosen, json.dumps(payload, ensure_ascii=False))
            except Exception:  # noqa: BLE001 - the prior is best effort
                data = {}
            raw_scores = data.get("scores") if isinstance(data, dict) else None
            by_id: dict[str, dict[str, Any]] = {}
            if isinstance(raw_scores, list):
                for item in raw_scores:
                    if not isinstance(item, dict):
                        continue
                    item_id = str(item.get("slice_id") or item.get("candidate_id") or "")
                    score = clamp_score(item.get("score"))
                    if not item_id or score is None:
                        continue
                    reason = str(item.get("reason") or "")[:MAX_REASON]
                    by_id[item_id] = {
                        "score": score,
                        "band": str(item.get("band") or band_of(score)),
                        "reason": reason,
                        "source": "llm",
                    }
            for record in chunk:
                record_id = str(record.get("id") or "")
                value = by_id.get(record_id)
                if value is None:
                    fallback = record.get("fallback")
                    if not isinstance(fallback, dict):
                        continue
                    score = clamp_score(fallback.get("score")) or 0
                    value = {
                        "score": score,
                        "band": band_of(score),
                        "reason": str(fallback.get("reason") or "model returned no score; local prior kept"),
                        "source": "local_prior",
                    }
                results[record_id] = value
                if cache is not None and record_id in by_id:
                    cache.put("score", str(record.get("_key") or ""), value)
    return results


def confirmed_result() -> dict[str, Any]:
    return {
        "score": CONFIRMED_SCORE,
        "band": "confirmed",
        "reason": "this site already executed in an earlier run",
        "source": "confirmed",
    }


PAIRING_PROMPT = """You are pairing one proven database read with candidate write slices of a PHP
web application. The read side was already proven: the page loads, the read statements ran, and
the rows below are what they returned. A candidate is a write slice the injection agent could
perform. The injection agent verifies every candidate for real, so a wrong keep only costs a
retry; a wrongly excluded candidate is lost.

Treat a request-to-write slice and a database-read-to-write slice the same way: both perform an
application write. A database-read-to-write slice copies data from another table first, so it can
feed the read only if that source table is populated by some other write.

The direction is fixed and never reversed: the proven read position is the target, and every
candidate is judged by whether it can write the payload into the column that read page renders.
The read position is not matched against whatever a candidate happens to read: a copy-style write
that reads a source table is only one hop, and it carries the payload only when an earlier write
put the payload into that source table. A write slice that merely writes the same table the read
page queries, or edits a row the read page also selects, is not thereby the write that delivers
the payload: keep it only if the column it sets is the rendered one, or if it fills the source
the next hop reads.

The payload is placed by one hop and carried forward by the next. When the read side carries
``previous_slice``, that is the actual slice: its ``dataflow`` nodes are the authority on where the
payload enters and which field it ends in. ``payload_position`` is the previous judge's
transcription of that data flow: a hint, not the authority, so trust ``previous_slice`` and its
``dataflow`` when the transcription disagrees. Use either to bound the data flow, not as an exact
column name: say where this write
places the payload (``payload_field``) and where it takes it from (``consumes``); a description
such as "the option value the plugin reads its settings from" is enough. Do not exclude a
candidate merely because the SQL is dynamic or the exact column is not visible; but do exclude a
candidate that clearly writes a different table or field than the description names (a slice that
writes a post column cannot fill the plugin's settings option). Exclude only when
the source provably writes a value that cannot reach that field. In a chain, hop 0 is the write that enters
the payload, middle hops move it forward, and the last hop sets the rendered column. Never start a
chain from a slice that writes the read table directly when the payload enters through another
table: such a slice can only be the last hop, and only if the column it sets is the rendered one.

A written column can be assembled from several database-read values (for example an option
prefix or suffix concatenated with a copied column). Each of those read values is a valid entry
for the payload: a write that fills that option or row feeds this column too, and its member
must not be dismissed as mere wrapping. When ``candidate_write.read_flows`` is present it lists
each read statement with its own path to the sink; the consumed source may be any of them.

A write reaches the read in two equally valid shapes:
  UPDATE an existing row the read selects, setting the rendered column;
  INSERT a new row into the read table that sets the rendered column.
The trigger usually proves reachability with an UPDATE on a row it can edit; the injection agent
may instead INSERT a new row. Both count as a direct write. Never lower a score because a
candidate creates a new row, or because it does not modify the exact row the read proved. Judge
reachability of the rendered column, not identity of the row. A read whose WHERE pins a specific
row (for example ``ID = 1``) is not a constraint either: trigger UPDATE followed by inject INSERT
is the normal shape, so do not downrank an INSERT because the pinned row would not be the new row.
The 65-80 INSERT band is for missing status or ownership columns the candidate does not set, never
for a WHERE that names a row.

For every candidate reply with JSON only:
{"candidates":[{"slice_id":"...","decision":"keep|exclude","score":0,"reason":"one short sentence","payload_field":"where this write places the payload, in natural language","consumes":"where this write takes the payload from, in natural language","consumes_sql":"when candidate_write.declared_sql is present, the exact read SQL line the payload comes through, copied from that list"}]}

When ``candidate_write.declared_sql`` is present the write copies from the database: name
``consumes_sql`` by copying the read line the payload actually comes through, so the next hop is
anchored to that statement rather than to a free-form description. ``candidate_write.dataflow``
lists the slice's own nodes from read to sink: follow it to see which value reaches the written
field, and anchor ``consumes_sql`` on the read statement that feeds it, not on a request parameter
that merely appears in ``params``.

Score is the feasibility of this write reaching the read's rendered column:
90-100 UPDATE of a row the read selects, setting the rendered column
80-95  INSERT into the read table that sets the rendered column, and the read's WHERE/ORDER
       can plausibly select the new row
65-80  INSERT into the read table setting the rendered column, but the row's visibility depends
       on columns the candidate does not set (status flags, ownership or relationship rows,
       visibility state)
45-65  writes a child, description or meta table of the read table
30-44  writes the read table but only a column the sink does not render
0-29   writes a different table, or only a constant or counter value

Input filtering lowers the score, but only on the payload's own field. When the source shows the
field that receives the payload being filtered, escaped, encoded, validated or type-cast before
it reaches the write, subtract points inside its band (a 90-100 candidate with such a filter
becomes 65-80) and name the filter in the reason. Filtering on another parameter of the same
request, on a value that does not carry the payload, or on a hop that does not receive it must
not lower the score, and an unknown filter is not evidence: when the source does not show the
filter, keep the score. In a chain only the hop that receives the payload is judged this way.

Exclude a candidate only when the statement provably:
- writes a different table than the read renders from;
- writes only columns that cannot reach the rendered column (for example it writes a
  credential column while the sink renders a message column);
- writes a value that cannot carry the payload (a constant, a numeric counter).
Do not exclude, and do not score below 45, for: INSERT instead of UPDATE, a new row instead of
the proved row, an unknown status flag or relationship link the candidate does not set, a missing SQL
line, dynamic table names, or columns assembled at runtime. Keep those and score them lower; the
injection agent verifies for real. When unsure, keep it. Do not favour a candidate because of its
order in the list.
"""


PAIRING_RECURSIVE_PROMPT = """You are finding the write that fills the source a proven read-to-write slice consumes.

``proven_read`` is a read-to-write slice: it reads a value from the database and writes that value
into the page or a table. It is not the final read page, so the rendered column is not the target
here. The target is the field this slice consumes: the column its own read statement returns and
its write uses. ``proven_read.previous_slice`` is the actual slice; its ``dataflow`` nodes show
which read feeds the written value, and ``executed_sql`` lists the statements it runs.

The consumed field is not limited to a main column: when the written value is assembled from
several database-read values (for example an option prefix or suffix concatenated with a copied
column), every one of those read values is a valid target for the payload. A predecessor that
fills such an option or row feeds the slice too; do not dismiss a concatenated member as mere
wrapping. When ``previous_slice.read_flows`` is present it lists each read statement with its own
path to the sink; the target may be any of them.

A candidate is a write slice. Keep it only when its write can put the payload into that consumed
field (the table, option or row the read statement reads). A candidate that instead writes the
final rendered column of the original read page is not the predecessor of this slice: it would
compete with the last hop, so exclude it here unless it also writes the consumed field.

The candidate's own source matters: when a candidate is itself a read-to-write slice, it cannot
be the entry of the chain (the payload cannot already be in the database); exclude it. The entry
is a slice whose write takes the payload from a request.

Reply with JSON only:
{"candidates":[{"slice_id":"...","decision":"keep|exclude","score":0,"reason":"one short sentence","payload_field":"where this write places the payload","consumes":"where the payload comes from"}]}

Score is how directly this write feeds the consumed field:
90-100 writes the exact table/option and column the slice reads
70-89  writes the same table or option, column not visible in the slice
45-69  writes a table the slice reads only indirectly (meta, child, relationship)
0-44   writes a different table or field, or only a value that cannot reach the consumed field

Exclude a candidate only when its statement provably writes a different table or field than the
one the slice consumes. Dynamic names, invisible SQL, or a missing statement are not proof: keep
and score lower. Do not favour a candidate because of its order in the list.
"""


PAIRING_TIE_PROMPT = """You are re-examining candidates that the first pass scored the same, because a tie
hides real differences. Each candidate below carries the exact SQL it executes when the slice has
one, a source window around its sink, and the proven read statement with the rows it returned.

Distinguish the candidates by evidence that the write actually reaches the column the read page
renders, and that the write path can carry a payload. The read position is fixed; a candidate is
not better because the read page happens to query a table it writes. Look at:
- which table and columns the statement writes, including prepared statements and bound values;
- how the values reach the statement (request input straight into SQL vs. escaped, cast, or bound
  as a parameter) as the source window shows it;
- whether the written row can be selected by the read's WHERE/ORDER, including columns the slice
  leaves unset;
- whether the field that receives the payload is filtered, escaped or cast before the write;
  that lowers the score, but only on that field, never on another parameter of the request;
- whether the same application page, module, or code path performs the write the slice names.

Reply with JSON only:
{"candidates":[{"slice_id":"...","decision":"keep|exclude","score":0,"reason":"one short sentence"}]}

Give different scores where the evidence differs, staying inside the same bands as the first pass.
A gap of a few points is enough; do not invent a difference that the evidence does not show.
Never lower a score because a candidate INSERTs a new row instead of UPDATEing the proved row.
Do not exclude a candidate that is merely less likely; exclude only when its statement provably
cannot reach the rendered column.
"""


async def judge_records(
    model: Any,
    records: list[dict[str, Any]],
    *,
    prompt: str,
    cache: Any | None = None,
) -> dict[str, dict[str, Any]]:
    """One call (per batch) that excludes or scores each pairing candidate.

    ``records`` carry ``id``, ``prompt`` (the evidence shown to the model) and
    an optional ``_key`` for the cache.  A record the model leaves out is not
    invented: it stays missing so the caller can decide, and an excluded
    candidate is never turned back into a keep here.
    """

    results: dict[str, dict[str, Any]] = {}
    pending: list[dict[str, Any]] = []
    for record in records:
        record_id = str(record.get("id") or "")
        if not record_id:
            continue
        key = str(record.get("_key") or "")
        if cache is not None and key:
            cached = cache.get("judge", key)
            if isinstance(cached, dict) and "decision" in cached:
                results[record_id] = dict(cached)
                continue
        pending.append(record)

    for chunk in batches(pending):
        payload = {
            "rubric_version": RUBRIC_VERSION,
            "candidates": [record["prompt"] for record in chunk],
        }
        try:
            with llm_stage("pairing"):
                data = await model.complete_json(
                    prompt, json.dumps(payload, ensure_ascii=False)
                )
        except Exception:  # noqa: BLE001 - a silent model keeps the caller's default
            data = {}
        raw_items = data.get("candidates") if isinstance(data, dict) else None
        by_id: dict[str, dict[str, Any]] = {}
        if isinstance(raw_items, list):
            for item in raw_items:
                if not isinstance(item, dict):
                    continue
                item_id = str(item.get("slice_id") or item.get("candidate_id") or "")
                decision = str(item.get("decision") or "").strip().lower()
                if decision not in {"keep", "exclude"}:
                    decision = "keep" if (clamp_score(item.get("score")) or 0) >= 30 else "exclude"
                score = clamp_score(item.get("score"))
                if not item_id or score is None:
                    continue
                value = {
                    "decision": decision,
                    "score": score,
                    "band": band_of(score),
                    "reason": str(item.get("reason") or "")[:MAX_REASON],
                    "payload_field": str(item.get("payload_field") or "")[:MAX_REASON],
                    "consumes": str(item.get("consumes") or "")[:MAX_REASON],
                    "consumes_sql": str(item.get("consumes_sql") or "")[:MAX_REASON],
                    "source": "llm",
                }
                by_id[item_id] = value
        for record in chunk:
            record_id = str(record.get("id") or "")
            found = by_id.get(record_id)
            if found is None:
                continue
            results[record_id] = found
            key = str(record.get("_key") or "")
            if cache is not None and key:
                cache.put("judge", key, found)
    return results
