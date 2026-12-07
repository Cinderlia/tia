"""Vulnerability reports.

A report is written the moment an agent confirms something: confirmed
first-order, confirmed second-order, or a second-order candidate that only the
database path could trigger (no HTTP request was proven to store the value).
All fields come from the case notes, so no model call is involved.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode

from tia.cap.placeholders import fill
from tia.inf.reports import _safe, reports_root

KIND_TITLES = {
    "first_order": "Confirmed first-order XSS",
    "first_order_sqli": "Confirmed SQL injection",
    "second_order": "Confirmed second-order XSS",
    "second_order_db_only": "Potential second-order XSS (database path only)",
}


def _notes(store: Any, case_id: str) -> dict[str, Any]:
    row = store.get_case(case_id)
    if row is None:
        return {}
    import json

    try:
        loaded = json.loads(row.get("notes") or "{}")
    except ValueError:
        return {}
    return loaded if isinstance(loaded, dict) else {}


def _account(notes: dict[str, Any]) -> str:
    return str(notes.get("account") or os.environ.get("TIA_ACCOUNT") or "anonymous (no login)")


def _sink(notes: dict[str, Any]) -> str:
    if str(notes.get("sink_class") or "") == "sqli":
        file = str(notes.get("sink_file") or "").strip()
        line = notes.get("probe_line")
        if file and line:
            return f"{file}:{line}"
    read_sink = str(notes.get("read_sink") or "").strip()
    if read_sink:
        return read_sink
    sink = str(notes.get("sink") or "").strip()
    if sink:
        return sink
    file = str(notes.get("sink_file") or "").strip()
    if file:
        return file
    probe = notes.get("read_target")
    if isinstance(probe, dict) and probe.get("file"):
        return f"{probe['file']}:{probe.get('line') or '?'}"
    return "unknown"


def _request(notes: dict[str, Any]) -> tuple[str, str]:
    """Return (short label, markdown detail) for the request that stores the value."""

    request = notes.get("request")
    if isinstance(request, dict) and request.get("action"):
        method = str(request.get("method") or "POST").upper()
        url = str(request["action"])
        carrier = str(request.get("carrier") or "")
        payload = _payload(notes)
        detail = f"{method} {url}"
        if carrier:
            detail += f" — parameter `{carrier}` = `{payload}`"
        extras = request.get("extras")
        if isinstance(extras, dict) and extras:
            detail += f" (other parameters: {', '.join(f'`{name}`' for name in extras)})"
        return f"{method} {url} parameter {carrier}".strip(), detail
    entry = notes.get("entry")
    if isinstance(entry, dict) and entry.get("url"):
        method = str(entry.get("method") or "post").upper()
        url = str(entry.get("url"))
        field = str(entry.get("field") or entry.get("param") or "")
        payload = _payload(notes)
        detail = f"{method} {url}"
        if field:
            detail += f" — field `{field}` = `{payload}`"
        return f"{method} {url} field {field}", detail
    base = str(notes.get("base_url") or "")
    form = notes.get("form")
    if isinstance(form, dict) and form.get("action"):
        method = str(form.get("method") or "post").upper()
        url = str(form["action"])
        field = str(notes.get("param") or notes.get("source_param") or "")
        payload = _payload(notes)
        fields = list(form.get("fields") or [])
        detail = f"{method} {url}"
        if field:
            detail += f" — field `{field}` = `{payload}`"
        if fields:
            detail += f" (form fields: {', '.join(f'`{name}`' for name in fields)})"
        return f"{method} {url} field {field}", detail
    template = notes.get("payload_request") or notes.get("request_template")
    if isinstance(template, dict) and template.get("url"):
        method = str(template.get("method") or "POST").upper()
        url = str(template["url"])
        payload = _payload(notes)
        bearing = [
            str(name)
            for part in ("query", "params")
            for name, value in (template.get(part) or {}).items()
            if "{{PAYLOAD" in str(value)
        ]
        fields = [
            str(name)
            for part in ("query", "params")
            for name in (template.get(part) or {})
        ]
        detail = f"{method} {url}"
        if bearing:
            detail += f" — field `{bearing[0]}` = `{payload}`"
        if fields:
            detail += f" (request fields: {', '.join(f'`{name}`' for name in fields)})"
        return f"{method} {url} field {bearing[0] if bearing else ''}", detail
    probe = notes.get("probe")
    if isinstance(probe, dict) and probe.get("targets"):
        return f"direct DB write ({base})", f"no HTTP request used; see the SQL below (page {base})"
    return f"(none) {base}".strip(), "no request recorded"


def _request_key(notes: dict[str, Any]) -> str:
    """Stable identity of the request endpoint, without the payload or the tag."""

    request = notes.get("request")
    if isinstance(request, dict) and request.get("action"):
        method = str(request.get("method") or "POST").upper()
        return f"{method} {str(request['action']).split('?', 1)[0]}"
    for name in ("payload_request", "request_template"):
        raw = notes.get(name)
        if isinstance(raw, dict) and raw.get("url"):
            method = str(raw.get("method") or "POST").upper()
            return f"{method} {str(raw['url']).split('?', 1)[0]}"
    entry = notes.get("entry")
    if isinstance(entry, dict) and entry.get("url"):
        return f"{str(entry.get('method') or 'POST').upper()} {str(entry['url']).split('?', 1)[0]}"
    form = notes.get("form")
    if isinstance(form, dict) and form.get("action"):
        return f"{str(form.get('method') or 'POST').upper()} {str(form['action']).split('?', 1)[0]}"
    label, _ = _request(notes)
    return label.split(" field ", 1)[0]


def _storage(notes: dict[str, Any]) -> str:
    written = notes.get("payload_write_sql")
    hop_targets = [
        item
        for item in notes.get("hop_write_targets") or []
        if isinstance(item, dict) and item.get("table")
    ]
    payload = _payload(notes)
    tag = str(notes.get("attempt_tag") or notes.get("payload_tag") or "")

    def _carrier(entry: Any, columns: list[str]) -> str:
        write = entry.get("write") if isinstance(entry, dict) else None
        rows = (write or {}).get("rows") or []
        for index, name in enumerate(columns):
            for row in rows:
                if isinstance(row, (list, tuple)) and index < len(row):
                    value = str(row[index])
                    if (payload and payload in value) or (tag and tag in value):
                        return name
        return ""

    if len(hop_targets) > 1:
        last_table = str(hop_targets[-1]["table"])
        last_carrier = ""
        if isinstance(written, list):
            for entry in written:
                write = entry.get("write") if isinstance(entry, dict) else None
                if isinstance(write, dict) and str(write.get("table")) == last_table:
                    last_carrier = _carrier(
                        entry, [str(name) for name in write.get("columns") or []]
                    )
        parts: list[str] = []
        for item in hop_targets:
            columns = [str(name) for name in item.get("columns") or []]
            carrier = (
                last_carrier
                if item["table"] == last_table and last_carrier
                else (columns[0] if columns else "")
            )
            parts.append(
                f"`{item['table']}`.`{carrier}`" if carrier else f"`{item['table']}`"
            )
        return " → ".join(parts)
    if isinstance(written, list):
        for entry in written:
            write = entry.get("write") if isinstance(entry, dict) else None
            if isinstance(write, dict) and write.get("table"):
                columns = [str(name) for name in (write.get("columns") or [])]
                rows = write.get("rows") or []
                payload = _payload(notes)
                carrier = ""
                for index, name in enumerate(columns):
                    for row in rows:
                        if isinstance(row, (list, tuple)) and index < len(row):
                            value = str(row[index])
                            if payload and payload in value:
                                carrier = name
                                break
                    if carrier:
                        break
                if carrier:
                    return f"`{write['table']}`.`{carrier}`"
                if columns:
                    return f"`{write['table']}`.`{columns[0]}`"
                return f"`{write['table']}`"
    target = notes.get("payload_target") or notes.get("target")
    if isinstance(target, dict) and target.get("table"):
        columns = target.get("columns") or []
        return f"`{target['table']}`.`{target.get('column') or columns}`"
    table = str(notes.get("table") or "")
    constraints = notes.get("payload_constraints")
    if table and isinstance(constraints, dict) and constraints.get("column"):
        return f"`{table}`.`{constraints['column']}`"
    if table:
        return f"`{table}`"
    return "(not recorded)"


def _sql(notes: dict[str, Any]) -> str:
    probe = notes.get("probe")
    if isinstance(probe, dict):
        statements = [str(item) for item in probe.get("statements") or [] if item]
        if len(statements) > 1:
            return ";\n".join(statements)
        if probe.get("sql"):
            return str(probe["sql"])
    attempts = [item for item in notes.get("attempts") or [] if isinstance(item, dict)]
    payload = _payload(notes)
    first: list[str] = []
    for attempt in attempts:
        statements = [str(sql) for sql in attempt.get("statements") or [] if sql]
        if not statements:
            continue
        if payload and any(payload in sql for sql in statements):
            return ";\n".join(statements)
        if not first:
            first = statements
    if first:
        return ";\n".join(first)
    blind = notes.get("blind")
    if isinstance(blind, dict):
        detail = blind.get("detail") or {}
        for value in detail.values():
            if isinstance(value, dict):
                statements = [str(sql) for sql in value.get("statements") or [] if sql]
                if statements:
                    return ";\n".join(statements)
    insert = notes.get("insert_sql")
    if insert:
        return str(insert)
    return ""


def _injection_point(notes: dict[str, Any]) -> str:
    request = notes.get("request")
    if isinstance(request, dict) and request.get("action"):
        method = str(request.get("method") or "POST").upper()
        carrier = str(request.get("carrier") or "")
        url = str(request["action"])
        if carrier:
            return f"`{carrier}` parameter of {method} {url}"
    field = str(notes.get("param") or notes.get("source_param") or "")
    params = [str(name) for name in notes.get("params") or [] if name]
    if not field and params:
        field = params[0]
    context = str(notes.get("context") or "")
    if field and context:
        return f"parameter `{field}` ({context} context)"
    if field:
        return f"parameter `{field}`"
    return "(not recorded)"


def _read_request(notes: dict[str, Any]) -> str:
    target = notes.get("read_target")
    url = str(notes.get("read_url") or "")
    if not url:
        execution = notes.get("execution")
        if isinstance(execution, dict):
            url = str(execution.get("final_url") or "")
    url = url or str(notes.get("base_url") or "")
    if isinstance(target, dict) and target.get("file"):
        return f"GET {url} (reads `{target['file']}:{target.get('line') or '?'}`)"
    return f"GET {url}" if url else "(not recorded)"



def _reproduction_section(notes: dict[str, Any], kind: str) -> list[str]:
    """The recorded steps a person follows to reproduce the finding."""
    if kind not in {"second_order", "second_order_db_only"}:
        return []
    account = _account(notes)
    payload = _payload(notes)
    steps: list[str] = []

    read_probe = notes.get("i0_5_read_probe")
    read_probe_url = (
        str(read_probe.get("url") or "") if isinstance(read_probe, dict) else ""
    )
    read_url = str(
        notes.get("read_url") or read_probe_url or notes.get("verify_url") or ""
    )
    raw_read_sql = notes.get("read_sql")
    if isinstance(raw_read_sql, list):
        read_sql = "; ".join(str(item) for item in raw_read_sql if str(item).strip())
    else:
        read_sql = str(raw_read_sql or "").strip()
    target = notes.get("read_target")
    if read_url:
        step = f"Open the read page as `{account}`: `GET {read_url}`."
        if isinstance(target, dict) and target.get("file"):
            step += f" The read point is `{target['file']}:{target.get('line') or '?'}`."
        steps.append(step)
    elif isinstance(target, dict) and target.get("file"):
        steps.append(
            "Open the read page (no URL was recorded for this run); "
            f"the read point is `{target['file']}:{target.get('line') or '?'}`."
        )
    if read_sql and steps:
        steps.append("   The page executes:\n\n   ```sql\n   " + read_sql + "\n   ```")

    template = notes.get("payload_request") or notes.get("request_template")
    if isinstance(template, dict) and template.get("url"):
        method = str(template.get("method") or "POST").upper()
        url = str(template.get("url") or "")
        query = {
            str(key): fill(str(value), payload)[0]
            for key, value in (template.get("query") or {}).items()
        }
        body = {
            str(key): fill(str(value), payload)[0]
            for key, value in (template.get("params") or {}).items()
        }
        bits = [f"Send the payload as `{account}`: `{method} {url}`"]
        if query:
            bits.append("query " + ", ".join(f"`{key}={value}`" for key, value in query.items()))
        if body:
            bits.append("body " + ", ".join(f"`{key}={value}`" for key, value in body.items()))
        steps.append(". ".join(bits) + ".")
    elif payload:
        steps.append(f"The payload stored in this run is `{payload}`.")

    written = notes.get("payload_write_sql")
    for entry in written if isinstance(written, list) else []:
        if not isinstance(entry, dict):
            continue
        sql = str(entry.get("sql") or "").strip()
        if not sql:
            continue
        block = "   The application executed:\n\n   ```sql\n   " + sql + "\n   ```"
        if entry.get("last_insert_id"):
            block += f"\n   (last insert id {entry['last_insert_id']})"
        steps.append(block)

    for item in _constraints(notes):
        requirement = str(item.get("requirement") or item.get("constraint") or "").strip()
        if not requirement:
            requirement = (
                f"`{item.get('table') or '?'}`.`{item.get('column') or '?'}` "
                f"must equal `{item.get('value')}`"
            )
        url = str(item.get("url") or "")
        method = str(item.get("method") or "GET").upper()
        values = item.get("values") if isinstance(item.get("values"), dict) else {}
        used = str(item.get("account") or "")
        bits = [f"Satisfy the extra condition through the application: {requirement}"]
        if url:
            request = f"`{method} {url}`"
            if values:
                request += " with " + ", ".join(f"`{key}={value}`" for key, value in values.items())
            bits.append(request)
        if used:
            bits.append(f"account `{used}`")
        steps.append(". ".join(bits) + ".")
        probe = item.get("probe")
        queries = probe.get("queries") if isinstance(probe, dict) else None
        for query in queries if isinstance(queries, list) else []:
            if not isinstance(query, dict) or not query.get("sql"):
                continue
            block = "   The application executed:\n\n   ```sql\n   " + str(query["sql"]) + "\n   ```"
            if query.get("affected_rows") is not None:
                block += f"\n   (affected rows {query['affected_rows']})"
            steps.append(block)

    cleanup = notes.get("cleanup")
    if isinstance(cleanup, dict):
        steps.append(
            "Cleanup removed the rows this run created "
            f"(residue {cleanup.get('residue')}, tag `{cleanup.get('tag')}`)."
        )

    if not steps:
        return []
    lines = ["", "## Reproduction", ""]
    number = 0
    for step in steps:
        if step.startswith("   "):
            lines.append(step)
        else:
            number += 1
            lines.append(f"{number}. {step}")
    return lines


def _constraints(notes: dict[str, Any]) -> list[dict[str, Any]]:
    """Branch conditions that must hold for the read path to return the row."""

    steps = notes.get("constraint_steps")
    if isinstance(steps, list):
        found = [item for item in steps if isinstance(item, dict)]
        if found:
            return found
    legacy = notes.get("constraints")
    if isinstance(legacy, list):
        return [item for item in legacy if isinstance(item, dict)]
    return []


def _replay_url(item: dict[str, Any]) -> str:
    replay = item.get("replay")
    if isinstance(replay, dict):
        return str(replay.get("url") or (replay.get("urls") or [""])[0] or "")
    return str(item.get("replay_url") or "")


def _replay_params(item: dict[str, Any]) -> dict[str, Any]:
    replay = item.get("replay")
    if not isinstance(replay, dict):
        return {}
    attempts = replay.get("attempts")
    if isinstance(attempts, list):
        for attempt in reversed(attempts):
            if isinstance(attempt, dict) and attempt.get("params"):
                return dict(attempt["params"])
    return {}


def _params_hint(params: dict[str, Any]) -> str:
    shown: list[str] = []
    for name, value in params.items():
        if name.lower() == "formid":
            shown.append("`formid=(your session token)`")
        else:
            shown.append(f"`{name}={value}`")
    return ", ".join(shown)


def _payload(notes: dict[str, Any]) -> str:
    payload = str(notes.get("payload") or "")
    if payload:
        return payload
    attempts = notes.get("attempts") or []
    for attempt in reversed(attempts):
        if attempt.get("executable") and attempt.get("payload"):
            return str(attempt["payload"])
    for attempt in reversed(attempts):
        if attempt.get("payload"):
            return str(attempt["payload"])
    blind = notes.get("blind")
    if isinstance(blind, dict):
        detail = blind.get("detail") or {}
        for value in detail.values():
            if isinstance(value, dict) and value.get("true_payload"):
                return str(value["true_payload"])
    return ""


def _entry_pairs(entry: dict[str, Any], field: str, payload: str) -> list[tuple[str, str]]:
    raw_fields = entry.get("fields")
    names = [str(name) for name in raw_fields] if isinstance(raw_fields, (dict, list)) else []
    if field and field not in names:
        names.append(field)
    pairs: list[tuple[str, str]] = []
    for name in names:
        if name == field:
            pairs.append((name, payload))
        elif name.lower() in {"submit", "btnsubmit", "login", "go"}:
            pairs.append((name, "1"))
        else:
            pairs.append((name, ""))
    return pairs



def _constraint_section(notes: dict[str, Any], kind: str) -> list[str]:
    """Extra SQL requirements (branch conditions) and how the run satisfied them."""
    if kind not in {"second_order", "second_order_db_only"}:
        return []
    constraints = _constraints(notes)
    if not constraints:
        return []
    lines = [
        "",
        "## Additional SQL requirements",
        "",
        "The payload alone is not enough: the read path only returns the row when these "
        "database conditions hold. They are part of the reachability, not of the payload.",
        "",
    ]
    for index, item in enumerate(constraints, 1):
        table = item.get("table") or "?"
        column = item.get("column") or "?"
        value = item.get("value")
        raw_predicate = str(item.get("predicate") or "").strip()
        predicate = raw_predicate.splitlines()[0][:160] if raw_predicate else ""
        line = f"{index}. `{table}`.`{column}` must equal `{value}`"
        if predicate:
            line += f" — `{predicate}`"
        lines.append(line)

    satisfied = [
        item
        for item in constraints
        if (
            isinstance(item.get("replay"), dict)
            and item["replay"].get("confirmed")
        )
        or (
            isinstance(item.get("probe"), dict)
            and item["probe"].get("executed")
        )
    ]
    if satisfied:
        lines += [
            "",
            "### How this run satisfied them (through the application, not direct SQL)",
            "",
        ]
        for item in satisfied:
            table = item.get("table") or "?"
            column = item.get("column") or "?"
            request = item.get("request")
            request = request if isinstance(request, dict) else {}
            url = str(request.get("url") or item.get("action") or _replay_url(item) or "")
            values = request.get("params")
            if not isinstance(values, dict):
                values = item.get("values") if isinstance(item.get("values"), dict) else {}
            account = str(
                request.get("account_label")
                or item.get("account")
                or item.get("replay_account")
                or ""
            )
            raw_probe: Any = item.get("probe")
            probe: dict[str, Any] = raw_probe if isinstance(raw_probe, dict) else {}
            queries = len(
                [q for q in (probe.get("queries") or []) if isinstance(q, dict)]
            )
            raw_replay: Any = item.get("replay")
            replay: dict[str, Any] = raw_replay if isinstance(raw_replay, dict) else {}
            for attempt in replay.get("attempts") or []:
                if isinstance(attempt, dict):
                    queries += int(attempt.get("queries") or 0)
            bits = [f"`{table}`.`{column}` = `{item.get('value')}`"]
            if url:
                method = str(request.get("method") or "GET").upper()
                hint = _params_hint(values) if values else ""
                bits.append(f"request `{method} {url}`" + (f" with {hint}" if hint else ""))
            if account:
                bits.append(f"account `{account}`")
            if queries:
                bits.append(f"probe matched {queries} executed statement(s)")
            if replay.get("observed") is not None:
                bits.append(f"database confirmed the column equals `{item.get('value')}`")
            lines.append("- " + "; ".join(bits) + ".")
    elif constraints:
        lines += [
            "",
            "The reproduction steps above list the request and the SQL recorded "
            "for each condition.",
        ]
    return lines


def _failure_section(notes: dict[str, Any]) -> list[str]:
    """Where the attempt stopped, and whether it was the attempt or the setup."""

    failure = notes.get("failure")
    if not isinstance(failure, dict) or not failure:
        return []
    kind = str(failure.get("kind") or "")
    label = (
        "configuration problem (no attempt could be formed)"
        if kind == "configuration"
        else "attempt failed (the request was sent and did not reach the sink)"
    )
    lines = [
        "",
        "## Failure",
        "",
        f"- Where: {failure.get('stage') or 'unknown'}",
        f"- Kind: {label}",
        f"- Verdict: `{failure.get('verdict') or ''}`",
    ]
    reason = str(failure.get("reason") or "").strip()
    if reason:
        lines.append(f"- Reason: {reason}")
    return lines


def _state_section(notes: dict[str, Any]) -> list[str]:
    """Rows and values the write path needed before it accepted the payload."""
    plan = notes.get("state_plan")
    if not isinstance(plan, dict) or plan.get("status") not in {"READY", "PARTIAL"}:
        return []
    prerequisites = [item for item in plan.get("prerequisites") or [] if isinstance(item, dict)]
    steps = [item for item in plan.get("steps") or [] if isinstance(item, dict)]
    if not prerequisites and not steps:
        return []
    lines = [
        "",
        "## State prerequisites",
        "",
        "The database refused the write until these facts held. They were resolved "
        "before the payload request was sent (or retried):",
        "",
    ]
    for item in prerequisites:
        table = item.get("table") or "?"
        column = item.get("column") or "?"
        value = item.get("value")
        source = item.get("source") or "?"
        confidence = item.get("confidence")
        line = f"- `{table}`.`{column}` = `{value}` (source: {source}"
        if confidence is not None:
            line += f", confidence: {confidence}"
        lines.append(line + ")")
    for step in steps:
        sql = str(step.get("sql") or "").strip()
        if sql:
            lines.append(f"- created a row: `{sql[:300]}`")
        elif step.get("request"):
            lines.append(f"- created a row through the application: `{step.get('request')}`")
    return lines


def _browser_params(params: dict[str, Any]) -> str:
    parts: list[str] = []
    for name, value in params.items():
        low = str(name).lower()
        if low == "formid":
            parts.append("formid=<session token>")
        elif low in {"tid", "id"}:
            parts.append(f"{name}=<id of the row you created>")
        else:
            parts.append(f"{name}={value}")
    return "&".join(parts)


def _verify_section(notes: dict[str, Any], kind: str) -> list[str]:
    """Steps a human can execute in a browser (URL, plus a form for POST)."""

    if kind == "first_order_sqli":
        request = notes.get("request")
        request = request if isinstance(request, dict) else {}
        url = str(request.get("action") or notes.get("base_url") or "")
        method = str(request.get("method") or "POST").lower()
        carrier = str(request.get("carrier") or "")
        payload = _payload(notes)
        raw_extras = request.get("extras")
        values = (
            {str(name): str(value) for name, value in raw_extras.items()}
            if isinstance(raw_extras, dict)
            else {}
        )
        lines = ["", "## Verify in a browser", ""]
        if not url or not carrier:
            return lines + ["- No request recorded for this finding."]
        if method == "get":
            base, _, query = url.partition("?")
            pairs = parse_qsl(query, keep_blank_values=True)
            replay: list[tuple[str, str]] = []
            replaced = False
            for name, value in pairs:
                if name == carrier:
                    replay.append((name, payload))
                    replaced = True
                else:
                    replay.append((name, value))
            if not replaced:
                replay.append((carrier, payload))
            for name, value in values.items():
                if name != carrier and not any(key == name for key, _ in replay):
                    replay.append((name, value))
            target = f"{base}?{urlencode(replay)}"
            lines.append(f"1. Open: {target}")
            step = 2
        else:
            lines += [
                "1. Open: " + url,
                "2. Submit this POST body:",
                "",
                "| Field | Value |",
                "| --- | --- |",
            ]
            lines += [f"| `{name}` | `{value}` |" for name, value in values.items()]
            lines.append(f"| `{carrier}` | `{payload}` |")
            step = 3
        lines.append(
            f"{step}. The payload becomes part of the SQL the page executes "
            "(see the statements above); the page itself may only show a database "
            "error or different rows."
        )
        return lines

    payload = _payload(notes)
    raw_entry = notes.get("entry")
    entry: dict[str, Any] = raw_entry if isinstance(raw_entry, dict) else {}
    if not entry:
        template = notes.get("payload_request") or notes.get("request_template")
        if isinstance(template, dict) and template.get("url"):
            values = {
                str(name): value
                for part in ("query", "params")
                for name, value in (template.get(part) or {}).items()
            }
            carrier = next(
                (name for name, value in values.items() if "{{PAYLOAD" in str(value)), ""
            )
            entry = {
                "url": template["url"],
                "method": template.get("method") or "get",
                "field": carrier,
                "fields": list(values),
            }
    verify_probe = notes.get("i0_5_read_probe")
    verify_probe_url = (
        str(verify_probe.get("url") or "") if isinstance(verify_probe, dict) else ""
    )
    url = str(
        entry.get("url")
        or notes.get("read_url")
        or verify_probe_url
        or notes.get("verify_url")
        or notes.get("base_url")
        or ""
    )
    method = str(entry.get("method") or "get").lower()
    field = str(entry.get("field") or entry.get("param") or "")
    lines = ["", "## Verify in a browser", ""]
    if kind == "second_order_db_only":
        lines += [
            "1. Run the SQL above against the target database.",
            f"2. Open: {_read_request(notes)}",
            "3. The page reflects the value (payload derived from the stored tag is in Evidence).",
        ]
        return lines
    if not url:
        return lines + ["- No URL recorded for this finding."]
    step = 1
    pairs = _entry_pairs(entry, field, payload) if payload else []
    if kind == "second_order" and payload:
        steps: list[str] = []
        for item in _constraints(notes):
            request = item.get("request")
            request = request if isinstance(request, dict) else {}
            action_url = str(
                request.get("url") or item.get("action") or _replay_url(item) or ""
            )
            if not action_url:
                continue
            raw_params: Any = request.get("params")
            if not isinstance(raw_params, dict):
                raw_values: Any = item.get("values")
                raw_params = raw_values if isinstance(raw_values, dict) else {}
            browser_values: dict[str, Any] = raw_params
            if not browser_values:
                browser_values = _replay_params(item)
            hint = _browser_params(browser_values)
            target = (
                f"{action_url}{'&' if '?' in action_url else '?'}{hint}"
                if hint
                else action_url
            )
            account = str(
                request.get("account_label") or item.get("account") or ""
            )
            who = f"As `{account}`, " if account else ""
            steps.append(
                f"{who}open the action request that satisfies "
                f"`{item.get('table')}`.`{item.get('column')}` = "
                f"`{item.get('value')}`: {target}"
            )
        target = url
        read_url = str(notes.get("read_url") or "")
        if read_url:
            # A second-order finding ends on the page that renders the value,
            # not on the endpoint that accepted the write.
            target = read_url
        elif method == "get" and pairs:
            query = "&".join(
                f"{quote(name)}={quote(value, safe='')}" for name, value in pairs
            )
            target = f"{url}{'&' if '?' in url else '?'}{query}"
        steps.append(f"Open: {target}")
        steps.append(
            "The read point named above renders the stored value; the browser run "
            "in Evidence records whether it executed."
        )
        return lines + [f"{index}. {step}" for index, step in enumerate(steps, 1)]
    raw_fields = entry.get("fields")
    recorded: dict[str, Any] = dict(raw_fields) if isinstance(raw_fields, dict) else {}
    plan = notes.get("request_plan")
    if isinstance(plan, dict):
        for name, value in (plan.get("model") or {}).items():
            if recorded.get(name) in (None, ""):
                recorded[name] = value
    if method == "get" and pairs:
        query = "&".join(f"{quote(name)}={quote(value, safe='')}" for name, value in pairs)
        target = f"{url}{'&' if '?' in url else '?'}{query}"
        lines += [f"{step}. Open: {target}"]
        step += 1
    elif method == "get":
        lines += [f"{step}. Open: {url}"]
        step += 1
    else:
        lines += [
            f"{step}. Open: {url}",
            f"{step + 1}. POST the form with:",
            "",
            "| Field | Value |",
            "| --- | --- |",
        ]
        step += 2
        for name, _value in pairs or [(field, payload)]:
            if name == field:
                shown = f"`{payload}`" if payload else "(empty)"
            elif name.lower() == "formid":
                shown = "(the token your session received on this page)"
            elif name in recorded and recorded[name] not in ("", None):
                shown = f"`{recorded[name]}`"
            else:
                shown = "(empty)"
            lines.append(f"| `{name}` | {shown} |")
        lines.append("")
    if kind == "second_order":
        for item in _constraints(notes):
            replay_url = _replay_url(item)
            if not replay_url:
                continue
            params = _browser_params(_replay_params(item))
            target = f"{replay_url}{'&' if '?' in replay_url else '?'}{params}" if params else replay_url
            account = str(item.get("account") or "")
            who = f"As `{account}`, " if account else ""
            lines.append(
                f"{step}. {who}open the approval/action request that satisfies "
                f"`{item.get('table')}`.`{item.get('column')}` = `{item.get('value')}`: {target}"
            )
            step += 1
        lines.append(f"{step}. Open the read page: {_read_request(notes)}")
        step += 1
    lines.append(f"{step}. The value is rendered at the sink above.")
    return lines


def _evidence(notes: dict[str, Any]) -> str:
    parts: list[str] = []
    tag = str(notes.get("attempt_tag") or notes.get("tag") or "")
    if tag:
        parts.append(f"tag `{tag}`")
    if notes.get("occurrence_count") is not None:
        parts.append(f"occurrences={notes['occurrence_count']}")
    best = notes.get("best")
    if isinstance(best, dict):
        parts.append(f"context={best.get('context_kind')}, reason={best.get('reason')}")
    if notes.get("tag_in_db") is not None:
        parts.append(f"tag_in_db={notes['tag_in_db']}")
    if notes.get("sql_probe_level"):
        parts.append(f"level={notes['sql_probe_level']}")
    blind = notes.get("blind")
    if isinstance(blind, dict) and blind.get("confirmed"):
        kind = str(blind.get("kind") or "differential")
        detail = blind.get("detail") or {}
        for value in detail.values():
            if not isinstance(value, dict):
                continue
            boolean = value.get("boolean")
            probe = boolean if isinstance(boolean, dict) else value
            if "bytes_delta" in probe:
                parts.append(f"blind {kind} differential (bytes_delta={probe['bytes_delta']})")
                break
    return ", ".join(parts) or "(see case report)"


def write_finding(
    store: Any,
    *,
    kind: str,
    case_id: str,
    notes: dict[str, Any],
    evidence_refs: list[str] | None = None,
) -> Path | None:
    """Write one finding file (idempotent) and append it to the findings index."""

    sink = _sink(notes)
    storage = _storage(notes)
    request_label, request_detail = _request(notes)
    # One finding per file + storage + request: the same value echoed on
    # several lines of one page is one vulnerability, not three.
    sink_file = sink.split(":", 1)[0]
    key = hashlib.sha1(
        "|".join([kind, sink_file, storage, _request_key(notes)]).encode("utf-8")
    ).hexdigest()[:8]

    directory = reports_root(store) / "vulnerabilities"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{kind}-{_safe(sink_file.replace('/', '-'))}-{key}.md"
    # Confirming the same vulnerability again refreshes the evidence (payload,
    # row id, constraint replay) instead of leaving the first run's snapshot.
    refreshed = path.exists()

    title = KIND_TITLES.get(kind, kind)
    lines = [
        f"# {title}",
        "",
        f"- Case: `{case_id}`",
        f"- Sink (trigger point): `{sink}`",
    ]
    code = str(notes.get("sink_code") or "").strip()
    if code:
        lines[-1] += f" — `{code}`"
    sql = _sql(notes)
    if kind == "first_order_sqli":
        lines.append(f"- Injection point: {_injection_point(notes)}")
    if kind == "second_order_db_only":
        lines.append(f"- Read request: {_read_request(notes)}")
    else:
        lines.append(f"- Injection request: {request_detail}")
    if kind not in {"first_order", "first_order_sqli"}:
        lines.append(f"- Storage (database field): {storage}")
    if sql:
        label = "Application SQL observed" if kind != "second_order_db_only" else "SQL executed"
        lines.append(f"- {label}:\n\n```sql\n{sql}\n```")
    if kind == "second_order":
        lines.append(f"- Read request: {_read_request(notes)}")
    lines += [
        f"- Account: {_account(notes)}",
        f"- Evidence: {_evidence(notes)}",
    ]
    if evidence_refs:
        lines.append(f"- Evidence refs: {', '.join(f'`{ref}`' for ref in evidence_refs)}")
    if kind == "second_order_db_only":
        lines += [
            "",
            "This value was written to the database directly (no HTTP request was confirmed to store it).",
        ]
    lines += _reproduction_section(notes, kind)
    lines += _failure_section(notes)
    lines += _constraint_section(notes, kind)
    lines += _state_section(notes)
    lines += _verify_section(notes, kind)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    if refreshed:
        return path

    index = reports_root(store) / "findings.md"
    if not index.exists():
        index.write_text(
            "# Confirmed vulnerabilities\n\n| # | Kind | Sink | Storage | Request | Account | Report |\n"
            "| --- | --- | --- | --- | --- | --- | --- |\n",
            encoding="utf-8",
        )
    existing = sum(
        1
        for line in index.read_text(encoding="utf-8").splitlines()
        if line.startswith("| ") and line.split(" | ")[0].strip("| ").isdigit()
    )
    row = (
        f"| {existing + 1} | {title} | `{sink}` | {storage} | {request_label} | {_account(notes)} "
        f"| [{path.name}](vulnerabilities/{path.name}) |\n"
    )
    with index.open("a", encoding="utf-8") as handle:
        handle.write(row)
    return path


def finding_first_order(store: Any, case_id: str) -> Path | None:
    notes = _notes(store, case_id)
    if not notes:
        return None
    kind = "first_order_sqli" if str(notes.get("sink_class") or "") == "sqli" else "first_order"
    return write_finding(store, kind=kind, case_id=case_id, notes=notes)


def finding_second_order(store: Any, case_id: str) -> Path | None:
    notes = _notes(store, case_id)
    if not notes:
        return None
    return write_finding(store, kind="second_order", case_id=case_id, notes=notes)


def finding_db_only(store: Any, case_id: str) -> Path | None:
    notes = _notes(store, case_id)
    if not notes:
        return None
    return write_finding(store, kind="second_order_db_only", case_id=case_id, notes=notes)
