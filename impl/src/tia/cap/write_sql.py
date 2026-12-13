"""Let the model write the SQL that stores a payload, with a payload placeholder.

The harness never guesses which column or row the payload belongs in. It hands the
model the executed read statement (captured by the SQL probe), the rows that read
returned, the table schema and the payload format; the model replies with one
INSERT/UPDATE whose payload value is written as ``{{PAYLOAD}}``. The local side only
renders the placeholder, and checks the statement against the structural rules
(single statement, allowed table/columns, WHERE on UPDATE).
"""

from __future__ import annotations

import json
import re
from typing import Any

import httpx

from tia.ad.llm import llm_stage
from tia.cap.llm_errors import classify_rejection, record_rejection
from tia.cap.sqlparse import WriteStatement, parse_write
from tia.schemas.envelope import ErrorCode, ToolError

PAYLOAD_MARK = "{{PAYLOAD}}"
ROW_MARK = "{{ROW_ID}}"

MAX_ROWS = 8
MAX_SQL_CHARS = 4_000

WRITE_PROMPT = """\
You write one SQL statement that stores a marker payload so the page renders it at
the sink below. Reply with JSON only: {"sql": "...", "column": "...", "reason": "..."}.

Rules:
- Reply with the column that receives the payload in "column": the column the sink
  prints. It must be one of the table columns below.
- Put {{PAYLOAD}} exactly once, unquoted, at the position where the payload value
  belongs; the harness substitutes a complete SQL literal (quotes included).
  Never write the payload yourself: it changes between attempts.
- Prefer an UPDATE of one row listed under RETURNED ROWS: that row is the one the
  read path already selects, so the sink will render the new value on the next read.
- Write the primary key value yourself, as a literal copied from RETURNED ROWS.
  Never invent or guess a key, and never use a placeholder. An integer key is bare,
  a text key is quoted.
- If RETURNED ROWS is empty, reply {"sql": "", "reason": "READ_PATH_NOT_PROVEN"}:
  writing blind cannot reach a sink with no read path, so the harness will look for
  the read path instead of writing.
- UPDATE must have a WHERE clause selecting the row named by the key. One statement
  only. No DDL, comments, semicolons inside the statement, or multiple statements.
- The sink expression uses $rows[N]; N is a 0-based index into READ COLUMN
  ORDER below. Write the payload into the column at that index.
"""


def _bad(message: str, hint: str = "") -> ToolError:
    return ToolError(ErrorCode.BAD_ARGS, message, hint=hint)


def _literal(value: Any) -> str:
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, (int, float)):
        return str(value)
    text = str(value)
    if text.upper() == "NOW()":
        return "NOW()"
    return "'" + text.replace("\\", "\\\\").replace("'", "\\'") + "'"


def render(template: str, *, payload: str, row_id: Any = None) -> str:
    """Substitute the markers with literals. The markers must occur once at most."""
    if template.count(PAYLOAD_MARK) != 1:
        raise _bad("the SQL template must contain {{PAYLOAD}} exactly once")
    if template.count(ROW_MARK) > 1:
        raise _bad("the SQL template may contain {{ROW_ID}} at most once")
    sql = template.replace(PAYLOAD_MARK, _literal(payload))
    if ROW_MARK in sql:
        if row_id is None:
            raise _bad("the SQL template needs {{ROW_ID}} but no row was returned")
        sql = sql.replace(ROW_MARK, _literal(row_id))
    return sql


def compile(
    template: str,
    *,
    table: str,
    columns: list[str],
    payload: str,
    row_id: Any = None,
) -> tuple[str, WriteStatement]:
    """Render and structurally check one write statement."""
    sql = render(template, payload=payload, row_id=row_id)
    statement = parse_write(sql)
    if statement.op not in ("insert", "update"):
        raise _bad("only INSERT and UPDATE are accepted here")
    if statement.table.lower() != table.lower():
        raise _bad(f"the statement writes {statement.table!r}, expected {table!r}")
    unknown = [name for name in statement.columns if name not in columns]
    if unknown:
        raise _bad(f"unknown columns: {', '.join(unknown)}")
    if statement.op == "update" and not statement.has_where:
        raise _bad("an UPDATE must have a WHERE clause")
    return sql, statement


_SELECT_LIST = re.compile(r"select\s+(?P<cols>.+?)\s+from\s", re.IGNORECASE | re.DOTALL)


def column_order(observed: list[dict[str, Any]], rows: list[dict[str, Any]]) -> list[str]:
    """The 0-based column order a sink's ``$rows[N]`` indexes into."""
    for item in observed:
        match = _SELECT_LIST.search(str(item.get("sql") or ""))
        if match is None:
            continue
        cols: list[str] = []
        for part in match.group("cols").split(","):
            name = part.strip().strip("`").split(".")[-1].strip("`")
            if not name or "*" in name:
                cols = []
                break
            cols.append(name)
        if cols:
            return cols
    if rows:
        return [str(key) for key in rows[0]]
    return []


def _rows_view(rows: list[dict[str, Any]], *, limit: int = MAX_ROWS) -> list[dict[str, Any]]:
    view: list[dict[str, Any]] = []
    for row in rows[:limit]:
        view.append({str(key): value for key, value in row.items()})
    return view


def _prompt(
    *,
    sink: str,
    table: str,
    schema: str,
    observed: list[dict[str, Any]],
    rows: list[dict[str, Any]],
    payload: str,
    tag: str,
    error: str = "",
    pk: str = "id",
) -> str:
    lines = [
        f"SINK: {sink}",
        f"TABLE: `{table}`",
        f"SCHEMA: {schema}",
        f"PAYLOAD FORMAT: an HTML/JavaScript payload such as {payload!r}; "
        f"it always contains the four-character tag {tag!r}, which must survive verbatim. "
        "The exact payload varies between attempts and is supplied through {{PAYLOAD}}.",
    ]
    if observed:
        lines.append("EXECUTED READ (captured from the running application):")
        for index, item in enumerate(observed[:4], start=1):
            lines.append(f"{index}. line {item.get('line')}: {item.get('sql')}")
            sample = _rows_view(item.get("rows") or [])
            if sample:
                lines.append(f"   rows: {json.dumps(sample, ensure_ascii=False, default=str)[:1500]}")
    else:
        lines.append(
            "EXECUTED READ: none captured. No row is proven to reach the sink; reply "
            '{"sql": "", "reason": "READ_PATH_NOT_PROVEN"} instead of writing blind.'
        )
    order = column_order(observed, rows)
    if order:
        lines.append(
            "READ COLUMN ORDER (0-based, from the executed SELECT list; "
            "$rows[N] indexes this list):"
        )
        lines.extend(f"  {index}: {name}" for index, name in enumerate(order))
    if rows:
        lines.append(
            f"RETURNED ROWS (primary key `{pk}`): "
            + json.dumps(_rows_view(rows), ensure_ascii=False, default=str)[:2000]
        )
    if error:
        lines.append(f"THE PREVIOUS ATTEMPT FAILED: {error[:800]}")
    return "\n".join(lines)


async def _raw_json(model: Any, system: str, user: str) -> tuple[dict[str, Any], str]:
    """One direct request used when the shared client returns an empty reply."""
    headers = {"Content-Type": "application/json"}
    key = getattr(model, "api_key", "")
    if key:
        headers["Authorization"] = f"Bearer {key}"
    body = {
        "model": getattr(model, "model", ""),
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "temperature": 0.2,
        "max_tokens": getattr(model, "max_tokens", 1024),
        "chat_template_kwargs": {"enable_thinking": False},
    }
    try:
        async with httpx.AsyncClient(timeout=60) as client:
            response = await client.post(
                f"{getattr(model, 'base_url', '')}/chat/completions",
                json=body,
                headers=headers,
            )
    except httpx.HTTPError as exc:
        return {}, f"{type(exc).__name__}: {exc}"
    if response.status_code != 200:
        body_text = response.text or ""
        kind = classify_rejection(response.status_code, body_text)
        where = record_rejection(
            model=str(getattr(model, "model", "")),
            status=response.status_code,
            kind=kind,
            style={"raw": True},
            body=body_text,
        )
        detail = body_text[:2000]
        if where:
            detail += f" (full body in {where})"
        return {}, f"status {response.status_code} [{kind}]: {detail}"
    try:
        text = str(response.json()["choices"][0]["message"]["content"] or "")
    except (KeyError, IndexError, TypeError, ValueError) as exc:
        return {}, f"bad body: {type(exc).__name__}"
    from tia.ad.llm import _parse_object

    return _parse_object(text), f"raw: {text[:200]}"


def _tree(value: str) -> list[str]:
    """Split a parenthesized column/value list on top-level commas."""
    parts: list[str] = []
    current: list[str] = []
    quote = ""
    depth = 0
    for char in value:
        if quote:
            current.append(char)
            if char == quote:
                quote = ""
            continue
        if char in "'\"`":
            quote = char
            current.append(char)
        elif char == "(":
            depth += 1
            current.append(char)
        elif char == ")":
            depth = max(0, depth - 1)
            current.append(char)
        elif char == "," and depth == 0:
            parts.append("".join(current).strip())
            current = []
        else:
            current.append(char)
    if current:
        parts.append("".join(current).strip())
    return parts


_SET_PAYLOAD = re.compile(
    r"\bset\s+[`\"]?([A-Za-z_][A-Za-z0-9_]*)[`\"]?\s*=\s*\{\{PAYLOAD\}\}", re.IGNORECASE
)
_INSERT_PAYLOAD = re.compile(
    r"\(\s*(?P<cols>[^()]+?)\s*\)\s*values\s*\(\s*(?P<vals>.+?)\s*\)",
    re.IGNORECASE | re.DOTALL,
)


def derive_column(template: str) -> str:
    """The column a template writes the payload into, read from the statement itself."""
    match = _SET_PAYLOAD.search(template)
    if match is not None:
        return str(match.group(1))
    match = _INSERT_PAYLOAD.search(template)
    if match is None:
        return ""
    cols = [part.strip().strip("`\"") for part in _tree(match.group("cols"))]
    vals = _tree(match.group("vals"))
    for name, value in zip(cols, vals, strict=False):
        if PAYLOAD_MARK in value:
            return name
    return ""


_WHERE_CLAUSE = re.compile(
    r"\bwhere\b(?P<cond>.+?)(?:\border\s+by\b|\blimit\b|$)", re.IGNORECASE | re.DOTALL
)
_WHERE_EQUAL = re.compile(
    r"`?(?P<col>[A-Za-z_][A-Za-z0-9_]*)`?\s*=\s*(?:'(?P<text>[^']*)'|(?P<num>-?\d+(?:\.\d+)?))"
)


def where_value(sql: str, column: str) -> str | None:
    """The literal an UPDATE's WHERE clause compares ``column`` against."""
    match = _WHERE_CLAUSE.search(sql)
    if match is None:
        return None
    for item in _WHERE_EQUAL.finditer(match.group("cond")):
        if item.group("col").lower() == column.lower():
            return item.group("text") if item.group("text") is not None else item.group("num")
    return None


async def plan_write_sql(
    model: Any,
    *,
    sink: str,
    table: str,
    columns: list[str],
    schema: str,
    observed: list[dict[str, Any]],
    rows: list[dict[str, Any]],
    payload: str,
    tag: str,
    error: str = "",
    pk: str = "id",
    read_proven: bool = True,
) -> dict[str, Any]:
    """Ask the model for one write statement with a payload placeholder."""
    if model is None:
        raise _bad("no model is configured for the write statement")
    if not rows and not read_proven:
        # Writing without a proven read path is how a payload ends up in a row the
        # sink never renders. The caller must resolve the read path instead.
        raise ToolError(
            ErrorCode.UNSUPPORTED,
            "READ_PATH_NOT_PROVEN: no row is proven to reach this sink",
            hint="resolve the session/login query first, or mark the slice not reproducible",
        )
    row_values = [row.get(pk) for row in rows if row.get(pk) is not None]
    if not row_values and pk != "id":
        row_values = [row.get("id") for row in rows if row.get("id") is not None]
    # Kept for replay of templates written before the model owned the key.
    row_id = row_values[0] if row_values else None
    allowed_keys = {str(value) for value in row_values}
    feedback = error
    attempt_error = ""
    for _ in range(2):
        prompt = _prompt(
            sink=sink,
            table=table,
            schema=schema,
            observed=observed,
            rows=rows,
            payload=payload,
            tag=tag,
            error=feedback,
            pk=pk,
        )
        with llm_stage("P4a"):
            reply = await model.complete_json(WRITE_PROMPT, prompt)
        detail = ""
        if not (isinstance(reply, dict) and reply.get("sql")):
            with llm_stage("P4a"):
                reply, detail = await _raw_json(model, WRITE_PROMPT, prompt)
        template = str(reply.get("sql") or "").strip() if isinstance(reply, dict) else ""
        if not template:
            reason = str(reply.get("reason") or "") if isinstance(reply, dict) else ""
            if "READ_PATH_NOT_PROVEN" in reason:
                raise ToolError(
                    ErrorCode.UNSUPPORTED,
                    "READ_PATH_NOT_PROVEN: the model found no row that reaches this sink",
                    hint="resolve the session/login query first",
                )
            attempt_error = f"the model returned no SQL: {str(reply)[:300]} {detail[:300]}"
            feedback = attempt_error
            continue
        if len(template) > MAX_SQL_CHARS:
            attempt_error = "the SQL template is too long"
            feedback = attempt_error
            continue
        declared = str(reply.get("column") or "").strip() if isinstance(reply, dict) else ""
        column = declared or derive_column(template)
        if not column or column not in columns:
            attempt_error = "the SQL template does not say which column receives the payload"
            feedback = attempt_error + "; use one of: " + ", ".join(columns)
            continue
        if ROW_MARK in template and row_id is None:
            attempt_error = "no row was returned by the read; write an INSERT without {{ROW_ID}}"
            feedback = attempt_error
            continue
        try:
            rendered, statement = compile(
                template,
                table=table,
                columns=columns,
                payload=payload,
                row_id=row_id,
            )
        except ToolError as exc:
            attempt_error = f"{exc.code.value}: {exc.message}"
            feedback = attempt_error
            continue
        written = [str(name).lower() for name in statement.columns]
        if column.lower() not in written:
            attempt_error = f"the SQL does not write the payload column {column!r}"
            feedback = attempt_error + "; put {{PAYLOAD}} in that column"
            continue
        if statement.op == "update" and allowed_keys:
            key_value = where_value(rendered, pk)
            if key_value is not None and key_value not in allowed_keys:
                attempt_error = (
                    f"the UPDATE selects `{pk}`={key_value}, but the read returned "
                    f"{sorted(allowed_keys)}"
                )
                feedback = attempt_error + "; copy a key from RETURNED ROWS"
                continue
        return {
            "template": template,
            "sql": rendered,
            "column": column,
            "row_id": row_id,
            "reason": str(reply.get("reason") or "") if isinstance(reply, dict) else "",
        }
    raise _bad(attempt_error or "the model did not produce a usable write statement")
