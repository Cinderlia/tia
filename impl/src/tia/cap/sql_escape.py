"""Boolean differential for SQL injection: did the value escape its literal?

The SQL probe reports what the engine executed.  It does not judge whether the
value inside that statement was data or syntax, so the judgement comes from a
pair of requests that differ only in the truth of an injected predicate: when
the value escapes, the engine evaluates the predicate and the two results
differ; when the value is escaped or bound, both arms are ordinary literals and
the results are the same.

This module only compares observations (rows the probe saw, affected rows,
database errors, the statement text).  It never parses SQL.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

#: Guidance appended to every SQL payload prompt (D, P and I stages).
BOOLEAN_RULES = """\
SQL payload rules:
- Produce a boolean pair, not a single value: `true` and `false` must be
  identical except for the one predicate whose truth flips.  The framework
  replaces {{TAG}} with a random marker and sends both arms.
- Quote the position correctly.  The statement is already executed by the page;
  your value starts inside a string literal unless the context says otherwise.
- Examples by position:
  * string inside WHERE:   true `{{TAG}}' OR 1=1 -- `   false `{{TAG}}' OR 1=2 -- `
  * numeric inside WHERE:  true `1 AND 1=1`            false `1 AND 1=2`
  * UPDATE/DELETE WHERE:   true `{{TAG}}' OR 1=1 -- `   false `{{TAG}}' OR 1=2 -- `
    (the row count the statement affects must differ)
  * ORDER BY:              true `{{TAG}},(CASE WHEN 1=1 THEN id ELSE title END)`
                           false `{{TAG}},(CASE WHEN 1=2 THEN id ELSE title END)`
  * identifier/table name: boolean does not apply; do not invent one.
  * LIMIT/OFFSET:          boolean does not apply; do not invent one.
- The pair must not change the shape of the request, only the boolean truth.
  Never put the tag twice, never add a second statement.
"""


@dataclass(frozen=True)
class ArmSignal:
    """What one request showed at the probe, at the level of results."""

    statements: list[str] = field(default_factory=list)
    rows: int = 0
    affected: int = 0
    errors: list[str] = field(default_factory=list)
    targets: set[str] = field(default_factory=set)

    @property
    def observed(self) -> bool:
        return bool(self.statements)

    @property
    def changed(self) -> int:
        return self.rows + self.affected


def _int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def arm_signal(run: dict[str, Any]) -> ArmSignal:
    """Result-level facts of one probe run."""

    queries = [item for item in run.get("queries") or [] if isinstance(item, dict)]
    statements: list[str] = []
    rows = 0
    affected = 0
    errors: list[str] = []
    targets: set[str] = set()
    for query in queries:
        statements.append(str(query.get("sql") or ""))
        row_list = query.get("rows") or []
        rows += len(row_list) if isinstance(row_list, list) else 0
        rows += max(_int(query.get("row_count")), 0)
        write = query.get("write")
        if isinstance(write, dict):
            affected += max(_int(write.get("affected_rows")), _int(write.get("rows")))
        error = str(query.get("error") or "")
        if error:
            errors.append(error)
        file_name = str(query.get("target_file") or "")
        line = _int(query.get("target_line"))
        if file_name:
            targets.add(f"{file_name}:{line}")
    run_error = str(run.get("error") or "")
    if run_error:
        errors.append(run_error)
    return ArmSignal(statements=statements, rows=rows, affected=affected, errors=errors, targets=targets)


def _escaped(statements: list[str]) -> bool:
    return any("\\'" in statement for statement in statements)


def compare_arms(
    true_run: dict[str, Any],
    false_run: dict[str, Any],
    *,
    marker: str = "",
) -> dict[str, Any]:
    """Compare the two boolean arms; returns a fact record, never a verdict.

    Levels:
    * ``CONFIRMED`` — the two arms changed a different number of rows/affected
      rows, so the engine evaluated the predicate;
    * ``ERROR_DIFFERENTIAL`` — only one arm made the engine raise an error, so
      the value was parsed as syntax;
    * ``ESCAPED`` — the statement carries the value with a backslash-escaped
      quote, so the value stayed a literal;
    * ``NO_DIFFERENTIAL`` — both arms looked the same;
    * ``DIFFERENT_TARGET`` — the two arms did not execute the same query;
    * ``NO_OBSERVATION`` — the probe reported nothing for either arm.
    """

    truthy = arm_signal(true_run)
    falsy = arm_signal(false_run)
    detail: dict[str, Any] = {
        "marker": marker,
        "true": {"rows": truthy.rows, "affected": truthy.affected, "errors": truthy.errors[:2]},
        "false": {"rows": falsy.rows, "affected": falsy.affected, "errors": falsy.errors[:2]},
        "true_targets": sorted(truthy.targets),
        "false_targets": sorted(falsy.targets),
    }
    if not truthy.observed and not falsy.observed:
        return {"level": "NO_OBSERVATION", "detail": detail}
    if truthy.targets and falsy.targets and truthy.targets != falsy.targets:
        return {"level": "DIFFERENT_TARGET", "detail": detail}
    if _escaped(truthy.statements + falsy.statements):
        return {"level": "ESCAPED", "detail": detail}
    if truthy.errors != falsy.errors and (truthy.errors or falsy.errors):
        return {"level": "ERROR_DIFFERENTIAL", "detail": detail}
    if truthy.changed != falsy.changed:
        return {"level": "CONFIRMED", "detail": detail}
    return {"level": "NO_DIFFERENTIAL", "detail": detail}
