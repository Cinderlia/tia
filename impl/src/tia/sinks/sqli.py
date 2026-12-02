"""SQL injection plugin (first cut).

The acceptance rules land in the SQLi phase; for now the class only declares
its channels and keeps the orchestration honest: a SQLi site is reached when
the database observable says our marker entered an executed statement, never
when the page merely contains the text.
"""

from __future__ import annotations

from typing import Any

from tia.sinks.base import Observation, Outcome


class SqliSinkClass:
    name = "sqli"
    site_kinds = frozenset({"SqlInjection", "SqlRead", "SqlWriteLoose"})

    def writes_database(self) -> bool:
        return False

    def observation_channel(self) -> str:
        return "sql_probe"

    def channels(self) -> frozenset[str]:
        return frozenset({"sql_probe", "page", "timing", "blind"})

    def accept(self, observation: Observation, context: str) -> Outcome:
        blind = observation.facts.get("blind")
        if observation.channel == "blind" and isinstance(blind, dict):
            evidence = [str(ref) for ref in observation.evidence_refs]
            if bool(blind.get("confirmed")) and bool(blind.get("diagnosis")):
                return Outcome(
                    True,
                    "SQLI_BLIND",
                    "boolean/time differential after the probe diagnosis",
                    75,
                    evidence,
                )
            return Outcome(
                False,
                "NOT_CONFIRMED",
                "no blind differential reached the engine",
                15,
                evidence,
            )
        sql = observation.facts.get("sql_probe")
        evidence = [str(ref) for ref in observation.evidence_refs]
        if not isinstance(sql, dict):
            return Outcome(False, "NO_DB_OBSERVATION", "no database probe evidence", 0, evidence)
        executed = bool(sql.get("executed"))
        error = str(sql.get("error") or "")
        if executed and observation.marker_seen:
            return Outcome(True, "SQLI_CONFIRMED", "marker entered an executed statement", 80, evidence)
        if error and observation.marker_seen:
            return Outcome(True, "SQLI_CONFIRMED", f"database error: {error[:120]}", 70, evidence)
        return Outcome(False, "NOT_CONFIRMED", "the marker did not reach an executed statement", 20, evidence)

    def diagnose(self, observation: Observation, outcome: Outcome) -> list[str]:
        if outcome.level == "NO_DB_OBSERVATION":
            return ["no probe output; arm the probe at the query line before sending"]
        if outcome.level == "NOT_CONFIRMED":
            return ["the value was neutralized; adjust quoting, comment style or the injection position"]
        return []

    def priority(self, site: dict[str, Any]) -> int:
        code = str(site.get("sink") or "").lower()
        return 9 if "order by" in code or "limit" in code else 6
