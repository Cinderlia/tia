"""The browser run is the acceptance authority for an inject observation."""

from __future__ import annotations

from tia.sinks.base import Observation
from tia.sinks.xss import XssSinkClass


def _observe(*, executable: bool, execution: object) -> Observation:
    return Observation(
        channel="inject",
        marker_seen=True,
        facts={
            "tag_in_db": True,
            "tag_in_page": True,
            "executable": executable,
            "execution": execution,
        },
    )


def test_browser_execution_wins_over_a_pessimistic_static_analysis() -> None:
    outcome = XssSinkClass().accept(
        _observe(executable=False, execution={"executed": True}), context="html_text"
    )
    assert outcome.confirmed
    assert outcome.level == "EXECUTABLE"


def test_browser_did_not_execute_so_the_case_is_inert() -> None:
    outcome = XssSinkClass().accept(
        _observe(executable=True, execution={"executed": False}), context="html_text"
    )
    assert not outcome.confirmed
    assert outcome.level == "NOT_EXECUTABLE"


def test_without_a_browser_run_a_static_hit_is_still_refused() -> None:
    outcome = XssSinkClass().accept(
        _observe(executable=False, execution=None), context="html_text"
    )
    assert not outcome.confirmed
    assert outcome.level == "NOT_EXECUTABLE"
