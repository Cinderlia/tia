"""Cross-family learning: one prior per site, shared by both slice families."""

from __future__ import annotations

from pathlib import Path

from tia.inf.store import Store
from tia.orch.learning import hints_for, record_case, site_keys

DIRECT = {
    "kind": "Xss",
    "sinkFile": "vulnerabilities/sqli/home.php",
    "sinkLine": 71,
    "sinkCode": 'echo $row["title"];',
}
SECOND = {
    "kind": "Xss",
    "sinkFile": "vulnerabilities/sqli/home.php",
    "sinkLine": 55,
    "sinkCode": "select title from caffaine",
}


def test_site_keys_are_family_agnostic() -> None:
    assert site_keys(DIRECT) == site_keys(SECOND) == (
        "vulnerabilities/sqli/home.php",
        "vulnerabilities/sqli",
    )


def test_direct_success_is_visible_to_second_order_slice(tmp_path: Path) -> None:
    store = Store(tmp_path / "t.db")
    record_case(
        store,
        DIRECT,
        "EXECUTED",
        {
            "attempts": [
                {"shape": "img_onerror", "executable": True, "context_kind": "attr"},
                {"shape": "script_tag", "executable": False},
            ],
            "entry": {"fields": ["search", "submit"]},
        },
    )
    hints = hints_for(store, SECOND)
    assert hints["preferred_shapes"] == ["img_onerror"]
    assert hints["contexts"] == ["attr"]
    assert "search" in hints["entry_fields"]
    assert hints["successes"] == 1
