"""The offline endpoint map is a hint only, and may be missing."""

from tia.cap.endpoint_map import candidate_lines, candidates

MAP = {
    "sinks": {
        "app/home.php:61": [
            {"url": "http://x/home", "method": "GET", "params": {"a": "1"}, "account": "admin", "hits": 3}
        ],
        "app/home.php:62": [
            {"url": "http://x/list", "method": "GET", "params": {}, "account": "admin", "hits": 1}
        ],
        "app/other.php:5": [
            {"url": "http://x/other", "method": "POST", "params": {}, "account": "", "hits": 1}
        ],
    }
}


def test_the_exact_line_comes_first() -> None:
    found = candidates(MAP, file="app/home.php", line=61)
    assert [item["url"] for item in found] == ["http://x/home", "http://x/list"]
    assert found[0]["same_line"] is True


def test_only_the_named_file_matches() -> None:
    assert [item["url"] for item in candidates(MAP, file="app/other.php")] == ["http://x/other"]
    assert candidates(MAP, file="app/missing.php") == []


def test_a_missing_map_yields_no_hint() -> None:
    assert candidate_lines({}, file="app/home.php", line=61) == ""


def test_a_file_without_evidence_gets_no_hint() -> None:
    assert candidate_lines(MAP, file="app/missing.php") == ""


def test_a_known_file_still_hints_another_line() -> None:
    hint = candidate_lines(MAP, file="app/home.php", line=99)
    assert "http://x/home" in hint


def test_the_hint_is_marked_as_a_reference() -> None:
    hint = candidate_lines(MAP, file="app/home.php", line=61)
    assert "reference only" in hint
    assert "http://x/home" in hint
