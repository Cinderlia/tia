from __future__ import annotations

from tia.cap.navigation import executed_lines
from tia.cap.trace import trace_targets


def test_targets_put_the_sink_first_and_rank_the_other_files() -> None:
    nodes = [
        {"file": "a.php"},
        {"file": "b.php"},
        {"file": "a.php"},
        {"file": "b.php"},
        {"file": "c.php"},
    ]

    targets = trace_targets("sink.php", nodes, max_files=3)

    assert targets[0]["file"] == "sink.php"
    assert [item["file"] for item in targets[1:]] == ["a.php", "b.php"]


def test_targets_do_not_repeat_the_sink() -> None:
    targets = trace_targets("sink.php", [{"file": "sink.php"}, {"file": "x.php"}])

    assert [item["file"] for item in targets] == ["sink.php", "x.php"]


def test_executed_lines_lists_each_point_once() -> None:
    trace = {
        "entries": [
            {"file": "a.php", "line": 10, "op": "ZEND_ECHO", "func": "main"},
            {"file": "a.php", "line": 10, "op": "ZEND_ECHO", "func": "main"},
            {"file": "b.php", "line": 4, "op": "ZEND_INIT_FCALL", "func": "show"},
        ]
    }

    text = executed_lines(trace)

    assert text.splitlines() == [
        "a.php:10 [ZEND_ECHO] in main",
        "b.php:4 [ZEND_INIT_FCALL] in show",
    ]


def test_executed_lines_is_empty_without_a_trace() -> None:
    assert executed_lines({}) == ""


def test_trace_targets_read_both_the_file_and_at_forms() -> None:
    targets = trace_targets(
        "wp-includes/post-template.php",
        [
            {"id": "n1", "at": "wp-includes/class-wp.php:333"},
            {"id": "n2", "file": "wp-includes/class-wp-query.php"},
            {"id": "n3", "at": "wp-includes/class-wp-query.php:3351"},
        ],
    )
    files = [item["file"] for item in targets]
    assert files[0] == "wp-includes/post-template.php"
    assert "wp-includes/class-wp-query.php" in files
    assert "wp-includes/class-wp.php" in files
