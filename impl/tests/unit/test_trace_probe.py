from __future__ import annotations

from tia.cap.navigation import executed_lines
from tia.cap.trace import trace_targets


def test_targets_watch_the_line_each_node_names() -> None:
    nodes = [
        {"file": "a.php", "line": 10},
        {"at": "b.php:42"},
        {"at": "a.php:11"},
    ]

    targets = trace_targets("sink.php", nodes)

    assert [(item["file"], item["line_from"], item["line_to"]) for item in targets] == [
        ("a.php", 10, 10),
        ("b.php", 42, 42),
        ("a.php", 11, 11),
    ]


def test_without_a_line_the_sink_file_is_the_only_fallback() -> None:
    targets = trace_targets("sink.php", [{"file": "a.php"}])

    assert targets == [{"file": "sink.php", "line_from": 0, "line_to": 0}]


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
            {"id": "n2", "file": "wp-includes/class-wp-query.php", "line": 3351},
        ],
    )
    assert targets == [
        {"file": "wp-includes/class-wp.php", "line_from": 333, "line_to": 333},
        {"file": "wp-includes/class-wp-query.php", "line_from": 3351, "line_to": 3351},
    ]
