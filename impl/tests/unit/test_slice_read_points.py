"""The read probe is armed on the slice's own points, never on any executed line."""

import asyncio

from tia.cap.read_evidence import (
    _executed_points,
    collect_slice_read_sql,
    slice_read_points,
)

SLICE = {
    "nodes": [
        {"at": "wp-includes/class-wp.php:333"},
        {"at": "wp-includes/class-wp-query.php:3351"},
        {"file": "wp-includes/post-template.php", "line": 53},
    ]
}


def test_points_come_from_the_slice_in_both_forms() -> None:
    assert slice_read_points(SLICE) == [
        ("wp-includes/class-wp.php", 333),
        ("wp-includes/class-wp-query.php", 3351),
        ("wp-includes/post-template.php", 53),
    ]


def test_only_executed_points_survive() -> None:
    trace = {"entries": [{"file": "/app/wordpress/wp-includes/class-wp-query.php", "line": 3351}]}
    kept = _executed_points(slice_read_points(SLICE), trace)
    assert kept == [("wp-includes/class-wp-query.php", 3351)]


def test_without_a_trace_every_point_is_a_candidate() -> None:
    assert len(_executed_points(slice_read_points(SLICE), {})) == 3


def test_the_probe_returns_the_sql_it_ran() -> None:
    calls = []

    async def call(tool, arguments):
        calls.append((tool, arguments))
        if tool == "probe_run":
            return {"http": {"status": 200}, "queries": [
                {"sql": "SELECT post_title FROM wp_posts", "file": "wp-includes/class-wp-query.php", "line": 3351, "rows": [{"post_title": "x"}]}
            ]}
        return {}

    trace = {"entries": [{"file": "/app/wordpress/wp-includes/class-wp-query.php", "line": 3351}]}
    result = asyncio.run(
        collect_slice_read_sql(
            call, case_id="case-1", url="http://x/?p=1", slice_doc=SLICE, trace=trace
        )
    )
    assert [item["sql"] for item in result["queries"]] == ["SELECT post_title FROM wp_posts"]
    assert [item[0] for item in calls] == ["probe_arm", "probe_run", "probe_disarm"]
    assert calls[0][1]["targets"] == [{"file": "wp-includes/class-wp-query.php", "line": 3351}]


def test_no_executed_point_is_reported_not_guessed() -> None:
    async def call(tool, arguments):
        return {}

    trace = {"entries": [{"file": "/app/wordpress/wp-includes/post.php", "line": 999}]}
    result = asyncio.run(
        collect_slice_read_sql(call, case_id="case-1", url="http://x/", slice_doc=SLICE, trace=trace)
    )
    assert result["queries"] == []
    assert "did not execute" in result["error"]
