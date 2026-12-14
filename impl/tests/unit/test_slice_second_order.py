from __future__ import annotations

import json
from pathlib import Path

from tia.cap.slice_gen import from_facts


def _second_order_fact() -> dict:
    tag = "zabcd"
    return {
        "tag": tag,
        "second_order": True,
        "request": {
            "kind": "page",
            "method": "GET",
            "url": "http://127.0.0.1/app/item?id=1",
            "param": "id",
        },
        "flow_hits": [
            {
                "kind": "echo",
                "value": "<b>" + tag + "</b>",
                "stack": [
                    "dbal@/app/vendor/doctrine/dbal/src/Statement.php:55",
                    "Controller->show@/app/src/Controller/ShowController.php:42",
                ],
            }
        ],
        "sql": [
            {
                "file": "/app/vendor/doctrine/dbal/src/Statement.php:55",
                "line": 120,
                "rows": [{"value": tag}],
                "statement": "SELECT value FROM t WHERE id = 1",
                "tag_in_statement": False,
                "tag_in_sql_value": "",
            },
            {
                "file": "/app/vendor/doctrine/dbal/src/Statement.php:55",
                "line": 140,
                "rows": [],
                "statement": "UPDATE t SET value = 'x' WHERE id = 1",
                "tag_in_statement": True,
                "tag_in_sql_value": tag,
            },
        ],
        "trace": {
            "nodes": [
                "/app/index.php:10  $id = $_GET['id'];",
                "/app/src/Controller/ShowController.php:42  echo $value;",
            ]
        },
    }


def test_from_facts_handles_second_order_echo(tmp_path: Path) -> None:
    (tmp_path / "facts.jsonl").write_text("", encoding="utf-8")
    fact = _second_order_fact()
    (tmp_path / "second_order.jsonl").write_text(json.dumps(fact) + "\n", encoding="utf-8")

    counts = from_facts(tmp_path / "facts.jsonl", tmp_path / "out")

    assert counts["xss-second-order"] == 1
    assert counts["sqlwrite-second-order"] == 1
    assert counts["xss-direct"] == 0
    slices = json.loads((tmp_path / "out" / "navi" / "xss-second-order" / "taint-analysis-slices.json").read_text())
    item = slices["slices"][0]
    assert item["sinkFile"] == "/app/src/Controller/ShowController.php"
    roles = {node.get("role") for node in item["nodes"]}
    assert "sink" in roles
    assert "sqlRead" in roles
    assert any(node.get("role") == "sqlRead" for node in item["nodes"])
