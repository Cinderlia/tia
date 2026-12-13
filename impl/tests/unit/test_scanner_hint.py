"""Dual-source slices: the scanner proof is turned into a request template."""

from __future__ import annotations

import json
from pathlib import Path

from tia.cap.scanner_hint import evidence_of, template_from_evidence
from tia.cap.slice_source import attach_evidence, fact_hits_sink, load_sources, sink_ref


def _fact(*, tag_in_response: bool = True, tag_in_sql: bool = False) -> dict:
    trace = {
        "nodes": [
            "/app/wp-admin/options.php:963",
            "/app/wp-admin/includes/template.php:120",
        ]
    }
    sql = [
        {
            "file": "/app/wp-admin/options.php",
            "line": 963,
            "tag_in_statement": tag_in_sql,
        }
    ]
    return {
        "fact_tag": "abcd",
        "request": {
            "method": "POST",
            "url": "http://127.0.0.1:8008/wordpress/wp-admin/options.php",
            "values": {"option_page": "demo", "action": "update", "demo[title]": "abcd"},
            "account": "wp-admin",
        },
        "placement": {
            "param": "demo[title]",
            "location": "body",
            "payload_tag": "abcd",
            "original_value": "",
        },
        "response": {"tag_in_response": tag_in_response},
        "sql": sql,
        "trace": trace,
    }


def _slice() -> dict:
    return {
        "chain": "sqlwrite-direct",
        "sinkFile": "/app/wp-admin/options.php",
        "sinkLine": 963,
        "sink": "/app/wp-admin/options.php:963  $wpdb->update($table, $data, $where)",
        "nodes": [],
        "edges": [],
    }


def test_fact_hits_sink_requires_the_flag_not_just_the_window() -> None:
    assert fact_hits_sink(_fact(), "/app/wp-admin/options.php", 963)
    assert fact_hits_sink(_fact(tag_in_response=False, tag_in_sql=True), "/app/wp-admin/options.php", 963)
    assert not fact_hits_sink(_fact(tag_in_response=False, tag_in_sql=False), "/app/wp-admin/options.php", 963)


def test_attach_evidence_marks_provenance() -> None:
    facts = Path("/tmp/tia-test-facts.jsonl")
    facts.write_text(json.dumps(_fact()) + "\n", encoding="utf-8")
    slices = [_slice()]
    assert attach_evidence(slices, facts) == 1
    assert slices[0]["provenance"] == "scanner"
    assert sink_ref(slices[0]) == ("/app/wp-admin/options.php", 963)
    assert evidence_of(slices[0])["request"]["method"] == "POST"


def test_template_puts_the_proved_slot_back_to_the_placeholder() -> None:
    template = template_from_evidence(_fact())
    assert template is not None
    assert template["method"] == "POST"
    assert template["params"]["demo[title]"] == "{{PAYLOAD}}"
    assert template["params"]["action"] == "update"
    assert template["query"] == {}


def test_template_without_the_slot_is_rejected() -> None:
    fact = _fact()
    fact["placement"]["param"] = "other"
    assert template_from_evidence(fact) is None


def test_load_sources_prefers_the_scanner_copy(tmp_path: Path) -> None:
    facts = tmp_path / "facts.jsonl"
    facts.write_text(json.dumps(_fact()) + "\n", encoding="utf-8")
    zipper = tmp_path / "zipper"
    scanner = tmp_path / "scanner"
    (scanner / "navi" / "sqlwrite-direct").mkdir(parents=True)
    (zipper / "sqlwrite-direct").mkdir(parents=True)
    payload = {"sinks": [{"sink": "/app/wp-admin/options.php:963  $wpdb->update(...)", "nodes": []}]}
    (zipper / "sqlwrite-direct" / "taint-analysis-graphs.json").write_text(
        json.dumps(payload), encoding="utf-8"
    )
    (scanner / "navi" / "sqlwrite-direct" / "taint-analysis-graphs.json").write_text(
        json.dumps(payload), encoding="utf-8"
    )
    merged = load_sources(zipper, scanner, facts)
    assert len(merged) == 1
    assert merged[0]["provenance"] == "scanner"
