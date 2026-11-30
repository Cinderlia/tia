from tia.cap.evidence import evidence_text, payload_rows, rows_as_dicts


def test_payload_rows_keeps_only_rows_holding_the_tag() -> None:
    rows = [
        {"comment": "hello world", "author": "John"},
        {"comment": "z1a2 is here", "author": "tia"},
    ]
    kept = payload_rows(rows, "z1a2")
    assert len(kept) == 1
    assert kept[0]["author"] == "tia"


def test_payload_rows_reads_a_list_row_through_its_columns() -> None:
    columns = ["testimonials_id", "languages_id", "testimonials_text"]
    rows = [[86, 1, "<img src=x onerror=alert(1)>zqj2e"]]
    kept = payload_rows(rows, "zqj2e", columns)
    assert kept == [
        {
            "testimonials_id": 86,
            "languages_id": 1,
            "testimonials_text": "<img src=x onerror=alert(1)>zqj2e",
        }
    ]


def test_rows_as_dicts_keeps_dict_rows_untouched() -> None:
    row = {"a": 1}
    assert rows_as_dicts(["a"], [row]) == [row]


def test_evidence_text_keeps_the_verbatim_probe_blocks() -> None:
    text = evidence_text(
        trigger_read_sql="SELECT * FROM comments WHERE status = 1",
        trigger_rows=[{"id": 1, "comment": "old"}],
        write_statements=["INSERT INTO comments (status) VALUES ('0')"],
        probe_queries=[{"sql": "SELECT * FROM comments", "rows": [{"comment": "z9z9", "status": "0"}]}],
        tag="z9z9",
    )
    assert "SELECT * FROM comments WHERE status = 1" in text
    assert "INSERT INTO comments" in text
    assert '"comment": "z9z9"' in text
    assert "rows containing the tag z9z9" in text


def test_evidence_text_is_empty_without_material() -> None:
    assert evidence_text() == ""
