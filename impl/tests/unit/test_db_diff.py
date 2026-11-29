from tia.cap.db_diff import db_diff, read_predicates, stored_row_for, write_statements


def test_read_predicates_extracts_the_where_equalities() -> None:
    sql = (
        "SELECT t.*, td.* FROM testimonials t, testimonials_description td "
        "WHERE t.testimonials_id = td.testimonials_id AND td.languages_id = 1 "
        "AND t.testimonials_status = 1"
    )
    predicates = read_predicates(sql)
    assert predicates["languages_id"] == "1"
    assert predicates["testimonials_status"] == "1"


def test_db_diff_names_the_write_and_the_stored_values() -> None:
    text = db_diff(
        read_sql="SELECT * FROM testimonials WHERE testimonials_status = 1",
        write_sqls=["INSERT INTO testimonials (testimonials_status) VALUES ('0')"],
        stored_rows=[{"testimonials_id": 7, "testimonials_status": "0"}],
    )
    assert "testimonials_status='1'" in text
    assert "INSERT INTO testimonials" in text
    assert "testimonials_id=7" in text


def test_write_statements_reads_the_probe_notes() -> None:
    notes = {"probe": {"statements": ["INSERT INTO a (b) VALUES (1)"]}}
    assert write_statements(notes) == ["INSERT INTO a (b) VALUES (1)"]


def test_stored_row_for_keeps_only_rows_matching_the_predicate() -> None:
    rows = [{"id": 1, "status": "1"}, {"id": 2, "status": "0"}]
    kept = stored_row_for(rows, {"status": "1"})
    assert [row["id"] for row in kept] == [1]
