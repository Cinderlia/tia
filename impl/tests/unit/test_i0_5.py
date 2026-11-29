from tia.cap.extra_constraints import accept_constraints


def test_accept_keeps_the_read_point_the_model_named() -> None:
    reply = {
        "constraints": [
            {
                "kind": "sql",
                "constraint": "the row must be approved",
                "table": "testimonials",
                "column": "testimonials_status",
                "wanted": "1",
                "read_point": "includes/cm_t_list.php:31",
            }
        ]
    }
    found = accept_constraints(reply)
    assert found and found[0]["read_point"] == "includes/cm_t_list.php:31"


def test_accept_ignores_a_malformed_read_point() -> None:
    reply = {
        "constraints": [
            {
                "kind": "sql",
                "constraint": "the row must be approved",
                "table": "testimonials",
                "column": "testimonials_status",
                "wanted": "1",
                "read_point": "somewhere",
            }
        ]
    }
    found = accept_constraints(reply)
    assert found and "read_point" not in found[0]
