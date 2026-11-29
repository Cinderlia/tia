from tia.cap.extra_constraints import accept_constraints


def _slice() -> dict:
    return {
        "sink": "templates/tpl_cm_t_list.php:13",
        "nodes": [
            {"file": "includes/cm_t_list.php", "line": 31},
            {"file": "templates/tpl_cm_t_list.php", "line": 13},
        ],
    }


def test_accept_keeps_a_read_point_inside_the_slice() -> None:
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
    found = accept_constraints(reply, _slice())
    assert found and found[0]["read_point"] == "includes/cm_t_list.php:31"


def test_accept_drops_a_read_point_outside_the_slice() -> None:
    reply = {
        "constraints": [
            {
                "kind": "sql",
                "constraint": "the row must be approved",
                "table": "testimonials",
                "column": "testimonials_status",
                "wanted": "1",
                "read_point": "includes/elsewhere.php:99",
            }
        ]
    }
    found = accept_constraints(reply, _slice())
    assert found and "read_point" not in found[0]
