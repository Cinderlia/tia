from tia.cap.merge import merge


def _doc(nodes, edges=None):
    return {
        "sinkFile": "includes/actions/testimonial_write.php",
        "sinkLine": 23,
        "nodes": [{"file": f, "line": n, "code": c} for f, n, c in nodes],
        "edges": edges or [],
    }


def _fact(window_nodes, tag="zt7zl"):
    return {"tag": tag, "trace": {"window": {"nodes": window_nodes}}}


def test_param_and_declaration_lines_do_not_count():
    doc = _doc(
        [
            ("includes/actions/text.php", 63, "param $s"),
            ("includes/actions/text.php", 64, "$text = htmlspecialchars($s, ENT_QUOTES);"),
            ("includes/functions/database.php", 150, "->insert(testimonials)"),
        ]
    )
    fact = _fact(
        [
            "includes/actions/text.php:64",
            "includes/functions/database.php:150",
        ]
    )
    result = merge(doc, fact, min_similarity=0.8)
    assert result is not None
    assert result.similarity == 1.0
    exempt = [node for node in result.nodes if node.exempt]
    assert len(exempt) == 1
    assert result.unmatched == 0


def test_line_drift_of_one_still_matches():
    doc = _doc(
        [
            ("includes/actions/address_book.php", 40, "$company = htmlspecialchars($c);"),
            ("includes/actions/address_book.php", 76, "->insert(address_book)"),
        ]
    )
    fact = _fact(["includes/actions/address_book.php:41", "includes/actions/address_book.php:76"])
    result = merge(doc, fact, min_similarity=0.8)
    assert result is not None
    assert result.matched == 2


def test_caller_and_callee_lines_match_in_trace_order():
    doc = _doc(
        [
            ("includes/system/versioned/1.0.5.1/customer.php", 52, "$this->data[$to] = array_filter($rows);"),
            ("includes/system/versioned/1.0.5.1/customer.php", 168, "return $customer_data->get_module('address')->format($address);"),
            ("includes/modules/customer_data/cd_traditional_address.php", 91, "$company = htmlspecialchars($address['company'] ?? '');"),
            ("templates/default/includes/pages/address_book.php", 32, "<?= $customer->make_address_label($customer->get('default_address_id')) ?>"),
        ]
    )
    fact = _fact(
        [
            "includes/system/versioned/1.0.5.1/customer.php:52",
            "includes/modules/customer_data/cd_traditional_address.php:92",
            "includes/system/versioned/1.0.5.1/customer.php:168",
            "templates/default/includes/pages/address_book.php:32",
        ]
    )
    result = merge(doc, fact, min_similarity=0.8)
    assert result is not None
    assert result.matched == 4
    assert result.similarity == 1.0
    ids = [node.id for node in result.nodes]
    assert len(ids) == len(set(ids))
