"""The page locator only accepts what is on the target and never carries a probe tag."""

from __future__ import annotations

from tia.cap.navigation import accept_location, page_feedback


def test_accepts_a_same_origin_page_with_its_parameters() -> None:
    page = accept_location(
        {
            "url": "/PhoenixCart/testimonials.php?page=2",
            "method": "get",
            "params": {"page": "2", "languages_id": "1"},
            "confidence": 85,
            "why": "the module lists rows from testimonials",
        },
        base_url="http://app.test/PhoenixCart/",
    )
    assert page is not None
    assert page.url == "http://app.test/PhoenixCart/testimonials.php?page=2"
    assert page.method == "GET"
    assert page.params == {"page": "2", "languages_id": "1"}
    assert page.confidence == 85


def test_drops_a_parameter_that_carries_the_probe_tag() -> None:
    page = accept_location(
        {"url": "/testimonials.php", "params": {"text": "zq4k", "page": "1"}},
        base_url="http://app.test/A/PAYLOAD_7f3a/",
    )
    assert page is not None
    assert "text" not in page.params
    assert page.params == {"page": "1"}


def test_refuses_another_origin() -> None:
    assert accept_location({"url": "http://evil.test/x.php"}, base_url="http://app.test/" ) is None
    assert accept_location({"url": "javascript:alert(1)"}, base_url="http://app.test/") is None


def test_feedback_names_the_sink_and_the_trace() -> None:
    text = page_feedback(
        url="http://app.test/list.php",
        status=200,
        body="<html>empty</html>",
        sink_file="includes/modules/list.php",
        trace="3 require\n7 #db->query()",
    )
    assert "includes/modules/list.php" in text
    assert "#db->query()" in text
    assert "200" in text


def test_accepts_a_give_up_only_with_evidence() -> None:
    location = accept_location(
        {"give_up": True, "why": "the id only selects a file and highlight_string escapes it"},
        base_url="http://127.0.0.1/dvwa/",
    )
    assert location is not None and location.give_up
    assert location.url == ""
    assert accept_location({"give_up": True}, base_url="http://127.0.0.1/dvwa/") is None
