"""The inject stages may only abandon a path with evidence."""

from tia.dom.inject import _accept_give_up


def test_a_give_up_needs_a_reason() -> None:
    notes: dict[str, object] = {}
    assert _accept_give_up({"give_up": True}, stage="I3", notes=notes, rule="x") == (
        False,
        "give_up needs why: x",
    )
    assert notes == {}


def test_a_give_up_is_recorded() -> None:
    notes: dict[str, object] = {}
    assert _accept_give_up(
        {"give_up": True, "why": "the output escapes every value"},
        stage="I3",
        notes=notes,
        rule="x",
    ) == (True, "")
    assert notes["inject_give_up"] == {
        "stage": "I3",
        "why": "the output escapes every value",
    }


def test_a_normal_reply_passes_through() -> None:
    assert _accept_give_up({"payload": "x"}, stage="I3", notes={}, rule="x") is None
