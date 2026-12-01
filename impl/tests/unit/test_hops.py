from __future__ import annotations

from tia.dom.hops import bind_step_ids, build_hops, hops_from_chain_steps, hops_from_copy_paths


def _slice(name: str, line: int = 10) -> dict:
    return {
        "id": f"slice-{name}",
        "sink": f"{name}.php:{line}",
        "sinkFile": f"{name}.php",
        "sinkLine": line,
        "params": [],
        "nodes": [],
    }


def test_a_copy_path_becomes_one_hop_per_slice() -> None:
    hops = hops_from_copy_paths([
        {"path_id": "p1", "hops": [{"slice": _slice("a")}, {"slice": _slice("b")}]},
        {"path_id": "p2", "hops": [{"slice": _slice("c")}]},
    ])
    assert [hop.slice["sink"] for hop in hops] == ["a.php:10", "b.php:10"]
    assert hops[0].value is not None
    assert hops[1].value is None
    assert hops[-1].final is True


def test_a_chain_step_carries_a_value_only_when_it_has_a_payload() -> None:
    hops = hops_from_chain_steps([
        {"slice": _slice("a"), "payload": True, "needs": {}},
        {"slice": _slice("b"), "needs": {"id": "step-0.id"}},
        {"slice": _slice("c"), "needs": {"id": "step-1.id"}},
    ])
    assert [hop.value is not None for hop in hops] == [True, False, False]
    assert hops[1].binds == {"id": "step-0.id"}
    assert hops[2].final is True


def test_step_ids_fill_the_bound_placeholders() -> None:
    values = {"title": "x", "body": "{{STEP0_ID}}", "other": "{{STEP1_ID}}"}
    filled = bind_step_ids(values, {"id": "step-0.id"}, {0: 42})
    assert filled["body"] == "42"
    assert filled["other"] == "{{STEP1_ID}}"
    filled = bind_step_ids(filled, {"parent": "step-1.id"}, {1: 43})
    assert filled["other"] == "43"


def test_build_hops_prefers_a_copy_path_only_when_asked() -> None:
    copy = [{"hops": [{"slice": _slice("a")}, {"slice": _slice("b")}]}]
    chain = [{"slice": _slice("a"), "payload": True}]
    assert len(build_hops(copy_paths=copy)) == 2
    assert len(build_hops(chain_steps=chain)) == 1
    assert build_hops() == []
