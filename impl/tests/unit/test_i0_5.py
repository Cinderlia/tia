from __future__ import annotations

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


class _Kernel:
    async def call(self, tool: str, args: dict, **kwargs: object) -> dict:
        return {"ok": True, "rows": []}


async def test_i0_5_sees_both_the_write_row_and_the_read_rows(monkeypatch) -> None:
    from tia.dom import inject as inject_mod

    seen: dict[str, str] = {}

    async def fake_investigation(model, call, **kwargs):
        seen["context"] = kwargs["context"]
        return {"constraints": []}

    monkeypatch.setattr(inject_mod, "run_investigation", fake_investigation)
    monkeypatch.setattr(
        inject_mod.LlmClient, "from_env", classmethod(lambda cls: object())
    )

    notes = {
        "attempt_tag": "zabc1",
        "i5_write_probe": {
            "tag_rows": [
                {
                    "sql": "INSERT INTO d (kid, text) VALUES (85, 'x zabc1')",
                    "columns": ["kid", "text"],
                    "row": {"kid": 85, "text": "x zabc1"},
                    "last_insert_id": 85,
                }
            ]
        },
        "i6_probe": {
            "queries": [],
            "tag_rows": [{"kid": 85, "text": "x zabc1"}],
        },
    }
    found, verdict = await inject_mod._stage_i0_5_constraints(
        kernel=_Kernel(),
        case_id="case-1",
        target={"table": "d", "column": "text"},
        sink_file="a.php",
        sink_line=1,
        text="code",
        notes=notes,
        stages=[],
    )

    assert found == [] and verdict == ""
    assert "rows that contain the tag (raw)" in seen["context"]
    assert (
        "the row the payload was written into at the I5 write point (raw)"
        in seen["context"]
    )
    assert "zabc1" in seen["context"]
