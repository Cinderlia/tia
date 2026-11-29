from typing import Any

from tia.cap.investigate import PRIOR_CHARS, prior_facts, run_investigation


class FakeModel:
    def __init__(self, replies: list[dict[str, Any]]) -> None:
        self.replies = list(replies)
        self.prompts: list[str] = []

    async def complete_json(self, system: str, user: str) -> dict[str, Any]:
        self.prompts.append(user)
        return self.replies.pop(0) if self.replies else {}


async def test_a_grep_is_kept_for_the_next_stage() -> None:
    async def call(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        return {
            "hits": [
                {
                    "file": "includes/actions/testimonial_write.php",
                    "line": 15,
                    "text": "class testimonial_write {",
                }
            ]
        }

    model = FakeModel(
        [
            {"action": "tool", "tool": "source_grep", "args": {"pattern": "testimonial_write"}},
            {"action": "submit", "result": {"url": "http://x/y", "method": "GET"}},
        ]
    )
    notes: dict[str, Any] = {}
    await run_investigation(
        model,
        call,
        agent="inject",
        stage="I2",
        task="find the page",
        context="sink at a.php:3",
        tools=["source_grep"],
        submit_schema='{"url": "..."}',
        validate=lambda reply: (True, ""),
        notes=notes,
    )
    assert notes["grep_history"][0]["pattern"] == "testimonial_write"
    facts = prior_facts(notes)
    assert "testimonial_write" in facts
    assert "includes/actions/testimonial_write.php:15" in facts


def test_prior_facts_stays_bounded() -> None:
    notes: dict[str, Any] = {
        "grep_history": [
            {
                "pattern": "p" * 200,
                "path": "x",
                "hits": [
                    {"file": "f" * 300, "line": 1, "text": "t" * 300}
                    for _ in range(5)
                ],
            }
            for _ in range(20)
        ]
    }
    assert len(prior_facts(notes)) <= PRIOR_CHARS


def test_no_prior_facts_without_history() -> None:
    assert prior_facts(None) == ""
    assert prior_facts({}) == ""
