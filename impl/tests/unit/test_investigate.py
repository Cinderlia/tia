from typing import Any

from tia.cap.investigate import run_investigation


class FakeModel:
    def __init__(self, replies: list[dict[str, Any]]) -> None:
        self.replies = list(replies)
        self.prompts: list[str] = []

    async def complete_json(self, system: str, user: str) -> dict[str, Any]:
        self.prompts.append(user)
        return self.replies.pop(0) if self.replies else {}


def _caller(log: list[tuple[str, dict[str, Any]]]) -> Any:
    async def call(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        log.append((tool, arguments))
        return {"lines": [{"n": 1, "text": "hello"}], "sha256": "abc"}

    return call


async def test_investigation_allows_one_tool_then_submit() -> None:
    log: list[tuple[str, dict[str, Any]]] = []
    model = FakeModel(
        [
            {
                "action": "tool",
                "tool": "source_read",
                "args": {"file": "a.php", "around": {"line": 3, "n": 5}},
                "note": "the sink lives in a.php",
            },
            {"action": "submit", "result": {"url": "http://x/y", "method": "GET"}},
        ]
    )
    notes: dict[str, Any] = {}
    result = await run_investigation(
        model,
        _caller(log),
        agent="trigger",
        stage="P1",
        task="find the page",
        context="sink at a.php:3",
        tools=["source_read"],
        submit_schema='{"url": "..."}',
        validate=lambda reply: (True, ""),
        notes=notes,
    )
    assert result == {"url": "http://x/y", "method": "GET"}
    assert [tool for tool, _ in log] == ["source_read"]
    assert "source_read" in model.prompts[0]
    assert "hello" in model.prompts[1]
    assert notes["investigations"][0]["stage"] == "P1"


async def test_invalid_submission_is_retried_with_the_error() -> None:
    model = FakeModel(
        [
            {"action": "submit", "result": {"url": "nope"}},
            {"action": "submit", "result": {"url": "http://x/y"}},
        ]
    )

    def validate(reply: dict[str, Any]) -> tuple[bool, str]:
        if not str(reply.get("url", "")).startswith("http"):
            return False, "url must be absolute"
        return True, ""

    result = await run_investigation(
        model,
        _caller([]),
        agent="inject",
        stage="I2",
        task="find the write page",
        context="",
        tools=["source_read"],
        submit_schema="{}",
        validate=validate,
    )
    assert result == {"url": "http://x/y"}
    assert "url must be absolute" in model.prompts[1]


async def test_last_round_offers_no_tools_at_all() -> None:
    model = FakeModel(
        [
            {"action": "tool", "tool": "source_read", "args": {}},
            {"action": "submit", "result": {"ok": True}},
        ]
    )
    result = await run_investigation(
        model,
        _caller([]),
        agent="inject",
        stage="I2",
        task="t",
        context="",
        tools=["source_read", "db_read"],
        submit_schema="{}",
        validate=lambda reply: (True, ""),
        max_steps=2,
    )
    assert result == {"ok": True}
    final = model.prompts[-1]
    assert "TOOLS YOU MAY CALL" not in final
    assert '"action":"tool"' not in final
    assert "SUBMIT SCHEMA" in final


async def test_unknown_tool_is_not_executed() -> None:
    log: list[tuple[str, dict[str, Any]]] = []
    model = FakeModel(
        [
            {"action": "tool", "tool": "db_write", "args": {"sql": "x"}},
            {"action": "submit", "result": {"ok": True}},
        ]
    )
    result = await run_investigation(
        model,
        _caller(log),
        agent="inject",
        stage="I2",
        task="t",
        context="",
        tools=["source_read"],
        submit_schema="{}",
        validate=lambda reply: (True, ""),
    )
    assert result == {"ok": True}
    assert log == []


async def test_no_model_returns_none() -> None:
    assert (
        await run_investigation(
            None,
            _caller([]),
            agent="trigger",
            stage="P1",
            task="t",
            context="",
            tools=[],
            submit_schema="{}",
            validate=lambda reply: (True, ""),
        )
        is None
    )
