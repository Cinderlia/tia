from __future__ import annotations

from typing import Any

import pytest

from tia.dom import inject as inject_mod


@pytest.mark.anyio
async def test_run_inject_forwards_the_trigger_read_evidence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, Any] = {}

    async def fake_run_inject(raw_slice: dict[str, Any], base_url: str, **kwargs: Any) -> Any:
        seen.update(kwargs)
        return "result"

    monkeypatch.setattr(inject_mod, "_run_inject", fake_run_inject)

    result = await inject_mod.run_inject(
        {"sinkFile": "a.php", "sinkLine": 1},
        "http://app.test",
        read_sql="SELECT 1",
        read_trace={"entries": [{"file": "a.php", "line": 1}]},
    )

    assert result == "result"
    assert seen["read_sql"] == "SELECT 1"
    assert seen["read_trace"] == {"entries": [{"file": "a.php", "line": 1}]}
