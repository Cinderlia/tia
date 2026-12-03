"""The stage prompts carry the endpoint hint by file, not by the exact line."""

from __future__ import annotations

import asyncio
import json
import types
from pathlib import Path
from typing import Any

import pytest

from tia.cap import endpoint_map
from tia.dom import direct, trigger


class _Stop(Exception):
    pass

SINK = "vulnerabilities/stored_xss/home.php"
URL = "http://127.0.0.1/xvwa/vulnerabilities/stored_xss/home.php"


@pytest.fixture()
def hint_map(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "map.json"
    path.write_text(
        json.dumps(
            {
                "sinks": {
                    # recorded at another line of the same file on purpose
                    f"{SINK}:999": [
                        {
                            "url": URL,
                            "method": "GET",
                            "params": {"x": "1"},
                            "account": "",
                            "hits": 1,
                        }
                    ]
                }
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv(endpoint_map.ENV, str(path))
    endpoint_map._CACHE.clear()
    return path


def _runtime() -> Any:
    return types.SimpleNamespace(settings=types.SimpleNamespace(accounts_path=""))


def _trigger_state() -> Any:
    async def call(tool: str, arguments: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        return {"lines": [{"n": 1, "text": "<?php"}], "sha256": "x"}

    kernel = types.SimpleNamespace(call=call)
    return trigger._TriggerState(
        kernel=kernel,
        notes={},
        stages=[],
        slice_doc={"nodes": []},
        sink={},
        sink_file=SINK,
        sink_line=61,
        params=[],
        base_url="http://127.0.0.1/xvwa/",
        site_root="http://127.0.0.1/xvwa/",
    )


def test_p1_prompt_carries_a_hint_from_another_line(
    hint_map: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[str] = []

    async def capture(*args: Any, **kwargs: Any) -> None:
        seen.append(str(kwargs.get("context") or ""))
        raise _Stop()

    monkeypatch.setattr(trigger, "run_investigation", capture)
    monkeypatch.setattr(trigger, "get_runtime", _runtime)
    monkeypatch.setattr(trigger, "public_catalog", lambda _path: [])

    with pytest.raises(_Stop):
        asyncio.run(trigger._stage_p1_read_page(_trigger_state()))

    assert seen, "P1 never called the model"
    assert "were observed reaching the file" in seen[0]
    assert URL in seen[0]
    assert ":999" not in seen[0]
    assert "executed=" not in seen[0]


def test_d2_prompt_carries_a_hint_from_another_line(
    hint_map: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[str] = []

    async def capture(*args: Any, **kwargs: Any) -> None:
        seen.append(str(kwargs.get("context") or ""))

    monkeypatch.setattr(direct, "run_investigation", capture)
    monkeypatch.setattr(direct.LlmClient, "from_env", lambda: object())
    monkeypatch.setattr(direct, "get_runtime", _runtime)
    monkeypatch.setattr(direct, "public_catalog", lambda _path: [])

    asyncio.run(
        direct._stage_d2_entry(
            types.SimpleNamespace(call=lambda *a, **k: None),
            base_url="http://127.0.0.1/xvwa/",
            file=SINK,
            line=61,
            sink_code="echo $row['user'];",
            params=["name"],
            notes={},
            stages=[],
        )
    )

    assert seen, "D2 never called the model"
    assert "were observed reaching the file" in seen[0]
    assert URL in seen[0]
