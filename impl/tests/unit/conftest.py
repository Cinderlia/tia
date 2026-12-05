"""Test fakes: a scripted model that answers the investigation protocol.

No test calls a real model.  The fake stands in for the model's role in a
stage; it still goes through ``run_investigation`` and the stage validators, so
the code under test behaves exactly as it does with a real model in the loop.
"""

from __future__ import annotations

import json
import re
from typing import Any

import pytest

from tia.ad.llm import LlmClient


def _field(text: str, name: str) -> str:
    match = re.search(rf"^{re.escape(name)}\s*(.*)$", text, re.M)
    return match.group(1).strip() if match else ""


class ScriptedModel:
    """Answers each stage the way a cooperative model would."""

    def __init__(self) -> None:
        self.sent: set[tuple[str, str]] = set()
        self.stages_sent: set[str] = set()
        self.payloads_sent: set[str] = set()

    async def complete_json(self, system: str, user: str) -> dict[str, Any]:
        stage = _field(user, "STAGE:")
        if stage.startswith("I1"):
            return {
                "action": "submit",
                "result": {
                    "table": "comments",
                    "column": "comment",
                    "columns": ["comment", "user"],
                    "line": 0,
                    "why": "scripted test model names the write path",
                },
            }
        if stage.startswith("I2"):
            root = _field(user, "site root:")
            return {
                "action": "submit",
                "result": {
                    "url": root,
                    "method": "POST",
                    "params": {
                        (
                            re.search(r"^slice params: ([A-Za-z_][\w-]*)", user, re.M).group(1)
                            if re.search(r"^slice params: ([A-Za-z_][\w-]*)", user, re.M)
                            else "text"
                        ): "{{PAYLOAD}}"
                    },
                    "account": "",
                    "confidence": 80,
                    "why": "scripted test model",
                },
            }
        if stage.startswith("D2"):
            root = _field(user, "site root:")
            return {
                "action": "submit",
                "result": {
                    "method": "POST",
                    "url": root,
                    "query": {},
                    "params": {"target": "{{PAYLOAD}}"},
                    "account": "",
                    "why": "scripted test model posts the value to the page",
                },
            }
        if stage.startswith("D3"):
            payload = (
                "<img src=x onerror=alert(1)>tia-tag-slot"
                if stage.startswith("D3 rebuild")
                else "<script>alert(1)</script>tia-tag-slot"
            )
            return {
                "action": "submit",
                "result": {
                    "payload": payload,
                    "why": "scripted test model uses an HTML text sink",
                },
            }
        if stage.startswith("D4"):
            root = _field(user, "site root:")
            form_line = _field(user, "form the page shows:")
            match = re.match(r"(\S+)\s+\((\w+)\)", form_line)
            action = match.group(1) if match else root
            method = match.group(2).upper() if match else "POST"
            return {
                "action": "submit",
                "result": {
                    "method": method,
                    "url": action,
                    "query": {},
                    "params": {"target": "{{PAYLOAD}}"},
                    "account": "",
                    "why": "scripted test model posts the payload to the page",
                },
            }
        if stage.startswith("P1"):
            root = _field(user, "site root:")
            return {
                "action": "submit",
                "result": {
                    "url": root,
                    "method": "GET",
                    "params": {},
                    "account": "",
                    "confidence": 80,
                    "why": "scripted test model",
                },
            }
        if stage.startswith("P2b"):
            table = _field(user, 'database target: ') or "comments"
            return {
                "action": "submit",
                "result": {
                    "table": table.split("(")[0],
                    "columns": [],
                    "read_point": "",
                    "why": "scripted test model",
                },
            }
        if stage.startswith("P2 request"):
            base = _field(user, "BASE URL: ") or "http://target/home.php"
            params_line = _field(user, "SLICE PARAMETERS: ")
            carrier = params_line.split(",")[0].strip() if params_line else "item"
            return {
                "action": "submit",
                "result": {
                    "method": "POST",
                    "action": base,
                    "carrier": carrier,
                    "extras": {},
                    "statement": "",
                    "table": "",
                    "why": "scripted test model posts the value to the page",
                },
            }
        if stage.startswith("P4 value"):
            return {
                "action": "submit",
                "result": {
                    "payload": "1 AND 1=1 -- __TIA_MARKER__",
                    "blind_pairs": [
                        {"kind": "boolean", "true": "1 AND 1=1 -- __TIA_MARKER__", "false": "1 AND 1=2 -- __TIA_MARKER__"}
                    ],
                    "why": "scripted test model closes the numeric comparison",
                },
            }
        if stage.startswith("P4"):
            table = _field(user, "table: ") or "comments"
            columns = _field(user, "writable columns: ") or ""
            try:
                names = json.loads(columns) if columns else []
            except ValueError:
                names = []
            column = names[0] if names else "comment"
            if "payload" in stage:
                return {
                    "action": "submit",
                    "result": {
                        "payload": "<script>alert(1)</script>",
                        "reason": "scripted test model",
                    },
                }
            return {
                "action": "submit",
                "result": {
                    "sql": f"UPDATE `{table}` SET `{column}` = {{{{PAYLOAD}}}} WHERE `id` = 1",
                    "table": table,
                    "column": column,
                    "max_chars": 100,
                    "reason": "scripted test model",
                },
            }
        if stage.startswith("P5"):
            return {
                "action": "submit",
                "result": {"method": "GET", "params": {}, "why": "scripted test model"},
            }
        if stage.startswith("I5.5 satisfy"):
            root = _field(user, "site root:")
            return {
                "action": "submit",
                "result": {
                    "method": "GET",
                    "url": root,
                    "params": {},
                    "account": "",
                    "why": "scripted test model performs the app action",
                },
            }
        if stage.startswith("I5"):
            handler = re.search(r"^write handler: (\S+) \((\w+)\)", user, re.M)
            assert handler is not None, user
            url, method = handler.group(1), handler.group(2)
            fields = re.search(r"^page fields and their empty values: (\{.*\})$", user, re.M)
            values = json.loads(fields.group(1)) if fields else {}
            carrier = re.search(r"^payload goes through field: (\w+)", user, re.M)
            payload_line = re.search(r"^payload to send \(keep its marker\): (.*)$", user, re.M)
            if carrier:
                values[carrier.group(1)] = (
                    payload_line.group(1) if payload_line else "tia-tag-slot"
                )
            key = (url, method)
            if key not in self.sent:
                self.sent.add(key)
                return {
                    "action": "tool",
                    "tool": "send_write_request",
                    "args": {
                        "method": method,
                        "url": url,
                        "values": values,
                        "account": "",
                    },
                }
            return {
                "action": "submit",
                "result": {
                    "method": method,
                    "url": url,
                    "values": values,
                    "account": "",
                    "note": "scripted test model",
                },
            }
        if stage.startswith("I0.5"):
            return {"action": "submit", "result": {"constraints": []}}
        if stage.startswith("I3"):
            if "SQL payload rules" in user or "payload_false" in user:
                return {
                    "action": "submit",
                    "result": {
                        "payload": "1 AND 1=1 -- ",
                        "payload_false": "1 AND 1=2 -- ",
                        "why": "scripted boolean pair for the SQL channel",
                    },
                }
            return {
                "action": "submit",
                "result": {
                    "payload": "<script>alert(1)</script>",
                    "carrier": "content",
                    "why": "scripted test model puts the value into a script context",
                },
            }
        if "FORMS:" in user:
            # The legacy request planner: answer with the parsed form, exactly
            # as a model reading the page would.
            page = _field(user, "PAGE:")
            seed = _field(user, "PAYLOAD SEED:").strip().strip("'\"")
            forms = json.loads(re.search(r"^FORMS:\n(\[.*\])$", user, re.M).group(1))
            form = forms[0] if forms else {"action": page, "method": "POST", "fields": []}
            names = [item["name"] for item in form.get("fields") or []]
            carrier = next(
                (
                    item["name"]
                    for item in form.get("fields") or []
                    if item.get("type") in {"text", "textarea", "search"}
                ),
                names[0] if names else "",
            )
            fields = {name: "" for name in names}
            if carrier:
                fields[carrier] = seed
            return {
                "url": form.get("action") or page,
                "method": str(form.get("method") or "POST").upper(),
                "fields": fields,
                "payload_field": carrier,
                "payload": seed,
                "account": "",
                "reason": "scripted test model",
            }
        # Any other prompt without a STAGE line is not part of the loop.
        return {}


@pytest.fixture(autouse=True)
def _no_live_model(monkeypatch: pytest.MonkeyPatch) -> None:
    """Agents are driven by the scripted model, never by a real one."""
    model = ScriptedModel()
    monkeypatch.setattr(LlmClient, "from_env", classmethod(lambda cls: model))


class _RequestModel:
    """A model that answers the request-prover's one question from its own context."""

    async def complete_json(self, system: str, user: str) -> dict[str, object]:
        import re

        if "STATEMENT " in user:
            return {
                "payload": "1 AND 1=1 -- __TIA_MARKER__",
                "blind_pairs": [
                    {"kind": "boolean", "true": "1 AND 1=1 -- __TIA_MARKER__", "false": "1 AND 1=2 -- __TIA_MARKER__"},
                    {"kind": "time", "true": "1 AND SLEEP(2) -- __TIA_MARKER__", "false": "1 AND SLEEP(0) -- __TIA_MARKER__"},
                ],
                "why": "the value closes the numeric comparison",
            }
        base = re.search(r"BASE URL: (\S+)", user)
        page = re.search(r"PAGE \d+ (\S+)", user)
        action = base.group(1) if base else (page.group(1) if page else "http://target/home.php")
        found = re.search(r"SLICE PARAMETERS: ([^(\n]+)", user)
        params = [item.strip() for item in (found.group(1).split(",") if found else []) if item.strip()]
        table = ""
        if re.search(r"SINK FILE: \S*blog", user):
            table = "blog"
        return {
            "method": "POST",
            "action": action,
            "carrier": params[0] if params else "item",
            "extras": {},
            "statement": "",
            "table": table,
        }


@pytest.fixture(autouse=True)
def _request_prover_model(monkeypatch: pytest.MonkeyPatch) -> None:
    from tia.dom import request_prover

    monkeypatch.setattr(request_prover, "_model", lambda: _RequestModel())
