"""Tell apart the three reasons a model endpoint answers 400/422.

A rejected request body is our bug: retrying it with a plainer style or with
backoff only wastes the campaign. A rejected *style* (a thinking switch the
server does not know) is expected and should degrade. A busy server is a
capacity problem and should be retried unchanged. The whole response body is
recorded before the verdict, because the distinction cannot be made from a
truncated log line.
"""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

CAPACITY = "capacity"
STYLE = "style"
REQUEST = "request"

_CAPACITY_WORDS = (
    "concurren",
    "rate limit",
    "too many requests",
    "overload",
    "busy",
    "queue full",
    "max request",
    "capacity",
)

_STYLE_WORDS = (
    "chat_template_kwargs",
    "reasoning_effort",
    "enable_thinking",
    "extra fields not permitted",
    "unexpected keyword",
    "unknown field",
    "unrecognized field",
    "not supported",
    "unsupported parameter",
)

_REQUEST_WORDS = (
    "validation error",
    "value error",
    "'loc'",
    '"loc"',
    "field required",
    "invalid_request_error",
    "messages",
    "role",
    "max_tokens",
    "must be one of",
)


def classify_rejection(status: int, text: str) -> str:
    """Return ``capacity``, ``style`` or ``request`` for one failed response."""
    body = (text or "").lower()
    if status == 429 or any(word in body for word in _CAPACITY_WORDS):
        return CAPACITY
    # A validation error that happens to mention a style field is still our
    # malformed request: the server parsed the field and rejected its value.
    if any(word in body for word in _REQUEST_WORDS):
        return REQUEST
    if any(word in body for word in _STYLE_WORDS):
        return STYLE
    return REQUEST if status in (400, 422) else CAPACITY


def rejection_log_path() -> Path:
    """Where rejected exchanges are appended (env override, then ``var/logs``)."""
    override = os.environ.get("TIA_LLM_REJECT_LOG", "").strip()
    if override:
        return Path(override)
    return Path("var/logs/llm-rejections.jsonl")


def record_rejection(
    *,
    model: str,
    status: int,
    kind: str,
    style: dict[str, Any],
    body: str,
    path: Path | None = None,
) -> str:
    """Append the full response body to the rejection log; return the file path."""
    target = path or rejection_log_path()
    entry = {
        "at": datetime.now(UTC).isoformat(),
        "model": model,
        "status": status,
        "kind": kind,
        "style": style,
        "body": body,
    }
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        return ""
    return str(target)
