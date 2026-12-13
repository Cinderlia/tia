"""Minimal OpenAI-compatible JSON client for best-effort model guesses.

The agents prefer evidence: values are derived from source constraints and the
row the agent itself wrote. When a parameter cannot be derived, a model guess
is allowed and encouraged -- it is recorded as a guess and the subsequent
execution (probe / verify_tag) decides whether it was right. The client is
disabled unless the environment provides an endpoint, and every failure
degrades to "no guess" instead of raising.

Thinking is opt-in per profile (``reasoning_effort``), but there is no single
way to ask for it: OpenAI-style endpoints take ``reasoning_effort``, Qwen-style
servers take ``chat_template_kwargs.enable_thinking``, and older servers reject
both. The client therefore tries the richest style first, remembers the one
that worked, and silently falls back for models that do not accept it.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import json
import logging
import os
import re
import time
from typing import Any

import httpx

from tia.cap.llm_errors import CAPACITY, STYLE, classify_rejection, record_rejection

_LOG = logging.getLogger(__name__)

#: One accepted request shape per endpoint+model, shared by every client instance
#: in this process: the failure mode should be probed once, not once per call.
_STYLE_CACHE: dict[tuple[str, str], dict[str, Any]] = {}

#: Monotonic counter for the debug dump, so two calls in the same second keep
#: their order and never overwrite each other.
_CALL_SEQ = 0

#: The pipeline stage the current call belongs to. Dumps are named after it so a
#: run can be counted per stage without reading the prompt.
_STAGE: contextvars.ContextVar[str] = contextvars.ContextVar("llm_stage", default="")


@contextlib.contextmanager
def llm_stage(name: str) -> Any:
    """Name the stage the model calls inside the block belong to."""
    token = _STAGE.set(name or "")
    try:
        yield
    finally:
        _STAGE.reset(token)


def _stage_label() -> str:
    """Turn ``I0.5 extra constraints`` into the file-safe token ``I0.5``."""
    raw = _STAGE.get().strip()
    if not raw:
        return "llm"
    first = re.split(r"\s+", raw, maxsplit=1)[0]
    clean = re.sub(r"[^A-Za-z0-9._-]+", "", first)
    return clean or "llm"


class LlmClient:
    """Small chat-completions wrapper that only ever returns a JSON object."""

    def __init__(
        self,
        base_url: str,
        model: str,
        api_key: str | None = None,
        *,
        timeout: float = 30.0,
        max_tokens: int = 512,
        enable_thinking: bool = False,
        reasoning_effort: str = "",
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.timeout = timeout
        self.max_tokens = max_tokens
        self.enable_thinking = enable_thinking
        self.reasoning_effort = reasoning_effort.strip()
        # Index into ``_styles()`` that the endpoint last accepted.
        cached = _STYLE_CACHE.get((self.base_url, self.model))
        self._style: int | None = self._styles().index(cached) if cached in self._styles() else None

    def _styles(self) -> list[dict[str, Any]]:
        """Thinking request shapes, richest first, ending with the plain one."""
        styles: list[dict[str, Any]] = []
        if not self.reasoning_effort and not self.enable_thinking:
            return [{}]
        if self.reasoning_effort:
            styles.append(
                {
                    "reasoning_effort": self.reasoning_effort,
                    "chat_template_kwargs": {"enable_thinking": True},
                }
            )
            styles.append({"reasoning_effort": self.reasoning_effort})
        styles.append({"chat_template_kwargs": {"enable_thinking": self.enable_thinking}})
        styles.append({})
        seen: set[str] = set()
        unique: list[dict[str, Any]] = []
        for style in styles:
            key = json.dumps(style, sort_keys=True)
            if key not in seen:
                seen.add(key)
                unique.append(style)
        return unique

    @classmethod
    def from_env(cls) -> LlmClient | None:
        """Build a client from ``llm.yaml`` (``TIA_LLM_*`` overrides it)."""
        from tia.inf.settings import llm_profile

        profile = llm_profile()
        base = os.environ.get("TIA_LLM_BASE", "").strip() or (profile.base_url if profile else "")
        model = os.environ.get("TIA_LLM_MODEL", "").strip() or (profile.model if profile else "")
        if not base or not model:
            return None
        key = os.environ.get("TIA_LLM_KEY", "").strip() or (profile.resolved_key() if profile else "")
        timeout = profile.timeout if profile else 30.0
        max_tokens = profile.max_tokens if profile else 512
        effort = profile.reasoning_effort if profile else ""
        override = os.environ.get("TIA_LLM_REASONING_EFFORT")
        if override is not None:  # empty string turns thinking off for an A/B run
            effort = override.strip()
        return cls(
            base,
            model,
            key or None,
            timeout=timeout,
            max_tokens=max_tokens,
            enable_thinking=profile.enable_thinking if profile else False,
            reasoning_effort=effort,
        )

    async def complete_json(self, system: str, user: str) -> dict[str, Any]:
        """Ask for one JSON object; return ``{}`` on any transport/parse failure."""
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "temperature": 0.2,
            "max_tokens": self.max_tokens,
        }
        styles = self._styles()
        key = (self.base_url, self.model)
        cached = _STYLE_CACHE.get(key)
        start = styles.index(cached) if cached in styles else (self._style or 0)
        order = styles[start:] + styles[:start]
        try:
            async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=False) as client:
                for style in order:
                    for attempt in range(3):
                        try:
                            response = await client.post(
                                f"{self.base_url}/chat/completions",
                                json={**payload, **style},
                                headers=headers,
                            )
                        except httpx.HTTPError as exc:
                            # A dropped connection or a timeout is not an answer:
                            # send the very same request again before giving up.
                            _LOG.debug("llm request failed (%s): %s", attempt + 1, exc)
                            self._dump_call(
                                request={**payload, **style},
                                status=None,
                                text="",
                                error=str(exc),
                            )
                            if attempt >= 2:
                                return {}
                            await asyncio.sleep(0.5 * (attempt + 1))
                            continue
                        self._dump_call(
                            request={**payload, **style},
                            status=response.status_code,
                            text=response.text or "",
                        )
                        if response.status_code in (400, 422, 429):
                            body = response.text or ""
                            kind = classify_rejection(response.status_code, body)
                            where = record_rejection(
                                model=self.model,
                                status=response.status_code,
                                kind=kind,
                                style=style,
                                body=body,
                            )
                            snippet = body[:240].replace("\n", " ")
                            if kind == CAPACITY:
                                _LOG.warning(
                                    "model endpoint is busy (%s): %s; retrying the same request",
                                    response.status_code,
                                    snippet,
                                )
                                if attempt >= 2:
                                    return {}
                                await asyncio.sleep(0.5 * (attempt + 1))
                                continue
                            if kind == STYLE:
                                _LOG.warning(
                                    "model %s rejected request style %s (%s): %s",
                                    self.model,
                                    style,
                                    response.status_code,
                                    snippet,
                                )
                                if _STYLE_CACHE.get(key) == style:
                                    _STYLE_CACHE.pop(key, None)
                                break
                            # The request body itself is malformed: another style
                            # cannot fix it, and retrying wastes the campaign.
                            _LOG.warning(
                                "model %s rejected the request body (%s, full body in %s): %s",
                                self.model,
                                response.status_code,
                                where or "an unwritable log",
                                snippet,
                            )
                            return {}
                        if response.status_code >= 500:
                            _LOG.warning(
                                "model endpoint returned %s (attempt %s/3)",
                                response.status_code,
                                attempt + 1,
                            )
                            if attempt >= 2:
                                return {}
                            await asyncio.sleep(0.5 * (attempt + 1))
                            continue
                        try:
                            response.raise_for_status()
                            body = response.json()
                            text = str(body["choices"][0]["message"]["content"] or "")
                        except (httpx.HTTPError, KeyError, IndexError, TypeError, ValueError) as exc:
                            _LOG.debug("llm reply unusable (attempt %s/3): %s", attempt + 1, exc)
                            if attempt >= 2:
                                return {}
                            await asyncio.sleep(0.5 * (attempt + 1))
                            continue
                        if not text.strip():
                            # The endpoint answered 200 but the visible content
                            # is empty (thinking mode consumed the budget, or the
                            # template swallowed the reply). Another style may
                            # still produce content, so fall through to it.
                            _LOG.debug(
                                "llm reply was empty (attempt %s/3, style %s)",
                                attempt + 1,
                                style,
                            )
                            break
                        parsed = _parse_object(text)
                        if not parsed:
                            # A 200 with text that is not a JSON object is the
                            # wrong style for this endpoint; try the next one.
                            _LOG.debug(
                                "llm reply was not JSON (attempt %s/3, style %s): %r",
                                attempt + 1,
                                style,
                                text[:80],
                            )
                            break
                        self._style = styles.index(style)
                        _STYLE_CACHE[key] = style
                        return parsed
        except (httpx.HTTPError, ValueError) as exc:  # pragma: no cover - client bootstrap
            _LOG.debug("llm guess skipped: %s", exc)
        return {}

    def _dump_call(
        self,
        *,
        request: dict[str, Any],
        status: int | None,
        text: str,
        error: str = "",
    ) -> None:
        """Write the raw request and the raw reply of one HTTP exchange.

        ``TIA_LLM_DEBUG=1`` turns it on; ``TIA_LLM_DEBUG_DIR`` picks the folder
        (default ``/tmp/tia-llm-debug``). Every exchange gets its own pair of
        files so a prompt that went wrong can be read back byte for byte.
        """
        if not os.environ.get("TIA_LLM_DEBUG"):
            return
        global _CALL_SEQ
        directory = os.environ.get("TIA_LLM_DEBUG_DIR", "/tmp/tia-llm-debug")
        try:
            os.makedirs(directory, exist_ok=True)
            _CALL_SEQ += 1
            stamp = time.strftime("%Y%m%d-%H%M%S") + f"-{time.time_ns() % 1_000_000:06d}"
            stage = _stage_label()
            stem = f"{stage}-{_CALL_SEQ:04d}-{stamp}-{self.model.replace('/', '_').replace(' ', '_')}"
            with open(os.path.join(directory, stem + "-request.json"), "w", encoding="utf-8") as handle:
                json.dump(
                    {
                        "stage": stage,
                        "model": self.model,
                        "base_url": self.base_url,
                        "request": request,
                    },
                    handle,
                    ensure_ascii=False,
                    indent=1,
                )
            with open(os.path.join(directory, stem + "-response.json"), "w", encoding="utf-8") as handle:
                json.dump(
                    {
                        "stage": stage,
                        "model": self.model,
                        "status": status,
                        "error": error,
                        "reply": text,
                    },
                    handle,
                    ensure_ascii=False,
                    indent=1,
                )
        except OSError:
            _LOG.debug("llm debug dump skipped")

    async def probe_thinking(self) -> dict[str, Any]:
        """Send one tiny request per style and report which one the model accepts."""
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        prompt = 'Reply with the JSON object {"ok": true} and nothing else.'
        attempts: list[dict[str, Any]] = []
        supported: dict[str, Any] | None = None
        async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=False) as client:
            for style in self._styles():
                started = time.perf_counter()
                entry: dict[str, Any] = {"style": style}
                try:
                    response = await client.post(
                        f"{self.base_url}/chat/completions",
                        json={
                            "model": self.model,
                            "messages": [{"role": "user", "content": prompt}],
                            "temperature": 0.2,
                            "max_tokens": 256,
                            **style,
                        },
                        headers=headers,
                    )
                except httpx.HTTPError as exc:
                    entry.update({"status": None, "error": f"{type(exc).__name__}: {exc}"})
                    attempts.append(entry)
                    continue
                entry["status"] = response.status_code
                entry["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 1)
                if response.status_code < 400:
                    try:
                        body = response.json()
                        message = body["choices"][0]["message"]
                        entry["content"] = str(message.get("content") or "")[:200]
                        entry["reasoning_chars"] = len(
                            str(message.get("reasoning_content") or message.get("reasoning") or "")
                        )
                        entry["usage"] = body.get("usage")
                    except (KeyError, IndexError, TypeError, ValueError) as exc:
                        entry["parse_error"] = str(exc)
                    if supported is None:
                        supported = style
                else:
                    body_text = response.text or ""
                    kind = classify_rejection(response.status_code, body_text)
                    where = record_rejection(
                        model=self.model,
                        status=response.status_code,
                        kind=kind,
                        style=style,
                        body=body_text,
                    )
                    entry["error"] = body_text[:300]
                    entry["kind"] = kind
                    if where:
                        entry["log"] = where
                attempts.append(entry)
        return {
            "model": self.model,
            "reasoning_effort": self.reasoning_effort,
            "supported_style": supported,
            "attempts": attempts,
        }


def _parse_object(text: str) -> dict[str, Any]:
    """Extract the first JSON object from a model reply, fenced or bare."""
    stripped = text.strip()
    if stripped.startswith("```"):
        stripped = stripped.split("```")[1] if "```" in stripped[3:] else stripped[3:]
        stripped = stripped.removeprefix("json").strip()
    start = stripped.find("{")
    end = stripped.rfind("}")
    if start == -1 or end <= start:
        return {}
    try:
        value = json.loads(stripped[start : end + 1])
    except json.JSONDecodeError:
        return {}
    if not isinstance(value, dict):
        return {}
    # Tolerate the submit envelope anywhere: a caller that wants the plain
    # result object should never have to unwrap {"action":"submit"}.
    if str(value.get("action") or "").lower() == "submit" and isinstance(
        value.get("result"), dict
    ):
        return {str(key): item for key, item in value["result"].items()}
    if len(value) == 1 and isinstance(value.get("result"), dict):
        return {str(key): item for key, item in value["result"].items()}
    return {str(key): item for key, item in value.items()}
