"""Locate the read page and the write page with the model, not with path guessing.

A sink file is not a URL: front controllers, routers and included templates all
break the "directory == page" assumption. The agent reads the slice, the source
window and whatever evidence the tools produced, then names the page. The local
code only validates the answer and executes it.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import urljoin, urlsplit

if TYPE_CHECKING:
    from tia.ad.llm import LlmClient

LOCATE_PROMPT = """You locate the HTTP page an agent has to open for a PHP web application.

You get a code slice (sink file and line), a source window around it, and evidence from earlier
requests. Decide the page URL and the request parameters that reach this code. Rules:
- The page is a real page of the application, not the source file's directory.
  Use include/require lines, form actions, router entries, links and the site root as evidence.
- Prefer GET, a page with a form that posts to the code, or the page that renders the read row.
- Parameters must be justified: they appear in the source, in a form, or in a URL the evidence shows.
  Never put a probing tag (like t1a2) into a parameter; that is the payload and belongs to a later step.
- Keep at most 8 parameters; empty is fine.
- Some pages need another role or another account than the default one; an admin panel or a seller
  area are common shapes, but decide from this application's evidence, not from the label.
  If the evidence names a role,
  set "account" to one of the labels listed under ACCOUNTS; leave it empty for the default user.
- If the evidence you already have proves that no reachable page can render this code, return
  {"give_up": true, "why": "<the evidence>"} instead of guessing a URL.  Give up only on evidence,
  never because the search is tiring.
Return ONLY JSON:
{"url": "http://.../page.php", "method": "GET", "params": {"name": "value"}, "confidence": 0-100,
 "account": "label or empty", "why": "one sentence naming the evidence"}
"""

_TAG_RE = re.compile(r"\b(?:t[0-9a-z]{3,5}|zz[0-9a-z]{2,}|z[0-9a-z]{3})\b", re.IGNORECASE)


@dataclass(frozen=True)
class PageLocation:
    """One located page: where to send the request and why."""

    url: str
    method: str = "GET"
    params: dict[str, str] = field(default_factory=dict)
    confidence: int = 0
    why: str = ""
    account: str = ""
    source: str = "model"
    give_up: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "method": self.method,
            "params": dict(self.params),
            "confidence": self.confidence,
            "why": self.why,
            "account": self.account,
            "source": self.source,
            "give_up": self.give_up,
        }


def _same_origin(left: str, right: str) -> bool:
    a, b = urlsplit(left), urlsplit(right)
    return (a.scheme, a.netloc) == (b.scheme, b.netloc)


def _clean_params(raw: Any, *, base_url: str) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    params: dict[str, str] = {}
    for key, value in list(raw.items())[:8]:
        name = str(key).strip()
        text = str(value).strip()
        if not name or not text:
            continue
        if _TAG_RE.search(text):
            # A probing tag is a payload, never a navigation value.
            continue
        params[name] = text
    return params


def accept_location(
    reply: dict[str, Any],
    *,
    base_url: str,
    accounts: list[dict[str, Any]] | None = None,
) -> PageLocation | None:
    """Validate a model answer; anything unverifiable is dropped, not repaired."""
    if reply.get("give_up"):
        why = str(reply.get("why") or "").strip()
        if not why:
            return None
        return PageLocation(url="", why=why, confidence=0, source="model", give_up=True)
    url = str(reply.get("url") or "").strip()
    if not url:
        return None
    url = urljoin(base_url, url)
    split = urlsplit(url)
    if split.scheme not in ("http", "https") or not split.netloc:
        return None
    if not _same_origin(url, base_url):
        return None
    method = str(reply.get("method") or "GET").upper()
    if method not in ("GET", "POST"):
        return None
    try:
        confidence = int(reply.get("confidence") or 0)
    except (TypeError, ValueError):
        confidence = 0
    labels = {str(item.get("label") or "") for item in accounts or []}
    account = str(reply.get("account") or "").strip()[:64]
    if labels and account not in labels:
        account = ""
    return PageLocation(
        url=url,
        method=method,
        params=_clean_params(reply.get("params"), base_url=base_url),
        confidence=max(0, min(100, confidence)),
        why=str(reply.get("why") or "").strip()[:400],
        account=account,
    )



def executed_lines(trace: dict[str, Any], *, limit: int = 40) -> str:
    """The code points a request actually reached, one per line."""

    lines: list[str] = []
    for item in list(trace.get("entries") or [])[:limit]:
        file_name = str(item.get("file") or "")
        if not file_name:
            continue
        line = item.get("line")
        op = str(item.get("op") or "")
        func = str(item.get("func") or "")
        suffix = f" [{op}]" if op else ""
        if func:
            suffix += f" in {func}"
        lines.append(f"{file_name}:{line}{suffix}")
    return "\n".join(dict.fromkeys(lines))

async def locate_page(
    model: LlmClient | None,
    *,
    role: str,
    base_url: str,
    sink_file: str,
    sink_line: int = 0,
    sink_code: str = "",
    source_window: str = "",
    trace: str = "",
    page_hint: str = "",
    feedback: str = "",
    accounts: list[dict[str, Any]] | None = None,
) -> PageLocation | None:
    """Ask the model for the page of this slice; ``None`` when it cannot say."""
    if model is None:
        return None
    labels = [
        f"{item.get('label')}({item.get('roles') or 'user'})"
        for item in accounts or []
        if item.get("label")
    ]
    context = {
        "role": role,
        "site_root": base_url,
        "accounts": ", ".join(labels) or "default user",
        "sink_file": sink_file,
        "sink_line": sink_line,
        "sink_code": sink_code[:2000],
        "source_window": source_window[:6000],
        "request_trace": trace[:3000],
        "page_hint": page_hint[:3000],
        "feedback": feedback[:2000],
    }
    from tia.ad.llm import llm_stage

    try:
        with llm_stage("P1"):
            reply = await model.complete_json(LOCATE_PROMPT, json.dumps(context, ensure_ascii=False))
    except Exception:  # noqa: BLE001 - a failed model call is not a verdict
        return None
    return accept_location(reply, base_url=base_url, accounts=accounts)


def page_feedback(
    *,
    url: str,
    status: int,
    body: str,
    sink_file: str,
    trace: str = "",
    forms: list[str] | None = None,
    problem: str = "",
    accounts: list[dict[str, Any]] | None = None,
) -> str:
    """Describe why a page did not work, in terms the model can act on."""
    parts = [f"The page {url} returned HTTP {status}."]
    lowered = (body or "").lower()
    permission_words = ("login", "sign in", "permission", "denied", "not authorized", "forbidden", "admin")
    if status in (401, 403) or any(word in lowered for word in permission_words):
        labels = [
            f"{item.get('label')}({item.get('roles') or 'user'})"
            for item in accounts or []
            if item.get("label")
        ]
        parts.append(
            "This looks like a permission or login wall; set account to a label with enough "
            f"rights: {', '.join(labels) or 'default user'}."
        )
    if problem:
        parts.append(problem)
    if forms:
        parts.append(f"Forms on it: {', '.join(forms[:6])}.")
    else:
        parts.append("No usable form was found on it.")
    if sink_file:
        parts.append(f"The sink file is {sink_file}; the page must execute it.")
    text = re.sub(r"\s+", " ", body or "").strip()
    if text:
        parts.append(f"Page text: {text[:200]}")
    if trace:
        parts.append(f"Trace of that request: {trace[:1200]}")
    parts.append(
        "Choose a different page (include/require chain, form action, router, site navigation) or different parameters."
    )
    return "\n".join(parts)
