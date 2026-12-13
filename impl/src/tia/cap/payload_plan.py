"""Ask the model for the payload itself, from the markup the sink actually produced.

The tag is not part of the design: the model writes the identity slot where a
marker belongs, and the delivery layer splices in a fresh tag for one attempt.
"""

from __future__ import annotations

from typing import Any

from tia.ad.llm import LlmClient, llm_stage
from tia.cap.tags import TAG_SLOT

PAYLOAD_PROMPT = (
    "You design one XSS payload for a stored/reflected sink whose output the\n"
    "browser rendered into the markup shown below. The previous payload reached\n"
    "the page but was not executable there, so change it to break out of that\n"
    "exact context and execute.\n"
    "\n"
    "Rules:\n"
    "- Write the identity marker literally as " + TAG_SLOT + " where it belongs;\n"
    "  the harness replaces it with a fresh tag just before sending.\n"
    "- Escape or close exactly the markup shown: quotes, attribute values, tag\n"
    "  names, script delimiters, comments.\n"
    "- Stay within the length budget when one is given.\n"
    "- Return {\"payload\": \"<the exact string to submit>\", \"why\": \"<short reason>\"}.\n"
)


def _price(payload: str, budget: int | None) -> str:
    if not payload:
        return "empty payload"
    if TAG_SLOT not in payload:
        return f"the payload has no {TAG_SLOT} marker"
    if budget is not None and len(payload) > budget:
        return f"the payload is {len(payload)} characters, over the {budget} budget"
    return ""


async def plan_payload(
    model: LlmClient | None,
    *,
    sink_code: str,
    context_kind: str = "",
    chain_html: str = "",
    length_budget: int | None = None,
    failure: str = "",
    previous: str = "",
) -> tuple[str, str]:
    """Return (payload template, reason); ("", reason) when the model cannot help."""
    if model is None:
        return "", "no model"
    context = "\n".join(
        part
        for part in (
            f"SINK:\n{sink_code.strip()}" if sink_code.strip() else "",
            f"CONTEXT: {context_kind}" if context_kind else "",
            f"READ PAGE MARKUP AROUND THE PREVIOUS PAYLOAD:\n{chain_html.strip()}"
            if chain_html.strip()
            else "",
            f"PREVIOUS PAYLOAD:\n{previous.strip()}" if previous.strip() else "",
            f"WHY IT FAILED: {failure.strip()}" if failure.strip() else "",
            f"LENGTH BUDGET: {length_budget}" if length_budget else "",
        )
        if part
    )
    try:
        with llm_stage("P4b"):
            reply = await model.complete_json(PAYLOAD_PROMPT, context)
    except Exception as exc:  # noqa: BLE001 - a model error is just feedback
        return "", f"{type(exc).__name__}: {exc}"
    payload = str(reply.get("payload") or "").strip()
    price = _price(payload, length_budget)
    if price:
        return "", price
    reason = str(reply.get("why") or "").strip()
    return payload, reason


def chain_context(notes: dict[str, Any]) -> str:
    """The markup around the previous attempt's payload, if the read captured it."""
    snapshots = notes.get("read_snapshots")
    if isinstance(snapshots, list) and snapshots:
        last = snapshots[-1]
        if isinstance(last, dict):
            for key in ("chain_html", "html"):
                text = str(last.get(key) or "").strip()
                if text:
                    return text
    best = notes.get("best")
    if isinstance(best, dict):
        return str(best.get("chain_html") or "").strip()
    return ""
