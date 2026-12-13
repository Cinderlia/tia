"""Reading the scanner proof off a slice (the dual-source quick path).

The scanner records, for each request it sent, the exact URL, method and values,
the tag it planted, and where the tag ended up.  A slice it proved therefore
carries everything the entry stages would otherwise ask a model to invent:
this module turns that evidence into the request template those stages consume.

It never re-sends the scanner request: the caller logs in again, fetches fresh
tokens and fills the payload slot itself.  The evidence is only the starting
point; a failure falls back to the normal model path.
"""

from __future__ import annotations

from typing import Any


def evidence_of(slice_doc: dict[str, Any]) -> dict[str, Any] | None:
    """The scanner proof attached to this slice, if any."""

    if str(slice_doc.get("provenance") or "") != "scanner":
        return None
    evidence = slice_doc.get("evidence")
    return evidence if isinstance(evidence, dict) else None


def placement_of(evidence: dict[str, Any]) -> dict[str, Any]:
    place = evidence.get("placement")
    return place if isinstance(place, dict) else {}


def template_from_evidence(
    evidence: dict[str, Any],
    *,
    placeholder: str = "{{PAYLOAD}}",
) -> dict[str, Any] | None:
    """A request template with the proved tag slot replaced by a placeholder.

    ``query`` holds the values that travel in the URL, ``params`` the form body,
    mirroring ``RequestTemplate``.  The tag parameter becomes ``placeholder``;
    every other value is kept exactly as the scanner sent it (session ids and
    nonces are replaced by the caller's own at send time).
    """

    request = evidence.get("request")
    if not isinstance(request, dict):
        return None
    url = str(request.get("url") or "").strip()
    if not url:
        return None
    values = request.get("values")
    if not isinstance(values, dict) or not values:
        return None
    place = placement_of(evidence)
    tag_param = str(place.get("param") or "")
    location = str(place.get("location") or "body")
    query: dict[str, str] = {}
    params: dict[str, str] = {}
    target = query if location == "query" else params
    saw_slot = False
    for name, value in values.items():
        text = str(value)
        item = placeholder if name == tag_param else text
        if name == tag_param:
            saw_slot = True
        target[str(name)] = item
    if not saw_slot:
        return None
    return {
        "method": str(request.get("method") or "POST"),
        "url": url,
        "query": query,
        "params": params,
        "account": str(request.get("account") or ""),
        "why": "scanner-proved request",
        "form_page": str(request.get("form_page") or ""),
    }
