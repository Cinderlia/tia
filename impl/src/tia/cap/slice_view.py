"""Render a slice for a prompt: every node with its code, every edge.

The slice is the primary evidence a planning model gets. Dropping the code or
the edges here would leave the model to guess what each line does and how the
request side is connected, which is exactly what the slice already knows.
"""

from __future__ import annotations

from typing import Any

MAX_CODE = 200
MAX_CHARS = 6000


def slice_view(slice_doc: dict[str, Any], *, max_code: int = MAX_CODE, max_chars: int = MAX_CHARS) -> str:
    """One compact, lossless-as-possible view of the slice."""

    nodes = [node for node in slice_doc.get("nodes") or [] if isinstance(node, dict)]
    edges = [edge for edge in slice_doc.get("edges") or [] if isinstance(edge, dict)]
    lines: list[str] = []
    chain = str(slice_doc.get("chain") or "")
    kind = str(slice_doc.get("kind") or "")
    if chain or kind:
        lines.append(f"slice {chain or '(no chain)'} ({kind or 'unknown'})")
    params = [str(item) for item in slice_doc.get("params") or [] if str(item)]
    if params:
        lines.append("params: " + ", ".join(params))
    if nodes:
        lines.append("nodes:")
        groups: dict[str, list[str]] = {}
        order: list[str] = []
        for node in nodes:
            file_ = str(node.get("file") or "")
            line = node.get("line")
            if not file_ or not line:
                at = str(node.get("at") or "")
                if ":" in at:
                    head, tail = at.rsplit(":", 1)
                    file_ = file_ or head
                    line = line or (int(tail) if tail.isdigit() else tail)
            role = str(node.get("role") or "data")
            code = str(node.get("code") or "").replace("\n", " ")[:max_code]
            if file_ not in groups:
                groups[file_] = []
                order.append(file_)
            groups[file_].append(f"- {node.get('id') or '?'} :{line} ({role}) {code}")
        for file_ in order:
            lines.append(file_)
            lines.extend(groups[file_])
    if edges:
        lines.append("edges:")
        for edge in edges:
            kind_ = str(edge.get("kind") or edge.get("type") or "data")
            lines.append(f"- {edge.get('from')} -> {edge.get('to')} ({kind_})")
    text = "\n".join(lines)
    if len(text) > max_chars:
        text = text[:max_chars].rstrip() + "\n# truncated"
    return text
