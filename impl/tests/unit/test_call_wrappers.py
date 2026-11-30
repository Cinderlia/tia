from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2] / "src" / "tia" / "dom"


def _call_wrappers(path: Path) -> list[ast.AsyncFunctionDef]:
    tree = ast.parse(path.read_text())
    return [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.AsyncFunctionDef) and node.name == "call"
    ]


def test_every_local_call_wrapper_forwards_keywords() -> None:
    """The investigation loop passes charge/stage as keywords; wrappers must accept them."""

    missing = [
        f"{name}:{node.lineno}"
        for name in ("inject.py", "trigger.py")
        for node in _call_wrappers(ROOT / name)
        if node.args.kwarg is None
    ]
    assert not missing, "call wrappers without **kwargs: " + ", ".join(missing)
