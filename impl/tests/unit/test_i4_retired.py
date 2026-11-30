"""I4 is retired: no call site may reach `_stage_i4_intersect` any more.

The request template names the field that carries the payload, so local code
does not intersect form fields with columns any more. The function body stays
for reference, but nothing may call it.
"""

from __future__ import annotations

import ast
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[2] / "src" / "tia" / "dom" / "inject.py"


def _calls_in(node: ast.AST) -> list[str]:
    names: list[str] = []
    for child in ast.walk(node):
        if isinstance(child, ast.Call):
            func = child.func
            if isinstance(func, ast.Name):
                names.append(func.id)
            elif isinstance(func, ast.Attribute):
                names.append(func.attr)
    return names


def test_the_inject_entry_never_calls_i4() -> None:
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    entry = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.AsyncFunctionDef) and node.name == "_run_inject"
    )
    assert "_stage_i4_intersect" not in _calls_in(entry)


def test_the_i4_function_still_exists_for_reference() -> None:
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    names = {
        node.name
        for node in ast.walk(tree)
        if isinstance(node, ast.AsyncFunctionDef)
    }
    assert "_stage_i4_intersect" in names
