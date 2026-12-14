"""Function spans of a Python module, named the way decision ids name them (``Class.method``,
``outer.inner``). Shared by register-driven scope (T9) and change-impact mapping (T13).

A span starts at the first decorator (a decorator edit changes the function) and ends at the last
line of the body.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class FunctionSpan:
    name: str  # qualified, e.g. "Class.method" or "outer.inner"
    start: int
    end: int


def function_spans(source: str) -> list[FunctionSpan]:
    """All function and method spans, outermost first. Raises ``SyntaxError`` on bad source."""
    tree = ast.parse(source)
    spans: list[FunctionSpan] = []

    def walk(node: ast.AST, prefix: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef):
                name = f"{prefix}{child.name}"
                first = min([child.lineno, *(d.lineno for d in child.decorator_list)])
                spans.append(FunctionSpan(name, first, child.end_lineno or child.lineno))
                walk(child, f"{name}.")
            elif isinstance(child, ast.ClassDef):
                walk(child, f"{prefix}{child.name}.")
            else:
                walk(child, prefix)

    walk(tree, "")
    return spans


def resolve_function(spans: list[FunctionSpan], wanted: str) -> list[FunctionSpan]:
    """Spans a register ``path::function`` reference names: the exact qualified name, or a bare
    name that is a method/nested function (``wanted`` equals the last dotted segments)."""
    return [s for s in spans if s.name == wanted or s.name.endswith(f".{wanted}")]
