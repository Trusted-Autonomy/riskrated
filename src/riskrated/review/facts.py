"""Tier 1: deterministic facts about a test. No model, no execution, Python `ast` only.

Everything here is name-level. "The test references the implementation" means the test file
imports the implementation module or the test body mentions the symbol's name. It does not
mean the test calls the code, reaches it, or checks it (that is what `rr map --dynamic` and a
human are for). An assertion count is a count of syntax nodes in the test's own body: a helper
that asserts on the test's behalf is not followed, and a trivially true `assert` is counted.
"""

from __future__ import annotations

import ast
import hashlib
import textwrap
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MAX_TEST_FILE_BYTES = 1024 * 1024
NAME_LEVEL_NOTE = (
    "name-level only: the test file imports the implementation module, or the test body names "
    "the symbol; not evidence the code runs or is checked"
)


@dataclass(frozen=True)
class Located:
    """A test found in a Python file."""

    path: Path
    qualname: str
    text: str
    digest: str
    line: int
    node: ast.FunctionDef | ast.AsyncFunctionDef
    tree: ast.Module


@dataclass(frozen=True)
class Unreviewable:
    reason: str


def digest_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def locate_test(path: Path, parts: list[str]) -> Located | Unreviewable:
    """Find `Class::test` / `test` (parametrization already stripped) in a Python file."""
    if path.suffix != ".py":
        kind = path.suffix or "no extension"
        return Unreviewable(
            f"language not supported: only Python test bodies are read today ({kind})"
        )
    try:
        size = path.stat().st_size
        if size > MAX_TEST_FILE_BYTES:
            return Unreviewable(f"test file larger than {MAX_TEST_FILE_BYTES} bytes, not read")
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source)
    except (OSError, UnicodeDecodeError) as exc:
        return Unreviewable(f"test source cannot be read: {exc}")
    except SyntaxError as exc:
        return Unreviewable(f"test file does not parse as Python: {exc.msg} (line {exc.lineno})")
    scope: list[ast.stmt] = tree.body
    for name in parts[:-1]:
        cls = next((n for n in scope if isinstance(n, ast.ClassDef) and n.name == name), None)
        if cls is None:
            return Unreviewable(f"class {name!r} not found in {path.name}")
        scope = cls.body
    node = next(
        (n for n in scope
         if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == parts[-1]),
        None,
    )
    if node is None:
        return Unreviewable(f"test function {'::'.join(parts)!r} not found in {path.name}")
    first = min([node.lineno, *(d.lineno for d in node.decorator_list)])  # keep @parametrize
    lines = source.splitlines()[first - 1 : node.end_lineno]
    text = _dedent_segment("\n".join(lines))
    return Located(path, "::".join(parts), text, digest_text(text), first, node, tree)


def _dedent_segment(text: str) -> str:
    return textwrap.dedent(text).strip("\n") + "\n"


def _is_trivial(test: ast.expr) -> bool:
    if isinstance(test, ast.Constant):
        return bool(test.value)
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.IsNot):
        right = test.comparators[0]
        return isinstance(right, ast.Constant) and right.value is None
    return False


def count_assertions(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> dict[str, int]:
    asserts = trivial = raises = unittest = 0
    for node in ast.walk(fn):
        if isinstance(node, ast.Assert):
            asserts += 1
            trivial += _is_trivial(node.test)
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute):
                owner = func.value
                if isinstance(owner, ast.Name) and owner.id == "pytest" and func.attr in (
                    "raises", "warns", "fail",
                ):
                    raises += 1
                elif (
                    isinstance(owner, ast.Name) and owner.id in ("self", "cls")
                    and (func.attr.startswith("assert") or func.attr in ("fail",))
                ):
                    unittest += 1
    return {
        "assert_statements": asserts,
        "trivial_assertions": trivial,
        "raises_blocks": raises,
        "unittest_assertions": unittest,
    }


def _imported_modules(tree: ast.Module) -> tuple[set[str], set[str]]:
    """(dotted module names imported, names imported from modules)."""
    modules: set[str] = set()
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = ("." * node.level) + (node.module or "")
            modules.add(base)
            for alias in node.names:
                names.add(alias.name)
                modules.add(f"{base}.{alias.name}".lstrip("."))
    return modules, names


def _body_names(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    out: set[str] = set()
    for node in ast.walk(fn):
        if isinstance(node, ast.Name):
            out.add(node.id)
        elif isinstance(node, ast.Attribute):
            out.add(node.attr)
    return out


def _module_matches(modules: set[str], impl_file: str) -> bool:
    stem_parts = Path(impl_file).with_suffix("").parts
    if stem_parts and stem_parts[-1] == "__init__":
        stem_parts = stem_parts[:-1]
    if not stem_parts:
        return False
    for module in modules:
        parts = tuple(p for p in module.split(".") if p)
        if parts and (stem_parts[-len(parts):] == parts or parts[-len(stem_parts):] == stem_parts):
            return True
    return False


def compute_facts(
    located: Located, implementation: tuple[str, ...], map_fact: dict[str, Any]
) -> dict[str, Any]:
    counts = count_assertions(located.node)
    total = counts["assert_statements"] + counts["raises_blocks"] + counts["unittest_assertions"]
    modules, imported_names = _imported_modules(located.tree)
    body_names = _body_names(located.node)
    files: list[str] = []
    symbols: list[str] = []
    for entry in implementation:
        path, _, symbol = entry.partition("::")
        if path:
            files.append(path)
        if symbol:
            symbols.append(symbol.split(".")[-1])
    file_ref: bool | None = None
    symbol_ref: bool | None = None
    if files:
        file_ref = any(_module_matches(modules, f) for f in files)
    if symbols:
        symbol_ref = any(s in body_names or s in imported_names for s in symbols)
    return {
        **counts,
        "assertion_count": total,
        "has_no_assertion": total == 0,
        "references_implementation_file": file_ref,
        "references_implementation_symbol": symbol_ref,
        "reference_level": NAME_LEVEL_NOTE,
        "map": map_fact,
    }


def locate_from_ref(root: Path, rel_file: str, qual: str) -> Located | Unreviewable:
    """Re-read a test later (staleness check in `show`) from a stored path and qualname."""
    path = (root / rel_file).resolve()
    if not path.is_relative_to(root.resolve()):
        return Unreviewable("path resolves outside the project")
    return locate_test(path, qual.split("::"))
