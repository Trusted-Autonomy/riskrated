"""Rule: a test feeds a hostile input to a function and expects it to be refused.

Kind: test. Languages: Python and JavaScript/TypeScript test files (a test file is one under a
`tests`, `test`, `__tests__` or `spec` directory, or named `test_*`, `*_test.*`, `*.test.*`,
`*.spec.*`, `conftest.py`).

The tests are *read, never run*. The rule finds a call to `target` whose argument is a string
literal containing `input`, where the call sits under an exception expectation:

* Python: `with pytest.raises(...)`, `self.assertRaises(...)`, or the call form
  `pytest.raises(Exc, target, "...")`; values from `@pytest.mark.parametrize` are resolved.
* JavaScript/TypeScript: `expect(() => target("..."))` followed by `.toThrow...` or `.rejects`,
  `expect(target("...")).rejects...`, and `assert.throws` or `assert.rejects` around the call.

A refusal that is a return value (`assert target(x) is None`) is not seen. That the test passes is
not known: only that it exists and says what it says.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable

from ..monitorkit import Arg, Finding, Rule, Scan, SourceFile
from ..monitorkit.model import KIND_TEST

_RAISES = {"raises", "assertRaises", "assertRaisesRegex", "assertRaisesRegexp"}


def _name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _param_values(func: ast.FunctionDef | ast.AsyncFunctionDef, needle: str) -> set[str]:
    """Parameter names of `func` that a `parametrize` decorator feeds a string holding `needle`."""
    hostile: set[str] = set()
    for dec in func.decorator_list:
        if not (
            isinstance(dec, ast.Call) and _name(dec.func) == "parametrize" and len(dec.args) >= 2
        ):
            continue
        names_node, values = dec.args[0], dec.args[1]
        if isinstance(names_node, ast.Constant) and isinstance(names_node.value, str):
            names = [n.strip() for n in names_node.value.split(",") if n.strip()]
        elif isinstance(names_node, (ast.List, ast.Tuple)):
            names = [
                e.value
                for e in names_node.elts
                if isinstance(e, ast.Constant) and isinstance(e.value, str)
            ]
        else:
            continue
        if not isinstance(values, (ast.List, ast.Tuple)):
            continue
        for item in values.elts:
            if isinstance(item, ast.Call) and _name(item.func) == "param":
                row: list[ast.expr] = list(item.args)
            elif isinstance(item, (ast.Tuple, ast.List)) and len(names) > 1:
                row = list(item.elts)
            else:
                row = [item]
            for name, value in zip(names, row, strict=False):
                if (
                    isinstance(value, ast.Constant)
                    and isinstance(value.value, str)
                    and needle in value.value
                ):
                    hostile.add(name)
    return hostile


class _Walk:
    def __init__(self, target: str, needle: str) -> None:
        self.target = target
        self.needle = needle
        self.refused: list[int] = []
        self.sent: list[int] = []

    def _holds(self, node: ast.expr, hostile: set[str]) -> bool:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return self.needle in node.value
        return isinstance(node, ast.Name) and node.id in hostile

    def _sends(self, call: ast.Call, hostile: set[str], skip: int = 0) -> bool:
        args = [*call.args[skip:], *(k.value for k in call.keywords)]
        return any(self._holds(a, hostile) for a in args)

    def visit(self, node: ast.AST, in_raises: bool, hostile: set[str]) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            hostile = hostile | _param_values(node, self.needle)
        if isinstance(node, (ast.With, ast.AsyncWith)):
            raises = any(
                isinstance(i.context_expr, ast.Call) and _name(i.context_expr.func) in _RAISES
                for i in node.items
            )
            for child in node.body:
                self.visit(child, in_raises or raises, hostile)
            return
        if isinstance(node, ast.Call):
            callee = _name(node.func)
            if callee in _RAISES and len(node.args) >= 2 and _name(node.args[1]) == self.target:
                if self._sends(node, hostile, skip=2):
                    self.refused.append(node.lineno)
            elif callee == self.target and self._sends(node, hostile):
                (self.refused if in_raises else self.sent).append(node.lineno)
        for sub in ast.iter_child_nodes(node):
            self.visit(sub, in_raises, hostile)


def _python(f: SourceFile, target: str, needle: str) -> tuple[list[int], list[int]]:
    assert f.tree is not None
    walk = _Walk(target, needle)
    walk.visit(f.tree, False, set())
    return walk.refused, walk.sent


_BEFORE_OK = re.compile(
    r"(expect\s*\(\s*(async\s*)?(\(\s*\)\s*=>\s*|function\s*\(\s*\)\s*\{\s*(return\s+)?)?"
    r"|(assert|t)\.(throws|rejects|throwsAsync)\s*\(\s*(async\s*)?"
    r"(\(\s*\)\s*=>\s*|function\s*\(\s*\)\s*\{\s*(return\s+)?)?)\Z"
)
_AFTER_EXPECT = re.compile(r"\s*\)\s*\.\s*(rejects|toThrow\w*)")


def _close(code: str, start: int) -> int:
    depth = 0
    for i in range(start, len(code)):
        if code[i] == "(":
            depth += 1
        elif code[i] == ")":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _js(f: SourceFile, target: str, needle: str) -> tuple[list[int], list[int]]:
    assert f.lexed is not None
    lexed = f.lexed
    refused: list[int] = []
    sent: list[int] = []
    call = re.compile(rf"(?<![\w$])(?:[\w$]+\s*\.\s*)*{re.escape(target)}\s*\(")
    for m in call.finditer(lexed.code):
        open_idx = m.end() - 1
        close = _close(lexed.code, open_idx)
        if close < 0:
            continue
        if not any(
            needle in s.value for s in lexed.strings_between(open_idx, close) if s.kind != "regex"
        ):
            continue
        line = lexed.line_of(m.start())
        before = lexed.code[max(0, m.start() - 90) : m.start()]
        after = lexed.code[close + 1 : close + 80]
        under = _BEFORE_OK.search(before) is not None
        is_assert = bool(re.search(r"(assert|t)\.(throws|rejects|throwsAsync)", before[-40:]))
        ok = under and (is_assert or _AFTER_EXPECT.match(after) is not None)
        (refused if ok else sent).append(line)
    return refused, sent


def _refused(scan: Scan) -> Iterable[Finding]:
    target = str(scan.arg("target")).rsplit(".", 1)[-1]
    needle = str(scan.arg("input"))
    refused: list[tuple[str, int]] = []
    sent: list[tuple[str, int]] = []
    for f in scan.files:
        r, s = _python(f, target, needle) if f.tree is not None else _js(f, target, needle)
        refused += [(f.path, n) for n in r]
        sent += [(f.path, n) for n in s]
    if refused:
        return
    if sent:
        path, line = sorted(sent)[0]
        yield Finding(
            path,
            line,
            f"{len(sent)} test call(s) send {needle!r} to {target} but none expects an exception "
            "(a refusal returned as a value is not seen)",
        )
    else:
        yield Finding("", 0, f"no test sends {needle!r} to {target} and expects it to be refused")


RULES: tuple[Rule, ...] = (
    Rule(
        id="refusal.hostile-input-refused",
        title="A test sends a hostile input to a function and expects an exception",
        kind=KIND_TEST,
        languages=("python", "javascript", "typescript"),
        args=(
            Arg(
                "target",
                "name of the function the test must call (last dotted part used)",
                required=True,
            ),
            Arg(
                "input",
                "text the string argument must contain, e.g. '../' or \"' OR 1=1\"",
                required=True,
            ),
        ),
        detect=_refused,
        blind_spots=(
            "Reads test files only, never runs them: it sees that a test calls the function with "
            "that text inside an exception expectation, not that the test passes or the function "
            "refuses. Refusals returned as values, inputs built at run time, tests in other "
            "languages and parametrised JavaScript tables are not seen."
        ),
        remedy="Add a test that sends the hostile input to the function and expects it to raise.",
    ),
)
