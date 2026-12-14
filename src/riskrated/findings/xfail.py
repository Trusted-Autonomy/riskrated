"""Static detection of `pytest.mark.xfail` markers: which tests are known-open evidence.

Decision (static AST, not pytest results): the gate has to answer "does this test declare that
it fails today on purpose" without running anything, without a run record, and identically on
every machine. The marker text is the declaration; `strict=True` is what makes it honest (a
non-strict xfail that starts passing is silent). What a static read cannot see, it refuses to
count, so it can only under-report, never over-report:

* counted: `@pytest.mark.xfail(strict=True[, reason=...])` on a function or method, on its
  class, or in module / class level `pytestmark` (a single mark or a list/tuple), including a
  module-level alias such as `KNOWN = pytest.mark.xfail(strict=True, reason="F-01")` used as
  `@KNOWN`;
* not counted, and reported as such: a non-strict or bare xfail, `strict` that is not the literal
  `True`, a `condition` that is not the literal `True` (it may be inactive), `run=False` (the test
  never executes, so it can never show the fix), an xfail only on some `pytest.param(...)`
  instances of a parametrized test, markers applied by `conftest.py` or `-m`/ini options
  (`xfail_strict = true` in the ini file does NOT make a bare marker count).

The other half of the story, a strict xfail that has started to pass (the fix landed), is a
runtime fact; it comes from running the known-open tests (`rr check findings` probes them,
`rr verify-fix` runs them) and reading pytest's own report.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field


@dataclass(frozen=True)
class XfailMark:
    strict: bool
    unconditional: bool
    runs: bool
    reason: str | None
    line: int
    scope: str  # "function" | "class" | "module"

    @property
    def known_open(self) -> bool:
        return self.strict and self.unconditional and self.runs

    def why_not(self) -> str:
        if not self.strict:
            return "xfail without the literal strict=True (a non-strict xfail passes silently)"
        if not self.unconditional:
            return "xfail with a condition that is not the literal True (may be inactive)"
        if not self.runs:
            return "xfail with run=False (the test never executes)"
        return ""


@dataclass
class FileMarks:
    module: tuple[XfailMark, ...] = ()
    classes: dict[str, tuple[XfailMark, ...]] = field(default_factory=dict)
    functions: dict[str, tuple[XfailMark, ...]] = field(default_factory=dict)
    partial: set[str] = field(default_factory=set)  # tests with an xfail on some params only

    def lookup(self, parts: tuple[str, ...]) -> tuple[bool, list[XfailMark], bool]:
        """(found, effective marks, partial) for `Class::test` style parts ((): the module)."""
        marks = list(self.module)
        if not parts:
            return True, marks, False
        qualified = "::".join(parts)
        found = qualified in self.functions or qualified in self.classes
        for depth in range(1, len(parts)):
            marks.extend(self.classes.get("::".join(parts[:depth]), ()))
        marks.extend(self.classes.get(qualified, ()))
        marks.extend(self.functions.get(qualified, ()))
        return found, marks, qualified in self.partial


def _dotted(node: ast.AST) -> str:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _is_xfail(name: str) -> bool:
    return name == "mark.xfail" or name.endswith(".mark.xfail")


def _const(node: ast.AST | None) -> object:
    return node.value if isinstance(node, ast.Constant) else _MISSING


_MISSING = object()


def _mark_of(
    expr: ast.AST, scope: str, aliases: dict[str, XfailMark]
) -> XfailMark | None:
    if isinstance(expr, ast.Name):
        alias = aliases.get(expr.id)
        return None if alias is None else XfailMark(
            alias.strict, alias.unconditional, alias.runs, alias.reason, expr.lineno, scope
        )
    if isinstance(expr, ast.Attribute):
        if _is_xfail(_dotted(expr)):  # bare `@pytest.mark.xfail`
            return XfailMark(False, True, True, None, expr.lineno, scope)
        return None
    if not isinstance(expr, ast.Call) or not _is_xfail(_dotted(expr.func)):
        return None
    kws = {k.arg: k.value for k in expr.keywords if k.arg}
    condition = expr.args[0] if expr.args else kws.get("condition")
    unconditional = condition is None or _const(condition) is True
    reason = _const(kws.get("reason"))
    return XfailMark(
        strict=_const(kws.get("strict")) is True,
        unconditional=unconditional,
        runs=_const(kws.get("run")) is not False,
        reason=reason if isinstance(reason, str) else None,
        line=expr.lineno,
        scope=scope,
    )


def _marks_in(
    expr: ast.AST, scope: str, aliases: dict[str, XfailMark]
) -> list[XfailMark]:
    items = expr.elts if isinstance(expr, ast.List | ast.Tuple) else [expr]
    out: list[XfailMark] = []
    for item in items:
        mark = _mark_of(item, scope, aliases)
        if mark is not None:
            out.append(mark)
    return out


def _has_param_xfail(decorator: ast.AST, aliases: dict[str, XfailMark]) -> bool:
    if not isinstance(decorator, ast.Call) or not _dotted(decorator.func).endswith("parametrize"):
        return False
    for node in ast.walk(decorator):
        if isinstance(node, ast.Call) and _dotted(node.func).endswith("param"):
            for kw in node.keywords:
                if kw.arg == "marks" and _marks_in(kw.value, "function", aliases):
                    return True
    return False


def _assigned_marks(
    stmt: ast.stmt, scope: str, aliases: dict[str, XfailMark]
) -> tuple[str | None, list[XfailMark]]:
    """(`pytestmark` or an alias name, marks) for an assignment statement, else (None, [])."""
    if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
        target, value = stmt.targets[0], stmt.value
    elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
        target, value = stmt.target, stmt.value
    else:
        return None, []
    if not isinstance(target, ast.Name):
        return None, []
    return target.id, _marks_in(value, scope, aliases)


def scan_source(text: str) -> FileMarks:
    """Parse one test module. Raises SyntaxError when it does not parse."""
    tree = ast.parse(text)
    marks = FileMarks()
    aliases: dict[str, XfailMark] = {}

    def visit(body: list[ast.stmt], prefix: tuple[str, ...], scope: str) -> list[XfailMark]:
        own: list[XfailMark] = []
        for stmt in body:
            name, found = _assigned_marks(stmt, scope, aliases)
            if name == "pytestmark":
                own.extend(found)
            elif name is not None and scope == "module" and len(found) == 1:
                aliases[name] = found[0]  # `KNOWN = pytest.mark.xfail(strict=True, ...)`
            elif isinstance(stmt, ast.FunctionDef | ast.AsyncFunctionDef):
                qualified = "::".join((*prefix, stmt.name))
                fn_marks: list[XfailMark] = []
                for dec in stmt.decorator_list:
                    fn_marks.extend(_marks_in(dec, "function", aliases))
                    if _has_param_xfail(dec, aliases):
                        marks.partial.add(qualified)
                marks.functions[qualified] = tuple(fn_marks)
            elif isinstance(stmt, ast.ClassDef):
                qualified = "::".join((*prefix, stmt.name))
                cls_marks: list[XfailMark] = []
                for dec in stmt.decorator_list:
                    cls_marks.extend(_marks_in(dec, "class", aliases))
                cls_marks.extend(visit(stmt.body, (*prefix, stmt.name), "class"))
                marks.classes[qualified] = tuple(cls_marks)
        return own

    module_marks = visit(tree.body, (), "module")
    marks.module = tuple(module_marks)
    return marks
