"""Helpers for the ASVS chapter 1 and 2 rules (`monitors/asvsa*.py`).

Two small readers that tell a *constant* string from one *built at run time*:

* Python, from the syntax tree: `py_walk` gives every node with the names assigned in its scope,
  `py_expr` says which literal text and which dynamic values make up a string expression
  (f-string, `+`, `%`, `.format`, or a name assigned from one of these).
* JavaScript/TypeScript, from the lexed text: `js_calls` finds calls and their arguments,
  `JsInfo.expr` does the same job as `py_expr` over a span of code, `js_imports` maps local names
  to the modules they came from.

Neither is a data-flow analysis. A name is resolved only through simple assignments in its own
scope (Python) or anywhere in the file (JavaScript); values that come from a call, a parameter, an
attribute or another file are "dynamic" when interpolated and "unknown" when passed on their own.
"""

from __future__ import annotations

import ast
import bisect
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from .lex import Lexed, StringLit

MAX_SPAN = 20_000
CAST_CALLS = frozenset({"int", "float", "bool", "len", "abs", "round"})
_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)

# ------------------------------------------------------------------------------------ Python


class Env:
    """Names assigned in one scope (value expressions), its parameters, and the enclosing scope."""

    __slots__ = ("assigns", "params", "parent")

    def __init__(self, parent: Env | None) -> None:
        self.assigns: dict[str, list[ast.expr]] = {}
        self.params: set[str] = set()
        self.parent = parent

    def find(self, name: str) -> list[ast.expr] | None:
        env: Env | None = self
        while env is not None:
            if name in env.assigns:
                return env.assigns[name]
            if name in env.params:
                return None
            env = env.parent
        return None


def _collect(env: Env, body: list[ast.AST]) -> None:
    stack = list(reversed(body))
    while stack:
        node = stack.pop()
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    env.assigns.setdefault(target.id, []).append(node.value)
        elif isinstance(node, ast.AnnAssign):
            if isinstance(node.target, ast.Name) and node.value is not None:
                env.assigns.setdefault(node.target.id, []).append(node.value)
        elif isinstance(node, ast.AugAssign):
            if isinstance(node.target, ast.Name) and isinstance(node.op, (ast.Add, ast.Mod)):
                left = ast.Name(id=node.target.id, ctx=ast.Load())
                joined = ast.BinOp(left=left, op=node.op, right=node.value)
                ast.copy_location(joined, node)
                env.assigns.setdefault(node.target.id, []).append(joined)
        if isinstance(node, _SCOPES):
            continue
        stack.extend(reversed(list(ast.iter_child_nodes(node))))


def _params(node: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda) -> set[str]:
    a = node.args
    names = {x.arg for x in (*a.posonlyargs, *a.args, *a.kwonlyargs)}
    if a.vararg:
        names.add(a.vararg.arg)
    if a.kwarg:
        names.add(a.kwarg.arg)
    return names


def py_walk(tree: ast.Module) -> Iterator[tuple[ast.AST, Env]]:
    """Every node of `tree`, parents before children, with the `Env` of its scope."""
    root = Env(None)
    _collect(root, list(tree.body))
    stack: list[tuple[ast.AST, Env]] = [(tree, root)]
    while stack:
        node, env = stack.pop()
        yield node, env
        inner = env
        if isinstance(node, _SCOPES):
            inner = Env(env)
            if isinstance(node, ast.Lambda):
                inner.params = _params(node)
            elif isinstance(node, ast.ClassDef):
                _collect(inner, list(node.body))
            else:
                inner.params = _params(node)
                _collect(inner, list(node.body))
        for child in reversed(list(ast.iter_child_nodes(node))):
            stack.append((child, inner))


def py_imports(tree: ast.Module) -> dict[str, str]:
    """Local name -> dotted origin (`import a.b as c` gives c: a.b; `from a import b`: b: a.b)."""
    out: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    out[alias.asname] = alias.name
                else:
                    head = alias.name.split(".", 1)[0]
                    out[head] = head
        elif isinstance(node, ast.ImportFrom):
            base = "." * node.level + (node.module or "")
            for alias in node.names:
                out[alias.asname or alias.name] = f"{base}.{alias.name}" if base else alias.name
    return out


def py_qualname(func: ast.expr, imports: dict[str, str]) -> str:
    """`sp.run` with `import subprocess as sp` -> `subprocess.run`. "" when it starts at a call."""
    parts: list[str] = []
    node = func
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(imports.get(node.id, node.id))
        return ".".join(reversed(parts))
    return ""


def py_imported_qual(func: ast.expr, imports: dict[str, str]) -> str:
    """Like `py_qualname`, but "" unless the call starts at an imported name."""
    base = func
    while isinstance(base, ast.Attribute):
        base = base.value
    if isinstance(base, ast.Name) and base.id in imports:
        return py_qualname(func, imports)
    return ""


def py_last(func: ast.expr) -> str:
    if isinstance(func, ast.Attribute):
        return func.attr
    if isinstance(func, ast.Name):
        return func.id
    return ""


def py_arg(call: ast.Call, index: int, name: str = "") -> ast.expr | None:
    if len(call.args) > index and not isinstance(call.args[index], ast.Starred):
        return call.args[index]
    return py_kwarg(call, name) if name else None


def py_kwarg(call: ast.Call, name: str) -> ast.expr | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def py_has_star(call: ast.Call) -> bool:
    """`f(*a)` or `f(**kw)`: the arguments cannot be told apart."""
    return any(isinstance(a, ast.Starred) for a in call.args) or any(
        k.arg is None for k in call.keywords
    )


@dataclass(frozen=True)
class PyExpr:
    """A string expression: its literal text, its dynamic parts, and whether it was recognised."""

    literal: str = ""
    dynamic: tuple[ast.expr, ...] = ()
    known: bool = False  # a string constant or a composition of them

    @property
    def composed(self) -> bool:
        return bool(self.dynamic) and bool(self.literal)

    def merge(self, other: PyExpr) -> PyExpr:
        return PyExpr(
            self.literal + other.literal,
            self.dynamic + other.dynamic,
            self.known or other.known,
        )


Safe = Callable[[ast.Call], bool]

_CONSTANT_NAME = re.compile(r"^[A-Z][A-Z0-9_]{2,}$")


def _safe_call(call: ast.Call, safe: Safe | None) -> bool:
    return py_last(call.func) in CAST_CALLS or (safe is not None and safe(call))


def _constant_join(call: ast.Call, env: Env) -> bool:
    """`", ".join(NAMES)` where NAMES is assigned only lists or tuples of constant strings."""
    if not (
        isinstance(call.func, ast.Attribute)
        and call.func.attr == "join"
        and isinstance(call.func.value, ast.Constant)
        and len(call.args) == 1
        and isinstance(call.args[0], ast.Name)
    ):
        return False
    values = env.find(call.args[0].id)
    return bool(values) and all(
        isinstance(v, (ast.List, ast.Tuple, ast.Set))
        and all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in v.elts)
        for v in values or []
    )


def _placeholder_join(call: ast.Call) -> bool:
    """`",".join("?" * n)` and `",".join(["%s"] * n)`: a list of constants, not user text."""
    if not (
        isinstance(call.func, ast.Attribute)
        and call.func.attr == "join"
        and isinstance(call.func.value, ast.Constant)
        and isinstance(call.func.value.value, str)
        and len(call.args) == 1
    ):
        return False
    arg = call.args[0]
    if isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Mult):
        arg = arg.left
    if isinstance(arg, ast.Constant):
        return isinstance(arg.value, str)
    if isinstance(arg, (ast.List, ast.Tuple)):
        return all(isinstance(e, ast.Constant) for e in arg.elts)
    if isinstance(arg, (ast.ListComp, ast.GeneratorExp, ast.SetComp)):
        return isinstance(arg.elt, ast.Constant)
    return False


def _expr(
    node: ast.expr,
    env: Env,
    safe: Safe | None,
    seen: frozenset[str],
    depth: int,
    top: bool,
) -> PyExpr:
    """`top`: the node is the value being examined; its unknown names are just unknown.
    Not `top`: the node is interpolated into a string, so an unknown value is dynamic."""
    if depth > 8:
        return PyExpr(dynamic=() if top else (node,))
    sub = depth + 1
    if isinstance(node, ast.Constant):
        if isinstance(node.value, str):
            return PyExpr(node.value, (), True)
        return PyExpr(known=False)
    if isinstance(node, ast.JoinedStr):
        out = PyExpr(known=True)
        for piece in node.values:
            if isinstance(piece, ast.FormattedValue):
                out = out.merge(_expr(piece.value, env, safe, seen, sub, False))
            elif isinstance(piece, ast.Constant) and isinstance(piece.value, str):
                out = out.merge(PyExpr(piece.value, (), True))
        return out
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _expr(node.left, env, safe, seen, sub, False)
        right = _expr(node.right, env, safe, seen, sub, False)
        merged = left.merge(right)
        return PyExpr(merged.literal, merged.dynamic, left.known or right.known)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
        for side in (node.left, node.right):
            if isinstance(side, ast.Constant) and isinstance(side.value, str):
                return PyExpr(side.value, (), True)  # "?" * n: constant text repeated
        return PyExpr(dynamic=() if top else (node,))
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        out = _expr(node.left, env, safe, seen, sub, True)
        if not out.known:
            return PyExpr(dynamic=() if top else (node,))
        rhs = node.right
        if isinstance(rhs, ast.Tuple):
            items = list(rhs.elts)
        elif isinstance(rhs, ast.Dict):
            items = [v for v in rhs.values if v is not None]
        else:
            items = [rhs]
        for item in items:
            out = out.merge(_expr(item, env, safe, seen, sub, False))
        return out
    if isinstance(node, ast.IfExp):
        return _expr(node.body, env, safe, seen, sub, top).merge(
            _expr(node.orelse, env, safe, seen, sub, top)
        )
    if isinstance(node, ast.Call):
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr in ("format", "format_map"):
            out = _expr(func.value, env, safe, seen, sub, True)
            if out.known:
                for arg in node.args:
                    out = out.merge(_expr(arg, env, safe, seen, sub, False))
                for kw in node.keywords:
                    out = out.merge(_expr(kw.value, env, safe, seen, sub, False))
                return out
        if _safe_call(node, safe) or _placeholder_join(node) or _constant_join(node, env):
            return PyExpr()
        return PyExpr(dynamic=() if top else (node,))
    if isinstance(node, ast.Name):
        values = env.find(node.id)
        if values is None:
            if _CONSTANT_NAME.match(node.id):
                return PyExpr()  # an imported or module-level CONSTANT
            return PyExpr(dynamic=() if top else (node,))
        if node.id in seen:
            return PyExpr()  # `x = x + y`: the earlier value is counted by x's other assignments
        out = PyExpr()
        for value in values:
            part = _expr(value, env, safe, seen | {node.id}, sub, True)
            if not part.known and not part.dynamic:
                # a value that cannot be read as a string: a call result, attribute, subscript
                harmless = isinstance(value, ast.Constant) or (
                    isinstance(value, ast.Call)
                    and (_safe_call(value, safe) or _placeholder_join(value))
                )
                if not harmless and not top:
                    part = PyExpr(dynamic=(node,))
            out = out.merge(part)
        return out
    return PyExpr(dynamic=() if top else (node,))


def py_expr(node: ast.expr, env: Env, safe: Safe | None = None) -> PyExpr:
    """The literal text and dynamic parts of `node` as a string expression."""
    return _expr(node, env, safe, frozenset(), 0, True)


def py_constant_string(node: ast.expr, env: Env) -> bool:
    """A string constant, or a name or composition holding nothing but string constants."""
    out = py_expr(node, env)
    return out.known and not out.dynamic


def py_docstrings(tree: ast.Module) -> set[int]:
    """`id()` of the string nodes that are docstrings or bare expression statements."""
    out: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
            out.add(id(node.value))
    return out


# ------------------------------------------------------------------------------ JavaScript

_QUOTED_EMPTY = re.compile(r"""(?:"[ ]*"|'[ ]*'|`[ ]*`)\Z""")
_IDENT = re.compile(r"[A-Za-z_$][\w$]*\Z")
_NUMBER = re.compile(r"\d[\w.]*\Z")
_CALL_RE = re.compile(r"(?<![\w$])((?:[\w$]+\s*(?:\?\.|\.)\s*)*[\w$]+)\s*\(")
_NOT_CALLS = frozenset(
    {"if", "for", "while", "switch", "catch", "function", "return", "typeof", "with", "await"}
)
_CAST_RE = re.compile(r"(?:Number|parseInt|parseFloat|Boolean|Math\.\w+)\s*\(")
_IMPORT_FROM = re.compile(r"\bimport\s+(?P<clause>[^;'\"`]*?)\s*from\s*\Z")
_REQUIRE = re.compile(
    r"\b(?:const|let|var)\s+(?P<lhs>\{[^}]*\}|[\w$]+)\s*=\s*(?:await\s+)?require\s*\(\s*\Z"
)
_ASSIGN = re.compile(r"(?<![\w$.=!<>+\-*/%&|^])([A-Za-z_$][\w$]*)\s*(\+?=)(?![=>])\s*")


@dataclass(frozen=True)
class JsCall:
    callee: str  # `a.b.c` with spaces removed
    chained: bool  # the call is made on the result of another call or index: `a().b(`
    is_new: bool
    start: int
    open: int  # index of the opening parenthesis
    line: int


@dataclass(frozen=True)
class JsExpr:
    literal: str = ""
    dynamic: tuple[str, ...] = ()
    known: bool = False

    @property
    def composed(self) -> bool:
        return bool(self.dynamic) and bool(self.literal)

    def merge(self, other: JsExpr) -> JsExpr:
        return JsExpr(
            self.literal + other.literal,
            self.dynamic + other.dynamic,
            self.known or other.known,
        )


def js_args(code: str, open_idx: int) -> list[tuple[int, int]] | None:
    """Spans of the arguments of the call whose `(` is at `open_idx`; None if it does not close."""
    spans: list[tuple[int, int]] = []
    depth = 0
    start = open_idx + 1
    limit = min(len(code), open_idx + MAX_SPAN)
    i = start
    while i < limit:
        c = code[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                if code[start:i].strip():
                    spans.append((start, i))
                return spans
            depth -= 1
        elif c == "," and depth == 0:
            spans.append((start, i))
            start = i + 1
        i += 1
    return None


def js_calls(lexed: Lexed) -> Iterator[JsCall]:
    code = lexed.code
    for m in _CALL_RE.finditer(code):
        callee = re.sub(r"\s+", "", m.group(1))
        if callee in _NOT_CALLS:
            continue
        window = code[max(0, m.start() - 16) : m.start()].rstrip()
        if window.endswith("function"):
            continue
        is_new = re.search(r"(?<![\w$.])new\Z", window) is not None
        chained = window.endswith((".", ")", "]")) and not is_new
        yield JsCall(callee, chained, is_new, m.start(), m.end() - 1, lexed.line_of(m.start()))


def js_qual(callee: str, imports: dict[str, str]) -> str:
    """`cp.exec` with `const cp = require("child_process")` -> `child_process.exec`."""
    head, _, rest = callee.partition(".")
    base = imports.get(head)
    if base is None:
        return callee
    return f"{base}.{rest}" if rest else base


def js_imported_qual(callee: str, imports: dict[str, str]) -> str:
    """Like `js_qual`, but "" unless the callee starts at an imported name."""
    if callee.partition(".")[0] in imports:
        return js_qual(callee, imports)
    return ""


def js_imports(lexed: Lexed) -> dict[str, str]:
    """Local name -> `module` (default or namespace) or `module.name` (named import)."""
    out: dict[str, str] = {}
    code = lexed.code
    for lit in lexed.strings:
        if lit.kind not in ("single", "double"):
            continue
        before = code[max(0, lit.offset - 600) : lit.offset].rstrip()
        m = _IMPORT_FROM.search(before)
        if m:
            _bind(m.group("clause"), lit.value, out, "as")
            continue
        m = _REQUIRE.search(before)
        if m:
            _bind(m.group("lhs"), lit.value, out, ":")
    return out


def _bind(clause: str, module: str, out: dict[str, str], alias: str) -> None:
    clause = re.sub(r"^type\s+", "", clause.strip())
    brace = re.search(r"\{([^}]*)\}", clause)
    if brace:
        for item in brace.group(1).split(","):
            item = item.strip()
            if not item:
                continue
            if alias == ":" and ":" in item:
                name, _, local = (s.strip() for s in item.partition(":"))
            else:
                parts = item.split()
                name = parts[0]
                local = parts[2] if len(parts) == 3 and parts[1] == "as" else name
            if re.fullmatch(r"[\w$]+", local) and re.fullmatch(r"[\w$]+", name):
                out[local] = f"{module}.{name}"
        clause = clause[: brace.start()] + clause[brace.end() :]
    clause = clause.strip(" ,\n\t")
    ns = re.fullmatch(r"(?:([\w$]+)\s*,\s*)?\*\s+as\s+([\w$]+)", clause)
    if ns:
        out[ns.group(2)] = module
        if ns.group(1):
            out[ns.group(1)] = module
    elif re.fullmatch(r"[\w$]+", clause):
        out[clause] = module


def js_modules(lexed: Lexed) -> set[str]:
    """Every module name that is imported or required (the text of the string literal)."""
    out: set[str] = set()
    code = lexed.code
    for lit in lexed.strings:
        if lit.kind not in ("single", "double"):
            continue
        before = code[max(0, lit.offset - 600) : lit.offset].rstrip()
        if (
            _IMPORT_FROM.search(before)
            or re.search(r"\bimport\s*\Z", before)
            or re.search(r"\brequire\s*\(\s*\Z", before)
        ):
            out.add(lit.value)
    return out


def _balanced_end(code: str, i: int, close: str) -> int:
    """Index of the bracket closing the one opened just before `i`, or -1."""
    depth = 0
    limit = min(len(code), i + MAX_SPAN)
    while i < limit:
        c = code[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                return i if c == close else -1
            depth -= 1
        i += 1
    return -1


class JsInfo:
    """One lexed file's strings and simple assignments, for `expr`."""

    def __init__(self, lexed: Lexed) -> None:
        self.lexed = lexed
        self.code = lexed.code
        self._by_offset: dict[int, StringLit] = {s.offset: s for s in lexed.strings}
        self._by_end: dict[int, StringLit] = {
            s.offset + len(s.value) + 1: s for s in lexed.strings if s.kind in ("single", "double")
        }
        self._assigns: dict[str, list[tuple[int, int]]] | None = None
        self._comps: dict[str, tuple[list[int], list[JsExpr]]] = {}

    # ---- assignments (anywhere in the file)
    def assigns(self) -> dict[str, list[tuple[int, int]]]:
        if self._assigns is None:
            found: dict[str, list[tuple[int, int]]] = {}
            for m in _ASSIGN.finditer(self.code):
                end = self._statement_end(m.end())
                if end > m.end():
                    found.setdefault(m.group(1), []).append((m.end(), end))
            self._assigns = found
        return self._assigns

    def _statement_end(self, i: int) -> int:
        code = self.code
        depth = 0
        limit = min(len(code), i + MAX_SPAN)
        j = i
        while j < limit:
            c = code[j]
            if c in "([{":
                depth += 1
            elif c in ")]}":
                if depth == 0:
                    return j
                depth -= 1
            elif c == ";" and depth == 0:
                return j
            elif c == "\n" and depth == 0:
                before = code[i:j].rstrip()
                after = code[j:].lstrip()
                if (
                    before
                    and before[-1] not in "+-*/%&|?:,=([{"
                    and not after.startswith(("+", ".", "?", ":", "&&", "||", ")"))
                ):
                    return j
            j += 1
        return min(j, len(code))

    # ---- string expressions
    def expr(
        self, start: int, end: int, safe: re.Pattern[str] | None = None, depth: int = 0
    ) -> JsExpr:
        return self._expr(start, end, safe, depth, True, frozenset())

    def _operands(self, start: int, end: int) -> list[tuple[int, int]]:
        code = self.code
        out: list[tuple[int, int]] = []
        depth = 0
        cut = start
        i = start
        while i < end:
            c = code[i]
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
            elif c == "`":
                # a template literal inside the span: skip to its closing backtick
                lit = self._by_offset.get(i)
                if lit is not None:
                    i = self._template_end(i)
            elif c == "+" and depth == 0:
                prev = code[cut:i].rstrip()
                nxt = code[i + 1 : i + 2]
                if prev and nxt != "+" and not prev.endswith("+") and prev[-1] not in "=(,:?":
                    out.append((cut, i))
                    cut = i + 1
            i += 1
        out.append((cut, end))
        return out

    def _template_end(self, i: int) -> int:
        """Index of the closing backtick of the template literal opening at `i`."""
        pos = i
        for _ in range(200):
            lit = self._by_offset.get(pos)
            if lit is None:
                return pos
            after = pos + 1 + len(lit.value)
            if not lit.interpolated:
                return after
            close = _balanced_end(self.code, after + 2, "}")
            if close < 0:
                return after
            pos = close
        return pos

    def template_parts(self, i: int) -> tuple[str, list[tuple[int, int]], int]:
        """Literal text, the spans of each `${...}` expression, and the end of the template."""
        literal: list[str] = []
        spans: list[tuple[int, int]] = []
        pos = i
        for _ in range(200):
            lit = self._by_offset.get(pos)
            if lit is None:
                break
            literal.append(lit.value)
            after = pos + 1 + len(lit.value)
            if not lit.interpolated:
                return " ".join(literal), spans, after + 1
            close = _balanced_end(self.code, after + 2, "}")
            if close < 0:
                break
            spans.append((after + 2, close))
            pos = close
        return " ".join(literal), spans, pos + 1

    def _expr(
        self,
        start: int,
        end: int,
        safe: re.Pattern[str] | None,
        depth: int,
        top: bool,
        seen: frozenset[str],
    ) -> JsExpr:
        code = self.code
        while start < end and code[start] in " \t\r\n":
            start += 1
        while end > start and code[end - 1] in " \t\r\n":
            end -= 1
        if start >= end or depth > 6:
            return JsExpr()
        operands = self._operands(start, end)
        if len(operands) > 1:
            out = JsExpr(known=True)
            for s, e in operands:
                out = out.merge(self._operand(s, e, safe, depth + 1, False, seen))
            return out
        return self._operand(start, end, safe, depth, top, seen)

    def _operand(
        self,
        start: int,
        end: int,
        safe: re.Pattern[str] | None,
        depth: int,
        top: bool,
        seen: frozenset[str],
    ) -> JsExpr:
        code = self.code
        while start < end and code[start] in " \t\r\n":
            start += 1
        while end > start and code[end - 1] in " \t\r\n":
            end -= 1
        text = code[start:end]
        if not text:
            return JsExpr()
        dyn: tuple[str, ...] = () if top else (self._text(start, end),)
        if text[0] in "\"'" and _QUOTED_EMPTY.match(text):
            lit = self._by_offset.get(start)
            return JsExpr(lit.value if lit else "", (), True)
        if text[0] == "`":
            literal, holes, _ = self.template_parts(start)
            out = JsExpr(literal, (), True)
            for s, e in holes:
                out = out.merge(self._interpolated(s, e, safe, depth + 1, seen))
            return out
        if text[0] == "(" and _balanced_end(code, start + 1, ")") == end - 1:
            return self._expr(start + 1, end - 1, safe, depth + 1, top, seen)
        if _NUMBER.match(text) or text in ("true", "false", "null", "undefined"):
            return JsExpr()
        if _IDENT.match(text):
            spans = self.assigns().get(text)
            if not spans and _CONSTANT_NAME.match(text):
                return JsExpr()  # an imported or module-level CONSTANT
            if not spans or text in seen:
                return JsExpr(dynamic=dyn)
            out = JsExpr()
            for s, e in spans:
                part = self._expr(s, e, safe, depth + 1, True, seen | {text})
                if not part.known and not part.dynamic:
                    part = JsExpr(dynamic=(text,)) if not top else JsExpr()
                out = out.merge(part)
            return out
        if _CAST_RE.match(text) or (safe is not None and safe.match(text)):
            return JsExpr()
        return JsExpr(dynamic=dyn)

    def _interpolated(
        self, start: int, end: int, safe: re.Pattern[str] | None, depth: int, seen: frozenset[str]
    ) -> JsExpr:
        inner = self._expr(start, end, safe, depth, False, seen)
        if inner.known and not inner.dynamic:
            return JsExpr(inner.literal, (), True)
        return inner

    def _text(self, start: int, end: int) -> str:
        """The source text of a span, with the string contents put back."""
        out = list(self.code[start:end])
        for lit in self.lexed.strings_between(start, end):
            body = lit.offset + 1
            for k, ch in enumerate(lit.value):
                if body + k < end and out[body + k - start] == " ":
                    out[body + k - start] = ch
        return "".join(out)

    def text(self, start: int, end: int) -> str:
        return self._text(start, end).strip()

    # ---- compositions anywhere in the file
    def compositions(self, safe: re.Pattern[str] | None = None) -> Iterator[tuple[int, JsExpr]]:
        """(offset, expression) for every template literal and every `+` chain holding a string
        literal; each is reported once, for its outermost span."""
        code = self.code
        last_end = 0
        for lit in self.lexed.strings:
            if lit.offset < last_end:
                continue
            if lit.kind == "template" and code[lit.offset : lit.offset + 1] == "`":
                _, _, end = self.template_parts(lit.offset)
                last_end = end
                yield lit.offset, self._expr(lit.offset, end, safe, 0, True, frozenset())
            elif lit.kind in ("single", "double"):
                span = self._chain(lit)
                if span is None:
                    continue
                last_end = span[1]
                yield span[0], self._expr(span[0], span[1], safe, 0, True, frozenset())

    def composed_in(
        self, start: int, end: int, safe: re.Pattern[str] | None = None
    ) -> list[JsExpr]:
        """Composed string expressions whose outermost span starts inside `start..end`."""
        key = safe.pattern if safe is not None else ""
        if key not in self._comps:
            found = list(self.compositions(safe))
            self._comps[key] = ([o for o, _ in found], [e for _, e in found])
        offsets, exprs = self._comps[key]
        lo = bisect.bisect_left(offsets, start)
        hi = bisect.bisect_left(offsets, end)
        return [e for e in exprs[lo:hi] if e.composed]

    def call_composed(
        self, call: JsCall, safe: re.Pattern[str] | None = None
    ) -> tuple[list[JsExpr], int]:
        """The composed string expressions among a call's arguments (also inside object
        arguments), and the index of the closing parenthesis (-1 if it never closes)."""
        spans = js_args(self.code, call.open)
        if spans is None:
            return [], -1
        found: list[JsExpr] = []
        for s, e in spans:
            direct = self.expr(s, e, safe)
            if direct.composed:
                found.append(direct)
        last = spans[-1][1] if spans else call.open + 1
        found.extend(self.composed_in(call.open, last, safe))
        return found, last

    def _chain(self, lit: StringLit) -> tuple[int, int] | None:
        """The `+` chain around a quoted literal, if it has a neighbour operand."""
        code = self.code
        start = lit.offset
        end = lit.offset + len(lit.value) + 2
        joined = False
        # extend right
        while True:
            j = end
            while j < len(code) and code[j] in " \t\r\n":
                j += 1
            if j < len(code) and code[j] == "+" and code[j + 1 : j + 2] not in ("+", "="):
                nxt = self._operand_end(j + 1)
                if nxt is None:
                    break
                end = nxt
                joined = True
            else:
                break
        # extend left
        while True:
            j = start - 1
            while j >= 0 and code[j] in " \t\r\n":
                j -= 1
            if j >= 0 and code[j] == "+" and (j == 0 or code[j - 1] != "+"):
                prv = self._operand_start(j - 1)
                if prv is None:
                    break
                start = prv
                joined = True
            else:
                break
        return (start, end) if joined else None

    def _operand_end(self, i: int) -> int | None:
        code = self.code
        n = len(code)
        while i < n and code[i] in " \t\r\n":
            i += 1
        if i >= n:
            return None
        if code[i] in "\"'":
            lit = self._by_offset.get(i)
            return i + len(lit.value) + 2 if lit else None
        if code[i] == "`":
            return self.template_parts(i)[2]
        if code[i] == "(":
            close = _balanced_end(code, i + 1, ")")
            return close + 1 if close >= 0 else None
        j = i
        while j < n:
            c = code[j]
            if c.isalnum() or c in "_$.":
                j += 1
            elif c in "([":
                close = _balanced_end(code, j + 1, ")" if c == "(" else "]")
                if close < 0:
                    return None
                j = close + 1
            else:
                break
        return j if j > i else None

    def _operand_start(self, i: int) -> int | None:
        code = self.code
        while i >= 0 and code[i] in " \t\r\n":
            i -= 1
        if i < 0:
            return None
        if code[i] in "\"'":
            lit = self._by_end.get(i)
            return lit.offset if lit else None
        if code[i] == "`":
            return None
        j = i
        while j >= 0:
            c = code[j]
            if c.isalnum() or c in "_$.":
                j -= 1
            elif c in ")]":
                depth = 0
                k = j
                while k >= 0 and j - k < MAX_SPAN:
                    if code[k] in ")]}":
                        depth += 1
                    elif code[k] in "([{":
                        depth -= 1
                        if depth == 0:
                            break
                    k -= 1
                if k < 0 or depth != 0:
                    return None
                j = k - 1
            else:
                break
        return j + 1 if j < i else None
