"""Helpers for the web-application rules (`asvsb*` monitors). Standard library only.

Python is read through its syntax tree; JavaScript and TypeScript through the kit's lexer, whose
`Lexed.code` has the same length as the text with comments and string bodies blanked, so an offset
found in `code` indexes the original `text` too. Nothing here is a parser: the JavaScript helpers
balance brackets and split on top-level commas, which is enough to read call arguments and
object-literal properties and no more.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from dataclasses import dataclass

from .files import SourceFile
from .lex import StringLit


class _Unknown:
    def __repr__(self) -> str:
        return "UNKNOWN"


UNKNOWN = _Unknown()  # a value the helpers cannot read as a literal

# ---------------------------------------------------------------- Python


def dotted(node: ast.AST) -> str:
    """`a.b.c` for a chain of names and attributes ending at a name, else the attribute tail."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    elif isinstance(node, ast.Call):
        parts.append(dotted(node.func) + "()")
    return ".".join(reversed(parts))


def tail(node: ast.AST) -> str:
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return ""


def const_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def py_literal(node: ast.AST | None) -> object:
    """A constant's value (including True, False, None), else UNKNOWN."""
    if isinstance(node, ast.Constant):
        return node.value
    return UNKNOWN


def text_parts(node: ast.AST) -> str:
    """The constant text inside a string expression (literals joined, f-string pieces, `+`)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(text_parts(v) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return text_parts(node.left) + text_parts(node.right)
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in ("format", "join", "strip", "lower")
    ):
        return text_parts(node.func.value)
    return ""


def keywords(call: ast.Call) -> dict[str, ast.expr]:
    return {k.arg: k.value for k in call.keywords if k.arg}


def has_star(call: ast.Call) -> bool:
    """A `*args` or `**kwargs` in the call: what it passes cannot be read."""
    return any(isinstance(a, ast.Starred) for a in call.args) or any(
        k.arg is None for k in call.keywords
    )


def py_calls(tree: ast.AST) -> Iterator[ast.Call]:
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            yield node


def py_imports(tree: ast.Module) -> set[str]:
    """Imported module names, both the full dotted name and its root."""
    out: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names = [node.module, *(f"{node.module}.{a.name}" for a in node.names)]
        else:
            continue
        for n in names:
            out.add(n)
            out.add(n.split(".", 1)[0])
    return out


def assigned_names(tree: ast.AST) -> Iterator[tuple[str, ast.expr, int]]:
    """Every `NAME = value`, `x.NAME = value`, `x["NAME"] = value` and `f(NAME=value)` pair.

    Dict displays `{"NAME": value}` are included. Yields (name, value node, line).
    """
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                name = _target_name(target)
                if name:
                    yield name, node.value, node.lineno
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            name = _target_name(node.target)
            if name:
                yield name, node.value, node.lineno
        elif isinstance(node, ast.Call):
            for k in node.keywords:
                if k.arg:
                    yield k.arg, k.value, k.value.lineno
        elif isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values, strict=False):
                s = const_str(key)
                if s:
                    yield s, value, value.lineno


def _target_name(target: ast.AST) -> str:
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        return target.attr
    if isinstance(target, ast.Subscript):
        return const_str(target.slice) or ""
    return ""


def enclosing_functions(
    tree: ast.AST,
) -> Iterator[ast.FunctionDef | ast.AsyncFunctionDef]:
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield node


# ---------------------------------------------------------------- JavaScript / TypeScript

_OPENERS = {"(": ")", "[": "]", "{": "}"}
_IMPORT_BEFORE = re.compile(r"(?:\bfrom|\brequire\s*\(|\bimport\s*\(?)\s*$")


def js_imports(f: SourceFile) -> set[str]:
    """Module names named by `import ... from "x"`, `import "x"`, `require("x")`, `import("x")`."""
    out: set[str] = set()
    lexed = f.lexed
    if lexed is None:
        return out
    for s in lexed.strings:
        if s.kind not in ("single", "double", "template") or s.interpolated:
            continue
        before = lexed.code[max(0, s.offset - 24) : s.offset]
        if _IMPORT_BEFORE.search(before):
            out.add(s.value)
    return out


def match_close(code: str, open_idx: int) -> int:
    """Index of the bracket closing the one at `open_idx`, or -1."""
    depth = 0
    for i in range(open_idx, len(code)):
        c = code[i]
        if c in _OPENERS:
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return i
    return -1


def split_top(code: str, start: int, end: int) -> list[tuple[int, int]]:
    """Spans of the top-level comma-separated parts of `code[start:end]` (empty parts dropped)."""
    out: list[tuple[int, int]] = []
    depth = 0
    seg = start
    for i in range(start, end):
        c = code[i]
        if c in _OPENERS:
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            if code[seg:i].strip():
                out.append((seg, i))
            seg = i + 1
    if code[seg:end].strip():
        out.append((seg, end))
    return out


def expr_end(code: str, start: int) -> int:
    """End of the expression beginning at `start`: the first top-level `,` `;` `)` `}` `]`."""
    depth = 0
    for i in range(start, len(code)):
        c = code[i]
        if c in _OPENERS:
            depth += 1
        elif c in ")]}":
            if depth == 0:
                return i
            depth -= 1
        elif c in ",;" and depth == 0:
            return i
    return len(code)


@dataclass(frozen=True)
class JsCall:
    start: int  # offset of the callee's first character
    open: int  # offset of "("
    close: int  # offset of the matching ")", or the end of the text
    args: tuple[tuple[int, int], ...]  # spans of the top-level arguments


def js_calls(f: SourceFile, pattern: re.Pattern[str]) -> Iterator[JsCall]:
    """Calls whose callee text (in `code`, so never in a comment or string) matches `pattern`.

    `pattern` must end just before the `(`: e.g. `re.compile(r"\\bres\\.cookie")`.
    """
    assert f.lexed is not None
    code = f.lexed.code
    for m in pattern.finditer(code):
        j = m.end()
        while j < len(code) and code[j] in " \t\r\n":
            j += 1
        if j >= len(code) or code[j] != "(":
            continue
        close = match_close(code, j)
        end = len(code) if close < 0 else close
        yield JsCall(m.start(), j, end, tuple(split_top(code, j + 1, end)))


def js_value(f: SourceFile, span: tuple[int, int]) -> object:
    """`true`, `false`, `null`, `undefined` (as None) or a plain string literal; else UNKNOWN."""
    assert f.lexed is not None
    code = f.lexed.code[span[0] : span[1]].strip()
    if code == "true":
        return True
    if code == "false":
        return False
    if code in ("null", "undefined"):
        return None
    lit = string_in(f, span)
    if lit is not None and re.fullmatch(r"([\"'`])\s*\1", code):
        return lit.value
    return UNKNOWN


def string_in(f: SourceFile, span: tuple[int, int]) -> StringLit | None:
    """The single non-interpolated string literal filling `span`, if that is all it holds."""
    assert f.lexed is not None
    code = f.lexed.code[span[0] : span[1]].strip()
    if not re.fullmatch(r"([\"'`])\s*\1", code):
        return None
    lits = [
        s
        for s in f.lexed.strings_between(span[0], span[1])
        if s.kind != "regex" and not s.interpolated
    ]
    return lits[0] if len(lits) == 1 else None


def js_props(f: SourceFile, span: tuple[int, int]) -> dict[str, tuple[int, int]] | None:
    """Properties of the object literal filling `span`: key -> value span.

    Shorthand `{ secure }` gives the value span of the identifier; a spread gives the key `...`.
    None when `span` is not exactly one object literal.
    """
    assert f.lexed is not None
    code = f.lexed.code
    s, e = span
    while s < e and code[s] in " \t\r\n":
        s += 1
    while e > s and code[e - 1] in " \t\r\n":
        e -= 1
    if s >= e or code[s] != "{" or match_close(code, s) != e - 1:
        return None
    props: dict[str, tuple[int, int]] = {}
    for ps, pe in split_top(code, s + 1, e - 1):
        seg = code[ps:pe]
        lead = len(seg) - len(seg.lstrip())
        a = ps + lead
        if code.startswith("...", a):
            props.setdefault("...", (a + 3, pe))
            continue
        m = re.match(r"([A-Za-z_$][\w$]*)\s*(:|$)", code[a:pe])
        if m:
            key = m.group(1)
            if m.group(2) == ":":
                props[key] = (a + m.end(), pe)
            else:
                props[key] = (a, pe)
            continue
        m = re.match(r"([\"'`])([ ]*)\1\s*:", code[a:pe])
        if m:
            key = f.text[a + 1 : a + 1 + len(m.group(2))]
            props[key] = (a + m.end(), pe)
            continue
        props.setdefault("?", (a, pe))  # a computed key, a method or anything else unreadable
    return props


def enclosing_open(code: str, pos: int, opener: str = "{") -> int:
    """Offset of the unclosed `opener` bracket that contains `pos`, or -1."""
    closer = _OPENERS[opener]
    depth = 0
    for i in range(pos - 1, -1, -1):
        c = code[i]
        if c == closer:
            depth += 1
        elif c == opener:
            if depth == 0:
                return i
            depth -= 1
    return -1


def line_of(f: SourceFile, offset: int) -> int:
    assert f.lexed is not None
    return f.lexed.line_of(offset)


_HEADER_NAME = re.compile(r"[A-Za-z][A-Za-z0-9-]{2,}\Z")
_NOT_A_SETTER = frozenset(
    {"removeHeader", "getHeader", "hasHeader", "get", "has", "delete", "remove", "getHeaders"}
)


def py_header_pairs(tree: ast.AST) -> Iterator[tuple[str, ast.expr, int]]:
    """(lower-cased header name, value node, line) for every place a name is paired with a value.

    Covers dict displays, `x["Name"] = v`, `f("Name", v)` and two-item tuples. The caller keeps
    the names it cares about; a pair is not always a response header.
    """
    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values, strict=False):
                s = const_str(k)
                if s and _HEADER_NAME.match(s):
                    yield s.lower(), v, v.lineno
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Subscript):
                    s = const_str(t.slice)
                    if s and _HEADER_NAME.match(s):
                        yield s.lower(), node.value, node.lineno
        elif isinstance(node, ast.Call):
            if len(node.args) >= 2 and tail(node.func) not in _NOT_A_SETTER:
                s = const_str(node.args[0])
                if s and _HEADER_NAME.match(s):
                    yield s.lower(), node.args[1], node.lineno
        elif isinstance(node, (ast.Tuple, ast.List)) and len(node.elts) == 2:
            s = const_str(node.elts[0])
            if s and _HEADER_NAME.match(s):
                yield s.lower(), node.elts[1], node.lineno


def js_header_pairs(f: SourceFile) -> Iterator[tuple[str, tuple[int, int], int]]:
    """(lower-cased header name, value span, line) for a string literal followed by `:` or `,`.

    Also reads `{ key: "Name", value: "..." }` (a Next.js headers() entry).
    """
    assert f.lexed is not None
    code = f.lexed.code
    for s in f.lexed.strings:
        if s.kind not in ("single", "double", "template") or s.interpolated:
            continue
        if not _HEADER_NAME.match(s.value):
            continue
        end = s.offset + len(s.value) + 2
        j = end
        while j < len(code) and code[j] in " \t\r\n":
            j += 1
        if j >= len(code) or code[j] not in ":,":
            continue
        before = code[: s.offset]
        callee = re.search(r"([A-Za-z_$][\w$]*)\s*\(\s*$", before)
        if callee and callee.group(1) in _NOT_A_SETTER:
            continue
        if re.search(r"\b(?:key|name|header)\s*:\s*$", before) and code[j] == ",":
            open_ = enclosing_open(code, s.offset)
            close = match_close(code, open_) if open_ >= 0 else -1
            props = js_props(f, (open_, close + 1)) if close > 0 else None
            if props and "value" in props:
                yield s.value.lower(), props["value"], s.line
            continue
        yield s.value.lower(), (j + 1, expr_end(code, j + 1)), s.line


def span_text(f: SourceFile, span: tuple[int, int]) -> tuple[str, bool]:
    """The string literals inside `span` joined, and whether `span` holds nothing else but `+`."""
    assert f.lexed is not None
    lits = [s for s in f.lexed.strings_between(span[0], span[1]) if s.kind != "regex"]
    rest = f.lexed.code[span[0] : span[1]]
    for q in "\"'`":
        rest = rest.replace(q, "")
    exact = not rest.replace("+", "").strip() and not any(s.interpolated for s in lits)
    return "".join(s.value for s in lits), exact


# ---------------------------------------------------------------- web applications

_PY_WEB = frozenset(
    {
        "flask",
        "django",
        "fastapi",
        "starlette",
        "aiohttp.web",
        "tornado.web",
        "sanic",
        "bottle",
        "pyramid",
        "falcon",
        "quart",
        "litestar",
        "cherrypy",
        "http.server",
        "channels",
    }
)
_JS_WEB = frozenset(
    {
        "express",
        "koa",
        "fastify",
        "@hapi/hapi",
        "hapi",
        "next",
        "@nestjs/core",
        "@nestjs/common",
        "restify",
        "hono",
        "@koa/router",
        "koa-router",
    }
)
_JS_HTTP = frozenset({"http", "https", "node:http", "node:https"})


def serves_http(files: tuple[SourceFile, ...]) -> bool:
    """True when a file imports a web framework (or Node's http module and calls createServer)."""
    for f in files:
        if f.tree is not None:
            if py_imports(f.tree) & _PY_WEB:
                return True
        elif f.lexed is not None:
            mods = js_imports(f)
            if mods & _JS_WEB:
                return True
            if mods & _JS_HTTP and re.search(r"\bcreateServer\s*\(", f.lexed.code):
                return True
    return False
