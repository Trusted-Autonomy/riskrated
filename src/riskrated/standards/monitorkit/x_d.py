"""Helpers for the monitor rules in `monitors/asvsd*.py`: names, imports, calls and function spans.

Python side: resolve imported names through `ast`, walk every node with the outermost function it
sits in, and collect the identifiers a function mentions. JavaScript/TypeScript side: build an index
over the lexed code (bracket pairs, calls, function spans, import bindings) so a rule can ask what a
call's arguments are or which function a position sits in. All of it is text and syntax only:
nothing is run, nothing is resolved across files, and the JavaScript side is a lexer, not a
parser (see `lex.py` for what that means).
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field

from .lex import Lexed

_NON_ALNUM = re.compile(r"[^a-z0-9]")
_WORD = re.compile(r"[A-Za-z_$][\w$]*")


def norm(text: str) -> str:
    """Lower case, letters and digits only: `Session_Cookie-Age` -> `sessioncookieage`."""
    return _NON_ALNUM.sub("", text.lower())


def parts(text: str) -> list[str]:
    """Words of an identifier: snake, kebab and camel case split, lower case."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    return [p for p in re.split(r"[^A-Za-z0-9]+", spaced.lower()) if p]


# --------------------------------------------------------------------------- Python


def py_imports(tree: ast.Module) -> dict[str, str]:
    """Local name -> dotted origin: `import a.b as c` gives c: a.b, `from a import b as c` too."""
    out: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    out[a.asname] = a.name
                else:
                    root = a.name.split(".", 1)[0]
                    out[root] = root
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            for a in node.names:
                if a.name != "*":
                    out[a.asname or a.name] = f"{node.module}.{a.name}"
    return out


def py_chain(node: ast.AST) -> list[str]:
    """`a.b.c` as ["a", "b", "c"]; empty when the expression is not a plain name chain."""
    names: list[str] = []
    while isinstance(node, ast.Attribute):
        names.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        names.append(node.id)
        return names[::-1]
    return []


def py_dotted(node: ast.AST, imports: dict[str, str]) -> str:
    """The dotted name of a name chain with its first part replaced by what it was imported as."""
    chain = py_chain(node)
    if not chain:
        return ""
    head = imports.get(chain[0], chain[0])
    return ".".join([head, *chain[1:]])


def py_callee(call: ast.Call) -> str:
    """The last name of what is called: `a.b.c(...)` -> `c`, `f(...)` -> `f`, else ``."""
    func = call.func
    if isinstance(func, ast.Attribute):
        return func.attr
    if isinstance(func, ast.Name):
        return func.id
    return ""


_FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)


def py_scoped(tree: ast.Module) -> Iterator[tuple[ast.AST, ast.AST | None]]:
    """Every node with the outermost function it sits in (None at module or class level)."""
    stack: list[tuple[ast.AST, ast.AST | None]] = [(tree, None)]
    while stack:
        node, scope = stack.pop()
        yield node, scope
        inner = node if scope is None and isinstance(node, _FUNCS) else scope
        for child in ast.iter_child_nodes(node):
            stack.append((child, inner))


def py_key_words(node: ast.AST) -> set[str]:
    """Like `py_words`, but a string counts only as a dict key, a subscript key or a call argument:
    where settings are named, not where a sentence or a note mentions one."""
    out: set[str] = set()
    for n in ast.walk(node):
        if isinstance(n, ast.Name):
            out.add(norm(n.id))
        elif isinstance(n, ast.Attribute):
            out.add(norm(n.attr))
        elif isinstance(n, (ast.keyword, ast.arg)) and n.arg:
            out.add(norm(n.arg))
        elif isinstance(n, _FUNCS):
            out.add(norm(n.name))
        elif isinstance(n, ast.Dict):
            out.update(norm(py_str(k) or "") for k in n.keys)
        elif isinstance(n, ast.Subscript):
            out.add(norm(py_str(n.slice) or ""))
        elif isinstance(n, ast.Call):
            out.update(norm(py_str(a) or "") for a in n.args)
    out.discard("")
    return out


def py_words(node: ast.AST) -> set[str]:
    """Normalised identifiers a subtree mentions: names, attributes, keywords, parameters, and
    short identifier-like string constants (settings keys, dict keys)."""
    out: set[str] = set()
    for n in ast.walk(node):
        if isinstance(n, ast.Name):
            out.add(norm(n.id))
        elif isinstance(n, ast.Attribute):
            out.add(norm(n.attr))
        elif isinstance(n, ast.keyword) and n.arg:
            out.add(norm(n.arg))
        elif isinstance(n, ast.arg):
            out.add(norm(n.arg))
        elif isinstance(n, ast.Constant) and isinstance(n.value, str) and len(n.value) <= 60:
            out.add(norm(n.value))
        elif isinstance(n, _FUNCS):
            out.add(norm(n.name))
    out.discard("")
    return out


def py_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def py_const_assignments(tree: ast.Module) -> dict[str, ast.expr]:
    """Names assigned exactly once to an expression, anywhere in the file (a hint, not scoping)."""
    seen: dict[str, ast.expr | None] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    seen[t.id] = node.value if t.id not in seen else None
    return {k: v for k, v in seen.items() if v is not None}


# --- JavaScript / TypeScript


@dataclass(frozen=True)
class JsCall:
    name: str  # dotted, spaces and `?` removed: `jwt.verify`
    start: int  # offset of the first character of the name
    open: int  # offset of `(`
    close: int  # offset of the matching `)` (-1 if unmatched)

    @property
    def last(self) -> str:
        return self.name.rsplit(".", 1)[-1]

    @property
    def receiver(self) -> str:
        return self.name.rpartition(".")[0]


@dataclass(frozen=True)
class JsFunc:
    name: str  # "" for an anonymous function
    start: int
    end: int  # one past the last character of the body


_CALL = re.compile(r"(?<![\w$])((?:[\w$]+\s*(?:\?\.|\.)\s*)*[\w$]+)\s*\(")
_KEYWORDS = frozenset(
    {"if", "for", "while", "switch", "catch", "function", "return", "typeof", "with", "do", "else"}
)
_FUNC_KW = re.compile(r"function\s*\*?\s*([\w$]*)\s*\(")
_ARROW = re.compile(r"=>")
_METHOD = re.compile(r"(?<![\w$.])((?:async\s+)?[\w$]+)\s*\(")


@dataclass
class JsIndex:
    lexed: Lexed
    pair: dict[int, int] = field(default_factory=dict)
    rpair: dict[int, int] = field(default_factory=dict)
    calls: list[JsCall] = field(default_factory=list)
    functions: list[JsFunc] = field(default_factory=list)

    @property
    def code(self) -> str:
        return self.lexed.code

    def args(self, call: JsCall) -> list[tuple[int, int]]:
        """Top-level argument spans of a call, as (start, end) offsets into `code`."""
        if call.close < 0:
            return []
        out: list[tuple[int, int]] = []
        code = self.code
        i = call.open + 1
        start = i
        while i < call.close:
            c = code[i]
            if c in "([{":
                j = self.pair.get(i)
                if j is None:
                    return out
                i = j + 1
                continue
            if c == ",":
                out.append((start, i))
                start = i + 1
            i += 1
        if code[start : call.close].strip():
            out.append((start, call.close))
        return out

    def functions_at(self, offset: int) -> list[JsFunc]:
        return [f for f in self.functions if f.start <= offset < f.end]

    def outermost(self, offset: int) -> JsFunc | None:
        found = self.functions_at(offset)
        return min(found, key=lambda f: f.start) if found else None

    def innermost(self, offset: int) -> JsFunc | None:
        found = self.functions_at(offset)
        return max(found, key=lambda f: f.start) if found else None

    def strings_in(self, start: int, end: int) -> list[str]:
        return [s.value for s in self.lexed.strings_between(start, end) if s.kind != "regex"]


def _pairs(code: str) -> dict[int, int]:
    pair: dict[int, int] = {}
    stacks: dict[str, list[int]] = {"(": [], "[": [], "{": []}
    close_of = {")": "(", "]": "[", "}": "{"}
    for i, c in enumerate(code):
        if c in stacks:
            stacks[c].append(i)
        elif c in close_of:
            stack = stacks[close_of[c]]
            if stack:
                pair[stack.pop()] = i
    return pair


def _functions(idx: JsIndex) -> list[JsFunc]:
    code = idx.code
    pair = idx.pair
    out: list[JsFunc] = []
    for m in _FUNC_KW.finditer(code):
        open_p = m.end() - 1
        close_p = pair.get(open_p)
        if close_p is None:
            continue
        j = close_p + 1
        while j < len(code) and code[j] in " \t\r\n":
            j += 1
        if j < len(code) and code[j] == ":":  # TS return type: skip to the brace
            k = code.find("{", j)
            j = k if k >= 0 else len(code)
        if j < len(code) and code[j] == "{" and j in pair:
            out.append(JsFunc(m.group(1), m.start(), pair[j] + 1))
    for m in _ARROW.finditer(code):
        head = code[max(0, m.start() - 200) : m.start()].rstrip()
        # the parameter list: `(...)` or a single identifier, optionally typed
        start: int = m.start()
        name = ""
        if head.endswith(")"):
            close_p = len(head) - 1 + max(0, m.start() - 200)
            arrow_open = idx.rpair.get(close_p)
            if arrow_open is None:
                continue
            start = arrow_open
        else:
            w = re.search(r"([\w$]+)\s*$", head)
            if not w:
                continue
            start = max(0, m.start() - 200) + w.start()
        prefix = code[max(0, start - 120) : start]
        nm = re.search(
            r"(?:(?:const|let|var)\s+|[\s,{(]|^)([\w$]+)\s*[=:]\s*(?:async\s*)?\Z", prefix
        )
        if nm:
            name = nm.group(1)
        j = m.end()
        while j < len(code) and code[j] in " \t\r\n":
            j += 1
        if j < len(code) and code[j] == "{" and j in pair:
            out.append(JsFunc(name, start, pair[j] + 1))
        else:  # expression body: up to the `,` `;` or closing bracket that ends it
            k = j
            depth_end = len(code)
            while k < len(code):
                c = code[k]
                if c in "([{":
                    k = pair.get(k, k) + 1
                    continue
                if c in ",;)]}":
                    depth_end = k
                    break
                k += 1
            out.append(JsFunc(name, start, depth_end))
    for m in _METHOD.finditer(code):
        word = m.group(1).split()[-1]
        if word in _KEYWORDS or m.group(1).startswith(("new ", "await ")):
            continue
        open_p = m.end() - 1
        close_p = pair.get(open_p)
        if close_p is None:
            continue
        j = close_p + 1
        while j < len(code) and code[j] in " \t\r\n":
            j += 1
        if j < len(code) and code[j] == "{" and j in pair:
            before = code[max(0, m.start() - 12) : m.start()]
            if re.search(r"(function\s*\*?\s*|new\s+|\.)\s*\Z", before):
                continue
            out.append(JsFunc(word, m.start(), pair[j] + 1))
    out.sort(key=lambda f: (f.start, f.end))
    return out


def js_index(lexed: Lexed) -> JsIndex:
    idx = JsIndex(lexed)
    code = lexed.code
    idx.pair = _pairs(code)
    idx.rpair = {c: o for o, c in idx.pair.items()}
    for m in _CALL.finditer(code):
        name = re.sub(r"[\s?]", "", m.group(1))
        last = name.rsplit(".", 1)[-1]
        if last in _KEYWORDS:
            continue
        if re.search(r"function\s*\*?\s*\Z", code[max(0, m.start() - 20) : m.start()]):
            continue
        open_p = m.end() - 1
        idx.calls.append(JsCall(name, m.start(1), open_p, idx.pair.get(open_p, -1)))
    idx.functions = _functions(idx)
    return idx


def _binding_names(text: str) -> list[tuple[str, str]]:
    """Parse an import or destructuring binding: (local name, imported member or "" for the whole
    module)."""
    text = text.strip()
    out: list[tuple[str, str]] = []
    brace = re.search(r"\{(.*)\}", text, re.S)
    rest = text
    if brace:
        for item in brace.group(1).split(","):
            item = item.strip()
            if not item:
                continue
            m = re.match(r"([\w$]+)\s*(?:as|:)\s*([\w$]+)\Z", item)
            if m:
                out.append((m.group(2), m.group(1)))
            elif re.match(r"[\w$]+\Z", item):
                out.append((item, item))
        rest = text[: brace.start()] + text[brace.end() :]
    for chunk in rest.split(","):
        chunk = chunk.strip()
        m = re.match(r"\*\s*as\s+([\w$]+)\Z", chunk)
        if m:
            out.append((m.group(1), ""))
        elif re.match(r"[\w$]+\Z", chunk):
            out.append((chunk, ""))
    return out


def js_imports(lexed: Lexed) -> dict[str, tuple[str, str]]:
    """Local name -> (module, member): `import {verify as v} from 'x'` gives v: ("x", "verify");
    `const jwt = require('x')` gives jwt: ("x", "")."""
    out: dict[str, tuple[str, str]] = {}
    code = lexed.code
    for s in lexed.strings:
        if s.kind not in ("single", "double"):
            continue
        before = code[max(0, s.offset - 400) : s.offset]
        m = re.search(r"\bimport\s+(?:type\s+)?([^;'\"`]*?)\s*from\s*\Z", before)
        if m:
            for local, member in _binding_names(m.group(1)):
                out[local] = (s.value, member)
            continue
        m = re.search(r"(?:const|let|var)\s+([^=;]+?)\s*=\s*(?:await\s+)?require\s*\(\s*\Z", before)
        if m:
            after = code[s.offset + len(s.value) + 2 : s.offset + len(s.value) + 80]
            tail = re.match(r"\s*\)\s*\.\s*([\w$]+)", after)
            names = _binding_names(m.group(1))
            if tail and len(names) == 1:
                out[names[0][0]] = (s.value, tail.group(1))
            else:
                for local, member in names:
                    out[local] = (s.value, member)
    return out


def js_words(lexed: Lexed) -> set[str]:
    """Normalised identifiers in the code plus short identifier-like string values."""
    out = {norm(w) for w in _WORD.findall(lexed.code)}
    out.update(
        norm(s.value)
        for s in lexed.strings
        if s.kind in ("single", "double") and len(s.value) <= 60
    )
    out.discard("")
    return out


def js_key_words(lexed: Lexed) -> set[str]:
    """Like `js_words`, but a string counts only when it is a key (followed by `:` or `]`)."""
    out = {norm(w) for w in _WORD.findall(lexed.code)}
    for s in lexed.strings:
        if s.kind in ("single", "double") and len(s.value) <= 60:
            after = lexed.code[s.offset + len(s.value) + 2 : s.offset + len(s.value) + 6].lstrip()
            if after[:1] in (":", "]"):
                out.add(norm(s.value))
    out.discard("")
    return out


def has_key(idx: JsIndex, start: int, end: int, key: str) -> bool:
    """The span names `key` as an object key or shorthand property (quoted or not)."""
    if re.search(rf"(?<![\w$.]){re.escape(key)}(?![\w$])", idx.code[start:end]):
        return True
    return any(v == key for v in idx.strings_in(start, end))


def paren_depth0(text: str, pattern: re.Pattern[str]) -> Iterable[re.Match[str]]:
    """Matches of `pattern` in `text` that are not inside a nested `(` or `[`."""
    depth = 0
    marks: list[int] = []
    for ch in text:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth = max(0, depth - 1)
        marks.append(depth)
    for m in pattern.finditer(text):
        if marks[m.start()] == 0:
            yield m


def slice_words(idx: JsIndex, start: int, end: int) -> set[str]:
    """Normalised identifiers and short string values between two offsets of the code."""
    out = {norm(w) for w in _WORD.findall(idx.code[start:end])}
    out.update(norm(v) for v in idx.strings_in(start, end) if len(v) <= 60)
    out.discard("")
    return out


# --------------------------------------------------------------------------- routes

_PY_ROUTE_ATTRS = frozenset(
    {"route", "get", "post", "put", "patch", "delete", "head", "options", "websocket", "api_route"}
)


@dataclass(frozen=True)
class PyRoute:
    func: ast.FunctionDef | ast.AsyncFunctionDef
    decorator: ast.Call
    method: str
    path: str


def py_routes(tree: ast.Module) -> list[PyRoute]:
    """Functions registered by a `@x.route("/p")`, `@x.get("/p")` ... decorator (Flask, FastAPI,
    Starlette, Sanic style). The path must be a string literal."""
    out: list[PyRoute] = []
    for node in ast.walk(tree):
        if not isinstance(node, _FUNCS):
            continue
        for dec in node.decorator_list:
            if not (
                isinstance(dec, ast.Call)
                and isinstance(dec.func, ast.Attribute)
                and dec.func.attr in _PY_ROUTE_ATTRS
            ):
                continue
            path = py_str(dec.args[0]) if dec.args else None
            if path is None:
                path = next(
                    (py_str(k.value) for k in dec.keywords if k.arg in ("rule", "path")), None
                )
            if path is None:
                continue
            method = dec.func.attr.upper()
            if dec.func.attr == "route":
                methods = next((k.value for k in dec.keywords if k.arg == "methods"), None)
                if isinstance(methods, (ast.List, ast.Tuple)):
                    method = "/".join(sorted(py_str(e) or "?" for e in methods.elts)).upper()
                else:
                    method = "GET"
            out.append(PyRoute(node, dec, method, path))
    return out


@dataclass(frozen=True)
class JsRoute:
    method: str
    path: str
    call: JsCall
    line: int
    inline: bool  # the call holds a function written in place


_ROUTE_RECEIVER = re.compile(
    r"(?:^|\.)(?:app|router|route|routes|server|fastify|\w*router|\w*app|\w*server)\Z", re.I
)
_ROUTE_METHODS = frozenset({"get", "post", "put", "patch", "delete", "all"})


def js_routes(idx: JsIndex) -> list[JsRoute]:
    """Express, Fastify and Koa-router style registrations: `app.post("/p", ..., handler)`. The
    receiver must be named like a router or app, the path a string literal, and the call must carry
    a handler (a second argument)."""
    out: list[JsRoute] = []
    for call in idx.calls:
        if call.last not in _ROUTE_METHODS or not _ROUTE_RECEIVER.search(call.receiver):
            continue
        spans = idx.args(call)
        if len(spans) < 2:
            continue
        strings = [s for s in idx.lexed.strings_between(*spans[0]) if s.kind != "regex"]
        if not strings:
            continue
        inner = idx.code[call.open + 1 : call.close]
        inline = bool(re.search(r"=>|function\b", inner))
        out.append(
            JsRoute(
                call.last.upper(), strings[0].value, call, idx.lexed.line_of(call.start), inline
            )
        )
    return out


def py_outer_functions(tree: ast.Module) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
    """Functions and methods not nested in another function (a nested one belongs to its parent)."""
    out: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
    for node, scope in py_scoped(tree):
        if scope is None and isinstance(node, _FUNCS):
            out.append(node)
    return sorted(out, key=lambda f: f.lineno)


_WEB_ROOTS = frozenset(
    {
        "flask",
        "fastapi",
        "starlette",
        "django",
        "werkzeug",
        "aiohttp",
        "sanic",
        "tornado",
        "bottle",
        "falcon",
        "pyramid",
        "quart",
        "litestar",
        "flask_restful",
        "flask_restx",
        "rest_framework",
        "cherrypy",
        "connexion",
        "apiflask",
        "flask_login",
        "webob",
        "multipart",
        "python_multipart",
    }
)


def py_is_web(tree: ast.Module) -> bool:
    """The file imports a Python web framework, so a name such as `request` is an HTTP request."""
    return any(o.split(".", 1)[0] in _WEB_ROOTS for o in py_imports(tree).values())
