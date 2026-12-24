"""Kit helper for the OAuth, token and TLS rules: named settings and strings from readable files.

`settings(f)` turns a parsed file into `Setting`s: a name path (lower case, letters and digits only,
so `grant_types`, `grantTypes` and `grant-types` are the same name), the literal values given to it
and a line number. It reads

* configuration files (`f.config`): every scalar, and every list of scalars as one setting;
* Python (`f.tree`): `name = value`, `obj.name = value`, `obj["name"] = value`, keyword arguments
  and string-keyed dict entries, with nested dicts adding to the path;
* JavaScript/TypeScript (`f.lexed`): `name = value`, `name: value`, `["name"] = value`, with nested
  object literals adding to the path.

Only literal values are read (text, numbers, true/false, lists of those, simple products such as
`10 * 60`, and `timedelta(...)` in Python). A value held in a variable or built at run time gives
no setting: it is not guessed at.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from dataclasses import dataclass
from urllib.parse import urlsplit

from .config import Scalar
from .files import SourceFile

_STRIP = re.compile(r"[^a-z0-9]")
Value = Scalar


class Seconds(float):
    """A duration whose unit is known (a `timedelta`), so a rule does not guess at it."""


def norm(text: str) -> str:
    return _STRIP.sub("", text.lower())


@dataclass(frozen=True)
class Setting:
    path: tuple[str, ...]  # normalised names, outermost first
    values: tuple[Value, ...]  # the literal values (a list gives several)
    line: int
    context: str = ""  # Python keyword arguments: the normalised name of the called function

    @property
    def name(self) -> str:
        return self.path[-1]

    @property
    def joined(self) -> str:
        return " ".join(self.path)


# -- Python ------------------------------------------------------------------------------------

_TIME_UNITS = {
    "weeks": 604800,
    "days": 86400,
    "hours": 3600,
    "minutes": 60,
    "seconds": 1,
    "milliseconds": 0.001,
    "microseconds": 0.000001,
}


def _num(node: ast.AST) -> float | int | None:
    if isinstance(node, ast.Constant):
        v = node.value
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            return v
        return None
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        inner = _num(node.operand)
        return None if inner is None else -inner
    if isinstance(node, ast.BinOp):
        left, right = _num(node.left), _num(node.right)
        if left is None or right is None:
            return None
        if isinstance(node.op, ast.Mult):
            return left * right
        if isinstance(node.op, ast.Add):
            return left + right
        if isinstance(node.op, ast.Sub):
            return left - right
    return None


def _callee(node: ast.Call) -> str:
    f = node.func
    if isinstance(f, ast.Name):
        return f.id
    if isinstance(f, ast.Attribute):
        return f.attr
    return ""


def _py_value(node: ast.AST) -> tuple[Value, ...] | None:
    if isinstance(node, ast.Constant):
        v = node.value
        if isinstance(v, (str, bool, int, float)) or v is None:
            return (v,)
        return None
    n = _num(node)
    if n is not None:
        return (n,)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        out: list[Value] = []
        for e in node.elts:
            inner = _py_value(e)
            if inner is not None and len(inner) == 1:
                out.append(inner[0])
        return tuple(out)
    if isinstance(node, ast.Call) and _callee(node) == "timedelta":
        total = 0.0
        for kw in node.keywords:
            unit = _TIME_UNITS.get(kw.arg or "")
            amount = _num(kw.value)
            if unit is None or amount is None:
                return None
            total += amount * unit
        return (Seconds(total),) if node.keywords else None
    return None


def _target_name(target: ast.AST) -> str | None:
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        return target.attr
    if (
        isinstance(target, ast.Subscript)
        and isinstance(target.slice, ast.Constant)
        and isinstance(target.slice.value, str)
    ):
        return target.slice.value
    return None


def _py_settings(tree: ast.Module) -> list[Setting]:
    out: list[Setting] = []
    done: set[int] = set()

    def handle(path: tuple[str, ...], node: ast.AST, context: str) -> None:
        if isinstance(node, ast.Dict):
            done.add(id(node))
            for k, v in zip(node.keys, node.values, strict=True):
                if isinstance(k, ast.Constant) and isinstance(k.value, str):
                    handle((*path, norm(k.value)), v, context)
            return
        values = _py_value(node)
        if values is not None and path and path[-1]:
            out.append(Setting(path, values, getattr(node, "lineno", 0), context))

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                name = _target_name(t)
                if name:
                    handle((norm(name),), node.value, "")
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            name = _target_name(node.target)
            if name:
                handle((norm(name),), node.value, "")
        elif isinstance(node, ast.Call):
            ctx = norm(_callee(node))
            for kw in node.keywords:
                if kw.arg:
                    handle((norm(kw.arg),), kw.value, ctx)
        elif isinstance(node, ast.Dict) and id(node) not in done:
            handle((), node, "")
    return out


# -- JavaScript / TypeScript ---------------------------------------------------------------------

_TOKEN = re.compile(
    r"""'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*"|[A-Za-z_$][\w$]*|\d[\d_]*(?:\.\d+)?"""
    r"""|===|!==|==|!=|=>|<=|>=|\S"""
)
_JS_WORDS = {"true": True, "false": False, "null": None, "undefined": None}


@dataclass(frozen=True)
class _Tok:
    kind: str  # "str" | "id" | "num" | "p"
    text: str
    offset: int


def js_text(f: SourceFile) -> str:
    """JavaScript/TypeScript code with quoted strings put back and comments blanked.

    Same length and line layout as the file text. Template and regex bodies stay blank.
    """
    assert f.lexed is not None
    code = list(f.lexed.code)
    for s in f.lexed.strings:
        if s.kind in ("single", "double"):
            start = s.offset + 1
            code[start : start + len(s.value)] = list(s.value)
    return "".join(code)


def in_code(f: SourceFile, offset: int) -> bool:
    """True when the character at `offset` is JS/TS code, not a string or comment."""
    assert f.lexed is not None
    return f.lexed.code[offset] not in " \t\r\n"


def match_paren(text: str, open_idx: int) -> int:
    """Index of the `)` that closes the `(` at `open_idx`, or -1."""
    depth = 0
    for i in range(open_idx, len(text)):
        c = text[i]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i
    return -1


def code_words(f: SourceFile) -> str:
    """Lower-case names and string contents of a source file, without comments (for `in` tests)."""
    if f.tree is not None:
        parts: list[str] = []
        docs = {
            id(n.value)
            for n in ast.walk(f.tree)
            if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)
        }
        for node in ast.walk(f.tree):
            if id(node) in docs:
                continue
            if isinstance(node, ast.Name):
                parts.append(node.id)
            elif isinstance(node, ast.Attribute):
                parts.append(node.attr)
            elif isinstance(node, ast.keyword) and node.arg:
                parts.append(node.arg)
            elif isinstance(node, ast.arg):
                parts.append(node.arg)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                parts.append(node.name)
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                parts.append(node.value)
        return "\n".join(parts).lower()
    if f.lexed is not None:
        return js_text(f).lower()
    return f.text.lower()


def js_tokens(f: SourceFile) -> list[_Tok]:
    """Tokens of a lexed JS/TS file, with string text put back (comments stay out)."""
    text = js_text(f)
    out: list[_Tok] = []
    for m in _TOKEN.finditer(text):
        t = m.group(0)
        if t[0] in "'\"" and len(t) >= 2 and t[-1] == t[0]:
            out.append(_Tok("str", t[1:-1], m.start()))
        elif t[0].isalpha() or t[0] in "_$":
            out.append(_Tok("id", t, m.start()))
        elif t[0].isdigit():
            out.append(_Tok("num", t, m.start()))
        else:
            out.append(_Tok("p", t, m.start()))
    return out


def _number(text: str) -> float | int | None:
    try:
        raw = text.replace("_", "")
        return float(raw) if "." in raw else int(raw)
    except ValueError:
        return None


def _js_value(toks: list[_Tok], j: int) -> tuple[Value, ...] | None:
    n = len(toks)
    t = toks[j]
    if t.kind == "str":
        return (t.text,)
    if t.kind == "id" and t.text in _JS_WORDS:
        return (_JS_WORDS[t.text],)
    if t.kind == "num" or (t.text == "-" and j + 1 < n and toks[j + 1].kind == "num"):
        sign = -1 if t.text == "-" else 1
        k = j + 1 if sign < 0 else j
        total = _number(toks[k].text)
        if total is None:
            return None
        k += 1
        while k + 1 < n and toks[k].text == "*" and toks[k + 1].kind == "num":
            factor = _number(toks[k + 1].text)
            if factor is None:
                return None
            total *= factor
            k += 2
        if k < n and toks[k].text in ("+", "-", "/", "%", "."):
            return None
        return (sign * total,)
    if t.text == "[":
        depth = 0
        items: list[Value] = []
        for k in range(j, n):
            tk = toks[k]
            if tk.text == "[":
                depth += 1
            elif tk.text == "]":
                depth -= 1
                if depth == 0:
                    return tuple(items)
            elif tk.kind == "str":
                items.append(tk.text)
            elif tk.kind == "num":
                num = _number(tk.text)
                if num is not None:
                    items.append(num)
            elif tk.kind == "id" and tk.text in ("true", "false"):
                items.append(tk.text == "true")
        return None
    return None


def _js_settings(f: SourceFile) -> list[Setting]:
    assert f.lexed is not None
    toks = js_tokens(f)
    n = len(toks)
    out: list[Setting] = []
    stack: list[str | None] = []
    for i, t in enumerate(toks):
        if t.text == "{" and t.kind == "p":
            name = None
            if i >= 2 and toks[i - 1].text in (":", "=") and toks[i - 2].kind in ("id", "str"):
                name = norm(toks[i - 2].text)
            stack.append(name)
            continue
        if t.text == "}" and t.kind == "p":
            if stack:
                stack.pop()
            continue
        if t.kind not in ("id", "str") or i + 2 >= n:
            continue
        start = None
        if toks[i + 1].kind == "p" and toks[i + 1].text in (":", "="):
            start = i + 2
        elif t.kind == "str" and i + 3 < n and toks[i + 1].text == "]" and toks[i + 2].text == "=":
            start = i + 3
        if start is None:
            continue
        values = _js_value(toks, start)
        key = norm(t.text)
        if values is None or not key:
            continue
        path = (*(s for s in stack if s), key)
        out.append(Setting(path, values, f.lexed.line_of(t.offset)))
    return out


# -- configuration files -------------------------------------------------------------------------


def _config_settings(f: SourceFile) -> list[Setting]:
    assert f.config is not None
    out: list[Setting] = []
    lists: dict[tuple[str | int, ...], list[Value]] = {}
    first_line: dict[tuple[str | int, ...], int] = {}
    for e in f.config.entries:
        if e.path and isinstance(e.path[-1], int):
            parent = e.path[:-1]
            lists.setdefault(parent, []).append(e.value)
            first_line.setdefault(parent, e.line)
        names = tuple(norm(p) for p in e.path if isinstance(p, str))
        if names and not isinstance(e.path[-1], int):
            out.append(Setting(names, (e.value,), e.line))
    for parent, items in lists.items():
        names = tuple(norm(p) for p in parent if isinstance(p, str))
        if names:
            out.append(Setting(names, tuple(items), first_line[parent]))
    return out


def settings(f: SourceFile) -> list[Setting]:
    if f.tree is not None:
        return _py_settings(f.tree)
    if f.lexed is not None:
        return _js_settings(f)
    if f.config is not None:
        return _config_settings(f)
    return []


# -- strings -------------------------------------------------------------------------------------


def strings(f: SourceFile) -> Iterator[tuple[int, str]]:
    """Every string literal (Python docstrings left out) or config string value, with line."""
    if f.tree is not None:
        docs = {
            id(n.value)
            for n in ast.walk(f.tree)
            if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)
        }
        for node in ast.walk(f.tree):
            if (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and id(node) not in docs
            ):
                yield node.lineno, node.value
    elif f.lexed is not None:
        for s in f.lexed.strings:
            if s.kind in ("single", "double", "template"):
                yield s.line, s.value
    elif f.config is not None:
        for e in f.config.entries:
            if isinstance(e.value, str):
                yield e.line, e.value


# -- URLs ----------------------------------------------------------------------------------------

_LOCAL_SUFFIXES = (".localhost", ".test", ".example", ".invalid", ".example.com", ".example.org")
_LOCAL_HOSTS = {"localhost", "0.0.0.0", "::1", "host.docker.internal", "example.com", "example.org"}
PLAIN_SCHEMES = {
    "http": "https",
    "ws": "wss",
    "ftp": "sftp",
    "redis": "rediss",
    "amqp": "amqps",
    "mqtt": "mqtts",
}


def plain_url(text: str, schemes: tuple[str, ...] = tuple(PLAIN_SCHEMES)) -> tuple[str, str] | None:
    """(scheme, host) of a whole-string URL that is unencrypted and not loopback, else None.

    A host that is a placeholder (`${HOST}`, `{{ host }}`) or a documentation name is not reported.
    """
    value = text.strip()
    scheme = value.split("://", 1)[0].lower() if "://" in value else ""
    if scheme not in schemes or any(c.isspace() for c in value):
        return None
    try:
        host = (urlsplit(value).hostname or "").lower()
    except ValueError:
        return None
    if not host or any(c in host for c in "${}%*<>"):
        return None
    if host in _LOCAL_HOSTS or host.startswith("127.") or host.endswith(_LOCAL_SUFFIXES):
        return None
    return scheme, host
