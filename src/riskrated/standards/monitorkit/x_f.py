"""Helpers shared by the ASVS rule modules `asvsf*` (chapters V11, V13 and V14).

Python is read through its syntax tree with import aliases resolved (`from hashlib import md5`
and `import hashlib as h` both read as `hashlib.md5`). JavaScript and TypeScript are read through
the lexed text, where comments and string bodies are already blanked. Nothing here opens a file.
"""

from __future__ import annotations

import ast
import math
import re
import shlex
from collections.abc import Iterator, Sequence
from dataclasses import dataclass

from .files import SourceFile
from .lex import Lexed, StringLit

# ---------------------------------------------------------------- names


def tokens(name: str) -> list[str]:
    """`apiKey`, `API_KEY` and `api-key` all give ['api', 'key']."""
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", s)
    return [t for t in re.split(r"[^A-Za-z0-9]+", s.lower()) if t]


_SECRET_LAST = frozenset(
    {"password", "passwd", "pwd", "passphrase", "secret", "token", "apikey", "credential"}
)
_KEY_PREFIX = frozenset(
    {"api", "secret", "private", "access", "encryption", "signing", "master", "auth", "crypto"}
)


def is_secret_name(name: str) -> bool:
    """A name that holds a password, secret, token or key: judged by its last words only."""
    t = tokens(name)
    if not t:
        return False
    if t[-1] in _SECRET_LAST:
        return True
    return len(t) >= 2 and t[-1] == "key" and t[-2] in _KEY_PREFIX


def shannon(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for c in text:
        counts[c] = counts.get(c, 0) + 1
    n = len(text)
    return -sum(v / n * math.log2(v / n) for v in counts.values())


# ---------------------------------------------------------------- Python


def py_imports(tree: ast.Module) -> dict[str, str]:
    """Local name -> the dotted name it stands for."""
    out: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    out[a.asname] = a.name
                else:
                    top = a.name.split(".", 1)[0]
                    out[top] = top
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            for a in node.names:
                if a.name != "*":
                    out[a.asname or a.name] = f"{node.module}.{a.name}"
    return out


def resolve(parts: Sequence[str], imports: dict[str, str]) -> str:
    head = imports.get(parts[0], parts[0])
    return ".".join([head, *parts[1:]])


def _chain(node: ast.Attribute) -> tuple[list[str], ast.expr | None]:
    parts: list[str] = []
    cur: ast.expr = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return list(reversed(parts)), None
    return list(reversed(parts)), cur


def py_refs(tree: ast.Module, imports: dict[str, str]) -> Iterator[tuple[ast.expr, str]]:
    """Every dotted reference (the outermost chain only) with its import-resolved name."""
    stack: list[ast.AST] = [tree]
    while stack:
        n = stack.pop()
        if isinstance(n, ast.Attribute):
            parts, base = _chain(n)
            if base is None:
                yield n, resolve(parts, imports)
            else:
                stack.append(base)
        elif isinstance(n, ast.Name):
            if isinstance(n.ctx, ast.Load):
                yield n, resolve([n.id], imports)
        else:
            stack.extend(ast.iter_child_nodes(n))


def callee(call: ast.Call, imports: dict[str, str]) -> str:
    """The import-resolved dotted name of what is called, or '' when it is not a plain chain."""
    f = call.func
    if isinstance(f, ast.Name):
        return resolve([f.id], imports)
    if isinstance(f, ast.Attribute):
        parts, base = _chain(f)
        if base is None:
            return resolve(parts, imports)
    return ""


def py_calls(tree: ast.Module, imports: dict[str, str]) -> Iterator[tuple[ast.Call, str]]:
    for n in ast.walk(tree):
        if isinstance(n, ast.Call):
            yield n, callee(n, imports)


def docstring_ids(tree: ast.Module) -> set[int]:
    ids: set[int] = set()
    for n in ast.walk(tree):
        if isinstance(n, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            first = n.body[0] if n.body else None
            if (
                isinstance(first, ast.Expr)
                and isinstance(first.value, ast.Constant)
                and isinstance(first.value.value, str)
            ):
                ids.add(id(first.value))
    return ids


def py_strings(tree: ast.Module) -> Iterator[tuple[int, str]]:
    """String constants that are not docstrings (f-string literal parts included)."""
    skip = docstring_ids(tree)
    for n in ast.walk(tree):
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in skip:
            yield n.lineno, n.value


def py_single_assigns(tree: ast.Module) -> dict[str, ast.expr]:
    """Names assigned exactly once in the file (any scope), by plain `name = value`."""
    seen: dict[str, list[ast.expr]] = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign):
            for t in n.targets:
                if isinstance(t, ast.Name):
                    seen.setdefault(t.id, []).append(n.value)
        elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name) and n.value:
            seen.setdefault(n.target.id, []).append(n.value)
        elif isinstance(n, (ast.AugAssign, ast.For, ast.comprehension)):
            for sub in ast.walk(n.target):
                if isinstance(sub, ast.Name):
                    seen.setdefault(sub.id, []).extend([ast.Constant(None), ast.Constant(None)])
    return {k: v[0] for k, v in seen.items() if len(v) == 1}


def py_int(node: ast.expr | None, assigns: dict[str, ast.expr]) -> int | None:
    """An integer literal, or a name assigned once to one (also `2 ** 15` and `1 << 15`)."""
    for _ in range(3):
        if isinstance(node, ast.Name) and node.id in assigns:
            node = assigns[node.id]
    if isinstance(node, ast.Constant) and isinstance(node.value, int):
        return None if isinstance(node.value, bool) else node.value
    if isinstance(node, ast.BinOp):
        a, b = py_int(node.left, assigns), py_int(node.right, assigns)
        if a is not None and b is not None and 0 <= b <= 64 and abs(a) < 10**9:
            if isinstance(node.op, ast.Pow):
                return int(a**b)
            if isinstance(node.op, ast.LShift):
                return int(a << b)
            if isinstance(node.op, ast.Mult):
                return int(a * b)
    return None


def py_is_constant(node: ast.expr, assigns: dict[str, ast.expr], depth: int = 0) -> bool:
    """A value fixed in the source: a literal, bytes made of literals, or a name set once to one."""
    if depth > 4:
        return False
    if isinstance(node, ast.Constant):
        return isinstance(node.value, (str, bytes, int)) and not isinstance(node.value, bool)
    if isinstance(node, ast.Name):
        value = assigns.get(node.id)
        return value is not None and py_is_constant(value, assigns, depth + 1)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mult, ast.Add)):
        return py_is_constant(node.left, assigns, depth + 1) and py_is_constant(
            node.right, assigns, depth + 1
        )
    if isinstance(node, ast.Call) and not node.keywords:
        f = node.func
        name = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else ""
        if name in {"bytes", "bytearray", "fromhex", "unhexlify", "b64decode", "a2b_hex"}:
            return all(py_is_constant(a, assigns, depth + 1) for a in node.args) and bool(node.args)
    if isinstance(node, (ast.List, ast.Tuple)):
        return bool(node.elts) and all(py_is_constant(e, assigns, depth + 1) for e in node.elts)
    return False


def kwarg(call: ast.Call, *names: str) -> ast.expr | None:
    for k in call.keywords:
        if k.arg in names:
            return k.value
    return None


def arg_at(call: ast.Call, index: int, *names: str) -> ast.expr | None:
    """The positional argument at `index`, else the keyword called one of `names`."""
    if len(call.args) > index and not isinstance(call.args[index], ast.Starred):
        return call.args[index]
    return kwarg(call, *names)


def str_value(node: ast.expr | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def names_in(node: ast.AST) -> Iterator[str]:
    """Every identifier and attribute name inside an expression."""
    for n in ast.walk(node):
        if isinstance(n, ast.Name):
            yield n.id
        elif isinstance(n, ast.Attribute):
            yield n.attr
        elif isinstance(n, ast.keyword) and n.arg:
            yield n.arg


# ---------------------------------------------------------------- JavaScript / TypeScript


@dataclass(frozen=True)
class JsCall:
    name: str  # the called name (last part of a dotted chain)
    prefix: str  # what comes before it: "crypto." for crypto.createHash
    start: int  # offset of the callee chain
    open: int  # offset of "("
    close: int  # offset of the matching ")"
    line: int


_NAME_CALL = re.compile(r"([\w$]+)\s*\(")
_PREFIX = re.compile(r"((?:[\w$]+\s*(?:\?\.|\.)\s*)+)\Z")
_JS_KEYWORDS = frozenset({"if", "for", "while", "switch", "catch", "function", "return", "typeof"})


def match_close(code: str, open_idx: int) -> int:
    """Offset of the bracket closing the one at `open_idx`, or -1. Strings are already blank."""
    pairs = {"(": ")", "[": "]", "{": "}"}
    depth = 0
    for i in range(open_idx, len(code)):
        c = code[i]
        if c in pairs:
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return i
    return -1


def js_calls(lexed: Lexed, names: frozenset[str] | None = None) -> Iterator[JsCall]:
    code = lexed.code
    for m in _NAME_CALL.finditer(code):
        name = m.group(1)
        if name in _JS_KEYWORDS or (names is not None and name not in names):
            continue
        before = code[max(0, m.start() - 80) : m.start()]
        pm = _PREFIX.search(before)
        prefix = re.sub(r"\s+", "", pm.group(1)) if pm else ""
        open_idx = m.end() - 1
        close = match_close(code, open_idx)
        if close < 0:
            continue
        yield JsCall(
            name,
            prefix,
            m.start() - len(pm.group(1)) if pm else m.start(),
            open_idx,
            close,
            lexed.line_of(m.start()),
        )


def js_args(code: str, open_idx: int, close: int) -> list[tuple[int, int]]:
    """Top-level argument ranges (start, end) of a call whose parentheses are at open/close."""
    out: list[tuple[int, int]] = []
    depth = 0
    start = open_idx + 1
    for i in range(open_idx + 1, close):
        c = code[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            out.append((start, i))
            start = i + 1
    if code[start:close].strip():
        out.append((start, close))
    return out


def js_strings(lexed: Lexed, start: int, end: int) -> list[StringLit]:
    return [s for s in lexed.strings_between(start, end) if s.kind != "regex"]


_CONST_CTOR = re.compile(
    r"\A\s*(?:Buffer\s*\.\s*(?:alloc|allocUnsafe|from)|new\s+(?:Uint8Array|Buffer)"
    r"|Uint8Array\s*\.\s*(?:of|from))\s*\(([^()]*(?:\[[^\[\]]*\][^()]*)?)\)\s*\Z"
)
_ONLY_LITERALS = re.compile(r"\A[\s,\[\]\d.xXa-fA-F]*\Z")


def js_is_constant(expr: str, defs: dict[str, str] | None = None, depth: int = 0) -> bool:
    """True when `expr` (blanked code text) is a fixed string or byte buffer.

    A string literal (quotes with a blank body), `Buffer.alloc(16)`, `Buffer.from('..', '..')`,
    `new Uint8Array(12)`, `Buffer.from([1, 2, 3])`, or a name defined once as one of these.
    """
    e = expr.strip()
    if not e or depth > 3:
        return False
    if re.fullmatch(r"([\"'`])\s*\1", e):
        return True
    m = _CONST_CTOR.match(e)
    if m:
        inner = re.sub(r"([\"'`])\s*\1", "", m.group(1))
        return bool(_ONLY_LITERALS.match(inner))
    if defs and re.fullmatch(r"[\w$]+", e) and e in defs:
        return js_is_constant(defs[e], defs, depth + 1)
    return False


_DEF = re.compile(r"(?:const|let|var)\s+([\w$]+)\s*(?::[^=;]+)?=\s*([^;\n]+)")


def js_definitions(code: str) -> dict[str, str]:
    """`const NAME = expr;` definitions made exactly once (name -> blanked expression text)."""
    found: dict[str, list[str]] = {}
    for m in _DEF.finditer(code):
        found.setdefault(m.group(1), []).append(m.group(2))
    return {k: v[0] for k, v in found.items() if len(v) == 1}


_HEADER_NAMES = (
    re.compile(r"function\s*\*?\s*([\w$]+)"),
    re.compile(r"([\w$]+)\s*[:=]\s*(?:async\s*)?(?:function\b|\(|[\w$]+\s*=>)"),
    re.compile(r"\A(?:(?:async|static|get|set)\s+)*([\w$]+)\s*\("),
)


def js_enclosing_names(code: str, pos: int) -> list[str]:
    """Names of the functions and methods that enclose offset `pos`, innermost first."""
    names: list[str] = []
    depth = 0
    i = pos - 1
    while i >= 0:
        c = code[i]
        if c == "}":
            depth += 1
        elif c == "{":
            if depth == 0:
                j = i - 1
                while j >= 0 and code[j] not in ";{}" and i - j < 300:
                    j -= 1
                header = code[j + 1 : i].strip()
                for rx in _HEADER_NAMES:
                    hm = rx.search(header)
                    if hm and hm.group(1) not in _JS_KEYWORDS:
                        names.append(hm.group(1))
                        break
            else:
                depth -= 1
        i -= 1
    return names


def js_statement(code: str, pos: int) -> str:
    """The text of the statement around `pos`, from the previous `;`, `{` or `}`."""
    i = pos
    while i > 0 and code[i - 1] not in ";{}" and pos - i < 400:
        i -= 1
    return code[i:pos]


def js_literal_before(text: str, s: StringLit) -> str | None:
    """The key or variable a string literal is assigned to or given as a value for.

    `text` is the original file text (the lexed code has the key's own body blanked).
    """
    tail = text[max(0, s.offset - 100) : s.offset]
    m = re.search(r"""([\w$]+|'[^'\n]*'|"[^"\n]*")\s*(?<![=!<>])[:=](?!=)\s*\Z""", tail)
    return m.group(1).strip("'\"") if m else None


_REQUIRE_BEFORE = re.compile(r"(?:require\s*\(|from|import)\s*\Z")


def js_imported_modules(lexed: Lexed, code: str | None = None) -> Iterator[tuple[int, str]]:
    """(line, module name) for each `require('x')`, `import 'x'` and `from 'x'`."""
    code = code if code is not None else lexed.code
    for s in lexed.strings:
        if s.kind in ("single", "double") and _REQUIRE_BEFORE.search(
            code[max(0, s.offset - 20) : s.offset]
        ):
            yield s.line, s.value


# ---------------------------------------------------------------- paths and settings files

_NON_PRODUCTION = frozenset(
    {
        "dev", "development", "local", "test", "tests", "testing", "e2e", "example", "examples",
        "sample", "samples", "fixture", "fixtures", "demo", "demos", "docs", "devcontainer",
        "mock", "mocks", "stub", "stubs", "template", "templates", "dist", "default", "defaults",
        "sandbox", "playground",
    }
)  # fmt: skip


def non_production(path: str) -> bool:
    """Development, example, demo and fixture paths, where a weak setting is a convenience."""
    return any(t in _NON_PRODUCTION for t in tokens(path.replace("/", " ")))


def template_file(path: str) -> bool:
    base = path.rsplit("/", 1)[-1].lower()
    return base.endswith((".example", ".sample", ".dist", ".template", ".tmpl", ".default")) or (
        any(f".{w}" in base or base.startswith(f"{w}.") for w in ("example", "sample", "template"))
    )


ConfigPair = tuple[int, tuple[object, ...], str, str]  # line, group id, key, value as text


def _text(value: object) -> str | None:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (str, int, float)):
        return str(value)
    return None


def config_pairs(f: SourceFile) -> Iterator[ConfigPair]:
    """Key/value pairs of a data file or Dockerfile as text, grouped by the mapping they sit in.

    A list item written `KEY=value` (a compose `environment:` list) reads as the pair KEY, value.
    """
    if f.config is not None:
        for e in f.config.entries:
            value = _text(e.value)
            if value is None:
                continue
            key = e.key
            if e.path and isinstance(e.path[-1], int):
                m = re.match(r"\A\s*([A-Za-z_][A-Za-z0-9_.]*)=(.*)\Z", value, re.S)
                if m:
                    key, value = m.group(1), m.group(2).strip("'\"")
            yield e.line, tuple(e.path[:-1]), key, value
    elif f.instructions is not None:
        for ins in f.instructions:
            if ins.name not in ("ENV", "ARG"):
                continue
            try:
                words = shlex.split(ins.args)
            except ValueError:
                words = ins.args.split()
            if len(words) == 2 and "=" not in words[0]:
                yield ins.line, ("dockerfile",), words[0], words[1]
                continue
            for w in words:
                key, sep, value = w.partition("=")
                if sep:
                    yield ins.line, ("dockerfile",), key, value
