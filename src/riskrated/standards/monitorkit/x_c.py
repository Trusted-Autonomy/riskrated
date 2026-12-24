"""Helpers shared by the authentication monitor rules (`monitors/asvsc*.py`).

Everything here reads the parsed files the kit already provides (a Python syntax tree, or the
lexed JavaScript/TypeScript with comments and string bodies blanked) and nothing else.

* Names are compared as *tokens*: `newPassword`, `NEW_PASSWORD` and `new-password` are the tokens
  {new, password}. A rule says what a name means by the tokens it holds, never by a substring.
* `names(f)` lists every identifier and every identifier-like string of a file, for rules that look
  for a named construct.
* `py_walk` visits a Python tree with the names of the enclosing function, class, assignment target,
  keyword and dict key, so a rule can ask "is this call inside something called a password?".
* `functions(f)` lists the functions of a file with their parameters, identifiers and strings, in
  both languages, so a rule can ask "does this login handler say which credential was wrong?".

What it cannot do: it is a name-and-shape reader, not a type checker. A value built elsewhere, a
function defined with syntax the JavaScript patterns miss (parameters holding parentheses), and
code in other languages are not seen.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from dataclasses import dataclass

from .files import SourceFile
from .lex import Lexed

_TOKEN = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
_IDENT = re.compile(r"[A-Za-z_$][\w$]*")
_IDENT_LIKE = re.compile(r"[\w./:@$#\-]{1,120}\Z")


def tokens(text: str) -> frozenset[str]:
    """Lower-case word tokens of a name or path: snake, kebab, camel and path separators."""
    return frozenset(m.group(0).lower() for m in _TOKEN.finditer(text))


PASSWORD = frozenset({"password", "passwords", "passwd", "pwd", "passphrase"})
# A name that holds the password a user types, as opposed to its hash, a hint, a reset token,
# or a service credential of a database or mail server.
NOT_A_TYPED_PASSWORD = frozenset(
    {
        "hash",
        "hashed",
        "hashing",
        "hasher",
        "digest",
        "salt",
        "encrypted",
        "hint",
        "hints",
        "token",
        "tokens",
        "link",
        "expires",
        "expiry",
        "expiration",
        "expired",
        "changed",
        "error",
        "errors",
        "message",
        "messages",
        "label",
        "placeholder",
        "help",
        "db",
        "database",
        "smtp",
        "redis",
        "mongo",
        "mysql",
        "postgres",
        "env",
        "environ",
        "getenv",
        "history",
    }
)


def is_password(name: str) -> bool:
    """True when `name` reads as the password a user types."""
    t = tokens(name)
    return bool(t & PASSWORD) and not t & NOT_A_TYPED_PASSWORD


# Names that show a file handles user passwords (hashing, checking, registering, changing ...).
_HANDLING_VERBS = frozenset(
    {
        "hash",
        "hashed",
        "hashing",
        "verify",
        "verified",
        "check",
        "login",
        "authenticate",
        "register",
        "signup",
        "signin",
        "compare",
        "bcrypt",
        "argon2",
        "validate",
        "validator",
        "validators",
        "validation",
        "policy",
        "strength",
        "change",
        "reset",
        "set",
    }
)
_AUTH_MODULES = frozenset(
    {
        "bcrypt",
        "bcryptjs",
        "argon2",
        "argon2-browser",
        "passlib",
        "passport",
        "passport-local",
        "flask_login",
        "flask_security",
        "werkzeug.security",
        "django.contrib.auth",
        "django.contrib.auth.hashers",
        "scrypt",
        "scrypt-js",
        "fastapi_users",
    }
)


def handles_passwords(files: list[SourceFile] | tuple[SourceFile, ...]) -> bool:
    """True when some file imports an authentication library or names password handling."""
    for f in files:
        for name, _ in names(f):
            if name in _AUTH_MODULES:
                return True
            t = tokens(name)
            if t & PASSWORD and t & _HANDLING_VERBS:
                return True
    return False


# ----------------------------------------------------------------------------- names


def names(f: SourceFile) -> list[tuple[str, int]]:
    """Identifiers and identifier-like strings of a file with their line numbers."""
    out: list[tuple[str, int]] = []
    if f.tree is not None:
        for node in ast.walk(f.tree):
            line = getattr(node, "lineno", 0)
            if isinstance(node, ast.Name):
                out.append((node.id, line))
            elif isinstance(node, ast.Attribute):
                out.append((node.attr, line))
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                out.append((node.name, line))
            elif isinstance(node, ast.arg):
                out.append((node.arg, line))
            elif isinstance(node, ast.keyword) and node.arg:
                out.append((node.arg, getattr(node.value, "lineno", line)))
            elif isinstance(node, ast.alias):
                out.append((node.name, line))
                if node.asname:
                    out.append((node.asname, line))
            elif isinstance(node, ast.ImportFrom) and node.module:
                out.append((node.module, line))
            elif (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and _IDENT_LIKE.match(node.value)
            ):
                out.append((node.value, line))
    elif f.lexed is not None:
        lexed = f.lexed
        for m in _IDENT.finditer(lexed.code):
            out.append((m.group(0), lexed.line_of(m.start())))
        for s in lexed.strings:
            if s.kind in ("single", "double", "template") and _IDENT_LIKE.match(s.value):
                out.append((s.value, s.line))
    return out


def has_tokens(name: str, *groups: frozenset[str] | set[str]) -> bool:
    """True when `name` holds at least one token from every group."""
    t = tokens(name)
    return all(t & g for g in groups)


# ----------------------------------------------------------------------------- Python walk


def _target_names(node: ast.AST) -> list[str]:
    out: list[str] = []
    targets: list[ast.expr] = []
    if isinstance(node, ast.Assign):
        targets = list(node.targets)
    elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
        targets = [node.target]
    stack = list(targets)
    while stack:
        t = stack.pop()
        if isinstance(t, ast.Name):
            out.append(t.id)
        elif isinstance(t, ast.Attribute):
            out.append(t.attr)
        elif isinstance(t, ast.Subscript):
            if isinstance(t.slice, ast.Constant) and isinstance(t.slice.value, str):
                out.append(t.slice.value)
            stack.append(t.value)
        elif isinstance(t, (ast.Tuple, ast.List)):
            stack.extend(t.elts)
    return out


def call_name(node: ast.Call) -> str:
    """The last part of what a call calls (`a.b.c(...)` -> `c`)."""
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


ALIAS_NAMES = frozenset(
    {"value", "val", "v", "input", "string", "text", "candidate", "pw", "raw", "plain", "pass_"}
)


@dataclass(frozen=True)
class Ctx:
    """What encloses a Python node.

    `names` are the enclosing function, class, assignment target, keyword, dict key and called
    function, outermost first; `local` are the same without the function and class names (they
    reset at each def), for "is this the value of something called a password?". `aliases` holds
    the parameter names (`value`, `v`, ...) of a function that sits inside a def or class named for
    the user's password (`validate_password(self, value)`), so `len(value)` there is read as the
    length of a password."""

    names: tuple[str, ...] = ()
    local: tuple[str, ...] = ()
    aliases: frozenset[str] = frozenset()
    in_password: bool = False

    def add(self, *more: str) -> Ctx:
        if not more:
            return self
        return Ctx((*self.names, *more), (*self.local, *more), self.aliases, self.in_password)

    def password(self) -> bool:
        """The node is the value of something named for the user's password."""
        return any(is_password(n) for n in self.local)

    def tokens(self) -> frozenset[str]:
        out: set[str] = set()
        for n in self.names:
            out |= tokens(n)
        return frozenset(out)


def _param_names(node: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    a = node.args
    return {x.arg for x in (*a.posonlyargs, *a.args, *a.kwonlyargs)}


def _children(node: ast.AST, ctx: Ctx) -> list[tuple[ast.AST, Ctx]]:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        inside = ctx.in_password or is_password(node.name)
        aliases = ctx.aliases
        if inside and not isinstance(node, ast.ClassDef):
            aliases = aliases | (_param_names(node) & ALIAS_NAMES)
        sub = Ctx((*ctx.names, node.name), (), aliases, inside)
        return [(c, sub) for c in ast.iter_child_nodes(node)]
    if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
        sub = ctx.add(*_target_names(node))
        return [(c, sub) for c in ast.iter_child_nodes(node)]
    if isinstance(node, ast.Dict):
        out: list[tuple[ast.AST, Ctx]] = []
        for k, v in zip(node.keys, node.values, strict=True):
            if k is not None:
                out.append((k, ctx))
            key = const_str(k)
            out.append((v, ctx.add(key) if key is not None else ctx))
        return out
    if isinstance(node, ast.keyword):
        return [(node.value, ctx.add(node.arg) if node.arg else ctx)]
    if isinstance(node, ast.Call):
        out = [(node.func, ctx)]
        name = call_name(node)
        sub = ctx.add(name) if name else ctx
        out.extend((a, sub) for a in node.args)
        out.extend((k, sub) for k in node.keywords)
        return out
    return [(c, ctx) for c in ast.iter_child_nodes(node)]


def py_walk(tree: ast.AST) -> Iterator[tuple[ast.AST, Ctx]]:
    """Every node with what encloses it (function, class, assignment target, keyword, dict key,
    called function). Iterative: a deeply nested file cannot overflow the stack."""
    stack: list[tuple[ast.AST, Ctx]] = [(tree, Ctx())]
    while stack:
        node, ctx = stack.pop()
        yield node, ctx
        stack.extend(reversed(_children(node, ctx)))


def pw_expr(node: ast.AST | None, aliases: frozenset[str] = frozenset()) -> bool:
    """True when `node` reads as the password a user typed: `password`, `form.password.data`,
    `request.form["password"]`, `payload.get("password")`, `password.encode()`."""
    if node is None:
        return False
    if isinstance(node, ast.Name):
        return node.id in aliases or is_password(node.id)
    if isinstance(node, ast.Attribute):
        if node.attr in ("data", "value", "text", "raw", "get_secret_value"):
            return pw_expr(node.value, aliases)
        return is_password(node.attr)
    if isinstance(node, ast.Subscript):
        key = const_str(node.slice)
        return key is not None and is_password(key)
    if isinstance(node, ast.Call):
        name = call_name(node)
        if name in ("get", "pop", "getlist", "getfirst") and node.args:
            key = const_str(node.args[0])
            return key is not None and is_password(key)
        if name in ("encode", "get_secret_value") and isinstance(node.func, ast.Attribute):
            return pw_expr(node.func.value, aliases)
        if name in ("str", "bytes") and node.args:
            return pw_expr(node.args[0], aliases)
    return False


def const_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def const_number(node: ast.AST | None) -> float | None:
    """A numeric constant, folded through `+ - * / ** //` of constants, or None."""
    if node is None:
        return None
    if isinstance(node, ast.Constant):
        v = node.value
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            return None
        return float(v)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
        inner = const_number(node.operand)
        if inner is None:
            return None
        return -inner if isinstance(node.op, ast.USub) else inner
    if isinstance(node, ast.BinOp):
        a, b = const_number(node.left), const_number(node.right)
        if a is None or b is None:
            return None
        try:
            if isinstance(node.op, ast.Add):
                return a + b
            if isinstance(node.op, ast.Sub):
                return a - b
            if isinstance(node.op, ast.Mult):
                return a * b
            if isinstance(node.op, ast.Div):
                return a / b
            if isinstance(node.op, ast.FloorDiv):
                return float(a // b)
            if isinstance(node.op, ast.Pow) and abs(b) <= 64 and abs(a) <= 1e6:
                return float(a**b)
        except (ZeroDivisionError, OverflowError, ValueError):
            return None
    return None


def expr_tokens(node: ast.AST) -> frozenset[str]:
    try:
        return tokens(ast.unparse(node))
    except (ValueError, RecursionError):
        return frozenset()


# ----------------------------------------------------------------------------- functions


@dataclass(frozen=True)
class Fn:
    """A function (or a route handler) with what it names and says.

    `labels` are its name and any route path it serves. `params` are parameter names;
    `idents` every identifier in its body, parameters and annotations (and, for a Python
    annotation naming a class defined in the same file, that class's field names); `strings` the
    string constants in its body with their line.
    """

    labels: tuple[str, ...]
    line: int
    params: frozenset[str]
    idents: frozenset[str]
    strings: tuple[tuple[str, int], ...]
    start: int = 0  # JavaScript: offset of the body's opening brace
    end: int = 0  # JavaScript: offset of its closing brace

    @property
    def name(self) -> str:
        return self.labels[0] if self.labels else ""

    def label_tokens(self) -> frozenset[str]:
        out: set[str] = set()
        for label in self.labels:
            out |= tokens(label)
        return frozenset(out)

    def all_tokens(self) -> frozenset[str]:
        out: set[str] = set(self.label_tokens())
        for name in (*self.params, *self.idents):
            out |= tokens(name)
        return frozenset(out)

    @property
    def has_route(self) -> bool:
        return any(lbl.startswith("/") for lbl in self.labels[1:]) or self.name.startswith("/")


def functions(f: SourceFile) -> list[Fn]:
    if f.tree is not None:
        return _py_functions(f.tree)
    if f.lexed is not None:
        return _js_functions(f.lexed)
    return []


def _class_fields(cls: ast.ClassDef) -> set[str]:
    out: set[str] = set()
    for stmt in cls.body:
        if isinstance(stmt, (ast.AnnAssign, ast.Assign)):
            out.update(_target_names(stmt))
    return out


def _py_functions(tree: ast.AST) -> list[Fn]:
    classes: dict[str, ast.ClassDef] = {}
    funcs: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            classes.setdefault(node.name, node)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            funcs.append(node)
    out: list[Fn] = []
    for node in funcs:
        labels = [node.name]
        for dec in node.decorator_list:
            if isinstance(dec, ast.Call):
                first = const_str(dec.args[0]) if dec.args else None
                if first and first.startswith("/"):
                    labels.append(first)
                for kw in dec.keywords:
                    value = const_str(kw.value)
                    if kw.arg in ("path", "url_path", "rule") and value and value.startswith("/"):
                        labels.append(value)
        a = node.args
        every = [*a.posonlyargs, *a.args, *a.kwonlyargs]
        if a.vararg:
            every.append(a.vararg)
        if a.kwarg:
            every.append(a.kwarg)
        params = {x.arg for x in every}
        idents: set[str] = set(params)
        strings: list[tuple[str, int]] = []
        for sub in ast.walk(node):
            if isinstance(sub, ast.Name):
                idents.add(sub.id)
                if sub.id in classes:
                    idents |= _class_fields(classes[sub.id])
            elif isinstance(sub, ast.Attribute):
                idents.add(sub.attr)
            elif isinstance(sub, ast.keyword) and sub.arg:
                idents.add(sub.arg)
            elif isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                strings.append((sub.value, getattr(sub, "lineno", node.lineno)))
        out.append(
            Fn(
                tuple(labels),
                node.lineno,
                frozenset(params),
                frozenset(idents),
                tuple(strings),
            )
        )
    return out


_JS_KEYWORDS = frozenset(
    {
        "if",
        "for",
        "while",
        "switch",
        "catch",
        "function",
        "return",
        "with",
        "else",
        "do",
        "typeof",
        "await",
        "new",
        "super",
        "import",
        "export",
        "from",
        "describe",
        "it",
        "test",
    }
)
_JS_DECL = re.compile(
    r"\bfunction\b\s*\*?\s*([A-Za-z_$][\w$]*)?\s*\(([^()]*)\)\s*(?::\s*[^{;=]+)?\{"
)
_JS_ASSIGN = re.compile(
    r"([A-Za-z_$][\w$]*)\s*[:=]\s*(?:async\s+)?(?:"
    r"function\b\s*\*?\s*[\w$]*\s*\(([^()]*)\)\s*(?::\s*[^{;=]+)?\{"
    r"|\(([^()]*)\)\s*(?::\s*[^=>{;]+)?=>\s*\{"
    r"|([A-Za-z_$][\w$]*)\s*=>\s*\{)"
)
_JS_METHOD = re.compile(
    r"(?<![.\w$])(?:(?:async|static|get|set)\s+)*([A-Za-z_$][\w$]*)\s*\(([^()]*)\)"
    r"\s*(?::\s*[^{;=]+)?\{"
)
_JS_ROUTE_AFTER = re.compile(
    r"[^;{}]*?(?:async\s+)?(?:function\b[^({]*\(([^()]*)\)\s*\{|\(([^()]*)\)\s*=>\s*\{"
    r"|([A-Za-z_$][\w$]*)\s*=>\s*\{)"
)


def brace_pairs(code: str) -> dict[int, int]:
    """Opening-brace offset -> closing-brace offset, for the code of a lexed file."""
    pairs: dict[int, int] = {}
    stack: list[int] = []
    for i, c in enumerate(code):
        if c == "{":
            stack.append(i)
        elif c == "}" and stack:
            pairs[stack.pop()] = i
    return pairs


def _js_functions(lexed: Lexed) -> list[Fn]:
    code = lexed.code
    pairs = brace_pairs(code)
    found: dict[int, tuple[list[str], str, int]] = {}  # body open -> (labels, params, header off)

    def add(open_idx: int, label: str, params: str, header: int) -> None:
        if open_idx not in pairs:
            return
        if open_idx in found:
            if label and label not in found[open_idx][0]:
                found[open_idx][0].append(label)
            return
        found[open_idx] = ([label] if label else [], params, header)

    for m in _JS_DECL.finditer(code):
        add(m.end() - 1, m.group(1) or "", m.group(2) or "", m.start())
    for m in _JS_ASSIGN.finditer(code):
        params = m.group(2) or m.group(3) or m.group(4) or ""
        add(m.end() - 1, m.group(1), params, m.start())
    for m in _JS_METHOD.finditer(code):
        if m.group(1) not in _JS_KEYWORDS:
            add(m.end() - 1, m.group(1), m.group(2) or "", m.start())
    for s in lexed.strings:
        if (
            s.kind in ("single", "double", "template")
            and not s.interpolated
            and s.value.startswith("/")
            and len(s.value) <= 120
            and not any(ch.isspace() for ch in s.value)
        ):
            end = s.offset + len(s.value) + 2
            r = _JS_ROUTE_AFTER.match(code, end)
            if r:
                params = r.group(1) or r.group(2) or r.group(3) or ""
                add(r.end() - 1, s.value, params, s.offset)
    out: list[Fn] = []
    for open_idx in sorted(found):
        labels, params, header = found[open_idx]
        close = pairs[open_idx]
        body = code[open_idx : close + 1]
        param_names = frozenset(_IDENT.findall(params))
        idents = frozenset(_IDENT.findall(body)) | param_names
        strings = tuple(
            (s.value, s.line) for s in lexed.strings_between(open_idx, close) if s.kind != "regex"
        )
        out.append(
            Fn(
                tuple(labels) or ("",),
                lexed.line_of(header),
                param_names,
                idents,
                strings,
                open_idx,
                close,
            )
        )
    return out


def js_window(lexed: Lexed, offset: int, max_lines: int = 6) -> frozenset[str]:
    """Tokens of the statement or property that holds `offset`, read backwards to its start.

    The window starts at the line that begins the statement: a line is joined to the one above
    unless the one above ends with `,` `;` `{` or `}`. Identifiers come from the code; string
    values (property names in quotes, `body('password')`) come from the lexed strings."""
    code = lexed.code
    start = code.rfind("\n", 0, offset) + 1
    for _ in range(max_lines):
        prev_end = start - 1
        if prev_end <= 0:
            break
        prev_start = code.rfind("\n", 0, prev_end) + 1
        prev = code[prev_start:prev_end].rstrip()
        if not prev or prev[-1] in ",;{}":
            break
        start = prev_start
    out: set[str] = set()
    for ident in _IDENT.findall(code[start:offset]):
        out |= tokens(ident)
    for s in lexed.strings_between(start, offset):
        if s.kind in ("single", "double") and len(s.value) <= 60:
            out |= tokens(s.value)
    return frozenset(out)


def enclosing_fn(fns: list[Fn], offset: int) -> Fn | None:
    """The innermost JavaScript function whose body holds `offset`."""
    best: Fn | None = None
    for fn in fns:
        if fn.start <= offset <= fn.end and (best is None or fn.start >= best.start):
            best = fn
    return best


def original(f: SourceFile, start: int, end: int) -> str:
    """The text of a span, comments and strings included (offsets from the lexed code)."""
    return f.text[start:end]


# ----------------------------------------------------------------------------- handlers

HANDLER = frozenset(
    {"request", "req", "res", "response", "ctx", "form", "payload", "body", "dto", "schema"}
)


def label_tokens(label: str) -> frozenset[str]:
    """Tokens of a function name or route, with `signIn`, `sign_in` and `sign-in` read as `signin`
    (and likewise `signout`)."""
    t = set(tokens(label))
    flat = re.sub(r"[^a-z]", "", label.lower())
    for word in ("signin", "signout"):
        if word in flat:
            t.add(word)
    return frozenset(t)


def handlers(
    files: list[SourceFile] | tuple[SourceFile, ...],
    words: frozenset[str] | set[str],
    exclude: frozenset[str] | set[str] = frozenset(),
) -> list[tuple[SourceFile, Fn]]:
    """Request handlers (a route, or a function taking request-like parameters) whose name or
    route holds one of `words` and none of `exclude`."""
    out: list[tuple[SourceFile, Fn]] = []
    for f in files:
        for fn in functions(f):
            for label in fn.labels:
                t = label_tokens(label)
                if t & words and not t & exclude:
                    if fn.has_route or fn.all_tokens() & HANDLER:
                        out.append((f, fn))
                    break
    return out
