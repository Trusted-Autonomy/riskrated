"""Helpers for the ASVS monitor rules of worker `g` (`monitors/asvsg*.py`): a Python-syntax-tree
toolbox (dotted names, scoped walks, logging and web-request recognition) and a
JavaScript/TypeScript toolbox over `Lexed.code` (balanced brackets, top-level arguments, the
enclosing function block).

Nothing here reads files or runs code. Every helper works on text or trees a rule already holds.
JavaScript helpers rely on `lex_js`: comments, string bodies, template text and regex bodies are
blanked, so a bracket or keyword found in `code` is real code. They are not a parser; see each
helper's docstring for what it assumes.
"""

from __future__ import annotations

import ast
import bisect
import re
from collections.abc import Iterator

# ----------------------------------------------------------------------------- Python

FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)
_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)


def dotted(node: ast.AST) -> str:
    """`a.b.c` for a chain of names and attributes; a call in the chain reads `name()`.

    `logging.getLogger(x).info` is `logging.getLogger().info`. Anything else (a subscript, a
    literal) gives "".
    """
    parts: list[str] = []
    cur: ast.AST = node
    while True:
        if isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        elif isinstance(cur, ast.Call):
            inner = dotted(cur.func)
            if not inner:
                return ""
            parts.append(inner + "()")
            return ".".join(reversed(parts))
        elif isinstance(cur, ast.Name):
            parts.append(cur.id)
            return ".".join(reversed(parts))
        else:
            return ""


def last_name(node: ast.AST) -> str:
    """The final name of a call target: `a.b.c` -> `c`, `f` -> `f`, "" otherwise."""
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return ""


def own_walk(node: ast.AST) -> Iterator[ast.AST]:
    """Every node below `node`, not entering nested functions, classes or lambdas."""
    stack = list(reversed(list(ast.iter_child_nodes(node))))
    while stack:
        n = stack.pop()
        yield n
        if not isinstance(n, _SCOPES):
            stack.extend(reversed(list(ast.iter_child_nodes(n))))


def functions(tree: ast.AST) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
    out = [n for n in ast.walk(tree) if isinstance(n, FUNCS)]
    out.sort(key=lambda n: (n.lineno, n.col_offset))
    return out


def keyword(call: ast.Call, name: str) -> ast.expr | None:
    for k in call.keywords:
        if k.arg == name:
            return k.value
    return None


def has_double_star(call: ast.Call) -> bool:
    """True when the call passes `**something`: keywords cannot be judged."""
    return any(k.arg is None for k in call.keywords)


def const(node: ast.AST | None) -> object:
    """The value of a literal constant, else the marker `UNKNOWN`."""
    if isinstance(node, ast.Constant):
        return node.value
    return UNKNOWN


class _Unknown:
    def __repr__(self) -> str:
        return "UNKNOWN"


UNKNOWN = _Unknown()

LOG_METHODS = frozenset(
    {"debug", "info", "warning", "warn", "error", "exception", "critical", "fatal", "log"}
)
_LOG_RECEIVER = re.compile(r"_*(\w*logger|logging|log|\w*_log|get_?logger\(\)|audit\w*)\Z", re.I)
_LOG_HELPER = re.compile(
    r"(audit|log_event|log_auth|security_log|record_(login|event|auth)|emit_event|sentry|"
    r"capture_exception|report_exception|notify_error)",
    re.I,
)


def is_log_call(call: ast.Call) -> bool:
    """A call such as `logger.info(...)`, `logging.warning(...)`, `self.log.error(...)`."""
    func = call.func
    if isinstance(func, ast.Attribute) and func.attr in LOG_METHODS:
        recv = dotted(func.value)
        if recv:
            return bool(_LOG_RECEIVER.match(recv.rsplit(".", 1)[-1]))
    return False


def is_log_helper(call: ast.Call) -> bool:
    """A call to a function whose name says it records an audit or security event."""
    name = last_name(call.func)
    return bool(name and _LOG_HELPER.search(name))


def logs_anything(nodes: Iterator[ast.AST]) -> bool:
    return any(isinstance(n, ast.Call) and (is_log_call(n) or is_log_helper(n)) for n in nodes)


REQUEST_ATTRS = frozenset(
    {
        "args",
        "form",
        "values",
        "json",
        "data",
        "files",
        "headers",
        "cookies",
        "GET",
        "POST",
        "query_params",
        "path_params",
        "body",
        "get_json",
        "params",
        "query",
        "META",
        "REQUEST",
        "view_args",
        "stream",
        "get_data",
    }
)
_REQUEST_ROOTS = ("request", "flask.request", "self.request", "req")


def request_source(node: ast.AST) -> str | None:
    """The request attribute (`args`, `form`, `json`, ...) when `node` is, or is a call or
    subscript on, `request.<attr>`; else None. Only the names `request`, `req`, `self.request`
    and `flask.request` are recognised as a request."""
    cur = node
    while True:
        if isinstance(cur, ast.Subscript):
            cur = cur.value
        elif isinstance(cur, ast.Call):
            cur = cur.func
        elif isinstance(cur, ast.Await):
            cur = cur.value
        else:
            break
    if isinstance(cur, ast.Attribute):
        # request.args.get(...) -> walk down to the attribute directly on the request
        while isinstance(cur, ast.Attribute):
            root = dotted(cur.value)
            if root in _REQUEST_ROOTS and cur.attr in REQUEST_ATTRS:
                return cur.attr
            cur = cur.value
    return None


def request_sources_in(node: ast.AST) -> list[str]:
    """Request attributes read anywhere inside `node`, in order of appearance."""
    out: list[str] = []
    for n in ast.walk(node):
        if isinstance(n, ast.Attribute):
            root = dotted(n.value)
            if root in _REQUEST_ROOTS and n.attr in REQUEST_ATTRS:
                out.append(n.attr)
    return out


def sensitive_words(name: str) -> list[str]:
    """Split `apiKey`, `api_key`, `API-KEY` into lower-case words."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)
    return [w for w in re.split(r"[^A-Za-z0-9]+", spaced.lower()) if w]


# ----------------------------------------------------------------------------- JS / TS

_PAIRS = {"(": ")", "{": "}", "[": "]"}


def close_of(code: str, open_idx: int) -> int:
    """Index of the bracket closing the one at `open_idx`, counting brackets of that kind only;
    -1 when unbalanced. `code` must be lexed (strings and comments blanked)."""
    o = code[open_idx]
    c = _PAIRS[o]
    depth = 0
    for i in range(open_idx, len(code)):
        ch = code[i]
        if ch == o:
            depth += 1
        elif ch == c:
            depth -= 1
            if depth == 0:
                return i
    return -1


def split_args(code: str, start: int, end: int) -> list[tuple[int, int]]:
    """Top-level comma-separated ranges inside `code[start:end]` (empty ranges dropped)."""
    out: list[tuple[int, int]] = []
    depth = 0
    last = start
    for i in range(start, end):
        ch = code[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            out.append((last, i))
            last = i + 1
    out.append((last, end))
    return [(s, e) for s, e in out if code[s:e].strip()]


def calls(code: str, pattern: re.Pattern[str]) -> Iterator[tuple[re.Match[str], int, int]]:
    """Matches of `pattern` (which must end in the call's opening `(`) with the index of that
    parenthesis and of its closing one; calls whose parenthesis never closes are skipped."""
    for m in pattern.finditer(code):
        open_idx = m.end() - 1
        close = close_of(code, open_idx)
        if close >= 0:
            yield m, open_idx, close


_NOT_FUNCTION_HEADS = frozenset({"if", "for", "while", "switch", "catch", "with", "using"})
_HEAD_WORD = re.compile(r"([A-Za-z_$][\w$]*)\s*\Z")
_WINDOW = 2000


class Blocks:
    """The `{...}` structure of one lexed file, built once: which block encloses a position and
    whether a block is a function body or a `try`. Unbalanced braces are tolerated (such a block
    simply has no close and never encloses)."""

    def __init__(self, code: str) -> None:
        self.code = code
        self.opens: list[int] = []
        self.closes: list[int] = []
        self.parent: list[int] = []
        stack: list[int] = []
        for i, ch in enumerate(code):
            if ch == "{":
                self.parent.append(stack[-1] if stack else -1)
                self.opens.append(i)
                self.closes.append(len(code))
                stack.append(len(self.opens) - 1)
            elif ch == "}" and stack:
                self.closes[stack.pop()] = i

    def chain(self, pos: int) -> list[int]:
        """Indexes of the blocks around `pos`, innermost first."""
        idx = bisect.bisect_left(self.opens, pos) - 1
        while idx >= 0 and self.closes[idx] < pos:
            idx = self.parent[idx]
        out = []
        while idx >= 0:
            out.append(idx)
            idx = self.parent[idx]
        return out

    def is_function(self, idx: int) -> bool:
        return _is_function_block(self.code, self.opens[idx])

    def function_at(self, pos: int) -> tuple[int, int] | None:
        """The body (open, close) of the nearest function around `pos`, or None at top level."""
        for idx in self.chain(pos):
            if self.is_function(idx):
                return self.opens[idx], self.closes[idx]
        return None

    def inside_try(self, pos: int) -> bool:
        """True when `pos` is inside a `try { }` block of the nearest function around it."""
        for idx in self.chain(pos):
            if re.search(r"\btry\s*\Z", self.code[max(0, self.opens[idx] - 12) : self.opens[idx]]):
                return True
            if self.is_function(idx):
                return False
        return False


def _is_function_block(code: str, open_idx: int) -> bool:
    """True when the `{` at `open_idx` opens a function or method body (not an `if`, loop, `try`
    or object literal). Judged from the text before it: `=>`, or `)` whose `(` follows a name
    that is not a control keyword."""
    before = code[max(0, open_idx - _WINDOW) : open_idx].rstrip()
    if before.endswith("=>"):
        return True
    if before.endswith(":") or re.search(r"\)\s*:\s*[\w$<>\[\]|&., ?]+\Z", before):
        m = re.search(r"\)\s*:\s*[\w$<>\[\]|&., ?]*\Z", before)
        if m:
            before = before[: m.start() + 1]  # a TypeScript return type
    if not before.endswith(")"):
        return False
    depth = 0
    i = len(before) - 1
    while i >= 0:
        if before[i] == ")":
            depth += 1
        elif before[i] == "(":
            depth -= 1
            if depth == 0:
                break
        i -= 1
    if i < 0:
        return False
    head = _HEAD_WORD.search(before[:i])
    return not (head and head.group(1) in _NOT_FUNCTION_HEADS)


LOG_CALL_JS = re.compile(
    r"(?<![\w$.])(?:console\s*\.\s*(?:log|info|warn|error|debug|trace)"
    r"|(?:[\w$]*[lL]ogger[\w$]*|log|audit[\w$]*|winston|pino|bunyan)\s*\.\s*"
    r"(?:log|info|warn|warning|error|debug|trace|fatal|silly|verbose|http|security|audit))"
    r"\s*\("
)
_LOG_FUNC_JS = re.compile(r"\b(?:audit|logEvent|logAuth|securityLog|recordEvent|emitEvent)\w*\s*\(")


def js_logs(code: str, start: int, end: int) -> bool:
    """A logging call (or a call to a function named like an audit logger) in `code[start:end]`."""
    seg = code[start:end]
    return bool(LOG_CALL_JS.search(seg) or _LOG_FUNC_JS.search(seg))
