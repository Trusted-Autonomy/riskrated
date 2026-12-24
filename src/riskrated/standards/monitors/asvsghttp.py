"""Rules about how server code makes outbound HTTP calls.

Languages: Python (syntax tree) and JavaScript/TypeScript (lexed). Python clients read: `requests`
(module calls and `Session` objects), `aiohttp` sessions, `httpx` and `urllib.request.urlopen`.
JavaScript clients read: `axios`, `got` and `node-fetch`/`undici`/`cross-fetch` (only in files
that import them, so browser `fetch` is never judged). A call that passes `**kwargs` or an options
variable cannot be judged and is skipped. Nothing is run and no request is made.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable

from ..monitorkit import Finding, Rule, Scan, SourceFile
from ..monitorkit.model import KIND_SOURCE
from ..monitorkit.x_g import (
    calls,
    close_of,
    const,
    dotted,
    has_double_star,
    keyword,
    split_args,
)

_VERBS = frozenset({"get", "post", "put", "patch", "delete", "options", "head", "request"})
_CTORS = {
    "requests": frozenset({"Session", "session"}),
    "aiohttp": frozenset({"ClientSession"}),
    "httpx": frozenset({"Client", "AsyncClient"}),
}


def _imported_ctors(tree: ast.Module) -> dict[str, str]:
    """Bare constructor names brought in with `from requests import Session` and the like."""
    out: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module in _CTORS:
            for a in node.names:
                if a.name in _CTORS[node.module]:
                    out[a.asname or a.name] = node.module
    return out


def _clients(tree: ast.Module) -> dict[str, str]:
    """Names bound to a session or client object: `{"s": "requests", "self.http": "aiohttp"}`."""
    out: dict[str, str] = {}
    bare = _imported_ctors(tree)

    def kind(call: ast.AST) -> str:
        if isinstance(call, ast.Call):
            name = dotted(call.func)
            if name in bare:
                return bare[name]
            head, _, tail = name.partition(".")
            if head in _CTORS and tail in _CTORS[head]:
                return head
        return ""

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            k = kind(node.value)
            if k:
                for t in node.targets:
                    if dotted(t):
                        out[dotted(t)] = k
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                k = kind(item.context_expr)
                if k and item.optional_vars is not None and dotted(item.optional_vars):
                    out[dotted(item.optional_vars)] = k
    return out


def _zero_redirect_sessions(tree: ast.Module) -> set[str]:
    out: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and const(node.value) == 0:
            for t in node.targets:
                if isinstance(t, ast.Attribute) and t.attr == "max_redirects":
                    out.add(dotted(t.value))
    return out


def _py_calls(f: SourceFile) -> Iterable[tuple[ast.Call, str, str]]:
    """(call, client kind, verb) for each outbound call on a recognised client."""
    assert f.tree is not None
    clients = _clients(f.tree)
    for node in ast.walk(f.tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
            continue
        verb = node.func.attr
        recv = dotted(node.func.value)
        if verb in _VERBS:
            if recv == "requests":
                yield node, "requests", verb
            elif recv == "httpx":
                yield node, "httpx", verb
            elif recv in clients:
                yield node, clients[recv], verb
        if verb == "urlopen" and recv in ("urllib.request", "request"):
            yield node, "urllib", "urlopen"
    for node in ast.walk(f.tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "urlopen"
        ):
            yield node, "urllib", "urlopen"


def _py_redirect(f: SourceFile) -> Iterable[tuple[int, str]]:
    assert f.tree is not None
    zero = _zero_redirect_sessions(f.tree)
    custom_opener = any(
        (isinstance(n, ast.ClassDef) and any("RedirectHandler" in dotted(b) for b in n.bases))
        or (isinstance(n, ast.Call) and dotted(n.func).endswith("build_opener"))
        for n in ast.walk(f.tree)
    )
    for call, kind, verb in _py_calls(f):
        if has_double_star(call):
            continue
        recv = dotted(call.func.value) if isinstance(call.func, ast.Attribute) else ""
        if kind == "urllib":
            if not custom_opener:
                yield call.lineno, "urlopen() follows redirects and cannot be told not to"
            continue
        if kind == "httpx":
            if const(keyword(call, "follow_redirects")) is True:
                yield call.lineno, f"httpx {verb}() sets follow_redirects=True"
            continue
        if verb == "head" or recv in zero:
            continue
        value = keyword(call, "allow_redirects")
        shown = f"{recv}.{verb}" if recv else verb
        if value is None:
            yield (
                call.lineno,
                f"{shown}() follows redirects by default (allow_redirects is not False)",
            )
        elif const(value) is True:
            yield call.lineno, f"{shown}() passes allow_redirects=True"
    for node in ast.walk(f.tree):
        if isinstance(node, ast.Call) and dotted(node.func) in (
            "httpx.Client",
            "httpx.AsyncClient",
        ):
            if const(keyword(node, "follow_redirects")) is True:
                yield node.lineno, "an httpx client is created with follow_redirects=True"


def _py_timeout(f: SourceFile) -> Iterable[tuple[int, str]]:
    for call, kind, verb in _py_calls(f):
        if has_double_star(call):
            continue
        recv = dotted(call.func.value) if isinstance(call.func, ast.Attribute) else ""
        shown = f"{recv}.{verb}" if recv else verb
        value = keyword(call, "timeout")
        if kind == "urllib":
            if value is None and len(call.args) < 3:
                yield call.lineno, "urlopen() has no timeout and can wait forever"
        elif kind == "httpx":
            if const(value) is None:
                yield call.lineno, f"httpx {verb}() sets timeout=None (waits forever)"
        elif kind == "requests":
            if value is None:
                yield call.lineno, f"{shown}() has no timeout and can wait forever"
            elif const(value) is None:
                yield call.lineno, f"{shown}() sets timeout=None (waits forever)"


# ---------------------------------------------------------------- JavaScript / TypeScript

_FETCH_LIBS = frozenset({"node-fetch", "cross-fetch", "undici", "isomorphic-fetch"})
_AXIOS_CREATE = re.compile(r"(?:const|let|var)\s+([\w$]+)\s*=\s*axios\s*\.\s*create\s*\(")
_AXIOS_CALL = re.compile(
    r"(?<![\w$.])([\w$]+)\s*\.\s*(get|post|put|patch|delete|head|options|request)\s*\("
)
_GOT_CALL = re.compile(r"(?<![\w$.])got\s*(?:\.\s*(?:get|post|put|patch|delete)\s*)?\(")
_FETCH_CALL = re.compile(r"(?<![\w$.])fetch\s*\(")
_AXIOS_DIRECT = re.compile(r"(?<![\w$.])axios\s*\(")


def _opaque(code: str, open_idx: int, close: int) -> bool:
    """An options argument that is a variable or holds a spread: not visible here, so not judged."""
    for s, e in split_args(code, open_idx + 1, close)[1:]:
        text = code[s:e].strip()
        if re.fullmatch(r"[\w$.]+", text) or "..." in text:
            return True
    return False


def _js(f: SourceFile, want: str) -> Iterable[tuple[int, str]]:
    """`want` is "redirect" or "timeout"."""
    assert f.lexed is not None
    lexed = f.lexed
    code = lexed.code
    mods = {s.value for s in lexed.strings if s.kind in ("single", "double")}
    redirect = want == "redirect"

    def ok_axios(args: str) -> bool:
        pat = r"maxRedirects\s*:\s*0\b" if redirect else r"(?<![\w$])timeout\s*:\s*[1-9]"
        return bool(re.search(pat, args))

    if "axios" in mods:
        instances = {m.group(1) for m in _AXIOS_CREATE.finditer(code)} | {"axios"}
        default_pat = r"maxRedirects\s*=\s*0" if redirect else r"timeout\s*=\s*[1-9]"
        creates = [
            code[m.end() : close_of(code, m.end() - 1)] for m in _AXIOS_CREATE.finditer(code)
        ]
        defaults_ok = any(ok_axios(c) for c in creates) or bool(
            re.search(r"\.defaults\s*\.\s*" + default_pat, code)
        )
        starts = [m.start() for m in _AXIOS_DIRECT.finditer(code)]
        starts += [m.start() for m in _AXIOS_CALL.finditer(code) if m.group(1) in instances]
        for start in sorted(set(starts)):
            open_idx = code.index("(", start)
            close = close_of(code, open_idx)
            if (
                defaults_ok
                or ok_axios(code[open_idx + 1 : close])
                or _opaque(code, open_idx, close)
            ):
                continue
            yield (
                lexed.line_of(start),
                (
                    "axios follows redirects unless maxRedirects is 0"
                    if redirect
                    else "axios has no timeout (the default waits forever)"
                ),
            )
    if "got" in mods:
        pat = r"followRedirect\s*:\s*false" if redirect else r"(?<![\w$])timeout\s*:"
        if not re.search(pat, code):
            for m, open_idx, close in calls(code, _GOT_CALL):
                if not _opaque(code, open_idx, close):
                    yield (
                        lexed.line_of(m.start()),
                        (
                            "got follows redirects unless followRedirect is false"
                            if redirect
                            else "got has no timeout (the default waits forever)"
                        ),
                    )
    libs = mods & (_FETCH_LIBS if redirect else _FETCH_LIBS - {"undici"})
    if libs:
        for m, open_idx, close in calls(code, _FETCH_CALL):
            args = code[open_idx + 1 : close]
            if _opaque(code, open_idx, close):
                continue
            if redirect:
                values = {s.value for s in lexed.strings_between(open_idx, close)}
                if re.search(r"redirect\s*:", args) and values & {"manual", "error"}:
                    continue
                yield (
                    lexed.line_of(m.start()),
                    "fetch follows redirects unless redirect is 'manual' or 'error'",
                )
            elif not re.search(r"(?<![\w$])(signal|timeout)\s*:", args):
                yield lexed.line_of(m.start()), "fetch has no timeout or abort signal"


def _run(scan: Scan, want: str) -> Iterable[Finding]:
    for f in scan.files:
        if f.tree is not None:
            hits = _py_redirect(f) if want == "redirect" else _py_timeout(f)
        else:
            hits = _js(f, want)
        for line, why in sorted(set(hits)):
            yield Finding(f.path, line, why)


def _redirects(scan: Scan) -> Iterable[Finding]:
    return _run(scan, "redirect")


def _timeouts(scan: Scan) -> Iterable[Finding]:
    return _run(scan, "timeout")


_BLIND = (
    "Reads Python (requests, aiohttp, httpx, urllib) and JavaScript/TypeScript (axios, got, "
    "node-fetch, undici, cross-fetch) in files that import the library. {extra} Calls that pass "
    "**kwargs or an options variable, other HTTP libraries, clients built by helper functions "
    "and browser fetch are not judged, and a proxy or gateway setting is not seen."
)

RULES: tuple[Rule, ...] = (
    Rule(
        id="asvsghttp.redirects-not-followed",
        title="Outbound HTTP calls do not follow redirects",
        kind=KIND_SOURCE,
        languages=("python", "javascript", "typescript"),
        detect=_redirects,
        blind_spots=_BLIND.format(
            extra="It cannot tell which calls fetch a user-supplied URL or are meant to follow."
        ),
        remedy="Turn redirect following off (allow_redirects=False) and handle it in code.",
    ),
    Rule(
        id="asvsghttp.outbound-call-timeout",
        title="Outbound HTTP calls set a timeout",
        kind=KIND_SOURCE,
        languages=("python", "javascript", "typescript"),
        detect=_timeouts,
        blind_spots=_BLIND.format(
            extra="A timeout is a precondition for surviving a failing dependency; it is not a "
            "circuit breaker, a retry limit or a safe fallback, which are not checked."
        ),
        remedy="Give every outbound call an explicit timeout.",
    ),
)
