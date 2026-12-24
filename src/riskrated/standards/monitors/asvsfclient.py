"""Rules for ASVS V14.2.1, V14.3.1, V14.3.2 and V14.3.3: what reaches and stays in the client.

Languages: Python (syntax tree) and JavaScript/TypeScript (lexed). Two rules look for a construct
that should not be there (a secret in a URL query, a secret in browser storage). Two look for a
control that should be there (client data cleared at logout, a no-store header on responses); for
those, "present anywhere in the repository" is all the rule can establish, and it says so.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable, Iterable, Iterator

from ..monitorkit import Finding, NotApplicable, Rule, Scan, SourceFile
from ..monitorkit.model import KIND_SOURCE
from ..monitorkit.x_f import (
    js_args,
    js_calls,
    js_imported_modules,
    js_strings,
    kwarg,
    py_calls,
    py_imports,
    py_refs,
    py_strings,
    str_value,
    tokens,
)

LANGS = ("python", "javascript", "typescript")
Hit = tuple[int, str]
Hits = Callable[[SourceFile], Iterable[Hit]]


def _each(scan: Scan, py: Hits, js: Hits) -> Iterator[Finding]:
    for f in scan.files:
        if f.tree is not None:
            hits = py(f)
        elif f.lexed is not None:
            hits = js(f)
        else:
            continue
        for line, message in sorted(set(hits)):
            yield Finding(f.path, line, message)


# ------------------------------------------------------------------ secrets in a URL

_SENSITIVE_PARAMS = (
    "password|passwd|pwd|passphrase|token|access_token|refresh_token|id_token|auth_token|"
    "api_key|apikey|secret|client_secret|session|session_id|sessionid|jsessionid|phpsessid|"
    "auth|authorization|ssn|credit_card|creditcard|card_number|cardnumber|cvv|cvc"
)
_QUERY = re.compile(rf"[?&](?:{_SENSITIVE_PARAMS})=", re.I)
_PARAM_NAMES = frozenset(_SENSITIVE_PARAMS.split("|"))
_HTTP_VERBS = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "request"})


def _param(name: str) -> bool:
    return name.lower().replace("-", "_") in _PARAM_NAMES


def _dict_keys(node: ast.expr | None) -> Iterator[str]:
    if isinstance(node, ast.Dict):
        for key in node.keys:
            k = str_value(key) if key is not None else None
            if k is not None:
                yield k


def _py_url(f: SourceFile) -> Iterator[Hit]:
    tree = f.tree
    assert tree is not None
    imports = py_imports(tree)
    for line, s in py_strings(tree):
        m = _QUERY.search(s)
        if m:
            yield line, f"a URL string carries {m.group(0)[1:-1]} in the query"
    for call, name in py_calls(tree, imports):
        last = name.rsplit(".", 1)[-1]
        found: list[str] = []
        if last in _HTTP_VERBS:
            found = list(_dict_keys(kwarg(call, "params")))
        elif last == "urlencode" and call.args:
            found = list(_dict_keys(call.args[0]))
        for key in found:
            if _param(key):
                yield call.lineno, f"{key} is sent as a URL query parameter"


_JS_PARAM_KEY = re.compile(rf"(?:^|[{{,\s])(?:{_SENSITIVE_PARAMS})\s*:", re.I)


def _js_url(f: SourceFile) -> Iterator[Hit]:
    lexed = f.lexed
    assert lexed is not None
    for s in lexed.strings:
        if s.kind == "regex":
            continue
        m = _QUERY.search(s.value)
        if m:
            yield s.line, f"a URL string carries {m.group(0)[1:-1]} in the query"
    for call in js_calls(lexed, frozenset({"set", "append"})):
        if "params" in call.prefix.lower():
            first = next(iter(js_strings(lexed, call.open, call.close)), None)
            if first is not None and _param(first.value):
                yield call.line, f"{first.value} is added to a URL query"
    for call in js_calls(lexed, frozenset({"URLSearchParams"})):
        keys = [s.value for s in js_strings(lexed, call.open, call.close)]
        body = lexed.code[call.open : call.close]
        if any(_param(k) for k in keys) or _JS_PARAM_KEY.search(body):
            yield call.line, "a sensitive value is placed in URLSearchParams"


def _url(scan: Scan) -> Iterator[Finding]:
    yield from _each(scan, _py_url, _js_url)


# ------------------------------------------------------------------ browser storage

_STORAGE = re.compile(r"\b(?:window\s*\.\s*)?(?:local|session)Storage\b")
_SENSITIVE_WORDS = frozenset(
    {"password", "passwd", "pwd", "secret", "ssn", "cvv", "cvc", "passphrase"}
)
_SENSITIVE_PAIRS = frozenset(
    {
        ("credit", "card"), ("card", "number"), ("api", "key"), ("private", "key"),
        ("secret", "key"), ("access", "key"), ("social", "security"),
    }
)  # fmt: skip


def _sensitive(text: str) -> str | None:
    for word in re.findall(r"[A-Za-z_$][\w$-]*", text):
        t = tokens(word)
        hit = next((x for x in t if x in _SENSITIVE_WORDS), None)
        if hit:
            return hit
        for a, b in zip(t, t[1:], strict=False):
            if (a, b) in _SENSITIVE_PAIRS:
                return f"{a} {b}"
    return None


def _js_storage(f: SourceFile) -> Iterator[Hit]:
    lexed = f.lexed
    assert lexed is not None
    code = lexed.code
    for call in js_calls(lexed, frozenset({"setItem"})):
        if not _STORAGE.search(call.prefix):
            continue
        args = js_args(code, call.open, call.close)
        parts = [s.value for s in js_strings(lexed, call.open, call.close)]
        parts += [code[a:b] for a, b in args]
        what = _sensitive(" ".join(parts))
        if what:
            yield (
                call.line,
                f"web storage setItem keeps a value named {what}",
            )
    by_offset = {s.offset: s for s in lexed.strings}
    for m in re.finditer(r"\b(?:local|session)Storage\s*(?:\.\s*([\w$]+)\s*=(?!=)|\[\s*)", code):
        name = m.group(1)
        if name is None:
            s = by_offset.get(m.end())
            name = s.value if s else ""
            tail = code[m.end() :]
            if not re.match(r"[^\]]*\]\s*=(?!=)", tail):
                continue
        if name in ("setItem", "getItem", "removeItem", "clear"):
            continue
        what = _sensitive(name)
        if what:
            yield lexed.line_of(m.start()), f"browser storage keeps a value named {what}"


def _storage(scan: Scan) -> Iterator[Finding]:
    for f in scan.files:
        if f.lexed is None:
            continue
        for line, message in sorted(set(_js_storage(f))):
            yield Finding(f.path, line, message)


# ------------------------------------------------------------------ logout clears client data

_LOGOUT_JS = re.compile(
    r"\bfunction\s+(?:logout|logOut|signOut|signout|log_out|sign_out)\w*"
    r"|\b(?:const|let|var)\s+(?:logout|logOut|signOut|signout|log_out|sign_out)\w*\s*="
    r"|\b(?:logout|logOut|signOut|signout|log_out|sign_out)\w*\s*[:=]\s*(?:async\s*)?(?:function|\()"
    r"|^\s*(?:async\s+)?(?:logout|logOut|signOut|signout)\w*\s*\([^)]*\)\s*\{",
    re.M,
)
_CLEARS_JS = re.compile(
    r"\b\w*[sS]torage\s*\.\s*(?:clear|removeItem)\s*\(|\bcaches\s*\.\s*delete\s*\("
    r"|\bindexedDB\s*\.\s*deleteDatabase\s*\("
)
_CLEAR_SITE_DATA = re.compile(r"(?i)clear-site-data")


def _is_logout_name(name: str) -> bool:
    t = tokens(name)
    if "logout" in t or "signout" in t:
        return True
    return any(a in ("log", "sign") and b == "out" for a, b in zip(t, t[1:], strict=False))


def _logout_handlers(f: SourceFile) -> Iterator[int]:
    if f.tree is not None:
        for n in ast.walk(f.tree):
            if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef) and _is_logout_name(n.name):
                yield n.lineno
    elif f.lexed is not None:
        for m in _LOGOUT_JS.finditer(f.lexed.code):
            yield f.lexed.line_of(m.start())


def _clears(f: SourceFile) -> bool:
    if f.tree is not None:
        return any(_CLEAR_SITE_DATA.search(s) for _, s in py_strings(f.tree))
    if f.lexed is not None:
        return bool(_CLEARS_JS.search(f.lexed.code)) or any(
            _CLEAR_SITE_DATA.search(s.value) for s in f.lexed.strings if s.kind != "regex"
        )
    return False


def _logout(scan: Scan) -> Iterator[Finding]:
    handlers = [(f.path, line) for f in scan.files for line in _logout_handlers(f)]
    if not handlers:
        raise NotApplicable("no logout or sign-out handler was found in the code read")
    if any(_clears(f) for f in scan.files):
        return
    path, line = handlers[0]
    yield Finding(
        path,
        line,
        "a logout handler exists and nothing in the code read sends Clear-Site-Data or clears "
        "browser storage",
    )


# ------------------------------------------------------------------ no-store on responses

_PY_WEB = frozenset(
    {"flask", "django", "fastapi", "starlette", "aiohttp", "tornado", "bottle", "pyramid",
     "sanic", "quart", "falcon", "litestar", "cherrypy", "web2py"}
)  # fmt: skip
_JS_WEB = frozenset(
    {"express", "koa", "fastify", "@hapi/hapi", "hapi", "next", "restify", "@nestjs/common",
     "@koa/router", "koa-router", "connect", "polka", "hono"}
)  # fmt: skip
_JS_NO_STORE_MODULES = frozenset({"nocache"})
_NO_STORE = re.compile(r"(?i)no-store")
_PY_NO_STORE_NAMES = frozenset({"never_cache", "add_never_cache_headers"})
_CACHE_CONTROL_CALLS = frozenset({"cache_control", "patch_cache_control"})
_JS_NO_STORE_CODE = re.compile(r"\bhelmet\s*\.\s*noCache\b|\bnoCache\s*\(|\bnocache\s*\(")


def _web_framework(f: SourceFile) -> bool:
    if f.tree is not None:
        return any(m.split(".")[0] in _PY_WEB for m in py_imports(f.tree).values())
    if f.lexed is not None:
        return any(m in _JS_WEB or m.startswith("next/") for _, m in js_imported_modules(f.lexed))
    return False


def _sets_no_store(f: SourceFile) -> bool:
    if f.tree is not None:
        tree = f.tree
        imports = py_imports(tree)
        if any(_NO_STORE.search(s) for _, s in py_strings(tree)):
            return True
        if any(d.rsplit(".", 1)[-1] in _PY_NO_STORE_NAMES for _, d in py_refs(tree, imports)):
            return True
        for call, name in py_calls(tree, imports):
            flag = kwarg(call, "no_store")
            if name.rsplit(".", 1)[-1] in _CACHE_CONTROL_CALLS and (
                isinstance(flag, ast.Constant) and flag.value is True
            ):
                return True
        return False
    if f.lexed is not None:
        lexed = f.lexed
        return (
            any(_NO_STORE.search(s.value) for s in lexed.strings if s.kind != "regex")
            or bool(_JS_NO_STORE_CODE.search(lexed.code))
            or any(m in _JS_NO_STORE_MODULES for _, m in js_imported_modules(lexed))
        )
    return False


def _no_store(scan: Scan) -> Iterator[Finding]:
    if not any(_web_framework(f) for f in scan.files):
        raise NotApplicable("no web framework import was found in the code read")
    if any(_sets_no_store(f) for f in scan.files):
        return
    yield Finding(
        "",
        0,
        "the code read serves HTTP and nothing in it sets Cache-Control: no-store "
        "(or uses never_cache, nocache or helmet noCache)",
    )


RULES: tuple[Rule, ...] = (
    Rule(
        id="asvsfclient.no-secrets-in-url-query",
        title="URLs built in code carry no password, token, API key or session id in the query",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_url,
        blind_spots=(
            "Finds ?name= or &name= for a list of sensitive parameter names (password, token, "
            "api_key, secret, session, auth, ssn, card, cvv...) in string literals, "
            "requests-style params dictionaries, urlencode dictionaries and URLSearchParams. "
            "Intended one-time tokens in links (password reset, email confirmation) are flagged "
            "as well, a pattern held in a regular expression string is a false alarm, and "
            "a name outside the list or one built at run time is not seen."
        ),
        remedy="Send sensitive values in the request body or a header, never in the query.",
    ),
    Rule(
        id="asvsfclient.no-sensitive-values-in-browser-storage",
        title="Browser code does not put passwords, secrets or card data into web storage",
        kind=KIND_SOURCE,
        languages=("javascript", "typescript"),
        detect=_storage,
        blind_spots=(
            "JavaScript and TypeScript only. Reads localStorage and sessionStorage setItem "
            "calls and property assignments whose key or arguments are named password, secret, "
            "ssn, cvv, card number, api key or private key. Session tokens are left alone, as "
            "the clause allows them. Sensitive data under other names, IndexedDB, cookies and "
            "data written by a library are not seen, and a harmless value named secret is "
            "flagged."
        ),
        remedy="Keep secrets out of web storage: use an HttpOnly cookie or memory.",
    ),
    Rule(
        id="asvsfclient.logout-clears-client-data",
        title="Code with a logout handler also clears client data (Clear-Site-Data or storage)",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_logout,
        blind_spots=(
            "Presence only, across the whole repository: a logout or sign-out function, and "
            "somewhere a Clear-Site-Data header string or a storage clear or removeItem call. "
            "It does not connect the two, does not check what is cleared, and cannot see "
            "client code outside the repository. A repository with no logout function is "
            "unavailable."
        ),
        remedy="Send Clear-Site-Data on logout, or clear the web storage the app wrote.",
    ),
    Rule(
        id="asvsfclient.sensitive-responses-no-store",
        title="A web application sets Cache-Control: no-store somewhere",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_no_store,
        blind_spots=(
            "Presence only: it finds that some code mentions no-store, never_cache, nocache or "
            "helmet noCache, not that every response carrying sensitive data gets it. A server "
            "or proxy that sets the header outside the code, and a mention that is not used, "
            "cannot be told from the real thing. A repository that imports no web framework is "
            "unavailable."
        ),
        remedy="Set Cache-Control: no-store on responses that carry sensitive data.",
    ),
)
