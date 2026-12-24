"""Rules about how sessions are created, ended and protected, read from source.

Languages: Python (syntax tree) and JavaScript/TypeScript (lexed). The rules recognise names: a
function called `logout`, a variable called `session_id`, a setting called
`PERMANENT_SESSION_LIFETIME`, a route path containing `login`. They do not follow data across
functions or files, so each states what it takes to be a match and what it cannot see. A project
with no session or token code of the kind a rule looks for gets `unavailable`, never `evidence`.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable, Iterable, Iterator

from ..monitorkit import Finding, NotApplicable, Rule, Scan, SourceFile
from ..monitorkit.model import KIND_SOURCE
from ..monitorkit.x_d import (
    JsFunc,
    JsIndex,
    js_imports,
    js_index,
    js_key_words,
    js_routes,
    norm,
    parts,
    py_callee,
    py_dotted,
    py_imports,
    py_key_words,
    py_routes,
    py_scoped,
    py_str,
    py_words,
    slice_words,
)

LANGS = ("python", "javascript", "typescript")

# --------------------------------------------------------------------------- 1. token randomness

_TOKEN_PARTS = frozenset(
    {
        "token",
        "session",
        "sid",
        "sessid",
        "csrf",
        "xsrf",
        "nonce",
        "secret",
        "apikey",
        "otp",
        "jti",
        "cookie",
        "ticket",
        "passcode",
    }
)
_NOT_A_SECRET_PARTS = frozenset(
    {
        "expiry",
        "expires",
        "expire",
        "exp",
        "ttl",
        "age",
        "lifetime",
        "timeout",
        "at",
        "time",
        "timestamp",
        "count",
        "len",
        "length",
        "size",
        "type",
        "name",
        "header",
        "prefix",
        "url",
        "path",
        "class",
        "model",
        "table",
        "max",
        "min",
        "limit",
        "duration",
        "interval",
    }
)


def _tokenish(name: str) -> bool:
    ps = parts(name)
    if not ps or any(p in _NOT_A_SECRET_PARTS for p in ps):
        return False
    return any(p in _TOKEN_PARTS for p in ps) or any(
        a == "api" and b == "key" for a, b in zip(ps, ps[1:], strict=False)
    )


_STRONG_CALLEES = frozenset(
    {
        "token_urlsafe",
        "token_hex",
        "token_bytes",
        "urandom",
        "get_random_string",
        "get_random_bytes",
        "uuid4",
        "SystemRandom",
        "randbelow",
        "generate_key",
    }
)
_BYTE_LENGTH = frozenset({"token_urlsafe", "token_hex", "token_bytes", "urandom"})
_TIME_CALLS = frozenset(
    {"time.time", "time.time_ns", "datetime.datetime.now", "datetime.datetime.utcnow", "os.getpid"}
)
_HASH_CALLEES = frozenset(
    {"md5", "sha1", "sha224", "sha256", "sha384", "sha512", "hexdigest", "new"}
)


def _int(node: ast.AST | None) -> int | None:
    if (
        isinstance(node, ast.Constant)
        and isinstance(node.value, int)
        and not isinstance(node.value, bool)
    ):
        return node.value
    return None


def _inspect(
    expr: ast.AST, imports: dict[str, str]
) -> tuple[list[tuple[int, str]], bool, list[tuple[int, str]]]:
    """(weak sources with line and name, has a strong source, too-short strong sources)."""
    weak: list[tuple[int, str]] = []
    short: list[tuple[int, str]] = []
    strong = False
    calls = [n for n in ast.walk(expr) if isinstance(n, ast.Call)]
    hashing = any(py_callee(c) in _HASH_CALLEES for c in calls)
    for c in calls:
        dotted = py_dotted(c.func, imports)
        callee = py_callee(c)
        first = c.args[0] if c.args else None
        if callee in _STRONG_CALLEES or dotted.startswith("secrets."):
            strong = True
            n = _int(first)
            if n is not None and (
                (callee in _BYTE_LENGTH and n < 16)
                or (callee == "get_random_string" and n < 22)
                or (callee == "randbits" and dotted.startswith("secrets.") and n < 128)
            ):
                short.append((c.lineno, f"{callee}({n}) gives fewer than 128 bits"))
        elif dotted.startswith("random.") or dotted == "uuid.uuid1":
            weak.append((c.lineno, dotted))
        elif isinstance(c.func, ast.Name) and c.func.id == "hash" and "hash" not in imports:
            weak.append((c.lineno, "hash"))
        elif dotted in _TIME_CALLS and hashing:
            weak.append((c.lineno, dotted))
    return weak, strong, short


def _target_name(t: ast.AST) -> str | None:
    if isinstance(t, ast.Name):
        return t.id
    if isinstance(t, ast.Attribute):
        return t.attr
    if isinstance(t, ast.Subscript):
        return py_str(t.slice)
    return None


def _py_randomness(f: SourceFile) -> Iterator[Finding]:
    assert f.tree is not None
    imports = py_imports(f.tree)
    seen: set[tuple[int, str]] = set()
    funcs: dict[int, ast.AST] = {}
    units: list[tuple[int, ast.AST, str]] = []
    for node, scope in py_scoped(f.tree):
        if scope is not None:
            funcs[id(scope)] = scope
        if isinstance(node, ast.Assign):
            for t in node.targets:
                name = _target_name(t)
                if name and _tokenish(name):
                    units.append((node.lineno, node.value, name))
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            name = _target_name(node.target)
            if name and _tokenish(name):
                units.append((node.lineno, node.value, name))
        elif isinstance(node, ast.keyword) and node.arg and _tokenish(node.arg):
            units.append((node.value.lineno, node.value, node.arg))
        elif isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values, strict=True):
                name = py_str(k)
                if name and _tokenish(name):
                    units.append((v.lineno, v, name))
    for _line, expr, name in units:
        weak, strong, short = _inspect(expr, imports)
        for ln, what in short:
            if (ln, what) not in seen:
                seen.add((ln, what))
                yield Finding(f.path, ln, f"{what}, in a value named {name!r}")
        if weak and not strong:
            ln, what = weak[0]
            if (ln, what) not in seen:
                seen.add((ln, what))
                yield Finding(
                    f.path,
                    ln,
                    f"{what}() is not a cryptographically secure source, in a value named {name!r}",
                )
    # a whole function named like a token generator: any weak source in it and no strong one
    for scope in funcs.values():
        if not (
            isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)) and _tokenish(scope.name)
        ):
            continue
        weak, strong, _ = _inspect(scope, imports)
        if weak and not strong:
            ln, what = weak[0]
            if (ln, what) not in seen:
                seen.add((ln, what))
                yield Finding(
                    f.path,
                    ln,
                    f"{what}() is not a cryptographically secure source, in {scope.name}()",
                )


_JS_STRONG = re.compile(
    r"crypto|randomBytes|randomUUID|getRandomValues|randomInt|nanoid|uuid\s*\(|uuidv4|v4\s*\("
)
_JS_ASSIGN = re.compile(r"([\w$.]+(?:\[\s*['\"][\w$]*['\"]\s*\])?)\s*(?:=(?!=)|:(?!:))")


def _js_head(code: str, off: int) -> str:
    """The name assigned (or keyed) nearest before `off`, looking back up to six lines."""
    lo = off
    for _ in range(6):
        lo = code.rfind("\n", 0, lo)
        if lo < 0:
            lo = 0
            break
    window = code[lo:off]
    found = _JS_ASSIGN.findall(window)
    return found[-1].split(".")[-1].strip("[]'\" ") if found else ""


def _js_randomness(f: SourceFile) -> Iterator[Finding]:
    assert f.lexed is not None
    lexed = f.lexed
    code = lexed.code
    idx: JsIndex | None = None
    seen: set[int] = set()

    def func_of(off: int) -> JsFunc | None:
        nonlocal idx
        if idx is None:
            idx = js_index(lexed)
        named = [fn for fn in idx.functions_at(off) if fn.name]
        return max(named, key=lambda fn: fn.start) if named else None

    for m in re.finditer(
        r"Math\s*\.\s*random\s*\(|Date\s*\.\s*now\s*\(|\buuidv1\s*\(|\buuid\s*\.\s*v1\s*\(", code
    ):
        what = re.sub(r"[\s(]", "", m.group(0))
        head = _js_head(code, m.start())
        fn = func_of(m.start())
        in_func = fn is not None and _tokenish(fn.name)
        if not (_tokenish(head) or in_func):
            continue
        if what.startswith("Date") and not re.search(
            r"createHash|md5|sha1|sha256", code[max(0, m.start() - 160) : m.start() + 160]
        ):
            continue  # a timestamp is a weak source only when it is hashed into a token
        if fn is not None and in_func:
            context = code[fn.start : fn.end]
        else:
            context = code[max(0, m.start() - 300) : m.end() + 300]
        if _JS_STRONG.search(context):
            continue
        who = head if _tokenish(head) else f"{fn.name}()" if fn is not None else head
        line = lexed.line_of(m.start())
        if line not in seen:
            seen.add(line)
            yield Finding(
                f.path, line, f"{what}() is not a cryptographically secure source, in {who}"
            )
    for m in re.finditer(r"randomBytes\s*\(\s*(\d+)\s*[,)]", code):
        n = int(m.group(1))
        head = _js_head(code, m.start())
        fn = func_of(m.start())
        if n < 16 and (_tokenish(head) or (fn is not None and _tokenish(fn.name))):
            line = lexed.line_of(m.start())
            if line not in seen:
                seen.add(line)
                yield Finding(f.path, line, f"randomBytes({n}) gives fewer than 128 bits")


def _randomness(scan: Scan) -> Iterable[Finding]:
    found = False
    for f in scan.files:
        if f.tree is not None:
            found = True
            yield from _py_randomness(f)
        elif f.lexed is not None:
            found = True
            yield from _js_randomness(f)
    if not found:
        raise NotApplicable("no Python or JavaScript/TypeScript source to read")


# --- shared: function contexts

_LOGINISH = re.compile(
    r"login|signin|logon|authenticate|oauth|sso|verifyotp|verifymfa|verifycode|signup|register"
)
_AUTH_KEYS = frozenset(
    {
        "user",
        "userid",
        "uid",
        "username",
        "loggedin",
        "authenticated",
        "isauthenticated",
        "accountid",
        "account",
        "memberid",
        "member",
        "identity",
        "sub",
        "isadmin",
        "role",
    }
)
_ROTATE_WORDS = frozenset(
    {
        "clear",
        "flush",
        "cyclekey",
        "regenerate",
        "regenerateid",
        "login",
        "loginuser",
        "rotate",
        "renew",
        "newsession",
        "createsession",
        "invalidate",
        "rotatesession",
        "renewsession",
        "startsession",
    }
)


def _is_session(node: ast.AST) -> bool:
    if isinstance(node, ast.Name):
        return node.id == "session"
    return isinstance(node, ast.Attribute) and node.attr == "session"


def _body_words(func: ast.AST, decorators: bool = True) -> set[str]:
    words: set[str] = set()
    for stmt in getattr(func, "body", []):
        words |= py_words(stmt)
    if decorators:
        for dec in getattr(func, "decorator_list", []):
            words |= py_words(dec)
    return words


def _renews(words: Iterable[str]) -> bool:
    return any(w in _ROTATE_WORDS or w.endswith("login") or w.endswith("loginuser") for w in words)


def _py_login(f: SourceFile) -> Iterator[Finding]:
    assert f.tree is not None
    seen: set[int] = set()
    route_paths = {id(r.func): norm(r.path) for r in py_routes(f.tree)}
    for node, scope in py_scoped(f.tree):
        if not (
            isinstance(node, ast.Assign)
            and scope is not None
            and isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef))
        ):
            continue
        for t in node.targets:
            if not (isinstance(t, ast.Subscript) and _is_session(t.value)):
                continue
            key = py_str(t.slice)
            if key is None or norm(key) not in _AUTH_KEYS:
                continue
            if not _LOGINISH.search(norm(scope.name)) and not _LOGINISH.search(
                route_paths.get(id(scope), "")
            ):
                continue
            if _renews(_body_words(scope, decorators=False)):
                continue
            if id(scope) not in seen:
                seen.add(id(scope))
                yield Finding(
                    f.path,
                    node.lineno,
                    f"{scope.name}() stores who the user is in the session ({key!r}) without "
                    "renewing the session first (no clear, flush, cycle_key or login call)",
                )


_JS_SESSION_SET = re.compile(r"\.\s*session\s*\.\s*([\w$]+)\s*=(?!=)")
_JS_ROTATE = re.compile(r"\.\s*(?:regenerate|login|logIn|cycle\w*|renew\w*|rotate\w*)\s*\(")


def _js_login(f: SourceFile) -> Iterator[Finding]:
    assert f.lexed is not None
    code = f.lexed.code
    hits = [
        (m.start(), m.group(1))
        for m in _JS_SESSION_SET.finditer(code)
        if norm(m.group(1)) in _AUTH_KEYS
    ]
    for s in f.lexed.strings:
        if s.kind in ("single", "double") and norm(s.value) in _AUTH_KEYS:
            if re.search(
                r"\.\s*session\s*\[\s*\Z", code[max(0, s.offset - 30) : s.offset]
            ) and re.match(
                r"\s*\]\s*=(?!=)", code[s.offset + len(s.value) + 2 : s.offset + len(s.value) + 12]
            ):
                hits.append((s.offset, s.value))
    if not hits:
        return
    idx = js_index(f.lexed)
    routes = js_routes(idx)
    seen: set[tuple[int, int]] = set()
    for off, key in sorted(hits):
        funcs = idx.functions_at(off)
        labels = [fn.name for fn in funcs if fn.name]
        labels += [r.path for r in routes if r.call.open <= off <= r.call.close]
        if not any(_LOGINISH.search(norm(x)) for x in labels):
            continue
        outer = idx.outermost(off)
        lo, hi = (outer.start, outer.end) if outer else (0, len(code))
        for r in routes:
            if r.call.open <= off <= r.call.close and r.call.close > hi:
                hi = r.call.close
                lo = min(lo, r.call.open)
        if _JS_ROTATE.search(code[lo:hi]):
            continue
        line = f.lexed.line_of(off)
        if (lo, hi) not in seen:
            seen.add((lo, hi))
            yield Finding(
                f.path,
                line,
                f"login code stores who the user is in the session ({key!r}) without regenerating "
                "the session first (no regenerate, login or cycle call)",
            )


def _login_renews(scan: Scan) -> Iterable[Finding]:
    found = False
    for f in scan.files:
        if f.tree is not None:
            found = True
            yield from _py_login(f)
        elif f.lexed is not None:
            found = True
            yield from _js_login(f)
    if not found:
        raise NotApplicable("no Python or JavaScript/TypeScript source to read")


# --------------------------------------------------------------------------- 3. logout


_LOGOUT_NAME_OK = frozenset(
    {
        "logout",
        "signout",
        "log",
        "out",
        "sign",
        "view",
        "user",
        "do",
        "handle",
        "perform",
        "api",
        "post",
        "get",
        "session",
        "current",
        "all",
        "request",
        "now",
        "endpoint",
        "action",
        "controller",
        "handler",
        "route",
        "delete",
        "on",
    }
)
_INVALIDATE_EXACT = frozenset(
    {
        "logout",
        "logoutuser",
        "signout",
        "flush",
        "clear",
        "destroy",
        "delete",
        "pop",
        "remove",
        "revoke",
        "invalidate",
        "terminate",
        "expire",
        "kill",
        "endsession",
        "cycle",
        "regenerate",
    }
)
_INVALIDATE_RE = re.compile(
    r"revoke|blacklist|denylist|blocklist|invalidate|destroy|terminate|endsession|killsession|"
    r"deletesession|deletetoken|removetoken|removesession|expiresession|logoutuser|logoutall"
)


def _logout_name(name: str) -> bool:
    ps = parts(name)
    flat = "".join(ps)
    if not ("logout" in flat or "signout" in flat):
        return False
    return all(p in _LOGOUT_NAME_OK for p in ps)


def _py_logout(f: SourceFile) -> Iterator[tuple[ast.AST, bool]]:
    assert f.tree is not None
    routes = {id(r.func): r for r in py_routes(f.tree)}
    for node in ast.walk(f.tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        route = routes.get(id(node))
        routed = route is not None and any(w in norm(route.path) for w in ("logout", "signout"))
        if not (routed or _logout_name(node.name)):
            continue
        ends = False
        for n in (m for stmt in node.body for m in ast.walk(stmt)):
            if isinstance(n, ast.Delete):
                ends = True
            elif isinstance(n, ast.Call):
                callee = norm(py_callee(n))
                if callee in _INVALIDATE_EXACT or _INVALIDATE_RE.search(callee):
                    ends = True
        yield node, ends


_JS_INVALIDATE = re.compile(
    r"(?:\.\s*(?:destroy|logout|logOut|signOut|regenerate|del|clear|expire\w*|terminate\w*|"
    r"delete(?:One|Many|ById|Session|Token)?|remove(?:One|Session|Token)?)\s*\()"
    r"|(?<![\w$.])(?:revoke\w*|invalidate\w*|blacklist\w*|denylist\w*|blocklist\w*|destroy\w*|"
    r"logout|signOut|logOut)\s*\("
    r"|\.\s*(?:revoke|invalidate|blacklist|denylist|blocklist)\w*\s*\("
    r"|\.\s*session\s*=\s*null"
    r"|(?:denylist|blacklist|blocklist|revoked\w*)\s*\.\s*(?:add|push|set|insert\w*|put)\s*\("
)


def _js_logout(f: SourceFile) -> Iterator[tuple[int, int, bool]]:
    """Each logout handler as (start offset, end offset, whether it ends the session)."""
    assert f.lexed is not None
    code = f.lexed.code
    if not re.search(r"log-?out|sign-?out", code, re.I) and not any(
        re.search(r"log-?out|sign-?out", s.value, re.I) for s in f.lexed.strings
    ):
        return
    idx = js_index(f.lexed)
    for fn in idx.functions:
        if fn.name and _logout_name(fn.name):
            body = code.find("{", fn.start, fn.end)
            yield (
                fn.start,
                fn.end,
                bool(_JS_INVALIDATE.search(code[body if body >= 0 else fn.start : fn.end])),
            )
    for r in js_routes(idx):
        if r.inline and re.search(r"log-?out|sign-?out", r.path, re.I):
            yield (
                r.call.start,
                r.call.close,
                bool(_JS_INVALIDATE.search(code[r.call.open : r.call.close])),
            )


def _logout(scan: Scan) -> Iterable[Finding]:
    found = False
    for f in scan.files:
        if f.tree is not None:
            for node, ends in _py_logout(f):
                found = True
                if not ends:
                    yield Finding(
                        f.path,
                        node.lineno,  # type: ignore[attr-defined]
                        f"{node.name}() does not end the session on the server (no session clear, "  # type: ignore[attr-defined]
                        "flush, delete, revoke or logout call; deleting the cookie alone does not)",
                    )
        elif f.lexed is not None:
            for start, _end, ends in _js_logout(f):
                found = True
                if not ends:
                    yield Finding(
                        f.path,
                        f.lexed.line_of(start),
                        "the logout handler does not end the session on the server (no destroy, "
                        "logout, revoke or delete call; clearing the cookie alone does not)",
                    )
    if not found:
        raise NotApplicable("no logout handler was found in the readable source")


# --- 4. sensitive change needs re-authentication

_CHANGE_VERBS = frozenset(
    {
        "change",
        "update",
        "set",
        "edit",
        "modify",
        "replace",
        "add",
        "save",
        "enable",
        "disable",
        "remove",
        "unenroll",
        "enroll",
        "register",
    }
)
_SENSITIVE = frozenset(
    {"email", "phone", "mobile", "mfa", "2fa", "totp", "recovery", "authenticator"}
)
_MFA = frozenset({"mfa", "2fa", "totp", "authenticator"})
_SKIP_PARTS = frozenset(
    {
        "preference",
        "preferences",
        "notification",
        "notifications",
        "template",
        "subject",
        "subscription",
        "newsletter",
        "status",
        "confirm",
        "verify",
        "send",
        "resend",
        "validate",
        "check",
        "token",
        "link",
        "form",
        "page",
        "view",
        "get",
        "list",
        "show",
        "render",
        "test",
        "validator",
        "field",
        "column",
        "model",
    }
)
_REAUTH = re.compile(
    r"currentpassword|oldpassword|passwordcurrent|verifypassword|checkpassword|passwordcheck|confirmpassword|"
    r"passwordconfirm|reauth|recentauth|recentlogin|freshlogin|loginfresh|fresh|sudo|stepup|requirepassword|"
    r"verifyotp|verifytotp|verifycode|mfaverified|authenticate|validatepassword|verifyidentity|"
    r"confirmidentity|recentlyauthenticated|lastauth"
)


def _sensitive_name(name: str) -> bool:
    ps = set(parts(name))
    if ps & _SKIP_PARTS:
        return False
    if not ps & _SENSITIVE:
        return False
    if not ps & _CHANGE_VERBS:
        return False
    # "register"/"enroll"/"enable" and similar only count next to a second factor
    verbs = ps & _CHANGE_VERBS
    if verbs <= {"enable", "disable", "unenroll", "enroll", "register"}:
        return bool(ps & _MFA)
    return True


def _reauthed(words: Iterable[str]) -> bool:
    return any(w == "password" or _REAUTH.search(w) for w in words)


def _sensitive(scan: Scan) -> Iterable[Finding]:
    found = False
    for f in scan.files:
        if f.tree is not None:
            for node in ast.walk(f.tree):
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                if not _sensitive_name(node.name):
                    continue
                found = True
                if not _reauthed(_body_words(node)):
                    yield Finding(
                        f.path,
                        node.lineno,
                        f"{node.name}() changes a sign-in or recovery detail with no sign of "
                        "re-authentication (no current-password check, fresh-login decorator or "
                        "second-factor check)",
                    )
        elif f.lexed is not None:
            idx = js_index(f.lexed)
            spans: list[tuple[str, int, int]] = [
                (fn.name, fn.start, fn.end)
                for fn in idx.functions
                if fn.name and _sensitive_name(fn.name)
            ]
            for r in js_routes(idx):
                if r.inline and _sensitive_name(r.path):
                    spans.append((r.path, r.call.start, r.call.close))
            for name, start, end in spans:
                found = True
                if not _reauthed(slice_words(idx, start, end)):
                    yield Finding(
                        f.path,
                        f.lexed.line_of(start),
                        f"{name} changes a sign-in or recovery detail with no sign of "
                        "re-authentication (no current-password check or second-factor check)",
                    )
    if not found:
        raise NotApplicable(
            "no function or route that changes an email, phone number, second factor or recovery "
            "detail was found by name"
        )


# --------------------------------------------------------------------------- 5. session lifetime

_ABSOLUTE = re.compile(
    r"^(permanentsessionlifetime|sessioncookieage|sessionlifetime|sessionmaxage|maxage|maxsessionage|sessionttl|"
    r"sessiontimeout|absolutetimeout|absolutelifetime|absolutesessiontimeout|sessionexpiry|sessionexpire\w*|"
    r"expiresin|expiresat|expiredelta|jwtaccesstokenexpires|accesstokenexpire\w*|accesstokenlifetime|"
    r"sessionexpireatbrowserclose|sessionduration|maxlifetime|ttl)$"
)
_IDLE = re.compile(
    r"^(idletimeout|idlesessiontimeout|inactivitytimeout|sessionidletimeout|sessioninactivity\w*|maxidle\w*|"
    r"sessionsaveeveryrequest|rolling|sliding\w*|lastactivity|lastseen|lastactive|lastaccess\w*|idle\w*|"
    r"inactivity\w*)$"
)
_SESSION_GATE_PY = re.compile(
    r"^(sessionmiddleware|sessionengine|sessioncookiename|sessioncookieage|permanentsessionlifetime|"
    r"sessioncookiesecure|sessioninterface|loginmanager|sessionstore)$"
)
_SESSION_ORIGINS = (
    "flask.session",
    "flask_session",
    "flask_login",
    "starlette.middleware.sessions",
    "django.contrib.sessions",
    "fastapi_sessions",
)
_SESSION_MODULES = frozenset(
    {
        "express-session",
        "cookie-session",
        "koa-session",
        "@fastify/session",
        "fastify-session",
        "iron-session",
        "next-auth",
        "@fastify/secure-session",
        "client-sessions",
    }
)


def _lifetime(kind: str) -> Callable[[Scan], Iterable[Finding]]:
    def detect(scan: Scan) -> Iterable[Finding]:
        return _lifetime_of(scan, kind)

    return detect


def _lifetime_of(scan: Scan, kind: str) -> Iterable[Finding]:
    marker = _ABSOLUTE if kind == "absolute" else _IDLE
    gate: tuple[str, int] | None = None
    marked = False
    for f in scan.files:
        words: set[str]
        if f.tree is not None:
            imports = py_imports(f.tree)
            words = py_key_words(f.tree)
            is_gate = any(o.startswith(_SESSION_ORIGINS) for o in imports.values()) or any(
                _SESSION_GATE_PY.match(w) for w in words
            )
        elif f.lexed is not None:
            imports_js = js_imports(f.lexed)
            words = js_key_words(f.lexed)
            is_gate = any(m in _SESSION_MODULES for m, _ in imports_js.values())
        else:
            continue
        if is_gate and gate is None:
            gate = (f.path, 1)
        if any(marker.match(w) for w in words):
            marked = True
    if gate is None:
        raise NotApplicable(
            "no session handling (a session library, session middleware or session settings) was "
            "found in the readable source"
        )
    if not marked:
        what = (
            "an absolute session lifetime"
            if kind == "absolute"
            else "an idle or inactivity timeout"
        )
        yield Finding(
            gate[0],
            gate[1],
            f"session handling is present but no setting for {what} is named anywhere in the "
            f"readable source",
        )


_BLIND_NAMES = (
    "It matches names, not behaviour or data flow, in Python and JavaScript/TypeScript source "
    "only: "
    "a function, route or setting called something else, logic split across files, and other "
    "languages are not seen."
)

_LIFETIME_BLIND = (
    "Finds a session library or session settings in source, then a setting whose name says "
    "lifetime, max age, expires in, idle timeout, rolling or inactivity. It does not read "
    "configuration files, environment values, a proxy or an identity provider, where the "
    "timeout may be set, and it does not judge the value. " + _BLIND_NAMES
)

RULES: tuple[Rule, ...] = (
    Rule(
        id="asvsdsession.token-randomness",
        title="Session and security tokens are not made from weak random sources or short values",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_randomness,
        blind_spots=(
            "Looks at values and functions whose names say token, session, sid, csrf, nonce, "
            "secret, "
            "otp or api key. It flags the random module, uuid1, Math.random, hashed timestamps, "
            "and "
            "constant lengths under 16 bytes; it cannot see a token named something else, a length "
            "held in a variable, or whether a token is unique. A one-time numeric code is held to "
            "the "
            "same source rule. " + _BLIND_NAMES
        ),
        remedy=(
            "Generate tokens with the language's secure random source (secrets, "
            "crypto.randomBytes) and at least 16 bytes."
        ),
    ),
    Rule(
        id="asvsdsession.login-renews-session",
        title="Login code renews the session before it stores who the user is",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_login_renews,
        blind_spots=(
            "Checks functions and routes whose names or paths say login, signin, authenticate, "
            "oauth, "
            "sso or similar, that write a user identity key into the session, for a call such as "
            "clear, flush, cycle_key, regenerate or login. A framework that renews the session by "
            "itself, a login written under another name, and a renewal done in a helper are not "
            "seen. " + _BLIND_NAMES
        ),
        remedy=(
            "Renew the session (clear and reissue the identifier) as part of every login, before "
            "storing the identity."
        ),
    ),
    Rule(
        id="asvsdsession.logout-ends-session",
        title="Logout handlers end the session on the server, not only in the cookie",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_logout,
        blind_spots=(
            "Finds handlers called logout or signout, or routed there, and looks for a call that "
            "ends the session on the server (clear, flush, destroy, delete, revoke, blacklist). A "
            "signed cookie session cleared this way can still be replayed; self-contained tokens "
            "need a revocation list this rule only recognises by name. " + _BLIND_NAMES
        ),
        remedy=(
            "Delete the server-side session, or add the token to a revocation list, when the user "
            "logs out."
        ),
    ),
    Rule(
        id="asvsdsession.sensitive-change-reauth",
        title=(
            "Functions that change an email, phone, second factor or recovery detail "
            "re-authenticate first"
        ),
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_sensitive,
        blind_spots=(
            "Finds functions and routes by name (change, update, set, enable, disable next to "
            "email, "
            "phone, mfa, totp, recovery) and looks for a current-password, fresh-login, step-up or "
            "second-factor check in them. A change inside a generic profile update, a check made "
            "by "
            "middleware, and whether the check is a full re-authentication are not seen. "
            + _BLIND_NAMES
        ),
        remedy=(
            "Require the current password or a second factor, checked in the same request, before "
            "changing the detail."
        ),
    ),
    Rule(
        id="asvsdsession.idle-timeout-set",
        title="Session handling sets an idle (inactivity) timeout",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_lifetime("idle"),
        blind_spots=_LIFETIME_BLIND,
        remedy=(
            "Set an inactivity timeout where the session is configured, with a value chosen from "
            "the risk analysis."
        ),
    ),
    Rule(
        id="asvsdsession.absolute-lifetime-set",
        title="Session handling sets an absolute session lifetime",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_lifetime("absolute"),
        blind_spots=_LIFETIME_BLIND,
        remedy=(
            "Set a maximum session lifetime where the session is configured, with a value chosen "
            "from the risk analysis."
        ),
    ),
)
