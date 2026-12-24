"""Rules about what application code logs and how it handles errors.

Languages: Python (syntax tree) and JavaScript/TypeScript (lexed, so comments and strings do not
count). A logging call is recognised by receiver name (`logger`, `log`, `logging`, `console`, a
name ending in `logger`, `audit*`) and a function whose name says it records an audit or security
event. Nothing is run. Request data is recognised only through the names `request` and `req`.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable, Iterator

from ..monitorkit import Finding, NotApplicable, Rule, Scan, SourceFile
from ..monitorkit.model import KIND_SOURCE
from ..monitorkit.x_g import (
    LOG_CALL_JS,
    Blocks,
    calls,
    close_of,
    const,
    dotted,
    functions,
    is_log_call,
    is_log_helper,
    js_logs,
    keyword,
    last_name,
    logs_anything,
    own_walk,
    request_source,
    sensitive_words,
    split_args,
)

# ---------------------------------------------------------------- shared helpers

_MASKERS = re.compile(
    r"(mask|redact|hash|digest|obfuscat|sanitiz|sanitis|censor|scrub|encrypt|fingerprint|"
    r"^len$|^bool$|^type$|^isinstance$|^repr$)",
    re.I,
)
_JS_MASK_CALL = re.compile(
    r"[\w$.]*(?:mask|redact|hash|digest|obfuscat|sanitiz|sanitis|censor|scrub|encrypt|"
    r"JSON\s*\.\s*stringify|encodeURI\w*|escape|inspect|\.length)\w*\s*\(",
    re.I,
)

_SECRET_WORDS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "secret",
        "token",
        "apikey",
        "authorization",
        "credential",
        "credentials",
        "cvv",
        "cvc",
        "ssn",
        "otp",
        "sessionid",
        "bearer",
    }
)
_SECRET_PAIRS = frozenset(
    {
        ("api", "key"),
        ("access", "key"),
        ("secret", "key"),
        ("private", "key"),
        ("card", "number"),
        ("credit", "card"),
        ("session", "id"),
        ("session", "key"),
        ("client", "secret"),
        ("auth", "header"),
    }
)
_BENIGN_WORDS = frozenset(
    {
        "length",
        "len",
        "count",
        "type",
        "expired",
        "expiry",
        "expires",
        "valid",
        "invalid",
        "ttl",
        "hash",
        "hashed",
        "digest",
        "masked",
        "redacted",
        "fingerprint",
        "prefix",
        "has",
        "is",
        "no",
        "missing",
        "required",
        "name",
        "field",
        "header",
        "url",
        "endpoint",
        "path",
        "policy",
        "rule",
        "strength",
        "reset",
        "age",
        "kind",
        "status",
        "present",
        "set",
        "updated",
        "changed",
        "flag",
    }
)


def secret_name(name: str) -> bool:
    """True when an identifier names a credential, token, key or card value."""
    words = sensitive_words(name)
    if not words or any(w in _BENIGN_WORDS for w in words):
        return False
    if any(w in _SECRET_WORDS for w in words):
        return True
    return any(pair in _SECRET_PAIRS for pair in zip(words, words[1:], strict=False))


def _qualified(name: str) -> str:
    return name.rsplit(".", 1)[-1]


def _source_files(scan: Scan) -> Iterator[SourceFile]:
    yield from scan.files


# ---------------------------------------------------------------- sensitive values in logs

_WHOLE_REQUEST = frozenset({"headers", "cookies", "form", "POST", "META", "body", "values"})


def _py_secret_exprs(node: ast.AST) -> Iterator[tuple[ast.AST, str]]:
    """Secret-named identifiers and keys inside a log argument, skipping masked sub-expressions."""
    stack = [node]
    while stack:
        n = stack.pop()
        if isinstance(n, ast.Call) and _MASKERS.search(last_name(n.func) or ""):
            continue
        if isinstance(n, ast.Name) and secret_name(n.id):
            yield n, n.id
        elif isinstance(n, ast.Attribute):
            if secret_name(n.attr):
                yield n, n.attr
                continue
            if n.attr in _WHOLE_REQUEST and dotted(n.value) in ("request", "req", "self.request"):
                yield n, f"request.{n.attr}"
                continue
        elif isinstance(n, ast.Subscript) and isinstance(const(n.slice), str):
            if secret_name(str(const(n.slice))):
                yield n, str(const(n.slice))
                continue
        elif isinstance(n, ast.Dict):
            for k, v in zip(n.keys, n.values, strict=True):
                if (
                    isinstance(k, ast.Constant)
                    and isinstance(k.value, str)
                    and secret_name(k.value)
                ):
                    if not (isinstance(v, ast.Call) and _MASKERS.search(last_name(v.func) or "")):
                        yield k, k.value
                    continue
                if v is not None:
                    stack.append(v)
            continue
        elif isinstance(n, ast.keyword) and n.arg and secret_name(n.arg):
            yield n.value, n.arg
            continue
        stack.extend(ast.iter_child_nodes(n))


def _py_sensitive(f: SourceFile) -> Iterator[tuple[int, str]]:
    assert f.tree is not None
    for node in ast.walk(f.tree):
        if isinstance(node, ast.Call) and is_log_call(node):
            seen: set[str] = set()
            for arg in [*node.args, *(k for k in node.keywords)]:
                for _, what in _py_secret_exprs(arg):
                    if what not in seen:
                        seen.add(what)
                        yield node.lineno, f"a log call includes {what}"


_JS_IDENT = re.compile(r"(?<![\w$])([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)")
_JS_WHOLE = re.compile(r"(?<![\w$])(?:req|request)\s*\.\s*(?:headers|cookies)(?![\w$.])", re.I)


def _blank_masked(code: str, start: int, end: int) -> str:
    seg = list(code[start:end])
    text = "".join(seg)
    for m in list(_JS_MASK_CALL.finditer(text)):
        open_idx = text.find("(", m.start())
        if open_idx < 0:
            continue
        close = close_of(text, open_idx)
        for i in range(m.start(), min(close + 1, len(seg))):
            seg[i] = " "
    return "".join(seg)


def _js_sensitive(f: SourceFile) -> Iterator[tuple[int, str]]:
    assert f.lexed is not None
    code = f.lexed.code
    for m, open_idx, close in calls(code, LOG_CALL_JS):
        seg = _blank_masked(code, open_idx + 1, close)
        found = ""
        for im in _JS_IDENT.finditer(seg):
            for part in re.split(r"\s*\.\s*", im.group(1)):
                if secret_name(part):
                    found = part
                    break
            if found:
                break
        if found:
            yield f.lexed.line_of(m.start()), f"a log call includes {found}"
        elif _JS_WHOLE.search(seg):
            yield f.lexed.line_of(m.start()), "a log call includes all request headers or cookies"


def _sensitive(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        hits = _py_sensitive(f) if f.tree is not None else _js_sensitive(f)
        for line, why in sorted(set(hits)):
            yield Finding(f.path, line, why)


# ---------------------------------------------------------------- request data in logs

_PY_ENCODERS = frozenset(
    {
        "repr",
        "ascii",
        "dumps",
        "escape",
        "quote",
        "quote_plus",
        "urlencode",
        "replace",
        "translate",
        "encode",
        "len",
        "int",
        "float",
        "bool",
        "sanitize",
        "sanitise",
        "clean",
        "strip_newlines",
        "unicode_escape",
    }
)
_FMT_SPEC = re.compile(r"%(?:\([^)]*\))?[#0\- +]*(?:\*|\d+)?(?:\.(?:\*|\d+))?[hlL]?([a-zA-Z%])")


def _py_tainted(scope: ast.AST) -> set[str]:
    out: set[str] = set()
    for n in own_walk(scope):
        if isinstance(n, ast.Assign) and request_source(n.value):
            out.update(t.id for t in n.targets if isinstance(t, ast.Name))
    return out


def _raw_request_use(expr: ast.AST, aliases: set[str]) -> bool:
    """`expr` carries request data that no encoder wraps."""
    stack = [expr]
    while stack:
        n = stack.pop()
        if isinstance(n, ast.Call):
            name = last_name(n.func)
            if name in _PY_ENCODERS or (
                name and re.match(r"(sanitiz|sanitis|encode|escape)", name)
            ):
                continue
        if isinstance(n, ast.FormattedValue) and n.conversion in (114, 97):  # !r, !a
            continue
        if request_source(n) and not isinstance(n, ast.Call):
            return True
        if isinstance(n, ast.Call) and request_source(n):
            return True
        if isinstance(n, ast.Name) and n.id in aliases:
            return True
        stack.extend(ast.iter_child_nodes(n))
    return False


def _py_injection(f: SourceFile) -> Iterator[tuple[int, str]]:
    assert f.tree is not None
    for scope in [f.tree, *functions(f.tree)]:
        aliases = _py_tainted(scope)
        for node in own_walk(scope):
            if not (isinstance(node, ast.Call) and is_log_call(node) and node.args):
                continue
            msg, rest = node.args[0], node.args[1:]
            hit = False
            if isinstance(msg, ast.Constant) and isinstance(msg.value, str):
                specs = [m.group(1) for m in _FMT_SPEC.finditer(msg.value) if m.group(1) != "%"]
                for i, arg in enumerate(rest):
                    spec = specs[i] if i < len(specs) else "s"
                    if spec in ("r", "a", "d", "i", "f"):
                        continue
                    if _raw_request_use(arg, aliases):
                        hit = True
            else:
                hit = _raw_request_use(msg, aliases) or any(
                    _raw_request_use(a, aliases) for a in rest
                )
            if hit:
                yield node.lineno, "a log call writes request data without encoding it"


_JS_REQ = r"(?:req|request)\s*\.\s*(?:body|query|params|headers|url|originalUrl|path)"
_JS_REQ_ALIAS = re.compile(
    r"(?:const|let|var)\s+([\w$]+)\s*=\s*(?:req|request)\s*\.\s*(?:body|query|params)"
    r"\s*(?:\.\s*[\w$]+|\[[^\]]*\])\s*;"
)


def _js_injection(f: SourceFile) -> Iterator[tuple[int, str]]:
    assert f.lexed is not None
    code = f.lexed.code
    names = [_JS_REQ, *(re.escape(m.group(1)) for m in _JS_REQ_ALIAS.finditer(code))]
    req = re.compile(r"(?<![\w$.])(?:" + "|".join(names) + r")(?![\w$])")
    for m, open_idx, close in calls(code, LOG_CALL_JS):
        seg = _blank_masked(code, open_idx + 1, close)
        if not req.search(seg):
            continue
        # Put into a string: `${req.query.q}` or "a" + req.query.q.
        hit = False
        for tm in re.finditer(r"\$\{", seg):
            end = close_of(seg, tm.end() - 1)
            hit = hit or bool(req.search(seg[tm.end() : end]))
        for s, e in split_args(seg, 0, len(seg)):
            arg = seg[s:e]
            hit = hit or ("+" in arg and bool(req.search(arg)))
        if hit:
            yield f.lexed.line_of(m.start()), "a log call writes request data without encoding it"


def _injection(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        hits = _py_injection(f) if f.tree is not None else _js_injection(f)
        for line, why in sorted(set(hits)):
            yield Finding(f.path, line, why)


# ---------------------------------------------------------------- authentication logged

_AUTH_CHECK = frozenset(
    {
        "check_password",
        "verify_password",
        "check_password_hash",
        "checkpw",
        "validate_password",
        "compare_password",
        "password_matches",
        "authenticate",
        "authenticate_user",
        "verify_credentials",
        "validate_credentials",
        "verify_totp",
        "verify_otp",
        "check_credentials",
    }
)
_AUTH_RECV = re.compile(r"(pwd|password|hasher|argon|bcrypt|passlib|(^|\.)ph$)", re.I)


def _is_auth_check(call: ast.Call) -> bool:
    name = last_name(call.func)
    if name in _AUTH_CHECK:
        return True
    if name == "verify" and isinstance(call.func, ast.Attribute):
        return bool(_AUTH_RECV.search(dotted(call.func.value)))
    return False


def _py_auth(f: SourceFile) -> Iterator[tuple[int, str]]:
    assert f.tree is not None
    for fn in functions(f.tree):
        if fn.name in _AUTH_CHECK or fn.name.startswith("__"):
            continue
        nodes = list(own_walk(fn))
        check = next((n for n in nodes if isinstance(n, ast.Call) and _is_auth_check(n)), None)
        if check is not None and not logs_anything(iter(nodes)):
            yield (
                check.lineno,
                (
                    f"{fn.name}() checks credentials but makes no logging call, so the outcome "
                    "is not recorded here"
                ),
            )


_JS_AUTH = re.compile(
    r"(?<![\w$])(?:bcrypt\w*\s*\.\s*compare(?:Sync)?|argon2\s*\.\s*verify|"
    r"passport\s*\.\s*authenticate|(?:check|verify|compare|validate)Password\w*|"
    r"verifyCredentials|validateCredentials|authenticateUser|scrypt\w*\s*\.\s*verify)\s*\("
)


def _js_auth(f: SourceFile) -> Iterator[tuple[int, str]]:
    assert f.lexed is not None
    code = f.lexed.code
    blocks = Blocks(code)
    reported: set[int] = set()
    for m in _JS_AUTH.finditer(code):
        fn = blocks.function_at(m.start())
        if fn is None:
            continue
        head = code[max(0, fn[0] - 60) : fn[0]]
        if re.search(
            r"(?:check|verify|compare|validate)Password\w*\s*\([^)]*\)\s*(?::[^{]*)?\Z", head
        ):
            continue  # the helper that wraps the primitive
        if fn[0] in reported:
            continue
        reported.add(fn[0])
        if not js_logs(code, fn[0], fn[1]):
            yield (
                f.lexed.line_of(m.start()),
                (
                    "a function checks credentials but makes no logging call, so the outcome "
                    "is not recorded here"
                ),
            )


def _auth(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        hits = _py_auth(f) if f.tree is not None else _js_auth(f)
        for line, why in sorted(set(hits)):
            yield Finding(f.path, line, why)


# ---------------------------------------------------------------- access denials logged

_DENIAL_EXC = re.compile(
    r"(PermissionDenied|PermissionError|Forbidden|Unauthori[sz]ed|NotAuthori[sz]ed|AccessDenied|"
    r"AuthorizationError|AuthorisationError)",
)
_DENIAL_CODES = (401, 403)
_DENIAL_RESPONSE = re.compile(r"(HttpResponseForbidden|HTTPForbidden|HTTPUnauthorized)")


def _denial_in(stmt: ast.stmt) -> ast.AST | None:
    """The part of a statement that denies access, else None. Nested compound statements and
    function definitions are not entered: they are visited as statements themselves."""
    probes: list[ast.AST] = []
    if isinstance(stmt, ast.Raise) and stmt.exc is not None:
        probes.append(stmt.exc)
    elif isinstance(stmt, ast.Return) and stmt.value is not None:
        probes.append(stmt.value)
    elif isinstance(stmt, ast.Expr):
        probes.append(stmt.value)
    for root in probes:
        for n in ast.walk(root):
            if isinstance(n, ast.Call):
                name = last_name(n.func)
                if _DENIAL_EXC.search(name) or _DENIAL_RESPONSE.search(name):
                    return n
                if name in ("abort", "HTTPException", "Response", "JsonResponse", "JSONResponse"):
                    if any(
                        const(a) in _DENIAL_CODES for a in [*n.args, *(k.value for k in n.keywords)]
                    ):
                        return n
            elif (
                isinstance(n, ast.Name) and _DENIAL_EXC.search(n.id) and isinstance(stmt, ast.Raise)
            ):
                return n
            elif isinstance(n, ast.Tuple) and isinstance(stmt, ast.Return):
                if n.elts and const(n.elts[-1]) in _DENIAL_CODES:
                    return n
    return None


def _stmt_logs(stmt: ast.stmt) -> bool:
    return logs_anything(own_walk(stmt))


def _child_blocks(stmt: ast.stmt) -> Iterator[list[ast.stmt]]:
    for attr in ("body", "orelse", "finalbody"):
        block = getattr(stmt, attr, None)
        if isinstance(block, list) and block and isinstance(block[0], ast.stmt):
            yield block
    if isinstance(stmt, ast.Try):
        for h in stmt.handlers:
            yield h.body
    if isinstance(stmt, ast.Match):
        for case in stmt.cases:
            yield case.body


def _unlogged_denials(block: list[ast.stmt], logged_before: bool) -> Iterator[ast.stmt]:
    """Denying statements in `block` (and nested blocks) with no logging call in their block or
    in a statement that runs before the enclosing statement."""
    block_logs = any(_stmt_logs(s) for s in block)
    for i, stmt in enumerate(block):
        if _denial_in(stmt) is not None and not (logged_before or block_logs):
            yield stmt
        before = logged_before or any(_stmt_logs(s) for s in block[:i])
        for child in _child_blocks(stmt):
            yield from _unlogged_denials(child, before)


def _py_denial(f: SourceFile) -> Iterator[tuple[int, str]]:
    assert f.tree is not None
    for fn in functions(f.tree):
        for stmt in _unlogged_denials(fn.body, False):
            yield (
                stmt.lineno,
                f"{fn.name}() denies access here with no logging call before it or in its block",
            )


_JS_DENIAL = re.compile(
    r"(?<![\w$])(?:(?:res|reply|response)\s*\.\s*(?:status|sendStatus|code)\s*\(\s*(?:401|403)\s*\)"
    r"|ctx\s*\.\s*(?:status\s*=\s*(?:401|403)\b|throw\s*\(\s*(?:401|403))"
    r"|createError\s*\(\s*(?:401|403)\b"
    r"|throw\s+new\s+[\w$.]*(?:Forbidden|Unauthori[sz]ed|NotAuthori[sz]ed|AccessDenied|"
    r"PermissionDenied)[\w$]*)"
)


def _js_denial(f: SourceFile) -> Iterator[tuple[int, str]]:
    assert f.lexed is not None
    code = f.lexed.code
    blocks = Blocks(code)
    for m in _JS_DENIAL.finditer(code):
        chain = blocks.chain(m.start())
        if not chain:
            continue
        inner = chain[0]
        if js_logs(code, blocks.opens[inner], blocks.closes[inner]):
            continue
        logged_before = False
        for idx in chain[1:]:
            if js_logs(code, blocks.opens[idx], m.start()):
                logged_before = True
                break
            if blocks.is_function(idx):
                break
        if logged_before:
            continue
        yield (
            f.lexed.line_of(m.start()),
            "access is denied here with no logging call before it or in its block",
        )


def _denials(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        hits = _py_denial(f) if f.tree is not None else _js_denial(f)
        for line, why in sorted(set(hits)):
            yield Finding(f.path, line, why)


# ---------------------------------------------------------------- errors are not swallowed

_BROAD = frozenset({"Exception", "BaseException"})


def _broad(handler: ast.ExceptHandler) -> bool:
    t = handler.type
    if t is None:
        return True
    names = [last_name(e) for e in (t.elts if isinstance(t, ast.Tuple) else [t])]
    return any(n in _BROAD for n in names)


def _mentions(nodes: Iterable[ast.AST], name: str) -> bool:
    return any(isinstance(n, ast.Name) and n.id == name for n in nodes)


def _without_logs(nodes: Iterable[ast.AST]) -> Iterator[ast.AST]:
    """Walk statements but do not enter logging calls."""
    stack = list(nodes)
    while stack:
        n = stack.pop()
        if isinstance(n, ast.Call) and (is_log_call(n) or is_log_helper(n)):
            continue
        yield n
        stack.extend(ast.iter_child_nodes(n))


def _py_silent(f: SourceFile) -> Iterator[tuple[int, str]]:
    assert f.tree is not None
    for node in ast.walk(f.tree):
        if not (isinstance(node, ast.ExceptHandler) and _broad(node)):
            continue
        body_nodes = list(ast.walk(ast.Module(body=node.body, type_ignores=[])))
        if any(isinstance(n, ast.Raise) for n in body_nodes):
            continue
        if logs_anything(iter(body_nodes)):
            continue
        calls_seen = {dotted(n.func) for n in body_nodes if isinstance(n, ast.Call)}
        if calls_seen & {"traceback.print_exc", "sys.exit", "os._exit", "exit", "quit", "abort"}:
            continue
        if node.name and _mentions(_without_logs(node.body), node.name):
            continue
        yield (
            node.lineno,
            "a broad except block swallows the error: it neither logs nor re-raises it",
        )


_JS_CATCH = re.compile(r"\bcatch\s*(?:\(\s*([\w$]+)[^)]*\))?\s*\{")
_JS_EMPTY_CATCH_FN = re.compile(
    r"\.\s*catch\s*\(\s*(?:\(\s*[\w$]*\s*\)|[\w$]+)\s*=>\s*(?:\{\s*\}|null\b|undefined\b|void\s+0)\s*\)"
)


def _js_silent(f: SourceFile) -> Iterator[tuple[int, str]]:
    assert f.lexed is not None
    code = f.lexed.code
    for m in _JS_CATCH.finditer(code):
        open_idx = m.end() - 1
        close = close_of(code, open_idx)
        body = code[open_idx + 1 : close]
        if re.search(r"\bthrow\b|\breject\s*\(|\bnext\s*\(|process\s*\.\s*exit", body):
            continue
        if js_logs(code, open_idx, close):
            continue
        name = m.group(1)
        if name:
            masked = _blank_log_calls(body)
            if re.search(rf"(?<![\w$.]){re.escape(name)}(?![\w$])", masked):
                continue
        yield (
            f.lexed.line_of(m.start()),
            "a catch block swallows the error: it neither logs nor rethrows it",
        )
    for m in _JS_EMPTY_CATCH_FN.finditer(code):
        yield f.lexed.line_of(m.start()), "a promise .catch() discards the error"


def _blank_log_calls(text: str) -> str:
    out = list(text)
    for m, _open, close in calls(text, LOG_CALL_JS):
        for i in range(m.start(), min(close + 1, len(out))):
            out[i] = " "
    return "".join(out)


def _silent(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        hits = _py_silent(f) if f.tree is not None else _js_silent(f)
        for line, why in sorted(set(hits)):
            yield Finding(f.path, line, why)


# ---------------------------------------------------------------- checks fail closed

_CHECK_NAME = re.compile(
    r"^(validate|verify|authenticate|authorize|authorise|check_(perm|access|auth|csrf|signature|token)|"
    r"is_authori[sz]ed|has_perm|is_valid_token|decode_token|require_)",
)
_CHECK_JS = re.compile(
    r"(?<![\w$])(?:jwt\s*\.\s*verify|(?:validate|verify|authenticate|authorize|authorise|"
    r"checkPermission|checkAccess|checkAuth|hasPermission|isAuthori[sz]ed|decodeToken)\w*)\s*\("
)


def _is_check(call: ast.Call) -> bool:
    name = last_name(call.func)
    if name == "decode" and dotted(call.func).startswith("jwt"):
        return True
    return bool(_CHECK_NAME.match(name))


def _terminates(body: list[ast.stmt]) -> bool:
    for n in ast.walk(ast.Module(body=body, type_ignores=[])):
        if isinstance(n, (ast.Raise, ast.Continue, ast.Break)):
            return True
        if isinstance(n, ast.Return) and const(n.value) is not True:
            return True
        if isinstance(n, ast.Call) and last_name(n.func) in ("abort", "exit", "_exit", "fail"):
            return True
    return False


def _py_open(f: SourceFile) -> Iterator[tuple[int, str]]:
    assert f.tree is not None
    for node in ast.walk(f.tree):
        if not isinstance(node, ast.Try):
            continue
        guarded = [
            n
            for stmt in node.body
            for n in ast.walk(stmt)
            if isinstance(n, ast.Call) and _is_check(n)
        ]
        if not guarded:
            continue
        for h in node.handlers:
            returns_true = any(
                isinstance(n, ast.Return) and const(n.value) is True
                for n in ast.walk(ast.Module(body=h.body, type_ignores=[]))
            )
            handled = h.name is not None and _mentions(_without_logs(h.body), h.name)
            if returns_true or not (_terminates(h.body) or handled):
                yield (
                    h.lineno,
                    (
                        f"the handler for a failure of {last_name(guarded[0].func)}() lets "
                        "execution "
                        "continue as if the check had passed"
                    ),
                )


def _js_open(f: SourceFile) -> Iterator[tuple[int, str]]:
    assert f.lexed is not None
    code = f.lexed.code
    for m in re.finditer(r"\btry\s*\{", code):
        t_open = m.end() - 1
        t_close = close_of(code, t_open)
        if not _CHECK_JS.search(code[t_open:t_close]):
            continue
        cm = re.match(r"\s*catch\s*(?:\(\s*([\w$]+)[^)]*\))?\s*\{", code[t_close + 1 :])
        if not cm:
            continue
        c_open = t_close + 1 + cm.end() - 1
        c_close = close_of(code, c_open)
        body = code[c_open + 1 : c_close]
        returns_true = re.search(r"\breturn\s+true\b", body)
        ends = re.search(
            r"\bthrow\b|\breturn\b|\bnext\s*\(|process\s*\.\s*exit|\bres\s*\.\s*(?:status|sendStatus|"
            r"redirect|json|send|end)\b|\breject\s*\(|\bctx\s*\.\s*(?:throw|status)|\breply\b|"
            r"\bcallback\s*\(|\bcb\s*\(|\bdone\s*\(|\bcontinue\b|\bbreak\b",
            body,
        )
        name = cm.group(1)
        used = bool(
            name and re.search(rf"(?<![\w$.]){re.escape(name)}(?![\w$])", _blank_log_calls(body))
        )
        if returns_true or not (ends or used):
            yield (
                f.lexed.line_of(c_open),
                ("the handler for a failed security check lets execution continue as if it passed"),
            )


def _fail_open(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        hits = _py_open(f) if f.tree is not None else _js_open(f)
        for line, why in sorted(set(hits)):
            yield Finding(f.path, line, why)


# ---------------------------------------------------------------- generic error responses

_TB_CALLS = frozenset({"format_exc", "format_exception", "print_exc", "format_tb", "extract_tb"})


def _leaks(expr: ast.AST, exc: str | None) -> bool:
    for n in ast.walk(expr):
        if isinstance(n, ast.Call) and last_name(n.func) in _TB_CALLS:
            return True
        if exc and isinstance(n, ast.Name) and n.id == exc:
            return True
    return False


_RESPONSE_NAMES = re.compile(
    r"^(jsonify|Response|JsonResponse|JSONResponse|HttpResponse\w*|PlainTextResponse|"
    r"HTMLResponse|HTTPException|abort|make_response|render_template\w*|render|json_response|"
    r"web\.Response|send_error)$"
)


_CLIENT_ERRORS = re.compile(
    r"(Http|HTTP|Api|API|Validation|Client|BadRequest|NotFound|Forbidden|Unauthori|Denied|"
    r"Abort|UsageError|Invalid)"
)


def _handler_types(h: ast.ExceptHandler) -> list[str]:
    if h.type is None:
        return []
    return [last_name(e) for e in (h.type.elts if isinstance(h.type, ast.Tuple) else [h.type])]


def _sent_to_client(n: ast.AST) -> ast.AST | None:
    """The expression a statement sends to a caller: a response call, a `(body, status)` tuple
    with an error status, or traceback text returned directly."""
    if isinstance(n, ast.Call) and _RESPONSE_NAMES.match(last_name(n.func)):
        return n
    if isinstance(n, ast.Return) and n.value is not None:
        v = n.value
        if isinstance(v, ast.Tuple) and v.elts:
            code = const(v.elts[-1])
            if isinstance(code, int) and not isinstance(code, bool) and code >= 400:
                return v
        if isinstance(v, ast.Call) and last_name(v.func) in _TB_CALLS:
            return v
    return None


def _py_leak(f: SourceFile) -> Iterator[tuple[int, str]]:
    assert f.tree is not None
    for node in ast.walk(f.tree):
        if not isinstance(node, ast.ExceptHandler):
            continue
        if any(_CLIENT_ERRORS.search(t) for t in _handler_types(node)):
            continue  # an exception written to carry a message for the caller
        for stmt in node.body:
            for n in ast.walk(stmt):
                root = _sent_to_client(n)
                if root is not None and _leaks(root, node.name):
                    yield (
                        getattr(n, "lineno", node.lineno),
                        "an error response includes the exception or a stack trace",
                    )
                    break


_JS_SEND = re.compile(
    r"(?<![\w$])(?:res|response|reply|ctx\s*\.\s*body|ctx)\s*\.\s*(?:send|json|end|write|status\s*\([^)]*\)\s*\.\s*(?:send|json|end))\s*\("
)


def _js_leak(f: SourceFile) -> Iterator[tuple[int, str]]:
    assert f.lexed is not None
    code = f.lexed.code
    for m, open_idx, close in calls(code, _JS_SEND):
        args = code[open_idx + 1 : close]
        if re.search(
            r"(?<![\w$.])(?:err|error|e|ex|exception)\s*(?:\.\s*(?:stack|message|sql|query)\b|(?=[,)}\s]|$))",
            args,
        ) or re.search(r"JSON\s*\.\s*stringify\s*\(\s*(?:err|error|e)\b", args):
            if re.search(r"(?<![\w$])(?:err|error|e|ex|exception)(?![\w$])", args):
                yield (
                    f.lexed.line_of(m.start()),
                    "an error response includes the error object, message or stack",
                )


def _leak(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        hits = _py_leak(f) if f.tree is not None else _js_leak(f)
        for line, why in sorted(set(hits)):
            yield Finding(f.path, line, why)


# ---------------------------------------------------------------- a last-resort handler

_NODE_SERVERS = frozenset(
    {"express", "koa", "fastify", "restify", "@hapi/hapi", "hapi", "polka", "@nestjs/core"}
)
_JS_PROC = re.compile(r"process\s*\.\s*(?:on|once)\s*\(\s*(?=['\"])")
_PROC_EVENTS = frozenset({"uncaughtException", "unhandledRejection"})
_JS_ERR_MW = re.compile(
    r"\(\s*(?:err|error|e)\s*(?::\s*[\w$.<>]+)?\s*,\s*req\w*\s*(?::\s*[\w$.<>]+)?\s*,\s*res\w*\s*"
    r"(?::\s*[\w$.<>]+)?\s*,\s*next\w*\s*(?::\s*[\w$.<>]+)?\s*\)\s*(?::\s*\w+\s*)?(?:=>)?\s*\{"
)
_JS_ONERROR = re.compile(r"(?<![\w$])(?:setErrorHandler|onError|setNotFoundHandler)\s*\(")
_PY_APP = frozenset(
    {"flask", "fastapi", "django", "starlette", "aiohttp", "tornado", "sanic", "bottle", "falcon"}
)
_PY_HANDLER_REG = re.compile(
    r"^(errorhandler|exception_handler|add_exception_handler|register_error_handler|"
    r"set_exception_handler)$"
)


def _py_handlers(f: SourceFile) -> Iterator[tuple[str, int, bool]]:
    """(kind, line, handler logs?) for each explicit catch-all registration."""
    assert f.tree is not None
    named = {fn.name: fn for fn in functions(f.tree)}

    def logs(fn: ast.AST | None) -> bool:
        if fn is None:
            return True  # defined elsewhere: not judged
        nodes = list(own_walk(fn))
        return logs_anything(iter(nodes)) or any(
            isinstance(n, ast.Call) and last_name(n.func) in ("print_exception", "print_exc")
            for n in nodes
        )

    for node in ast.walk(f.tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                if isinstance(dec, ast.Call) and _PY_HANDLER_REG.match(last_name(dec.func)):
                    if (
                        dec.args
                        and last_name(dec.args[0]) in ("Exception", "BaseException")
                        or (dec.args and const(dec.args[0]) == 500)
                    ):
                        yield "framework", node.lineno, logs(node)
        elif isinstance(node, ast.Call) and _PY_HANDLER_REG.match(last_name(node.func)):
            if node.args and (
                last_name(node.args[0]) in ("Exception", "BaseException")
                or const(node.args[0]) == 500
            ):
                target = node.args[1] if len(node.args) > 1 else keyword(node, "handler")
                fn = named.get(last_name(target)) if target is not None else None
                yield "framework", node.lineno, logs(fn) if fn or target is None else True
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                name = dotted(t)
                if name in ("sys.excepthook", "threading.excepthook"):
                    fn = named.get(last_name(node.value))
                    yield "hook", node.lineno, logs(fn) if fn else True
                elif name == "handler500":
                    yield "framework", node.lineno, True


def _last_resort(scan: Scan) -> Iterable[Finding]:
    node_app = py_app = False
    node_ok = False
    judged = False
    for f in scan.files:
        if f.tree is not None:
            modules = {
                (a.name if isinstance(n, ast.Import) else (n.module or "")).split(".")[0]
                for n in ast.walk(f.tree)
                if isinstance(n, (ast.Import, ast.ImportFrom))
                for a in (n.names if isinstance(n, ast.Import) else [ast.alias(name="")])
            }
            py_app = py_app or bool(modules & _PY_APP)
            for _, line, logs in _py_handlers(f):
                judged = True
                if not logs:
                    yield Finding(
                        f.path, line, "a catch-all error handler does not log what it catches"
                    )
        elif f.lexed is not None:
            mods = {s.value for s in f.lexed.strings if s.kind in ("single", "double")}
            code = f.lexed.code
            if mods & _NODE_SERVERS:
                node_app = True
            for m in _JS_PROC.finditer(code):
                first = f.lexed.strings_between(m.end(), m.end() + 1)
                if not first or first[0].value not in _PROC_EVENTS:
                    continue
                node_ok = judged = True
                _, close = m.end(), close_of(code, code.index("(", m.start()))
                if not js_logs(code, m.end(), close):
                    yield Finding(
                        f.path,
                        f.lexed.line_of(m.start()),
                        "a process-level error handler does not log what it catches",
                    )
            for m in _JS_ERR_MW.finditer(code):
                node_ok = judged = True
                close = close_of(code, m.end() - 1)
                if not js_logs(code, m.end(), close) and not re.search(
                    r"\bnext\s*\(\s*(?:err|error|e)\s*\)", code[m.end() : close]
                ):
                    yield Finding(
                        f.path,
                        f.lexed.line_of(m.start()),
                        "an error-handling middleware does not log what it catches",
                    )
            if _JS_ONERROR.search(code):
                node_ok = judged = True
    if node_app and not node_ok:
        yield Finding(
            "",
            0,
            "a Node server is defined but no process-level or error-handling catch-all was found",
        )
        return
    if not judged and not node_app:
        raise NotApplicable(
            "no explicit catch-all handler or Node server was found; Python web frameworks "
            "log unhandled errors by default, which this rule does not judge"
            if py_app
            else "no web application entry point was found"
        )


# ---------------------------------------------------------------- log format has a timestamp

_PY_TIME = re.compile(r"(asctime|\{asctime|time\b)")
_PY_SOURCE_FIELD = re.compile(r"(name|module|filename|funcName|pathname|lineno)")
_STRUCTURED_PY = frozenset({"structlog", "pythonjsonlogger", "loguru", "json_log_formatter"})


def _py_format(f: SourceFile) -> Iterator[tuple[int, str]]:
    assert f.tree is not None
    imported = {
        (a.name if isinstance(n, ast.Import) else (n.module or "")).split(".")[0]
        for n in ast.walk(f.tree)
        if isinstance(n, (ast.Import, ast.ImportFrom))
        for a in (n.names if isinstance(n, ast.Import) else [ast.alias(name="")])
    }
    if imported & _STRUCTURED_PY:
        return
    for node in ast.walk(f.tree):
        if isinstance(node, ast.Call):
            name = dotted(node.func)
            if name in ("logging.basicConfig", "basicConfig"):
                if keyword(node, "handlers") is not None or any(
                    k.arg is None for k in node.keywords
                ):
                    continue
                fmt = keyword(node, "format")
                if fmt is None:
                    yield node.lineno, "basicConfig() sets no format: the default has no timestamp"
                elif isinstance(const(fmt), str):
                    yield from _check_fmt(node.lineno, str(const(fmt)))
            elif name in ("logging.Formatter", "Formatter"):
                fmt = node.args[0] if node.args else keyword(node, "fmt")
                if fmt is None:
                    yield node.lineno, "Formatter() has no format: the default has no timestamp"
                elif isinstance(const(fmt), str):
                    yield from _check_fmt(node.lineno, str(const(fmt)))
        elif isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values, strict=True):
                if (
                    isinstance(k, ast.Constant)
                    and k.value == "format"
                    and isinstance(v, ast.Constant)
                    and isinstance(v.value, str)
                    and "%(" in v.value
                ):
                    yield from _check_fmt(v.lineno, v.value)


def _check_fmt(line: int, fmt: str) -> Iterator[tuple[int, str]]:
    if not re.search(r"asctime|\{asctime", fmt):
        yield line, f"log format {fmt!r} has no timestamp"
    elif not _PY_SOURCE_FIELD.search(fmt):
        yield line, f"log format {fmt!r} says when but not where (no logger, module or file)"


_WINSTON = re.compile(r"(?<![\w$.])(?:winston\s*\.\s*)?createLogger\s*\(")


def _js_format(f: SourceFile) -> Iterator[tuple[int, str]]:
    assert f.lexed is not None
    code = f.lexed.code
    mods = {s.value for s in f.lexed.strings if s.kind in ("single", "double")}
    if "winston" in mods:
        for m, open_idx, close in calls(code, _WINSTON):
            args = code[open_idx + 1 : close]
            if not re.search(r"timestamp\b", args):
                yield f.lexed.line_of(m.start()), "winston createLogger() has no timestamp format"
    if "pino" in mods:
        for m in re.finditer(r"timestamp\s*:\s*false", code):
            yield f.lexed.line_of(m.start()), "pino is configured with timestamp: false"


def _format(scan: Scan) -> Iterable[Finding]:
    found = False
    for f in scan.files:
        if f.tree is not None:
            hits = list(_py_format(f))
        else:
            hits = list(_js_format(f))
        for line, why in sorted(set(hits)):
            yield Finding(f.path, line, why)
        found = found or bool(hits)
    if not found and not any(_configures_logging(f) for f in scan.files):
        raise NotApplicable("no logging configuration was found in the sources read")


def _configures_logging(f: SourceFile) -> bool:
    if f.tree is not None:
        return any(
            isinstance(n, ast.Call)
            and dotted(n.func)
            in (
                "logging.basicConfig",
                "basicConfig",
                "logging.Formatter",
                "Formatter",
                "dictConfig",
            )
            or isinstance(n, ast.Constant)
            and isinstance(n.value, str)
            and "%(asctime)" in n.value
            for n in ast.walk(f.tree)
        )
    assert f.lexed is not None
    return bool(re.search(r"createLogger\s*\(|\bpino\s*\(|bunyan\.createLogger", f.lexed.code))


_BLIND_LOG = (
    "Reads Python and JavaScript/TypeScript. A logging call is found by the receiver name "
    "(logger, log, logging, console, a name ending in logger, audit*) or a function named like "
    "an audit helper; loggers named another way, wrapper functions and logging done in a "
    "framework layer or by another service are not seen. "
)

RULES: tuple[Rule, ...] = (
    Rule(
        id="asvsglog.no-sensitive-values-logged",
        title="Log calls do not include credentials, tokens, keys or card data",
        kind=KIND_SOURCE,
        languages=("python", "javascript", "typescript"),
        detect=_sensitive,
        blind_spots=_BLIND_LOG
        + "It judges identifier and key names only (password, token, secret, api key, card number, "
        "session id and similar), so a secret held in a neutrally named variable, or a value "
        "logged after being built into a string elsewhere, is missed; a name that only looks "
        "secret (such as a token count) can raise a finding. It does not read log output.",
        remedy="Remove the value from the log call, or log a masked or hashed form.",
    ),
    Rule(
        id="asvsglog.request-data-encoded-in-logs",
        title="Log calls do not write request data into the line unencoded",
        kind=KIND_SOURCE,
        languages=("python", "javascript", "typescript"),
        detect=_injection,
        blind_spots=_BLIND_LOG
        + "It sees request data (names request and req, and one local alias) put into the message "
        "text or a %s argument, and not wrapped in repr, %r, json.dumps, an escape or a replace. "
        "Structured loggers that encode values themselves (JSON output) make a finding harmless; "
        "data that reaches a log through a function argument or another variable is missed.",
        remedy="Log request data with %r or a structured field, or strip line breaks first.",
    ),
    Rule(
        id="asvsglog.auth-outcomes-logged",
        title="Functions that check credentials make a logging call",
        kind=KIND_SOURCE,
        languages=("python", "javascript", "typescript"),
        detect=_auth,
        blind_spots=_BLIND_LOG
        + "It looks for a function that calls a password or credential check (check_password, "
        "verify_password, bcrypt.compare, authenticate, passport.authenticate and similar) and has "
        "no logging call anywhere in its body. It does not tell success from failure, does not "
        "see the method or factor recorded, and a log written by the caller is not seen.",
        remedy="Log both the success and the failure of each authentication attempt.",
    ),
    Rule(
        id="asvsglog.access-denials-logged",
        title="Places that deny access make a logging call",
        kind=KIND_SOURCE,
        languages=("python", "javascript", "typescript"),
        detect=_denials,
        blind_spots=_BLIND_LOG
        + "It finds a raise or response that denies access (PermissionDenied, Forbidden, "
        "abort(403), "
        "res.status(401|403), and similar) with no logging call in its block or before it in "
        "an enclosing block. A denial that "
        "a global error handler or middleware logs is reported although it is logged; decorators "
        "and framework permission classes that deny elsewhere are not seen; the L3 duty to log "
        "allowed decisions is not checked.",
        remedy="Log the denied attempt (who, what, which rule) where access is refused.",
    ),
    Rule(
        id="asvsglog.errors-not-swallowed",
        title="Broad exception handlers log or re-raise what they catch",
        kind=KIND_SOURCE,
        languages=("python", "javascript", "typescript"),
        detect=_silent,
        blind_spots=_BLIND_LOG
        + "Python: handlers for Exception, BaseException or a bare except. JavaScript: any catch "
        "block and `.catch(() => {})`. A handler that uses the error value in any other way "
        "(returns it, stores it, passes it on) counts as handling it, so an error that is stored "
        "and never reported is missed; narrow handlers for expected errors are not judged.",
        remedy="Log the error with its traceback, or re-raise it.",
    ),
    Rule(
        id="asvsglog.checks-fail-closed",
        title="A failed validation or authorization step does not let processing continue",
        kind=KIND_SOURCE,
        languages=("python", "javascript", "typescript"),
        detect=_fail_open,
        blind_spots=_BLIND_LOG
        + "It finds a try block that calls a check named validate*, verify*, authenticate*, "
        "authorize*, check_permission and similar, whose handler neither stops (raise, return, "
        "abort, response, continue, break) nor uses the error, or returns True. Checks with other "
        "names, failures handled outside a try block, and a fallback value that is itself unsafe "
        "are not seen.",
        remedy="Deny the request in the handler: raise, return an error response or abort.",
    ),
    Rule(
        id="asvsglog.no-internals-in-error-responses",
        title="Error responses do not include the exception, message or stack trace",
        kind=KIND_SOURCE,
        languages=("python", "javascript", "typescript"),
        detect=_leak,
        blind_spots="Reads Python and JavaScript/TypeScript. Python: an except handler that builds "
        "a response (jsonify, Response, HTTPException and similar), returns a (body, 4xx/5xx) "
        "tuple, or returns traceback text, and puts the exception, str(e), its message or a "
        "traceback in it; handlers for exceptions written for callers (names with Http, Api, "
        "Validation, Client, NotFound and similar) are skipped, and a returned dict or model "
        "is not read. JavaScript: a res.send/json/end call that carries err, err.message or "
        "err.stack. Errors leaked by a framework debug mode or by a global handler written "
        "elsewhere, and internal detail added through other variables, are not seen.",
        remedy="Return a fixed message and an error id; log the exception server-side.",
    ),
    Rule(
        id="asvsglog.last-resort-handler",
        title="A catch-all error handler exists and logs what it catches",
        kind=KIND_SOURCE,
        languages=("python", "javascript", "typescript"),
        detect=_last_resort,
        blind_spots=_BLIND_LOG
        + "Node: a server built with express, koa, fastify, restify, hapi or Nest needs a "
        "process uncaughtException or unhandledRejection handler, an error middleware or a "
        "framework error hook. Python: explicit catch-all handlers (errorhandler, "
        "exception_handler, sys.excepthook) are checked for a logging call; a Python app with "
        "none is reported unavailable, since the frameworks log unhandled errors by default. "
        "Whether the process survives an error is not checked.",
        remedy="Register a catch-all handler that logs the error and keeps the process serving.",
    ),
    Rule(
        id="asvsglog.log-format-has-timestamp",
        title="Log formats carry a timestamp (and a source)",
        kind=KIND_SOURCE,
        languages=("python", "javascript", "typescript"),
        detect=_format,
        blind_spots=_BLIND_LOG
        + "It reads logging.basicConfig, Formatter and dictConfig format strings (a timestamp "
        "and a "
        "logger, module or file field), winston createLogger and pino settings. Who acted and what "
        "happened are in the message, which this does not read; logs formatted by a platform "
        "agent are not seen.",
        remedy="Add %(asctime)s and %(name)s (or a structured logger with a timestamp).",
    ),
)
