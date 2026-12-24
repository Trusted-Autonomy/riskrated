"""Rules about how a web application takes input and changes state.

Kind: source. Languages: Python (syntax tree), JavaScript and TypeScript (lexed).

* `html-sinks`: front-end code that writes a non-literal value into the page as markup.
* `open-redirect`: a redirect whose target comes straight from the request with no host check.
* `message-origin`: a `message` event handler that never looks at the sender's origin.
* `jsonp-offered`: the application reads a `callback` parameter or answers with JSONP.
* `state-change-on-safe-method`: a GET-only route named like a destructive action.
* `csrf-not-disabled`: CSRF protection switched off, or left out of a Django middleware list.

Every rule reads literal names and shapes only; the blind spots say what that misses.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable, Iterator

from ..monitorkit import Finding, NotApplicable, Rule, Scan, SourceFile
from ..monitorkit.model import KIND_SOURCE
from ..monitorkit.x_b import (
    _JS_WEB,
    assigned_names,
    const_str,
    dotted,
    enclosing_functions,
    expr_end,
    js_calls,
    js_header_pairs,
    js_imports,
    js_props,
    match_close,
    py_calls,
    py_imports,
    serves_http,
    span_text,
    string_in,
    tail,
)

# ---------------------------------------------------------------- html-sinks

_SANITIZER = re.compile(
    r"(?i)sanitiz|DOMPurify|purify|\besc\w*\(|encodeHtml|trustedTypes|createHTML|\bxss\s*\("
)
_ASSIGN_SINK = re.compile(r"\.\s*(innerHTML|outerHTML)\s*\+?=(?!=)")
_CALL_SINKS = (
    (re.compile(r"\.\s*insertAdjacentHTML\b"), "insertAdjacentHTML", 1),
    (re.compile(r"\bdocument\s*\.\s*write(?:ln)?\b"), "document.write", 0),
)
_DANGEROUS = re.compile(r"\bdangerouslySetInnerHTML\b")
_HTML_FN = re.compile(r"\.\s*html\b")


def _dynamic(f: SourceFile, span: tuple[int, int]) -> bool:
    """True when `span` is not just string literals joined with `+`, and no sanitizer is named."""
    assert f.lexed is not None
    code = f.lexed.code[span[0] : span[1]]
    if not code.strip():
        return False
    if _SANITIZER.search(code):
        return False
    return not span_text(f, span)[1]


def _html_sinks(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        lexed = f.lexed
        if lexed is None:
            continue
        code = lexed.code
        for m in _ASSIGN_SINK.finditer(code):
            span = (m.end(), expr_end(code, m.end()))
            if _dynamic(f, span):
                yield Finding(
                    f.path,
                    lexed.line_of(m.start()),
                    f"{m.group(1)} is given a value that is not a string literal",
                )
        for pattern, label, index in _CALL_SINKS:
            for call in js_calls(f, pattern):
                if len(call.args) > index and _dynamic(f, call.args[index]):
                    yield Finding(
                        f.path,
                        lexed.line_of(call.start),
                        f"{label} is given a value that is not a string literal",
                    )
        for m in _DANGEROUS.finditer(code):
            end = min(len(code), m.end() + 200)
            html = re.search(r"__html\s*:", code[m.end() : end])
            if html:
                start = m.end() + html.end()
                if _dynamic(f, (start, expr_end(code, start))):
                    yield Finding(
                        f.path,
                        lexed.line_of(m.start()),
                        "dangerouslySetInnerHTML is given a value that is not a string literal",
                    )
        if re.search(r"\$\s*\(|\bjQuery\b", code):
            for call in js_calls(f, _HTML_FN):
                if call.args and _dynamic(f, call.args[0]):
                    yield Finding(
                        f.path,
                        lexed.line_of(call.start),
                        "jQuery .html() is given a value that is not a string literal",
                    )


# ---------------------------------------------------------------- open-redirect

_PY_REQUEST_ROOTS = {"request", "req"}
_PY_REQUEST_PARTS = {
    "args",
    "GET",
    "POST",
    "form",
    "values",
    "query_params",
    "json",
    "data",
    "params",
    "query",
    "body",
    "cookies",
    "REQUEST",
}
_PY_PARAM_NAMES = {
    "next",
    "url",
    "redirect",
    "redirect_url",
    "redirect_to",
    "return_to",
    "return_url",
    "redirect_uri",
    "target",
    "goto",
    "dest",
    "destination",
    "continue",
    "callback_url",
    "back",
}
_PY_REDIRECTS = {
    "redirect",
    "HttpResponseRedirect",
    "HttpResponsePermanentRedirect",
    "RedirectResponse",
    "HTTPFound",
    "HTTPSeeOther",
    "HTTPMovedPermanently",
    "HTTPTemporaryRedirect",
    "HTTPPermanentRedirect",
}
_PY_BUILDERS = {
    "url_for",
    "reverse",
    "reverse_lazy",
    "resolve_url",
    "urljoin_safe",
    "quote",
    "url_quote",
}
_PY_ROUTE_DECORATORS = {"route", "get", "post", "put", "patch", "delete", "api_route", "websocket"}
_PY_HOST_ATTRS = {"netloc", "hostname", "host"}
_PY_VALIDATOR = re.compile(
    r"url_has_allowed_host_and_scheme|(?=.*(?:url|redirect|host|next|target|origin))"
    r"(?=.*(?:safe|allow|valid|trust|whitelist|check|verify))",
    re.I,
)


def _is_request_source(node: ast.AST) -> bool:
    """`request.args`, `request.GET["x"]`, `request.args.get("x")`, ...: a chain from `request`."""
    while True:
        if isinstance(node, ast.Call):
            node = node.func
        elif isinstance(node, ast.Subscript):
            node = node.value
        elif isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Name) and node.value.id in _PY_REQUEST_ROOTS:
                return node.attr in _PY_REQUEST_PARTS
            node = node.value
        else:
            return False


def _tainted(node: ast.AST | None, names: set[str]) -> bool:
    if node is None:
        return False
    if isinstance(node, ast.Name):
        return node.id in names
    if _is_request_source(node):
        return True
    if isinstance(node, ast.Call):
        if tail(node.func) in _PY_BUILDERS:
            return False
        parts = [*node.args, *(k.value for k in node.keywords)]
        recv = node.func.value if isinstance(node.func, ast.Attribute) else None
        return any(_tainted(p, names) for p in parts) or _tainted(recv, names)
    if isinstance(node, (ast.BinOp, ast.BoolOp, ast.JoinedStr, ast.IfExp, ast.Subscript)):
        return any(_tainted(c, names) for c in ast.iter_child_nodes(node))
    if isinstance(node, ast.FormattedValue):
        return _tainted(node.value, names)
    if isinstance(node, ast.Attribute):
        return _tainted(node.value, names)
    return False


def _py_validates(scope: ast.AST) -> bool:
    for n in ast.walk(scope):
        if isinstance(n, ast.Call) and _PY_VALIDATOR.search(tail(n.func)):
            return True
        if isinstance(n, ast.Compare) and any(
            isinstance(a, ast.Attribute) and a.attr in _PY_HOST_ATTRS for a in ast.walk(n)
        ):
            return True
        if isinstance(n, ast.Constant) and n.value == "//":
            return True
        if isinstance(n, ast.Attribute) and n.attr in ("netloc", "hostname"):
            return True  # the parsed host is looked at: `if urlparse(x).netloc:` and the like
    return False


def _route_params(func: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    routed = any(
        isinstance(d, ast.Call) and tail(d.func) in _PY_ROUTE_DECORATORS
        for d in func.decorator_list
    )
    if not routed:
        return set()
    return {a.arg for a in func.args.args + func.args.kwonlyargs if a.arg in _PY_PARAM_NAMES}


def _py_redirects(f: SourceFile) -> Iterator[Finding]:
    assert f.tree is not None
    scopes: list[ast.AST] = [*enclosing_functions(f.tree), f.tree]
    seen: set[int] = set()
    for scope in scopes:
        names: set[str] = (
            _route_params(scope)
            if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef))
            else set()
        )
        for _ in range(2):
            for n in ast.walk(scope):
                if isinstance(n, ast.Assign) and _tainted(n.value, names):
                    names.update(t.id for t in n.targets if isinstance(t, ast.Name))
        sinks = [c for c in py_calls(scope) if tail(c.func) in _PY_REDIRECTS and id(c) not in seen]
        for call in sinks:
            target = (
                call.args[0]
                if call.args
                else next(
                    (k.value for k in call.keywords if k.arg in ("url", "location", "to")), None
                )
            )
            if _tainted(target, names) and not _py_validates(scope):
                seen.add(id(call))
                yield Finding(
                    f.path,
                    call.lineno,
                    "the redirect target comes from the request; no host check in this function",
                )


_JS_SOURCE = re.compile(
    r"\b(?:req|request|ctx)\s*\.\s*(?:query|body|params)\b|"
    r"\bdocument\s*\.\s*referrer\b|\bsearchParams\s*\.\s*get\b|\bURLSearchParams\b"
)
_JS_LOCATION_PART = re.compile(r"\blocation\s*\.\s*(?:search|hash)\b")
_JS_SAME_PATH = re.compile(r"\blocation\s*\.\s*(?:pathname|origin)\b")


def _has_source(text: str) -> bool:
    """A request or URL value; `location.search` after `location.pathname` stays on this page."""
    if _JS_SOURCE.search(text):
        return True
    return bool(_JS_LOCATION_PART.search(text)) and not _JS_SAME_PATH.search(text)


_JS_VALIDATION = re.compile(
    r"(?i)\ballow(?:ed)?(?:hosts?|origins?|redirects?|list)\w*|\bwhitelist\w*|\bisSafe\w*|"
    r"\bsafeRedirect\w*|\bisRelative\w*|\bvalidateRedirect\w*|\bsanitizeRedirect\w*|"
    r"\bisValidRedirect\w*|\.\s*(?:host|hostname|origin)\s*(?:===|!==|==|!=)|"
    r"(?:===|!==|==|!=)\s*\w+(?:\.\w+)*\s*\.\s*(?:host|hostname|origin)\b"
)
_JS_REDIRECT_CALLS = (
    re.compile(r"\.\s*redirect\b"),
    re.compile(r"\blocation\s*\.\s*(?:assign|replace)\b"),
    re.compile(r"\bwindow\s*\.\s*open\b"),
)
_JS_LOCATION_ASSIGN = re.compile(
    r"\b(?:window\s*\.\s*)?(?:document\s*\.\s*)?location(?:\s*\.\s*href)?\s*=(?!=)"
)
_JS_DECL = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=(?!=)")
_JS_DESTRUCT = re.compile(r"\b(?:const|let|var)\s*\{([^}]*)\}\s*=(?!=)")


def _js_tainted_names(f: SourceFile) -> set[str]:
    assert f.lexed is not None
    code = f.lexed.code
    names: set[str] = set()
    for m in _JS_DECL.finditer(code):
        if _has_source(code[m.end() : expr_end(code, m.end())]):
            names.add(m.group(1))
    for m in _JS_DESTRUCT.finditer(code):
        if _has_source(code[m.end() : expr_end(code, m.end())]):
            for part in m.group(1).split(","):
                ident = re.split(r"[:=]", part)[-1 if ":" in part else 0].strip()
                if re.fullmatch(r"[A-Za-z_$][\w$]*", ident):
                    names.add(ident)
    return names


def _js_redirects(f: SourceFile) -> Iterator[Finding]:
    assert f.lexed is not None
    code = f.lexed.code
    if _JS_VALIDATION.search(code) or (
        re.search(r"startsWith\s*\(\s*['\"]/['\"]", f.text) and re.search(r"['\"]//['\"]", f.text)
    ):
        return
    names = _js_tainted_names(f)
    name_re = (
        re.compile(
            r"(?<![\w$.])(?:" + "|".join(re.escape(n) for n in sorted(names)) + r")(?![\w$])"
        )
        if names
        else None
    )

    def tainted(span: tuple[int, int]) -> bool:
        text = code[span[0] : span[1]]
        return _has_source(text) or bool(name_re and name_re.search(text))

    for pattern in _JS_REDIRECT_CALLS:
        for call in js_calls(f, pattern):
            args = [a for a in call.args if not re.fullmatch(r"\s*\d{3}\s*", code[a[0] : a[1]])]
            if args and tainted(args[0]):
                yield Finding(
                    f.path,
                    f.lexed.line_of(call.start),
                    "the redirect target comes from the request and no host check is in this file",
                )
    for m in _JS_LOCATION_ASSIGN.finditer(code):
        span = (m.end(), expr_end(code, m.end()))
        if tainted(span):
            yield Finding(
                f.path,
                f.lexed.line_of(m.start()),
                "the page is sent to an address taken from the URL; no host check in this file",
            )
    for name, span, line in js_header_pairs(f):
        if name == "location" and tainted(span):
            yield Finding(
                f.path,
                line,
                "the Location header comes from the request and no host check is in this file",
            )


def _open_redirect(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        if f.tree is not None:
            yield from _py_redirects(f)
        elif f.lexed is not None:
            yield from _js_redirects(f)


# ---------------------------------------------------------------- message-origin

_FN_START = re.compile(r"\s*(?:async\b\s*)?(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)")
_ORIGIN_IDENT = re.compile(r"\borigin\b")


def _handler_region(f: SourceFile, span: tuple[int, int]) -> tuple[int, int] | None:
    """The text a handler argument stands for: itself if inline, else its definition, else None."""
    assert f.lexed is not None
    code = f.lexed.code
    if _FN_START.match(code, span[0], span[1]):
        return span
    idents = re.findall(r"[A-Za-z_$][\w$]*", code[span[0] : span[1]])
    idents = [i for i in idents if i not in ("this", "bind", "window")]
    if not idents:
        return None
    name = re.escape(
        idents[0] if len(idents) == 1 else idents[-1] if idents[-1] != "self" else idents[0]
    )
    for pattern in (
        rf"\bfunction\s+{name}\s*\(",
        rf"\b(?:const|let|var)\s+{name}\s*=(?!=)",
        rf"(?m)^\s*(?:async\s+)?{name}\s*\([^)]*\)\s*(?::[^{{;]+)?\{{",
    ):
        m = re.search(pattern, code)
        if not m:
            continue
        if pattern.startswith(r"\b(?:const"):
            return (m.end(), expr_end(code, m.end()))
        brace = code.find("{", m.end() - 1 if pattern.endswith(r"\{") else m.end())
        close = match_close(code, brace) if brace >= 0 else -1
        return (m.start(), close + 1) if close > 0 else None
    return None


_MESSAGE_RECEIVER = re.compile(r"(?:\b(?:window|globalThis|top|parent)\s*\.\s*)?$")


def _message_origin(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        if f.lexed is None:
            continue
        code = f.lexed.code
        handlers: list[tuple[int, tuple[int, int]]] = []
        for call in js_calls(f, re.compile(r"\baddEventListener\b")):
            if len(call.args) < 2:
                continue
            lit = string_in(f, call.args[0])
            if lit is None or lit.value != "message":
                continue
            before = code[max(0, call.start - 40) : call.start]
            if before.rstrip().endswith(".") and not re.search(
                r"\b(?:window|globalThis|top|parent)\s*\.\s*$", before
            ):
                continue  # a worker, channel, port or socket: not another window
            handlers.append((call.start, call.args[1]))
        for m in re.finditer(r"(?<![\w$.])(?:window\s*\.\s*)?onmessage\s*=(?!=)", code):
            handlers.append((m.start(), (m.end(), expr_end(code, m.end()))))
        for start, span in handlers:
            region = _handler_region(f, span)
            if region is None:
                continue
            if not _ORIGIN_IDENT.search(code[region[0] : region[1]]):
                yield Finding(
                    f.path,
                    f.lexed.line_of(start),
                    "a message handler never reads the sender's origin",
                )


# ---------------------------------------------------------------- jsonp-offered

_JSONP_PARAMS = {"callback", "jsonp", "jsoncallback", "jsonpcallback"}
_JSONP_MODULES = {"flask_jsonpify", "django_jsonp", "flask_jsonp", "aiohttp_jsonp", "fastapi_jsonp"}
_JS_JSONP_READ = re.compile(r"\b(?:req|request|ctx)\s*\.\s*query\s*\.\s*(callback|jsonp\w*)\b")
_JS_JSONP_INDEX = re.compile(r"\bquery\s*\[\s*(['\"])(\s*)\1\s*\]")


def _py_jsonp(f: SourceFile) -> Iterator[Finding]:
    assert f.tree is not None
    for module in sorted(py_imports(f.tree) & _JSONP_MODULES):
        yield Finding(f.path, 1, f"the JSONP helper {module} is imported")
    for node in ast.walk(f.tree):
        key: str | None = None
        base: ast.AST
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "get"
        ):
            key = const_str(node.args[0]) if node.args else None
            base = node.func.value
            line = node.lineno
        elif isinstance(node, ast.Subscript):
            key = const_str(node.slice)
            base = node.value
            line = node.lineno
        else:
            continue
        if key and key.lower() in _JSONP_PARAMS and _is_request_source(base):
            yield Finding(f.path, line, f"the request parameter {key!r} is read: a JSONP callback")


def _js_jsonp(f: SourceFile) -> Iterator[Finding]:
    assert f.lexed is not None
    code = f.lexed.code
    for m in _JS_JSONP_READ.finditer(code):
        yield Finding(
            f.path,
            f.lexed.line_of(m.start()),
            f"the request parameter {m.group(1)!r} is read: a JSONP callback",
        )
    for m in _JS_JSONP_INDEX.finditer(code):
        key = f.text[m.start(2) : m.end(2)]
        if key.lower() in _JSONP_PARAMS:
            yield Finding(
                f.path,
                f.lexed.line_of(m.start()),
                f"the request parameter {key!r} is read: a JSONP callback",
            )
    for call in js_calls(f, re.compile(r"\.\s*jsonp\b")):
        yield Finding(f.path, f.lexed.line_of(call.start), "a response is sent with .jsonp()")


def _jsonp(scan: Scan) -> Iterable[Finding]:
    if not serves_http(scan.files):
        raise NotApplicable("no source file imports a web framework, so no response is built here")
    for f in scan.files:
        if f.tree is not None:
            yield from _py_jsonp(f)
        elif f.lexed is not None:
            yield from _js_jsonp(f)


# ---------------------------------------------------------------- state-change-on-safe-method

_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
_VERBS = {
    "delete",
    "remove",
    "destroy",
    "purge",
    "revoke",
    "transfer",
    "approve",
    "deactivate",
    "ban",
    "drop",
    "wipe",
    "erase",
}
_PY_ROUTE_METHODS = {"get": {"GET"}, "head": {"HEAD"}, "options": {"OPTIONS"}}
_PARAM_SEGMENT = re.compile(r"^(<.*>|\{.*\}|:.*|\*.*)$")


def _verb_name(text: str) -> str | None:
    tokens = [t for t in re.split(r"[-_]+|(?<=[a-z])(?=[A-Z])", text) if t]
    return tokens[0].lower() if tokens and tokens[0].lower() in _VERBS else None


def _path_verb(path: str) -> str | None:
    segments = [s for s in path.split("/") if s and not _PARAM_SEGMENT.match(s)]
    return _verb_name(segments[-1]) if segments else None


def _py_methods(dec: ast.Call) -> set[str] | None:
    name = tail(dec.func)
    if name in _PY_ROUTE_METHODS:
        return _PY_ROUTE_METHODS[name]
    if name in ("route", "api_route"):
        for k in dec.keywords:
            if k.arg == "methods" and isinstance(k.value, (ast.List, ast.Tuple, ast.Set)):
                return {s.upper() for s in map(const_str, k.value.elts) if s}
            if k.arg == "methods":
                return None
        return {"GET"}
    return None


def _py_safe_method_changes(f: SourceFile) -> Iterator[Finding]:
    assert f.tree is not None
    for func in enumerate_functions(f.tree):
        for dec in func.decorator_list:
            if not isinstance(dec, ast.Call):
                continue
            methods = _py_methods(dec)
            if not methods or not methods <= _SAFE_METHODS:
                continue
            path = const_str(dec.args[0]) if dec.args else None
            verb = (_path_verb(path) if path else None) or _verb_name(func.name)
            if verb:
                yield Finding(
                    f.path,
                    func.lineno,
                    f"route {path or func.name!r} is reachable with {'/'.join(sorted(methods))} "
                    f"and is named like a state-changing action ({verb})",
                )


def enumerate_functions(tree: ast.AST) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
    return list(enclosing_functions(tree))


def _js_safe_method_changes(f: SourceFile) -> Iterator[Finding]:
    assert f.lexed is not None
    if not (js_imports(f) & _JS_WEB):
        return
    for pattern, method in (
        (re.compile(r"\.\s*get\b"), "GET"),
        (re.compile(r"\.\s*head\b"), "HEAD"),
    ):
        for call in js_calls(f, pattern):
            lit = string_in(f, call.args[0]) if call.args else None
            if lit is None or not lit.value.startswith("/"):
                continue
            verb = _path_verb(lit.value)
            if verb:
                yield Finding(
                    f.path,
                    f.lexed.line_of(call.start),
                    f"route {lit.value!r} is reachable with {method} and is named like a "
                    f"state-changing action ({verb})",
                )


def _safe_methods(scan: Scan) -> Iterable[Finding]:
    if not serves_http(scan.files):
        raise NotApplicable(
            "no source file imports a web framework, so no routes are declared here"
        )
    for f in scan.files:
        if f.tree is not None:
            yield from _py_safe_method_changes(f)
        elif f.lexed is not None:
            yield from _js_safe_method_changes(f)


# ---------------------------------------------------------------- csrf-not-disabled

_CSRF_SETTINGS = {"WTF_CSRF_ENABLED", "WTF_CSRF_CHECK_DEFAULT", "CSRF_ENABLED"}
_UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}


def _py_csrf(f: SourceFile) -> Iterator[Finding]:
    assert f.tree is not None
    for name, node, line in assigned_names(f.tree):
        if name in _CSRF_SETTINGS and isinstance(node, ast.Constant) and not node.value:
            yield Finding(f.path, line, f"{name} switches CSRF protection off")
        if name == "MIDDLEWARE" and isinstance(node, (ast.List, ast.Tuple)):
            entries = [s for s in map(const_str, node.elts) if s]
            if any(e.startswith("django.") for e in entries) and not any(
                e.endswith("CsrfViewMiddleware") for e in entries
            ):
                yield Finding(f.path, line, "the Django MIDDLEWARE list has no CsrfViewMiddleware")
    for item in ast.walk(f.tree):
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in item.decorator_list:
                d = dec.func if isinstance(dec, ast.Call) else dec
                if tail(d) == "csrf_exempt" or (
                    tail(d) == "exempt" and "csrf" in dotted(d).lower()
                ):
                    yield Finding(
                        f.path, item.lineno, f"{item.name} is exempt from CSRF protection"
                    )
            continue
        if isinstance(item, ast.Call):
            target = item.func
            if tail(target) == "csrf_exempt" or (
                tail(target) == "exempt" and "csrf" in dotted(target).lower()
            ):
                yield Finding(f.path, item.lineno, "a view is exempted from CSRF protection")
        if isinstance(item, ast.ClassDef):
            for base in item.bases:
                if tail(base) == "CsrfExemptMixin":
                    yield Finding(
                        f.path, item.lineno, f"{item.name} is exempt from CSRF protection"
                    )


_JS_CSRF_OFF = re.compile(r"\b(?:csrf\w*|checkCsrf\w*)\s*:\s*false\b|\bskipCSRFCheck\b")


def _js_csrf(f: SourceFile) -> Iterator[Finding]:
    assert f.lexed is not None
    code = f.lexed.code
    for m in _JS_CSRF_OFF.finditer(code):
        yield Finding(f.path, f.lexed.line_of(m.start()), "CSRF protection is switched off")
    for call in js_calls(f, re.compile(r"\b(?:csurf|csrf|lusca\.csrf)\b")):
        for span in call.args:
            props = js_props(f, span)
            if props and "ignoreMethods" in props:
                text = f.text[props["ignoreMethods"][0] : props["ignoreMethods"][1]]
                if _UNSAFE & {w.upper() for w in re.findall(r"[A-Za-z]+", text)}:
                    yield Finding(
                        f.path,
                        f.lexed.line_of(call.start),
                        "ignoreMethods lists a state-changing method",
                    )


def _csrf(scan: Scan) -> Iterable[Finding]:
    if not serves_http(scan.files):
        raise NotApplicable(
            "no source file imports a web framework, so no requests are handled here"
        )
    for f in scan.files:
        if f.tree is not None:
            yield from _py_csrf(f)
        elif f.lexed is not None:
            yield from _js_csrf(f)


_LANGS = ("python", "javascript", "typescript")

RULES: tuple[Rule, ...] = (
    Rule(
        id="asvsbweb.html-sinks",
        title="Front-end code does not write non-literal values into the page as HTML",
        kind=KIND_SOURCE,
        languages=("javascript", "typescript"),
        detect=_html_sinks,
        blind_spots=(
            "Looks at innerHTML, outerHTML, insertAdjacentHTML, document.write, "
            "dangerouslySetInnerHTML and jQuery html() in JavaScript/TypeScript. Anything that "
            "names a sanitizer or an esc/escape function in the same expression passes, so a "
            "weak or partial one is not caught. "
            "It cannot tell attacker data from trusted data, so a flagged line may hold trusted "
            "markup. Markup in HTML templates, Vue v-html and DOM methods that parse markup in "
            "other ways are not read."
        ),
        remedy="Insert text with textContent or createTextNode, or sanitize the markup first.",
    ),
    Rule(
        id="asvsbweb.open-redirect",
        title="Redirect targets taken from the request are checked against a host list",
        kind=KIND_SOURCE,
        languages=_LANGS,
        detect=_open_redirect,
        blind_spots=(
            "Follows a request value into a redirect call in the same function (Python) or "
            "the same "
            "file (JavaScript/TypeScript) by variable name, nothing deeper. A check is recognised "
            "by its name, a host comparison, or a '//' test; it is not judged for being correct. "
            "Redirect targets passed between functions or modules, and frameworks that redirect "
            "by configuration, are not seen."
        ),
        remedy="Compare the target's host with a list of allowed hosts before redirecting.",
    ),
    Rule(
        id="asvsbweb.message-origin",
        title="Window message handlers read the sender's origin",
        kind=KIND_SOURCE,
        languages=("javascript", "typescript"),
        detect=_message_origin,
        blind_spots=(
            "Finds window message handlers registered with addEventListener or onmessage and "
            "checks that the handler text mentions an origin. It does not check that the origin is "
            "compared with a list of trusted values, or that the data format is checked. "
            "A handler imported from another file is not read, and a check that uses event.source "
            "alone is reported."
        ),
        remedy="Compare event.origin with a list of trusted origins and return early otherwise.",
    ),
    Rule(
        id="asvsbweb.jsonp-offered",
        title="The application does not answer with JSONP or read a callback parameter",
        kind=KIND_SOURCE,
        languages=_LANGS,
        detect=_jsonp,
        blind_spots=(
            "Finds a request parameter named callback or jsonp being read, Express .jsonp() and "
            "the "
            "common Python JSONP helpers. A JSONP endpoint written under another parameter name, "
            "or a callback parameter used for something else (reported anyway), is not told "
            "apart."
        ),
        remedy="Serve JSON with CORS instead of JSONP and drop the callback parameter.",
    ),
    Rule(
        id="asvsbweb.state-change-on-safe-method",
        title="Routes named like destructive actions are not reachable with GET",
        kind=KIND_SOURCE,
        languages=_LANGS,
        detect=_safe_methods,
        blind_spots=(
            "Reads route declarations of Flask, FastAPI, Express and similar frameworks and flags "
            "a GET-only route whose last path segment or handler name starts with delete, remove, "
            "destroy, purge, revoke, transfer, approve, deactivate, ban, drop, wipe or erase. "
            "A state change under another name, a Django URL conf, and a GET that only shows a "
            "confirmation page are not told apart or not seen."
        ),
        remedy="Register the route for POST, PUT, PATCH or DELETE.",
    ),
    Rule(
        id="asvsbweb.csrf-not-disabled",
        title="CSRF protection is not switched off or left out of the middleware list",
        kind=KIND_SOURCE,
        languages=_LANGS,
        detect=_csrf,
        blind_spots=(
            "Finds csrf_exempt, Flask-WTF settings that turn the check off, a Django MIDDLEWARE "
            "list without CsrfViewMiddleware, and csurf ignoreMethods with an unsafe method. "
            "It does not show that protection is present on an application with no framework "
            "support, that tokens are checked, or that cookie-less (token header) APIs are safe."
        ),
        remedy="Remove the exemption, or protect the route with a token or a request header.",
    ),
)
