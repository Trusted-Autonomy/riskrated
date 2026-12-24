"""Rules about HTTP response headers set by the application: security headers and CORS.

Kind: source. Languages: Python (syntax tree), JavaScript and TypeScript (lexed).

`response-header` looks for the place where the application sets one response header and, when
the value is a literal, reads it. It also knows the defaults of a few common libraries (helmet,
Flask-Talisman, Django's SecurityMiddleware and django-csp). The rule only runs when a source file
imports a web framework; a library or tool with no HTTP server gets `unavailable`.

Each place that sets the header is YES (meets the check), NO (a readable value that does not) or
MAYBE (set, value not readable). One YES or MAYBE passes the project: headers are often set once,
in one middleware. No place at all, or only readable values that fail, is a finding.

`cors-origin-policy` looks for the two ways of allowing every origin: a literal `*`, and an
Origin request header copied into the response (or a library option that does so) without a check.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from ..monitorkit import Arg, Finding, NotApplicable, Rule, Scan, SourceFile
from ..monitorkit.model import KIND_SOURCE
from ..monitorkit.x_b import (
    assigned_names,
    const_str,
    js_calls,
    js_header_pairs,
    js_imports,
    js_props,
    js_value,
    keywords,
    py_calls,
    py_header_pairs,
    py_imports,
    serves_http,
    span_text,
    string_in,
    tail,
    text_parts,
)

YES, NO, MAYBE = "yes", "no", "maybe"
CHECKS = {
    "csp": "content-security-policy",
    "csp-baseline": "content-security-policy",
    "csp-frame-ancestors": "content-security-policy",
    "csp-report": "content-security-policy",
    "nosniff": "x-content-type-options",
    "referrer-policy": "referrer-policy",
    "coop": "cross-origin-opener-policy",
}
_WHAT = {
    "csp": "a Content-Security-Policy header",
    "csp-baseline": "a Content-Security-Policy with object-src and base-uri limited",
    "csp-frame-ancestors": "a Content-Security-Policy with frame-ancestors",
    "csp-report": "a Content-Security-Policy that names a report destination",
    "nosniff": "X-Content-Type-Options: nosniff",
    "referrer-policy": "a Referrer-Policy that does not leak the full URL",
    "coop": "Cross-Origin-Opener-Policy: same-origin",
}
_HEADER_NAMES = frozenset(CHECKS.values()) | {"access-control-allow-origin"}
_BAD_REFERRER = {"", "unsafe-url", "no-referrer-when-downgrade"}
_GOOD_COOP = {"same-origin", "same-origin-allow-popups", "noopener-allow-popups"}


def _directives(policy: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for part in policy.split(";"):
        tokens = part.split()
        if tokens:
            out.setdefault(tokens[0].lower(), [t.lower() for t in tokens[1:]])
    return out


def _judge(check: str, value: str, exact: bool) -> str:
    """YES, NO or MAYBE for a header value text against `check`."""
    miss = NO if exact else MAYBE
    if check == "csp":
        return YES
    if check in ("csp-baseline", "csp-frame-ancestors", "csp-report"):
        d = _directives(value)
        if check == "csp-baseline":
            obj = d.get("object-src", d.get("default-src", []))
            ok = "'none'" in obj and bool({"'none'", "'self'"} & set(d.get("base-uri", [])))
            return YES if ok else miss
        if check == "csp-frame-ancestors":
            fa = d.get("frame-ancestors")
            return YES if fa and "*" not in fa else miss
        return YES if ("report-uri" in d or "report-to" in d) else miss
    token = value.strip().lower()
    if check == "nosniff":
        return YES if token == "nosniff" else miss
    if check == "referrer-policy":
        last = token.split(",")[-1].strip()
        return (NO if exact else MAYBE) if last in _BAD_REFERRER else YES
    if check == "coop":
        return YES if token in _GOOD_COOP else miss
    return MAYBE


@dataclass(frozen=True)
class Place:
    path: str
    line: int
    state: str
    why: str


def _py_places(f: SourceFile, check: str) -> Iterator[Place]:
    assert f.tree is not None
    wanted = CHECKS[check]
    for name, node, line in py_header_pairs(f.tree):
        if name != wanted:
            continue
        text = text_parts(node)
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            yield Place(f.path, line, _judge(check, node.value, True), "")
        elif text:
            yield Place(f.path, line, _judge(check, text, False), "")
        else:
            yield Place(f.path, line, MAYBE, "")


def _js_places(f: SourceFile, check: str) -> Iterator[Place]:
    wanted = CHECKS[check]
    for name, span, line in js_header_pairs(f):
        if name != wanted:
            continue
        text, exact = span_text(f, span)
        if text:
            yield Place(f.path, line, _judge(check, text, exact), "")
        else:
            yield Place(f.path, line, MAYBE, "")


# --- library defaults

_HELMET_DEFAULT = {
    "csp": YES,
    "csp-baseline": YES,
    "csp-frame-ancestors": YES,
    "csp-report": NO,
    "nosniff": YES,
    "referrer-policy": YES,
    "coop": YES,
}
_HELMET_OPTION = {
    "csp": "contentSecurityPolicy",
    "csp-baseline": "contentSecurityPolicy",
    "csp-frame-ancestors": "contentSecurityPolicy",
    "csp-report": "contentSecurityPolicy",
    "nosniff": "xContentTypeOptions",
    "referrer-policy": "referrerPolicy",
    "coop": "crossOriginOpenerPolicy",
}
_HELMET_DIRECTIVE = {
    "csp-baseline": ("objectSrc", "baseUri"),
    "csp-frame-ancestors": ("frameAncestors",),
    "csp-report": ("reportUri", "reportTo"),
}
_HELMET_MODULES = {"helmet", "@fastify/helmet", "koa-helmet", "fastify-helmet"}


def _helmet_state(f: SourceFile, check: str, opts: tuple[int, int] | None) -> str:
    default = _HELMET_DEFAULT[check]
    if opts is None:
        return default
    props = js_props(f, opts)
    if props is None or "..." in props:
        return MAYBE
    span = props.get(_HELMET_OPTION[check])
    if span is None:
        return default
    if js_value(f, span) is False:
        return NO
    if check in ("csp", "nosniff", "referrer-policy", "coop"):
        return YES
    inner = js_props(f, span)
    if inner is None:
        return MAYBE
    directives = js_props(f, inner["directives"]) if "directives" in inner else {}
    if directives is None or "..." in directives:
        return MAYBE
    use_defaults = (
        js_value(f, inner["useDefaults"]) is not False if "useDefaults" in inner else True
    )
    keys = _HELMET_DIRECTIVE[check]

    def given(key: str) -> bool:
        return (
            key in directives
            or re.sub(r"([A-Z])", lambda m: "-" + m.group(1).lower(), key) in directives
        )

    if check == "csp-report":
        return YES if any(given(k) for k in keys) else NO
    return YES if all(given(k) or use_defaults for k in keys) else NO


def _js_library_places(f: SourceFile, check: str) -> Iterator[Place]:
    assert f.lexed is not None
    if not (js_imports(f) & _HELMET_MODULES):
        return
    for call in js_calls(f, re.compile(r"\bhelmet\w*\b")):
        opts = call.args[0] if call.args else None
        yield Place(f.path, f.lexed.line_of(call.start), _helmet_state(f, check, opts), "")
    for call in js_calls(f, re.compile(r"\bregister\b")):
        if call.args and re.fullmatch(
            r"\s*\w*[hH]elmet\w*\s*", f.lexed.code[call.args[0][0] : call.args[0][1]]
        ):
            opts = call.args[1] if len(call.args) > 1 else None
            yield Place(f.path, f.lexed.line_of(call.start), _helmet_state(f, check, opts), "")


def _dict_keys(node: ast.AST) -> set[str]:
    return {
        k for n in ast.walk(node) if isinstance(n, ast.Dict) for k in map(const_str, n.keys) if k
    }


def _off(node: ast.expr | None) -> bool:
    """A literal that switches an option off (None, False, 0, empty)."""
    return isinstance(node, ast.Constant) and not node.value


def _py_library_places(f: SourceFile, check: str) -> Iterator[Place]:
    assert f.tree is not None
    if "flask_talisman" not in py_imports(f.tree):
        return
    need = {
        "csp-baseline": {"object-src", "base-uri"},
        "csp-frame-ancestors": {"frame-ancestors"},
        "csp-report": {"report-uri", "report-to"},
    }
    for call in py_calls(f.tree):
        if tail(call.func) != "Talisman":
            continue
        kws = keywords(call)
        policy = kws.get("content_security_policy")
        if check == "csp":
            state = NO if _off(policy) else YES
        elif check == "nosniff":
            state = NO if _off(kws.get("x_content_type_options")) else YES
        elif check == "referrer-policy":
            state = NO if _off(kws.get("referrer_policy")) else YES
        elif check == "coop":
            state = NO  # Flask-Talisman sets no Cross-Origin-Opener-Policy by default
        elif policy is None or _off(policy):
            state = NO  # the default policy is only default-src 'self'
        elif isinstance(policy, ast.Dict):
            keys = _dict_keys(policy)
            hit = need[check] <= keys if check == "csp-baseline" else bool(need[check] & keys)
            state = YES if hit else NO
        else:
            state = MAYBE
        yield Place(f.path, call.lineno, state, "")


_DJANGO_CSP_MIDDLEWARE = {
    "csp.middleware.CSPMiddleware",
    "django.middleware.csp.ContentSecurityPolicyMiddleware",
}
_DJANGO_KEYS = {
    "csp-baseline": ("object-src", "base-uri"),
    "csp-frame-ancestors": ("frame-ancestors",),
    "csp-report": ("report-uri", "report-to"),
}


def _django_places(files: tuple[SourceFile, ...], check: str) -> Iterator[Place]:
    settings: dict[str, list[tuple[SourceFile, ast.expr, int]]] = {}
    for f in files:
        if f.tree is None:
            continue
        for name, node, line in assigned_names(f.tree):
            if name == "MIDDLEWARE" or name.startswith(("SECURE_", "CSP_", "CONTENT_SECURITY")):
                settings.setdefault(name, []).append((f, node, line))
    mw: set[str] = set()
    anchor: tuple[str, int] | None = None
    for f, node, line in settings.get("MIDDLEWARE", []):
        if isinstance(node, (ast.List, ast.Tuple)):
            mw.update(s for s in map(const_str, node.elts) if s)
            anchor = anchor or (f.path, line)
    if anchor is None:
        return

    def off(name: str) -> bool:
        vals = settings.get(name, [])
        return bool(vals) and all(isinstance(n, ast.Constant) and not n.value for _, n, _ in vals)

    path, line = anchor
    if "django.middleware.security.SecurityMiddleware" in mw:
        if check == "nosniff":
            yield Place(path, line, NO if off("SECURE_CONTENT_TYPE_NOSNIFF") else YES, "")
        if check == "referrer-policy":
            yield Place(path, line, NO if off("SECURE_REFERRER_POLICY") else YES, "")
        if check == "coop":
            yield Place(path, line, NO if off("SECURE_CROSS_ORIGIN_OPENER_POLICY") else YES, "")
    if mw & _DJANGO_CSP_MIDDLEWARE:
        if check == "csp":
            yield Place(path, line, YES, "")
        elif check in _DJANGO_KEYS:
            keys: set[str] = set()
            for name, vals in settings.items():
                if name.startswith("CSP_"):
                    keys.add(name[4:].lower().replace("_", "-"))
                if name in ("CONTENT_SECURITY_POLICY", "SECURE_CSP"):
                    for _, node, _ in vals:
                        keys |= _dict_keys(node)
            need = _DJANGO_KEYS[check]
            hit = (
                all(k in keys for k in need)
                if check == "csp-baseline"
                else any(k in keys for k in need)
            )
            yield Place(path, line, YES if hit else NO, "")


def _places(scan: Scan, check: str) -> list[Place]:
    out: list[Place] = []
    for f in scan.files:
        if f.tree is not None:
            out.extend(_py_places(f, check))
            out.extend(_py_library_places(f, check))
        elif f.lexed is not None:
            out.extend(_js_places(f, check))
            out.extend(_js_library_places(f, check))
    out.extend(_django_places(scan.files, check))
    return out


def _detect_header(scan: Scan) -> Iterable[Finding]:
    check = scan.arg("header")
    if not serves_http(scan.files):
        raise NotApplicable("no source file imports a web framework, so no response is built here")
    places = _places(scan, check)
    if any(p.state in (YES, MAYBE) for p in places):
        return
    if not places:
        yield Finding(
            "",
            0,
            f"no Python or JavaScript/TypeScript source sets {_WHAT[check]} "
            "(a proxy, CDN or HTML template may set it; this rule cannot see those)",
        )
        return
    for p in places:
        yield Finding(p.path, p.line, f"the header is set, but not as {_WHAT[check]}")


# ---------------------------------------------------------------- CORS

_ORIGIN_NAMES = {"origin", "http_origin"}
_CHECKING_CALLS = {"match", "fullmatch", "search", "startswith", "endswith", "issubset"}
_PY_ALL_REGEX = {".*", ".+", "https?://.*", "^.*$", "(.*)"}
_WILDCARD = (
    "a wildcard Access-Control-Allow-Origin: acceptable only for responses with nothing sensitive"
)
_REFLECT = (
    "the request Origin is copied into Access-Control-Allow-Origin without an allow-list check"
)


def _reads_origin(node: ast.AST, tainted: set[str]) -> bool:
    for n in ast.walk(node):
        if (
            isinstance(n, ast.Constant)
            and isinstance(n.value, str)
            and n.value.lower() in _ORIGIN_NAMES
        ):
            return True
        if isinstance(n, ast.Name) and n.id in tainted:
            return True
    return False


def _py_scope_checks_origin(scope: ast.AST, tainted: set[str]) -> bool:
    for n in ast.walk(scope):
        if isinstance(n, ast.Compare) and _reads_origin(n, tainted):
            return True
        if isinstance(n, ast.Call) and tail(n.func) in _CHECKING_CALLS | {"issubset"}:
            if any(_reads_origin(a, tainted) for a in [*n.args, n.func]):
                return True
        if isinstance(n, ast.Call) and re.search(
            r"allow|trust|valid|check|verify", tail(n.func), re.I
        ):
            if any(_reads_origin(a, tainted) for a in n.args):
                return True
    return False


def _py_cors_header(f: SourceFile) -> Iterator[Finding]:
    assert f.tree is not None
    scopes: list[ast.AST] = [
        n for n in ast.walk(f.tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    ] + [f.tree]
    seen: set[int] = set()
    for scope in scopes:
        tainted: set[str] = set()
        for n in ast.walk(scope):
            if isinstance(n, ast.Assign) and _reads_origin(n.value, set()):
                tainted.update(t.id for t in n.targets if isinstance(t, ast.Name))
        for name, node, line in py_header_pairs(scope):
            if name != "access-control-allow-origin" or id(node) in seen:
                continue
            if isinstance(node, ast.Constant):
                if node.value == "*":
                    seen.add(id(node))
                    yield Finding(f.path, line, _WILDCARD)
            elif _reads_origin(node, tainted) and not _py_scope_checks_origin(scope, tainted):
                seen.add(id(node))
                yield Finding(f.path, line, _REFLECT)


def _allows_all(node: ast.expr | None) -> bool:
    if isinstance(node, ast.Constant):
        return node.value == "*"
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return any(isinstance(e, ast.Constant) and e.value == "*" for e in node.elts)
    if isinstance(node, ast.Dict):
        return any(_allows_all(v) for v in node.values)
    return False


def _py_cors_libraries(f: SourceFile) -> Iterator[Finding]:
    assert f.tree is not None
    imports = py_imports(f.tree)
    for call in py_calls(f.tree):
        kws = keywords(call)
        name = tail(call.func)
        if "flask_cors" in imports and name in ("CORS", "cross_origin"):
            origins = kws.get("origins")
            res = kws.get("resources")
            if (origins is None and res is None) or _allows_all(origins) or _allows_all(res):
                yield Finding(f.path, call.lineno, f"Flask-CORS allows every origin ({_WILDCARD})")
        elif name == "CORSMiddleware" or (
            name == "add_middleware" and call.args and tail(call.args[0]) == "CORSMiddleware"
        ):
            regex = const_str(kws.get("allow_origin_regex"))
            if _allows_all(kws.get("allow_origins")) or (
                regex is not None and regex in _PY_ALL_REGEX
            ):
                yield Finding(
                    f.path, call.lineno, f"CORSMiddleware allows every origin ({_WILDCARD})"
                )
    for name, node, line in assigned_names(f.tree):
        if name in ("CORS_ALLOW_ALL_ORIGINS", "CORS_ORIGIN_ALLOW_ALL") and (
            isinstance(node, ast.Constant) and node.value is True
        ):
            yield Finding(f.path, line, f"{name} is true ({_WILDCARD})")


_JS_ORIGIN_READ = re.compile(r"(?i)\borigin\b")
_JS_CHECK = re.compile(
    r"\b(?:includes|indexOf|has|test|match|startsWith|endsWith|some|find)\s*\(|"
    r"(?i:allowed|whitelist|allowlist|trusted)",
)


def _js_cors_header(f: SourceFile) -> Iterator[Finding]:
    assert f.lexed is not None
    for name, span, line in js_header_pairs(f):
        if name != "access-control-allow-origin":
            continue
        lit = string_in(f, span)
        if lit is not None:
            if lit.value.strip() == "*":
                yield Finding(f.path, line, _WILDCARD)
            continue
        if not _JS_ORIGIN_READ.search(f.text[span[0] : span[1]]):
            continue
        window = f.lexed.code[max(0, span[0] - 800) : span[1]]
        if not _JS_CHECK.search(window):
            yield Finding(f.path, line, _REFLECT)


def _js_cors_libraries(f: SourceFile) -> Iterator[Finding]:
    assert f.lexed is not None
    imports = js_imports(f)
    if imports & {"cors", "@koa/cors", "koa2-cors", "@fastify/cors", "fastify-cors"}:
        for call in js_calls(f, re.compile(r"\bcors\b")):
            if not call.args:
                yield Finding(
                    f.path,
                    f.lexed.line_of(call.start),
                    f"cors() with no options allows every origin ({_WILDCARD})",
                )
                continue
            yield from _js_cors_options(f, call.args[0], f.lexed.line_of(call.start))
        for call in js_calls(f, re.compile(r"\bregister\b")):
            if call.args and re.fullmatch(
                r"\s*\w*[cC]ors\w*\s*", f.lexed.code[call.args[0][0] : call.args[0][1]]
            ):
                line = f.lexed.line_of(call.start)
                if len(call.args) > 1:
                    yield from _js_cors_options(f, call.args[1], line)
                else:
                    yield Finding(
                        f.path,
                        line,
                        f"cors registered with no options allows every origin ({_WILDCARD})",
                    )
    for call in js_calls(f, re.compile(r"\bnew\s+\w*Server\b|\bio\b|\bsocketio\b")):
        for span in call.args:
            props = js_props(f, span)
            if props and "cors" in props:
                yield from _js_cors_options(f, props["cors"], f.lexed.line_of(span[0]), socket=True)


def _js_cors_options(
    f: SourceFile, span: tuple[int, int], line: int, socket: bool = False
) -> Iterator[Finding]:
    props = js_props(f, span)
    if props is None:
        return
    origin = props.get("origin")
    if origin is None:
        if not socket and "..." not in props:
            yield Finding(
                f.path,
                line,
                f"cors options set no origin, so every origin is allowed ({_WILDCARD})",
            )
        return
    value = js_value(f, origin)
    if value == "*":
        yield Finding(f.path, line, f"cors origin '*' allows every origin ({_WILDCARD})")
    elif value is True:
        yield Finding(f.path, line, f"cors origin: true reflects every request origin ({_REFLECT})")


def _detect_cors(scan: Scan) -> Iterable[Finding]:
    if not serves_http(scan.files):
        raise NotApplicable("no source file imports a web framework, so no response is built here")
    for f in scan.files:
        if f.tree is not None:
            yield from _py_cors_header(f)
            yield from _py_cors_libraries(f)
        elif f.lexed is not None:
            yield from _js_cors_header(f)
            yield from _js_cors_libraries(f)


RULES: tuple[Rule, ...] = (
    Rule(
        id="asvsbheaders.response-header",
        title="Application source sets a given security response header with an acceptable value",
        kind=KIND_SOURCE,
        languages=("python", "javascript", "typescript"),
        detect=_detect_header,
        args=(
            Arg(
                "header",
                "Which check: csp (any CSP), csp-baseline (object-src none, base-uri), "
                "csp-frame-ancestors, csp-report, nosniff, referrer-policy, coop.",
                required=True,
                choices=tuple(CHECKS),
            ),
        ),
        blind_spots=(
            "Reads headers set in Python and JavaScript/TypeScript source, plus the defaults of "
            "helmet, Flask-Talisman, Django SecurityMiddleware and django-csp. It does not see a "
            "header set by a reverse proxy, CDN, HTML meta tag or template, a value built at run "
            "time (accepted as set), per-route differences, or whether every response passes "
            "through the code that sets it. Library defaults depend on the version installed."
        ),
        remedy="Set the header in one middleware for every response, or add the missing directive.",
    ),
    Rule(
        id="asvsbheaders.cors-origin-policy",
        title="Cross-origin policy is not a wildcard or a copy of the request Origin",
        kind=KIND_SOURCE,
        languages=("python", "javascript", "typescript"),
        detect=_detect_cors,
        blind_spots=(
            "Finds a literal '*', an Origin header copied to the response with no comparison "
            "nearby, and the allow-all options of Flask-CORS, Starlette, django-cors-headers, cors "
            "and socket.io. A wildcard on a public, non-sensitive API is allowed by the standard "
            "and is still reported for a person to accept. An allow-list that is wrong, or CORS "
            "set by a proxy, is not seen."
        ),
        remedy="Use a fixed origin or compare the request Origin with a list of trusted origins.",
    ),
)
