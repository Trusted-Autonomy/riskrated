"""Rule: cookies the application sets carry the attributes and names a clause asks for.

Kind: source. Languages: Python (syntax tree), JavaScript and TypeScript (lexed).

It reads three kinds of cookie-setting code:

* calls that set one cookie: `set_cookie(...)` (Flask, Django, Starlette, FastAPI, aiohttp),
  `res.cookie(...)`, `setCookie(...)`, `cookies.set(...)`, `cookie.serialize(...)`,
  `Cookies.set(...)`, a `Set-Cookie` header given as a literal string, and
  `document.cookie = "..."`;
* session middleware options: `express-session`, `cookie-session`, Starlette `SessionMiddleware`;
* framework settings: Django `SESSION_COOKIE_*` and `CSRF_COOKIE_*`, Flask `SESSION_COOKIE_*`
  (read only when the project uses Flask sessions).

An attribute passed as a literal that switches it off, or left out where the library's default is
off, is a violation. A value the rule cannot read (a variable, a call, `**options`) is not judged.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from ..monitorkit import Arg, Finding, Rule, Scan, SourceFile
from ..monitorkit.model import KIND_SOURCE
from ..monitorkit.x_b import (
    UNKNOWN,
    assigned_names,
    const_str,
    dotted,
    expr_end,
    has_star,
    js_calls,
    js_header_pairs,
    js_imports,
    js_props,
    js_value,
    keywords,
    py_calls,
    py_header_pairs,
    py_imports,
    span_text,
    string_in,
    tail,
    text_parts,
)

YES, NO, MAYBE = "yes", "no", "maybe"
ATTRS = ("secure", "httponly", "samesite")
_ATTR_LABEL = {"secure": "Secure", "httponly": "HttpOnly", "samesite": "SameSite"}
_SESSION_LIKE = re.compile(r"sess|\bsid\b|^sid|sid$|token|auth|jwt|login|remember|credential", re.I)
_SCRIPT_READABLE = re.compile(r"csrf|xsrf", re.I)
_REQUIRE_CHOICES = ("secure", "httponly", "samesite", "prefix-host", "prefix-any")


def session_like(name: str | None) -> bool:
    return bool(name and _SESSION_LIKE.search(name) and not _SCRIPT_READABLE.search(name))


@dataclass
class Cookie:
    path: str
    line: int
    how: str
    name: str | None
    state: dict[str, str]
    session: bool = False  # a framework's session cookie: HttpOnly is always expected


def _flag(value: object, attr: str = "") -> str:
    if value is UNKNOWN:
        return MAYBE
    if attr == "samesite" and isinstance(value, str) and value.strip().lower() == "none":
        return NO  # SameSite=None is the explicit opt-out
    return YES if value else NO


# ---------------------------------------------------------------- Python


def _py_set_cookie(f: SourceFile, call: ast.Call) -> Cookie:
    kws = keywords(call)
    name_node = call.args[0] if call.args else kws.get("key") or kws.get("name")
    name = const_str(name_node)
    star = has_star(call)
    positions = {"secure": 6, "httponly": 7, "samesite": 8}
    state: dict[str, str] = {}
    for attr in ATTRS:
        node = kws.get(attr)
        if node is None and len(call.args) > positions[attr]:
            node = call.args[positions[attr]]
        if node is None:
            state[attr] = MAYBE if star else NO
        elif isinstance(node, ast.Constant):
            state[attr] = _flag(node.value, attr)
        else:
            state[attr] = MAYBE
    return Cookie(f.path, call.lineno, "set_cookie()", name, state)


def _parse_set_cookie_text(text: str, exact: bool) -> tuple[str | None, dict[str, str]]:
    parts = [p.strip() for p in text.split(";")]
    name = parts[0].split("=", 1)[0].strip() if parts and "=" in parts[0] else None
    low = [p.lower() for p in parts[1:]]
    state = {
        "secure": YES if "secure" in low else (NO if exact else MAYBE),
        "httponly": YES if "httponly" in low else (NO if exact else MAYBE),
        "samesite": (
            YES
            if any(p.startswith("samesite=") and len(p) > 9 and p != "samesite=none" for p in low)
            else (NO if exact else MAYBE)
        ),
    }
    return name, state


def _py_header_cookies(f: SourceFile) -> Iterator[Cookie]:
    assert f.tree is not None
    for name, node, line in py_header_pairs(f.tree):
        if name != "set-cookie":
            continue
        text = text_parts(node)
        if "=" not in text:
            continue
        exact = isinstance(node, ast.Constant)
        cname, state = _parse_set_cookie_text(text, exact)
        yield Cookie(f.path, line, "a Set-Cookie header", cname, state)


@dataclass
class Setting:
    path: str
    line: int
    value: object  # literal value, or UNKNOWN


def _py_settings(f: SourceFile, into: dict[str, list[Setting]]) -> None:
    assert f.tree is not None
    for name, node, line in assigned_names(f.tree):
        if (name.isupper() and "_COOKIE_" in name) or name in ("INSTALLED_APPS", "MIDDLEWARE"):
            into.setdefault(name, []).append(Setting(f.path, line, _setting_value(node)))


def _setting_value(node: ast.expr) -> object:
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, (ast.List, ast.Tuple)):
        return [const_str(e) for e in node.elts]
    return UNKNOWN


def _strings_in(settings: list[Setting]) -> set[str]:
    out: set[str] = set()
    for s in settings:
        if isinstance(s.value, list):
            out.update(v for v in s.value if v)
    return out


def _none_set(values: list[Setting]) -> bool:
    """Every assignment found is a literal that switches the thing off (and there is one)."""
    return bool(values) and all(v.value is not UNKNOWN and not v.value for v in values)


def _prefix_ok(values: list[Setting], prefixes: tuple[str, ...]) -> bool:
    return any(
        v.value is UNKNOWN or (isinstance(v.value, str) and v.value.startswith(prefixes))
        for v in values
    )


def _settings_cookies(
    settings: dict[str, list[Setting]], flask: SourceFile | None, flask_external: bool
) -> Iterator[tuple[str, int, str, str]]:
    """Yield (path, line, attribute-or-prefix, message) violations found in framework settings."""
    installed = settings.get("INSTALLED_APPS", [])
    middleware = settings.get("MIDDLEWARE", [])
    families: list[tuple[str, str, tuple[str, int]]] = []  # (setting prefix, label, anchor)
    if "django.contrib.sessions" in _strings_in(installed):
        families.append(
            ("SESSION_COOKIE", "Django session cookie", (installed[0].path, installed[0].line))
        )
    if "django.middleware.csrf.CsrfViewMiddleware" in _strings_in(middleware):
        families.append(
            ("CSRF_COOKIE", "Django CSRF cookie", (middleware[0].path, middleware[0].line))
        )
    if flask is not None:
        families.append(("SESSION_COOKIE", "Flask session cookie", (flask.path, 1)))
    for prefix, label, anchor in families:
        is_flask = label.startswith("Flask")
        absent_off = not (is_flask and flask_external)
        for key in ("SECURE", "HTTPONLY", "SAMESITE", "NAME"):
            values = settings.get(f"{prefix}_{key}", [])
            if is_flask and key == "NAME" and not values and not absent_off:
                continue
            first = values[0] if values else None
            where = (first.path, first.line) if first else anchor
            if key == "SECURE":
                bad = _none_set(values) or (not values and absent_off)
                msg = f"{label}: {prefix}_SECURE is not true"
                if bad and not values:
                    msg += " (the default is off)"
                if bad:
                    yield *where, "secure", msg
            elif key == "HTTPONLY" and prefix == "SESSION_COOKIE" and _none_set(values):
                yield *where, "httponly", f"{label}: {prefix}_HTTPONLY is switched off"
            elif key == "SAMESITE":
                flask_missing = is_flask and not values and absent_off
                if _none_set(values) or flask_missing:
                    yield *where, "samesite", f"{label}: {prefix}_SAMESITE sets no SameSite value"
            elif key == "NAME":
                for need, label_p in (
                    ("prefix-host", ("__Host-",)),
                    ("prefix-any", ("__Host-", "__Secure-")),
                ):
                    if not _prefix_ok(values, label_p):
                        default = " (the default name has no prefix)" if not values else ""
                        yield (
                            *where,
                            need,
                            f"{label}: {prefix}_NAME does not start with "
                            f"{' or '.join(label_p)}{default}",
                        )


def _py_session_middleware(f: SourceFile) -> Iterator[Cookie]:
    assert f.tree is not None
    for call in py_calls(f.tree):
        kws = keywords(call)
        if tail(call.func) == "SessionMiddleware":
            pass
        elif (
            tail(call.func) == "add_middleware"
            and call.args
            and tail(call.args[0]) == "SessionMiddleware"
        ):
            pass
        else:
            continue
        star = has_star(call)
        secure = kws.get("https_only")
        same = kws.get("same_site")
        name_node = kws.get("session_cookie")
        state = {
            "secure": (_flag(secure.value) if isinstance(secure, ast.Constant) else MAYBE)
            if secure is not None
            else (MAYBE if star else NO),
            "httponly": YES,  # Starlette always sets HttpOnly on the session cookie
            "samesite": (
                (_flag(same.value, "samesite") if isinstance(same, ast.Constant) else MAYBE)
                if same is not None
                else YES  # Starlette's default is "lax"
            ),
        }
        name = const_str(name_node) if name_node is not None else ("session" if not star else None)
        yield Cookie(f.path, call.lineno, "SessionMiddleware", name, state, session=True)


def _python(f: SourceFile) -> Iterator[Cookie]:
    assert f.tree is not None
    for call in py_calls(f.tree):
        if tail(call.func) == "set_cookie":
            yield _py_set_cookie(f, call)
    yield from _py_header_cookies(f)
    yield from _py_session_middleware(f)


# ---------------------------------------------------------------- JavaScript / TypeScript

_JS_CALLS = (
    re.compile(r"\.\s*cookie\b"),
    re.compile(r"\.\s*setCookie\b"),
    re.compile(r"\bcookies\s*\.\s*set\b"),
    re.compile(r"\bcookies\s*\(\s*\)\s*\.\s*set\b"),
    re.compile(r"\bcookie\s*\.\s*serialize\b"),
    re.compile(r"\bCookies\s*\.\s*set\b"),
)


def _js_state(
    f: SourceFile, props: dict[str, tuple[int, int]] | None, defaults: dict[str, str]
) -> dict[str, str]:
    """Attribute states from an options object (None: not an object literal, unreadable)."""
    if props is None:
        return {a: MAYBE for a in ATTRS}
    lowered = {k.lower(): v for k, v in props.items()}
    unreadable = "..." in props or "?" in props
    out: dict[str, str] = {}
    for attr in ATTRS:
        span = lowered.get(attr)
        if span is None:
            out[attr] = MAYBE if unreadable else defaults.get(attr, NO)
            continue
        out[attr] = _flag(js_value(f, span), attr)
    return out


def _js_cookie_calls(f: SourceFile) -> Iterator[Cookie]:
    assert f.lexed is not None
    for pattern in _JS_CALLS:
        for call in js_calls(f, pattern):
            if not call.args:
                continue
            first = js_props(f, call.args[0])
            if first is not None:  # cookies().set({ name, value, ... })
                name_span = first.get("name")
                lit = string_in(f, name_span) if name_span else None
                state = _js_state(f, first, {})
                yield Cookie(
                    f.path,
                    f.lexed.line_of(call.start),
                    "a cookie call",
                    lit.value if lit else None,
                    state,
                )
                continue
            lit = string_in(f, call.args[0])
            if len(call.args) < 2:
                continue  # a read such as res.cookie("x") is not a set
            if len(call.args) >= 3:
                state = _js_state(f, js_props(f, call.args[2]), {})
            else:
                state = {a: NO for a in ATTRS}
            yield Cookie(
                f.path,
                f.lexed.line_of(call.start),
                "a cookie call",
                lit.value if lit else None,
                state,
            )


_JS_SET_COOKIE = re.compile(r"\bdocument\s*\.\s*cookie\s*=(?!=)")


def _js_document_cookie(f: SourceFile) -> Iterator[Cookie]:
    assert f.lexed is not None
    code = f.lexed.code
    for m in _JS_SET_COOKIE.finditer(code):
        span = (m.end(), expr_end(code, m.end()))
        text, exact = span_text(f, span)
        if "=" not in text:
            continue
        name, state = _parse_set_cookie_text(text, exact)
        state["httponly"] = NO  # a script cannot set HttpOnly
        yield Cookie(f.path, f.lexed.line_of(m.start()), "document.cookie", name, state)


def _js_header_cookies(f: SourceFile) -> Iterator[Cookie]:
    assert f.lexed is not None
    for name, span, line in js_header_pairs(f):
        if name != "set-cookie":
            continue
        text, exact = span_text(f, span)
        if "=" not in text:
            continue
        cname, state = _parse_set_cookie_text(text, exact)
        yield Cookie(f.path, line, "a Set-Cookie header", cname, state)


_SESSION_LIBS = {
    "express-session": {"secure": NO, "httponly": YES, "samesite": NO},
    "cookie-session": {"secure": MAYBE, "httponly": YES, "samesite": NO},
}


def _js_sessions(f: SourceFile) -> Iterator[Cookie]:
    assert f.lexed is not None
    libs = [lib for lib in _SESSION_LIBS if lib in js_imports(f)]
    if not libs:
        return
    lib = libs[0]
    for call in js_calls(f, re.compile(r"[A-Za-z_$][\w$.]*")):
        for span in call.args:
            props = js_props(f, span)
            if not props or not ({"secret", "keys"} & set(props)):
                continue
            line = f.lexed.line_of(span[0])
            if lib == "express-session":
                cookie_props = js_props(f, props["cookie"]) if "cookie" in props else {}
                if "cookie" in props and cookie_props is None:
                    state = {a: MAYBE for a in ATTRS}
                else:
                    state = _js_state(f, cookie_props, _SESSION_LIBS[lib])
            else:
                state = _js_state(f, props, _SESSION_LIBS[lib])
            name_span = props.get("name")
            if name_span is not None:
                lit = string_in(f, name_span)
                name = lit.value if lit else None
            elif "..." in props:
                name = None
            else:
                name = "connect.sid" if lib == "express-session" else "session"
            yield Cookie(f.path, line, f"{lib} options", name, state, session=True)


def _javascript(f: SourceFile) -> Iterator[Cookie]:
    yield from _js_cookie_calls(f)
    yield from _js_document_cookie(f)
    yield from _js_header_cookies(f)
    yield from _js_sessions(f)


# ---------------------------------------------------------------- the rule


def _flask_session_user(files: tuple[SourceFile, ...]) -> SourceFile | None:
    for f in files:
        if f.tree is not None and "flask.session" in py_imports(f.tree):
            return f
    return None


def _flask_external(files: tuple[SourceFile, ...]) -> bool:
    for f in files:
        if f.tree is None:
            continue
        for call in py_calls(f.tree):
            if (
                isinstance(call.func, ast.Attribute)
                and call.func.attr.startswith("from_")
                and "config" in dotted(call.func)
            ):
                return True
    return False


def _detect(scan: Scan) -> Iterable[Finding]:
    require = set(scan.list_arg("require"))
    cookies: list[Cookie] = []
    settings: dict[str, list[Setting]] = {}
    for f in scan.files:
        if f.tree is not None:
            cookies.extend(_python(f))
            _py_settings(f, settings)
        elif f.lexed is not None:
            cookies.extend(_javascript(f))
    for c in cookies:
        label = f"cookie {c.name!r}" if c.name else "a cookie"
        for attr in ATTRS:
            if attr not in require or c.state.get(attr) != NO:
                continue
            if attr == "httponly" and not (c.session or session_like(c.name)):
                continue
            yield Finding(
                c.path, c.line, f"{label} from {c.how} has no {_ATTR_LABEL[attr]} attribute"
            )
        if c.name:
            if "prefix-host" in require and not c.name.startswith("__Host-"):
                yield Finding(c.path, c.line, f"{label} from {c.how} does not start with __Host-")
            elif "prefix-any" in require and not c.name.startswith(("__Host-", "__Secure-")):
                yield Finding(
                    c.path, c.line, f"{label} from {c.how} does not start with __Host- or __Secure-"
                )
    flask = _flask_session_user(scan.files)
    for path, line, key, message in _settings_cookies(settings, flask, _flask_external(scan.files)):
        if key in require:
            yield Finding(path, line, message)


RULES: tuple[Rule, ...] = (
    Rule(
        id="asvsbcookies.cookie-attributes",
        title="Cookies set in code and framework settings carry the required attributes and names",
        kind=KIND_SOURCE,
        languages=("python", "javascript", "typescript"),
        detect=_detect,
        args=(
            Arg(
                "require",
                "Which to require of every cookie it can read: secure, httponly, "
                "samesite (a value other than None), "
                "prefix-host (name starts __Host-), prefix-any (__Host- or __Secure-).",
                required=True,
                choices=_REQUIRE_CHOICES,
            ),
        ),
        blind_spots=(
            "Reads literal arguments only: a cookie name, option or setting built at run time, "
            "passed through **kwargs or a shared options variable, is not judged. Frameworks other "
            "than Flask, Django, Starlette, Express and cookie-session, cookies set by a proxy, "
            "and settings kept outside Python are not seen. HttpOnly is required only of cookies "
            "named like a session or token, since which cookies scripts must read is a decision "
            "for a person. Settings split by environment pass if any file turns the setting on."
        ),
        remedy="Pass Secure, HttpOnly (for session cookies), a SameSite value and a __Host- name.",
    ),
)
