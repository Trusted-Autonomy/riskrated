"""Rules about how an OAuth or OpenID provider and its clients are configured.

Each rule comes as a pair: one reads configuration files (YAML, TOML, JSON, INI, dotenv), one reads
Python and JavaScript/TypeScript source. Both look at *named settings with literal values* (see
`monitorkit/x_e.py`): `grant_types: [password]`, `grantTypes: ['implicit']`,
`AUTHORIZATION_CODE_EXPIRE_SECONDS = 3600`. Names are compared with case and separators ignored.

A rule is only decided when the project sets the setting it judges at least once (any value): a
project that sets none gives `unavailable`, because nothing was said about the obligation. A value
that sits in a variable, an environment lookup or a library default is not seen.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable

from ..monitorkit import Arg, Rule, Scan, SourceFile
from ..monitorkit.x_e import Seconds, Setting, js_text, norm
from ._asvse import is_true, pair, words

# -- grant types ----------------------------------------------------------------------------------

_GRANT_FLAGS = frozenset(
    {
        "implicitflowenabled",
        "directaccessgrantsenabled",
        "allowimplicit",
        "allowimplicitgrant",
        "implicitgrantenabled",
        "enableimplicitgrant",
        "passwordgrantenabled",
        "allowpasswordgrant",
        "enablepasswordgrant",
        "resourceownerpasswordenabled",
        "ropcenabled",
        "enableropc",
    }
)
_BAD_GRANTS = {"implicit", "password"}
_GRANT_CLASSES = {
    "ImplicitGrant",
    "ResourceOwnerPasswordCredentialsGrant",
    "PasswordGrant",
    "OAuth2ImplicitGrant",
}


def _grants(s: Setting, scan: Scan) -> tuple[bool, str | None]:
    if s.name in _GRANT_FLAGS:
        bad = any(is_true(v) for v in s.values)
        return True, (f"{s.name} is on: the implicit or password grant is enabled" if bad else None)
    if "granttype" in s.name or s.name in ("grants", "allowedgrants"):
        hit = sorted(set(words(s.values)) & _BAD_GRANTS)
        if hit:
            return True, f"{', '.join(hit)} grant is listed in {s.name}"
        return True, None
    return False, None


def _grant_classes(f: SourceFile) -> Iterable[tuple[int, str]]:
    if f.tree is None:
        return
    for node in ast.walk(f.tree):
        if isinstance(node, ast.Call):
            callee = node.func.attr if isinstance(node.func, ast.Attribute) else ""
            if callee != "register_grant":
                continue
            for a in node.args:
                n = (
                    a.id
                    if isinstance(a, ast.Name)
                    else a.attr
                    if isinstance(a, ast.Attribute)
                    else ""
                )
                if n in _GRANT_CLASSES:
                    yield node.lineno, f"register_grant({n}) enables the implicit or password grant"


# -- response types -------------------------------------------------------------------------------

_RESPONSE_KEYS = frozenset(
    {
        "responsetypes",
        "responsetype",
        "responsetypessupported",
        "allowedresponsetypes",
        "supportedresponsetypes",
    }
)
_ALLOWED_RESPONSE = {
    frozenset({"code"}),
    frozenset({"ciba"}),
    frozenset({"id_token"}),
    frozenset({"code", "id_token"}),
}


def _response_types(s: Setting, scan: Scan) -> tuple[bool, str | None]:
    if s.name not in _RESPONSE_KEYS:
        return False, None
    for v in s.values:
        if not isinstance(v, str):
            continue
        for part in v.split(","):
            kinds = frozenset(w.replace("-", "_") for w in part.lower().split())
            if kinds and kinds not in _ALLOWED_RESPONSE:
                return True, f"response type {' '.join(sorted(kinds))!r} is accepted in {s.name}"
    return True, None


# -- authorization code lifetime ------------------------------------------------------------------

_CODE_WORDS = re.compile(r"authori[sz]ationcode|authzcode|authcode|accesscodelifespan|oauthcode")
_TIME_WORDS = re.compile(
    r"lifetime|lifespan|expir|ttl|timetolive|validity|timeout|maxage|seconds|minutes|duration"
)
_UNIT_WORD = re.compile(
    r"(\d+(?:\.\d+)?)\s*(ms|s|sec|secs|seconds?|m|min|mins|minutes?|h|hr|hrs|hours?|d|days?)"
)
_ISO = re.compile(r"P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+(?:\.\d+)?)S)?)?", re.IGNORECASE)
_SECONDS_PER = {"ms": 0.001, "s": 1, "m": 60, "h": 3600, "d": 86400}
_NEVER = {"never", "none", "infinite", "unlimited", "forever", "no-expiry", "noexpiry"}


def _unit_key(unit: str) -> str:
    u = unit.lower()
    if u == "ms":
        return "ms"
    return {"s": "s", "m": "m", "h": "h", "d": "d"}[u[0]]


def _duration(text: str) -> float | None:
    """Seconds in a duration text (`10m`, `PT10M`, `1h30m`), or None if it is not one."""
    t = text.strip()
    iso = _ISO.fullmatch(t)
    if iso and t.upper() != "P" and any(iso.groups()):
        d, h, m, s = (float(g) if g else 0.0 for g in iso.groups())
        return d * 86400 + h * 3600 + m * 60 + s
    pos, total, found = 0, 0.0, False
    for m_ in _UNIT_WORD.finditer(t):
        if t[pos : m_.start()].strip(" ,"):
            return None
        total += float(m_.group(1)) * _SECONDS_PER[_unit_key(m_.group(2))]
        pos, found = m_.end(), True
    return total if found and not t[pos:].strip() else None


def _unit_from_name(name: str) -> tuple[float, bool]:
    """Multiplier to seconds from the setting name, and whether the name gave the unit."""
    if name.endswith(("ms", "millis", "milliseconds")):
        return 0.001, True
    for word, mult in (("minute", 60), ("min", 60), ("hour", 3600), ("day", 86400)):
        if word in name:
            return mult, True
    return 1, "second" in name or name.endswith("secs")


def _seconds(value: object, name: str) -> tuple[float | None, str]:
    """(seconds, how it was read) for one value; seconds None when it is not a duration."""
    if isinstance(value, bool) or value is None:
        return None, ""
    if isinstance(value, Seconds):
        return float(value), ""
    if isinstance(value, (int, float)):
        mult, known = _unit_from_name(name)
        return float(value) * mult, "" if known else " (read as seconds)"
    if isinstance(value, str):
        d = _duration(value)
        if d is not None:
            return d, ""
        if re.fullmatch(r"\d+(\.\d+)?", value.strip()):
            mult, known = _unit_from_name(name)
            return float(value) * mult, "" if known else " (read as seconds)"
    return None, ""


def _code_lifetime(s: Setting, scan: Scan) -> tuple[bool, str | None]:
    joined = s.joined.replace(" ", "")
    if (
        not _CODE_WORDS.search(joined)
        or not _TIME_WORDS.search(joined)
        or "refresh" in joined
        or re.search(r"length|size|bytes|generator|prefix", s.name)
    ):
        return False, None
    limit = float(scan.arg("max_seconds", 600))
    for v in s.values:
        if isinstance(v, str) and v.strip().lower() in _NEVER:
            return True, f"{s.name}: authorization codes never expire"
        secs, how = _seconds(v, s.name)
        if secs is None:
            continue
        if secs < 0:
            return True, f"{s.name} is negative: authorization codes never expire"
        if secs > limit:
            return True, f"{s.name} is {secs:g} seconds{how}, over the {limit:g}-second limit"
    return True, None


# -- refresh token expiry -------------------------------------------------------------------------

_NEVER_FLAGS = re.compile(r"neverexpire|nonexpir|noexpir|doesnotexpire|withoutexpir")


def _refresh_expiry(s: Setting, scan: Scan) -> tuple[bool, str | None]:
    joined = s.joined.replace(" ", "")
    if "refreshtoken" not in joined or "reuse" in joined or "rotat" in joined:
        return False, None
    if _NEVER_FLAGS.search(joined):
        bad = any(is_true(v) for v in s.values)
        return True, (f"{s.name} is on: refresh tokens never expire" if bad else None)
    if not _TIME_WORDS.search(joined):
        return False, None
    for v in s.values:
        if isinstance(v, str) and v.strip().lower() in _NEVER:
            return True, f"{s.name}: refresh tokens never expire"
        if isinstance(v, bool):
            if (
                v is False
                and re.search(r"expir", s.name)
                and not _TIME_WORDS.search(s.name.replace("expir", ""))
            ):
                return True, f"{s.name} is off: refresh tokens never expire"
            continue
        secs, _ = _seconds(v, s.name)
        if secs is not None and secs < 0:
            return True, f"{s.name} is negative: refresh tokens never expire"
    return True, None


# -- scopes ---------------------------------------------------------------------------------------

_SCOPE_KEYS = frozenset(
    {
        "scope",
        "scopes",
        "allowedscopes",
        "defaultscopes",
        "optionalscopes",
        "requestedscopes",
        "clientscopes",
        "defaultclientscopes",
        "optionalclientscopes",
        "authorizedscopes",
        "allowedclientscopes",
    }
)
_ALL_SCOPES = {"all", "allscopes", "fullaccess", "any", "everything"}


def _scopes(s: Setting, scan: Scan) -> tuple[bool, str | None]:
    if s.name not in _SCOPE_KEYS:
        return False, None
    for w in words(s.values):
        if "*" in w or norm(w) in _ALL_SCOPES:
            return True, f"{s.name} holds {w!r}: every scope is asked for or granted"
    return True, None


# -- redirect URIs --------------------------------------------------------------------------------

_REDIRECT_KEYS = frozenset(
    {
        "redirecturis",
        "redirecturi",
        "validredirecturis",
        "allowedredirecturis",
        "registeredredirecturis",
        "redirecturls",
        "redirecturl",
        "allowedredirecturls",
        "validredirecturls",
        "callbackurls",
        "callbackurl",
    }
)
_REDIRECT_PATTERN_KEYS = frozenset(
    {
        "redirecturipatterns",
        "redirecturipattern",
        "redirectpatterns",
        "redirectregex",
        "redirecturiregex",
        "allowedredirectpatterns",
    }
)


def _redirects(s: Setting, scan: Scan) -> tuple[bool, str | None]:
    if s.name in _REDIRECT_PATTERN_KEYS:
        return True, f"{s.name}: redirect URIs are matched by pattern, not exactly"
    if s.name not in _REDIRECT_KEYS:
        return False, None
    for v in s.values:
        if isinstance(v, str) and "*" in v:
            return True, f"{s.name} holds a wildcard redirect URI ({v})"
    return True, None


_REDIRECT_NAME = re.compile(r"redirect_?(uri|url)", re.IGNORECASE)
_PREFIX_CALLS = {"startswith", "endswith", "find", "match", "search", "fullmatch", "fnmatch"}
_JS_PREFIX = re.compile(
    r"""(?:redirect\w*(?:\s*\.\s*\w+)*\s*\.\s*(startsWith|endsWith|includes|indexOf|match|search|test)\s*\("""
    r"""|\.\s*(startsWith|endsWith|includes|indexOf|match|search)\s*\(\s*[\w$.]*redirect)""",
    re.IGNORECASE,
)
_SCHEME_ONLY = re.compile(r"^(https?:?(//)?|[a-z][a-z0-9+.-]*:(//)?|/|//)$", re.IGNORECASE)


def _names_in(node: ast.AST) -> Iterable[str]:
    for n in ast.walk(node):
        if isinstance(n, ast.Name):
            yield n.id
        elif isinstance(n, ast.Attribute):
            yield n.attr


def _redirect_compare(f: SourceFile) -> Iterable[tuple[int, str]]:
    msg = "a redirect URI is matched by prefix, suffix or pattern instead of exact comparison"
    if f.tree is not None:
        for node in ast.walk(f.tree):
            if not isinstance(node, ast.Call):
                continue
            fn = node.func
            callee = (
                fn.attr
                if isinstance(fn, ast.Attribute)
                else fn.id
                if isinstance(fn, ast.Name)
                else ""
            )
            if callee not in _PREFIX_CALLS:
                continue
            parts: list[ast.AST] = [*node.args]
            if isinstance(fn, ast.Attribute):
                parts.append(fn.value)
            if not any(_REDIRECT_NAME.search(n) for p in parts for n in _names_in(p)):
                continue
            consts = [a for a in node.args if isinstance(a, ast.Constant)]
            if len(node.args) == 1 and consts and isinstance(consts[0].value, str):
                if _SCHEME_ONLY.match(consts[0].value):
                    continue
            yield node.lineno, msg
    elif f.lexed is not None:
        text = js_text(f)
        for m in _JS_PREFIX.finditer(text):
            open_idx = text.find("(", m.start(), m.end() + 1)
            strs = f.lexed.strings_between(open_idx, open_idx + 40)
            if strs and _SCHEME_ONLY.match(strs[0].value):
                continue
            yield f.lexed.line_of(m.start()), msg


RULES: tuple[Rule, ...] = (
    *pair(
        "asvsegrants",
        "no-implicit-or-password-grant",
        "No client or server setting enables the implicit or password grant",
        _grants,
        "no grant-type setting was found",
        "Reads named settings with literal values: grant_types and similar lists, and the "
        "Keycloak-style implicit and direct-access switches; the Python register_grant call. A "
        "grant chosen through a library default, a value held in a variable or an environment "
        "lookup, or a registration kept in a database is not seen. It does not check that each "
        "client is limited to the grants it needs.",
        "Remove the implicit and password grants from every client and from the server's "
        "enabled grants.",
        extra=_grant_classes,
    ),
    *pair(
        "asvsegrants",
        "response-types-permitted",
        "Only the permitted response types are accepted or requested",
        _response_types,
        "no response-type setting was found",
        "Reads named settings with literal values (response_types, response_types_supported, "
        "response_type). Types are compared as sets, so 'id_token code' and 'code id_token' are "
        "one. A value in a variable, an environment lookup, a library default or a request "
        "validation written as code is not seen.",
        "Accept only the code, ciba, id_token and code id_token response types.",
    ),
    *pair(
        "asvsegrants",
        "authorization-code-lifetime-limited",
        "Authorization code lifetime is at most the limit",
        _code_lifetime,
        "no authorization code lifetime setting was found",
        "Reads named settings whose name mentions an authorization code and a lifetime, expiry or "
        "TTL, with a literal number or duration. A bare number is read as seconds unless the name "
        "gives a unit, which is wrong for a library that counts in milliseconds. A library "
        "default, a value in a variable or environment lookup is not seen.",
        "Set the authorization code lifetime to the limit or less.",
        args=(Arg("max_seconds", "longest allowed lifetime in seconds (default 600)"),),
    ),
    *pair(
        "asvsegrants",
        "refresh-token-expires",
        "Refresh token expiry is set and not unlimited",
        _refresh_expiry,
        "no refresh token lifetime setting was found",
        "Reads named settings whose name mentions a refresh token and a lifetime or expiry, and "
        "reports negative values, 'never' style words and a switched-off expiry. It cannot tell "
        "an absolute lifetime from a sliding one, and a library default, an environment lookup or "
        "a value in a variable is not seen.",
        "Give refresh tokens a finite absolute lifetime.",
    ),
    *pair(
        "asvsegrants",
        "no-wildcard-scopes",
        "No client asks for or is granted a wildcard or all-scopes value",
        _scopes,
        "no scope setting was found",
        "Reads named settings with literal values (scope, scopes, allowed_scopes and similar). It "
        "finds wildcards and 'all' style values only: a long list of scopes the client does not "
        "need passes, and a scope list in a variable, a database or a provider console is not "
        "seen.",
        "List the specific scopes each client needs instead of a wildcard.",
    ),
    *pair(
        "asvsegrants",
        "redirect-uris-exact",
        "Registered redirect URIs hold no wildcard and are not matched by prefix or pattern",
        _redirects,
        "no redirect URI setting or redirect URI comparison was found",
        "Reads named settings with literal values (redirect_uris and similar) for wildcards or "
        "pattern settings; in source also finds startswith, endswith, includes, match and "
        "similar on a variable named for a redirect URI. Matching on the host alone, a "
        "comparison through a helper, a registration in a database and a wildcard written in "
        "another setting name are not seen.",
        "Register full redirect URIs and compare the received one to them as exact strings.",
        extra=_redirect_compare,
    ),
)
