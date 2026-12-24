"""Rules about how code handles OAuth and OpenID Connect tokens.

* `no-tokens-in-browser-storage` (JavaScript/TypeScript): an access, refresh or ID token written to
  `localStorage`, `sessionStorage` or a cookie set from script, which puts it in browser code.
* `jwt-verification-names-audience` (Python, JavaScript/TypeScript): a call that verifies a JWT of
  the kind named by the `context` argument (an access token or an ID token) without naming the
  audience it must carry, or with the audience check switched off.
* `id-token-nonce-referenced`: code verifies ID tokens, and some source file mentions a nonce.
* `user-lookup-not-by-mutable-claim`: a user lookup keyed on an email, name or username claim
  taken from a token, instead of the subject.

The first three read only code and string contents (comments are not read). They judge direct use of
a JWT library; a client or resource server built on a full OAuth or OpenID library has nothing for
them to read and gets `unavailable`.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable
from dataclasses import dataclass

from ..monitorkit import Arg, Finding, NotApplicable, Rule, Scan, SourceFile
from ..monitorkit.model import KIND_SOURCE
from ..monitorkit.x_e import code_words, in_code, js_text, match_paren, norm

_LANGS = ("python", "javascript", "typescript")

# -- tokens in browser storage ---------------------------------------------------------------------

_TOKEN_NAME = re.compile(
    r"accesstoken|refreshtoken|idtoken|authtoken|oauthtoken|apitoken|bearer|jwt|^token$"
)
_NOT_OAUTH = re.compile(r"csrf|xsrf|antiforgery|captcha|push|device|fcm|theme|locale")
_STORAGE = (
    re.compile(r"(?:local|session)Storage\s*\.\s*setItem\s*\(\s*([\"'])([^\"'\n]*)\1"),
    re.compile(r"(?:local|session)Storage\s*\[\s*([\"'])([^\"'\n]*)\1\s*\]\s*=(?!=)"),
    re.compile(r"(?:local|session)Storage\s*\.\s*()([\w$]+)\s*=(?!=)"),
    re.compile(r"document\s*\.\s*cookie\s*=\s*([\"'])\s*([^\"'=;\n]*)="),
)


def _storage(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        text = js_text(f)
        assert f.lexed is not None
        for pattern in _STORAGE:
            for m in pattern.finditer(text):
                if not in_code(f, m.start()):
                    continue
                name = norm(m.group(2))
                if _TOKEN_NAME.search(name) and not _NOT_OAUTH.search(name):
                    where = "a cookie set from script" if "cookie" in m.group(0) else "web storage"
                    yield Finding(
                        f.path,
                        f.lexed.line_of(m.start()),
                        f"a token ({m.group(2)}) is written to {where}: browser code holds it",
                    )


# -- JWT verification ------------------------------------------------------------------------------

_ACCESS_CONTEXT = re.compile(r"bearer|access[_-]?token|authorization")
_ID_CONTEXT = re.compile(r"id[_-]?token|openid|oidc")
_JWT_OWNERS = {"jwt", "jose", "pyjwt", "jws", "jsonwebtoken"}
_JS_VERIFY = re.compile(
    r"(?<![\w$.])(?:(?:jwt|jsonwebtoken|jose)\s*\.\s*verify|jwtVerify|expressjwt|expressJwt)\s*\("
)
_AUDIENCE = re.compile(r"\baudience\b|\baud\b|claims_?options", re.IGNORECASE)


@dataclass(frozen=True)
class _Verify:
    line: int
    audience: bool
    off: bool  # the audience check is switched off


def _chain_names(node: ast.AST) -> Iterable[str]:
    for n in ast.walk(node):
        if isinstance(n, ast.Name):
            yield n.id.lower()
        elif isinstance(n, ast.Attribute):
            yield n.attr.lower()


def _dict_flag(node: ast.AST, key: str) -> bool | None:
    if isinstance(node, ast.Dict):
        for k, v in zip(node.keys, node.values, strict=True):
            if isinstance(k, ast.Constant) and k.value == key and isinstance(v, ast.Constant):
                return bool(v.value)
    return None


def _python_verifies(f: SourceFile) -> list[_Verify]:
    assert f.tree is not None
    out: list[_Verify] = []
    for node in ast.walk(f.tree):
        if not (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "decode"
            and _JWT_OWNERS & set(_chain_names(node.func.value))
        ):
            continue
        names = {k.arg for k in node.keywords}
        options = next((k.value for k in node.keywords if k.arg == "options"), None)
        if options is not None and _dict_flag(options, "verify_signature") is False:
            continue  # not a verification: the token is only read
        off = options is not None and _dict_flag(options, "verify_aud") is False
        named = bool(names & {"audience", "aud", "claims_options"}) or None in names
        out.append(_Verify(node.lineno, named and not off, off))
    return out


def _js_verifies(f: SourceFile) -> list[_Verify]:
    assert f.lexed is not None
    text = js_text(f)
    out: list[_Verify] = []
    for m in _JS_VERIFY.finditer(text):
        if not in_code(f, m.start()):
            continue
        open_idx = m.end() - 1
        close = match_paren(text, open_idx)
        if close < 0:
            continue
        span = text[open_idx:close]
        last_arg = span.rsplit(",", 1)[-1].strip(" )\n\t")
        opaque = bool(re.fullmatch(r"[\w$.]+", last_arg)) and span.count(",") >= 2
        out.append(
            _Verify(f.lexed.line_of(m.start()), bool(_AUDIENCE.search(span)) or opaque, False)
        )
    return out


def _verifies(f: SourceFile, context: re.Pattern[str]) -> list[_Verify]:
    if not context.search(code_words(f)):
        return []
    return _python_verifies(f) if f.tree is not None else _js_verifies(f)


_CONTEXTS = {"access-token": _ACCESS_CONTEXT, "id-token": _ID_CONTEXT}


def _audience(scan: Scan) -> Iterable[Finding]:
    kind = str(scan.arg("context"))
    context = _CONTEXTS[kind]
    seen = False
    for f in scan.files:
        for v in _verifies(f, context):
            seen = True
            if v.off:
                yield Finding(
                    f.path, v.line, "the audience check is switched off (verify_aud false)"
                )
            elif not v.audience:
                yield Finding(
                    f.path,
                    v.line,
                    f"a {kind} is verified without naming the audience it must carry",
                )
    if not seen:
        raise NotApplicable(f"no direct JWT verification of an {kind} was found")


def _nonce(scan: Scan) -> Iterable[Finding]:
    first: tuple[str, int] | None = None
    mentioned = False
    for f in scan.files:
        verifies = _verifies(f, _ID_CONTEXT)
        if verifies and first is None:
            first = (f.path, verifies[0].line)
        if re.search(r"nonce", code_words(f)):
            mentioned = True
    if first is None:
        raise NotApplicable("no direct JWT verification of an ID token was found")
    if not mentioned:
        yield Finding(
            first[0], first[1], "ID tokens are verified, and no source file mentions a nonce"
        )


# -- user lookup by mutable claims -----------------------------------------------------------------

_MUTABLE = frozenset(
    {
        "email",
        "emailaddress",
        "username",
        "preferredusername",
        "name",
        "nickname",
        "upn",
        "phone",
        "phonenumber",
        "login",
        "handle",
    }
)
_CLAIM_ROOT = re.compile(
    r"claim|payload|idtoken|userinfo|profile|decoded|jwt|tokeninfo|oidc|tokendata"
)
_LOOKUP = re.compile(
    r"^(get|filter|find|lookup|fetch|select|query|where|first|one|exists|upsert|search)"
)
_CREATE_KEYS = {
    "defaults",
    "default",
    "create_defaults",
    "values",
    "update",
    "set",
    "data",
    "create",
    "extra",
}
_CLAIM_WORDS = re.compile(r"claims|userinfo|id_token|idtoken|jwt|oidc")


def _py_claim(node: ast.AST, known: dict[str, str]) -> str | None:
    if isinstance(node, ast.Name):
        return known.get(node.id)
    key: str | None = None
    base: ast.AST | None = None
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
        key, base = str(node.slice.value), node.value
    elif (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "get"
        and node.args
        and isinstance(node.args[0], ast.Constant)
    ):
        key, base = str(node.args[0].value), node.func.value
    elif isinstance(node, ast.Attribute):
        key, base = node.attr, node.value
    if key is None or base is None or norm(key) not in _MUTABLE:
        return None
    if _CLAIM_ROOT.search("".join(norm(n) for n in _chain_names(base))):
        return key
    return None


def _py_lookups(f: SourceFile) -> Iterable[tuple[int, str]]:
    assert f.tree is not None
    known: dict[str, str] = {}
    for node in ast.walk(f.tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            t = node.targets[0]
            claim = _py_claim(node.value, {})
            if isinstance(t, ast.Name) and claim:
                known[t.id] = claim
    for node in ast.walk(f.tree):
        if not isinstance(node, ast.Call):
            continue
        fn = node.func
        callee = (
            fn.attr if isinstance(fn, ast.Attribute) else fn.id if isinstance(fn, ast.Name) else ""
        )
        if not _LOOKUP.match(norm(callee)):
            continue
        cands: list[ast.AST] = []
        for a in [*node.args, *(k.value for k in node.keywords if k.arg not in _CREATE_KEYS)]:
            if isinstance(a, ast.Dict):
                cands.extend(a.values)
            elif isinstance(a, ast.Compare):
                cands.extend([a.left, *a.comparators])
            else:
                cands.append(a)
        for c in cands:
            claim = _py_claim(c, known)
            if claim:
                yield (
                    node.lineno,
                    f"a user is looked up by the {claim} claim, which can change hands",
                )
                break


_JS_FIELD = re.compile(
    r"\b(email|username|preferred_username|name|nickname|upn|login|phone_number)\s*:\s*"
    r"([\w$]+(?:\s*\??\.\s*[\w$]+|\s*\[\s*[\"'][\w$]+[\"']\s*\])*)"
)
_JS_LOOKUP = re.compile(
    r"(?:find|get|lookup|query|select|filter|where|upsert|fetch|search)\w*\s*[(:]"
)
_JS_CREATE = re.compile(r"\b(create|update|defaults|data|set|values)\s*:\s*\{[^{}]*$")


def _js_lookups(f: SourceFile) -> Iterable[tuple[int, str]]:
    assert f.lexed is not None
    text = js_text(f)
    for m in _JS_FIELD.finditer(text):
        if not in_code(f, m.start()):
            continue
        parts = re.findall(r"[\w$]+", m.group(2))
        if len(parts) < 2 or norm(parts[-1]) not in _MUTABLE:
            continue
        if not _CLAIM_ROOT.search("".join(norm(p) for p in parts[:-1])):
            continue
        before = text[max(0, m.start() - 120) : m.start()]
        if ";" in before:
            before = before.rsplit(";", 1)[1]
        if _JS_LOOKUP.search(before) and not _JS_CREATE.search(before):
            yield (
                f.lexed.line_of(m.start()),
                f"a user is looked up by the {parts[-1]} claim, which can change hands",
            )


def _lookups(scan: Scan) -> Iterable[Finding]:
    seen = False
    for f in scan.files:
        if _CLAIM_WORDS.search(code_words(f)):
            seen = True
        found = _py_lookups(f) if f.tree is not None else _js_lookups(f)
        for line, why in found:
            yield Finding(f.path, line, why)
    if not seen:
        raise NotApplicable("no token or ID-token claim handling was found")


RULES: tuple[Rule, ...] = (
    Rule(
        id="asvsetokens.no-tokens-in-browser-storage",
        title="Browser code does not store access, refresh or ID tokens",
        kind=KIND_SOURCE,
        languages=("javascript", "typescript"),
        detect=_storage,
        blind_spots=(
            "Finds localStorage and sessionStorage writes and script-set cookies whose literal "
            "key names a token. A key built at run time, a token held in a JavaScript variable "
            "or a state store, a token handed to the page in another way, and a backend that "
            "returns tokens to the browser are not seen. It does not check that a backend for "
            "frontend design is used."
        ),
        remedy="Keep tokens on the backend and give the browser a session cookie instead.",
    ),
    Rule(
        id="asvsetokens.jwt-verification-names-audience",
        title="Direct JWT verification names the audience the token must carry",
        kind=KIND_SOURCE,
        languages=_LANGS,
        args=(
            Arg(
                "context",
                "which tokens: files that mention bearer or access tokens, or ID tokens",
                required=True,
                choices=tuple(_CONTEXTS),
            ),
        ),
        detect=_audience,
        blind_spots=(
            "Looks at calls to a JWT library (jwt.decode, jwt.verify, jwtVerify, expressjwt) in "
            "files that mention bearer or access tokens, or ID tokens, and checks an audience "
            "argument is present and not switched off. It does not check the audience value is "
            "the right one, or that it equals the client's own id. A framework or OAuth library "
            "doing the verification, and options held in a variable, are not seen."
        ),
        remedy="Pass the audience the token must carry (ID token: the client id) to the verifier.",
    ),
    Rule(
        id="asvsetokens.id-token-nonce-referenced",
        title="Code that verifies ID tokens mentions a nonce",
        kind=KIND_SOURCE,
        languages=_LANGS,
        detect=_nonce,
        blind_spots=(
            "Only checks that the word nonce appears as a name or string in some source file once "
            "a direct JWT verification of an ID token is found; a nonce for another purpose "
            "(a script nonce) also counts. It does not check the nonce is random, stored with "
            "the session or compared with the claim. An OpenID library that does this itself "
            "is not seen."
        ),
        remedy="Send a random nonce with the request and compare it to the ID token's nonce claim.",
    ),
    Rule(
        id="asvsetokens.user-lookup-not-by-mutable-claim",
        title="A user lookup is not keyed on an email, name or username claim from a token",
        kind=KIND_SOURCE,
        languages=_LANGS,
        detect=_lookups,
        blind_spots=(
            "Finds lookups (get, filter, find and similar calls, and where clauses) whose "
            "key is an email, name or username read straight from a claims, payload, userinfo or "
            "ID-token object, in Python (one assignment step followed) and JavaScript/TypeScript "
            "(object keys only). A claim passed through a function, other languages and a missing "
            "pairing of issuer and subject are not seen."
        ),
        remedy="Look the user up by the subject claim together with the issuer.",
    ),
)
