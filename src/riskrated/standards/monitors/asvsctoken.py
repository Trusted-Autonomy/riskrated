"""Rule about signature checks on tokens and assertions (OWASP ASVS V6.8.2).

Languages: Python (syntax tree) and JavaScript/TypeScript (lexed). Finds code that turns off or
skips the signature check of a JSON Web Token or SAML assertion: an unverified decode, the `none`
algorithm, a `verify_signature` or `wantAssertionsSigned` flag set false. It only reads code of a
file that uses a JWT or SAML library, and reports `unavailable` when none is used.

It does not see the check being absent because a handler never calls it, a key that is the wrong
one, a library configured from a file (the config-file twin of this rule reads those), or an
identity provider that checks signatures before the application sees the token.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable

from ..monitorkit import Finding, NotApplicable, Rule, Scan, SourceFile
from ..monitorkit.model import KIND_SOURCE
from ..monitorkit.x_c import const_str, expr_tokens, names, py_walk, tokens

LANGS = ("python", "javascript", "typescript")

LIBRARY_WORDS = frozenset(
    {"jwt", "jsonwebtoken", "jose", "pyjwt", "saml", "saml2", "samlify", "onelogin", "xmlsec"}
)
SIGNATURE_FLAG = re.compile(
    r"want(?:assertions?|messages?|responses?|authnresponses?)signed"
    r"|validate\w*signature|verifysignature"
)


def signature_flag(key: str) -> bool:
    """A setting name (case, `_` and `-` ignored) that switches a signature check on or off."""
    return bool(SIGNATURE_FLAG.fullmatch(key.replace("_", "").replace("-", "").lower()))


def _py(f: SourceFile) -> Iterable[Finding]:
    assert f.tree is not None
    decodes = any(
        isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr in ("decode", "verify")
        and expr_tokens(n.func.value) & LIBRARY_WORDS
        and (len(n.args) >= 2 or any(k.arg in ("key", "algorithms") for k in n.keywords))
        for n in ast.walk(f.tree)
    )
    for node, _ in py_walk(f.tree):
        if isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values, strict=True):
                key = const_str(k)
                if key and signature_flag(key) and isinstance(v, ast.Constant) and v.value is False:
                    yield Finding(f.path, node.lineno, f"{key} is set to false")
        elif isinstance(node, ast.Call):
            for kw in node.keywords:
                if (
                    kw.arg
                    and (signature_flag(kw.arg) or kw.arg == "verify")
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is False
                    and (kw.arg != "verify" or expr_tokens(node.func) & LIBRARY_WORDS)
                ):
                    yield Finding(f.path, node.lineno, f"{kw.arg}=False skips the signature check")
                if kw.arg == "algorithms" and isinstance(kw.value, (ast.List, ast.Tuple)):
                    for item in kw.value.elts:
                        if (const_str(item) or "").lower() == "none":
                            yield Finding(
                                f.path, node.lineno, "the 'none' algorithm accepts unsigned tokens"
                            )
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "get_unverified_claims"
                and not decodes
            ):
                yield Finding(f.path, node.lineno, "claims are read without checking the signature")


_JS_FALSE = re.compile(r"(?P<key>[A-Za-z_$][\w$]*|(?P<q>['\"])\s*(?P=q))\s*[:=]\s*false\b")
_JS_ALGS = re.compile(r"\balgorithms\s*[:=]\s*\[\s*$")
_JS_DECODE = re.compile(r"\b(?:jwt|jsonwebtoken|jose)\w*\s*\.\s*decode\s*\(|\bdecodeJwt\s*\(")
_JS_VERIFY = re.compile(r"\.\s*verify\s*\(|\bjwtVerify\s*\(|\bverifyJwt\s*\(|\bcompactVerify\s*\(")


def _js(f: SourceFile) -> Iterable[Finding]:
    assert f.lexed is not None
    lexed, code = f.lexed, f.lexed.code
    for m in _JS_FALSE.finditer(code):
        key = f.text[m.start("key") : m.end("key")].strip("'\"")
        if signature_flag(key):
            yield Finding(f.path, lexed.line_of(m.start()), f"{key} is set to false")
    for s in lexed.strings:
        if s.kind in ("single", "double") and s.value.lower() == "none":
            if _JS_ALGS.search(code[max(0, s.offset - 40) : s.offset]):
                yield Finding(f.path, s.line, "the 'none' algorithm accepts unsigned tokens")
    if not _JS_VERIFY.search(code):
        for m in _JS_DECODE.finditer(code):
            yield Finding(
                f.path,
                lexed.line_of(m.start()),
                "a token is decoded and no signature check appears in this file",
            )


def _assertion_signatures(scan: Scan) -> Iterable[Finding]:
    uses_library = False
    found: list[Finding] = []
    for f in scan.files:
        if any(tokens(n) & LIBRARY_WORDS for n, _ in names(f)):
            uses_library = True
            found.extend(_py(f) if f.tree is not None else _js(f))
    if not found and not uses_library:
        raise NotApplicable("no JWT or SAML library use was recognised in source")
    return found


RULES: tuple[Rule, ...] = (
    Rule(
        id="asvsctoken.assertion-signatures",
        title="Source does not skip the signature check of tokens or assertions",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_assertion_signatures,
        blind_spots=(
            "Finds a JWT or SAML signature check turned off (verify false, verify_signature false, "
            "the none algorithm, an unverified decode, wantAssertionsSigned false) in files that "
            "use a JWT or SAML library, in Python and JavaScript/TypeScript. A handler that never "
            "calls the check, a wrong key, a library configured from a file, and a check done by "
            "a gateway or identity provider are not seen."
        ),
        remedy="Verify the signature with the issuer's key and an explicit algorithm list.",
    ),
)
