"""Rules about how self-contained tokens (JWTs) are verified.

Languages: Python (syntax tree) and JavaScript/TypeScript (lexed). A file is read only when it
imports a JWT library: `jwt` (PyJWT) or `jose` (python-jose) for Python, `jsonwebtoken`, `jose` or
`express-jwt` for JavaScript/TypeScript. A project that imports none of them has no basis for these
rules and the result is `unavailable`, not `evidence`.

The rules look at the calls that verify or decode a token and at the options they are given. They
read names and literals only. A token library wrapped in the project's own helper, a verifier
configured elsewhere (a middleware, a framework setting), or a library not listed above is not seen.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from ..monitorkit import Finding, NotApplicable, Rule, Scan, SourceFile
from ..monitorkit.model import KIND_SOURCE
from ..monitorkit.x_d import (
    JsCall,
    JsIndex,
    has_key,
    js_imports,
    js_index,
    py_callee,
    py_const_assignments,
    py_dotted,
    py_imports,
    py_scoped,
    py_str,
    py_words,
)

LANGS = ("python", "javascript", "typescript")
_PY_LIBS = frozenset({"jwt", "jose"})
_JS_LIBS = frozenset({"jsonwebtoken", "jose", "express-jwt"})
_PY_VERIFY = frozenset(
    {
        "jwt.decode",
        "jwt.api_jwt.decode",
        "jwt.decode_complete",
        "jwt.api_jwt.decode_complete",
        "jose.jwt.decode",
        "jose.jws.verify",
    }
)
_PY_UNVERIFIED = frozenset({"jose.jwt.get_unverified_claims", "jose.jws.get_unverified_claims"})
_JS_VERIFY = frozenset(
    {
        "jsonwebtoken.verify",
        "jose.jwtVerify",
        "jose.compactVerify",
        "express-jwt",
        "express-jwt.expressjwt",
    }
)
_JS_UNVERIFIED = frozenset({"jsonwebtoken.decode", "jose.decodeJwt"})
_TRUSTED = re.compile(r"allow|trusted|whitelist|pinned|known|expected|permitted|approved")


# --------------------------------------------------------------------------- Python side


@dataclass
class PyJwtCall:
    path: str
    line: int
    name: str
    node: ast.Call
    scope: int  # id of the outermost function, 0 at module level
    options: dict[str, ast.expr]
    consts: dict[str, ast.expr]

    @property
    def signature_off(self) -> bool:
        for key in ("verify", "verify_signature"):
            v = self.options.get(key)
            if isinstance(v, ast.Constant) and v.value is False:
                return True
        return False

    def arg(self, name: str, position: int) -> ast.expr | None:
        for k in self.node.keywords:
            if k.arg == name:
                return k.value
        if len(self.node.args) > position and not any(
            isinstance(a, ast.Starred) for a in self.node.args[: position + 1]
        ):
            return self.node.args[position]
        return None


def _flat_options(call: ast.Call, consts: dict[str, ast.expr]) -> dict[str, ast.expr]:
    out: dict[str, ast.expr] = {}
    for k in call.keywords:
        if k.arg and k.arg != "options":
            out[k.arg] = k.value
        elif k.arg == "options":
            value = k.value
            if isinstance(value, ast.Name) and value.id in consts:
                value = consts[value.id]
            if isinstance(value, ast.Dict):
                for key, val in zip(value.keys, value.values, strict=True):
                    name = py_str(key)
                    if name is not None:
                        out[name] = val
            elif isinstance(value, ast.Call) and py_callee(value) == "dict":
                for kw in value.keywords:
                    if kw.arg:
                        out[kw.arg] = kw.value
    return out


def _py_imports_jwt(f: SourceFile) -> dict[str, str] | None:
    assert f.tree is not None
    imports = py_imports(f.tree)
    if any(origin.split(".", 1)[0] in _PY_LIBS for origin in imports.values()):
        return imports
    return None


def _py_calls(f: SourceFile, names: frozenset[str]) -> list[PyJwtCall] | None:
    """Calls to the named library functions in `f`; None when `f` imports no JWT library."""
    assert f.tree is not None
    imports = _py_imports_jwt(f)
    if imports is None:
        return None
    consts = py_const_assignments(f.tree)
    out: list[PyJwtCall] = []
    for node, scope in py_scoped(f.tree):
        if isinstance(node, ast.Call):
            name = py_dotted(node.func, imports)
            if name in names:
                out.append(
                    PyJwtCall(
                        f.path,
                        node.lineno,
                        name,
                        node,
                        id(scope) if scope is not None else 0,
                        _flat_options(node, consts),
                        consts,
                    )
                )
    return out


# --------------------------------------------------------------------------- JavaScript side


@dataclass
class JsJwtCall:
    path: str
    line: int
    name: str  # canonical, e.g. "jsonwebtoken.verify"
    call: JsCall
    idx: JsIndex

    def arg_span(self, position: int) -> tuple[int, int] | None:
        spans = self.idx.args(self.call)
        return spans[position] if len(spans) > position else None


def _resolve(call: JsCall, imports: dict[str, tuple[str, str]]) -> str:
    parts = call.name.split(".")
    binding = imports.get(parts[0])
    if binding is None:
        return ""
    module, member = binding
    segs = ([member] if member else []) + parts[1:]
    return module + ("." + ".".join(segs) if segs else "")


def _js_calls(f: SourceFile, names: frozenset[str]) -> list[JsJwtCall] | None:
    assert f.lexed is not None
    imports = js_imports(f.lexed)
    if not any(module in _JS_LIBS for module, _ in imports.values()):
        return None
    idx = js_index(f.lexed)
    out: list[JsJwtCall] = []
    for call in idx.calls:
        name = _resolve(call, imports)
        if name in names:
            out.append(JsJwtCall(f.path, f.lexed.line_of(call.start), name, call, idx))
    return out


def _applicable(
    scan: Scan, names_py: frozenset[str], names_js: frozenset[str]
) -> Iterator[tuple[SourceFile, list[PyJwtCall] | None, list[JsJwtCall] | None]]:
    """Yield per-file call lists; raise NotApplicable when no file imports a JWT library."""
    seen = False
    for f in scan.files:
        if f.tree is not None:
            py = _py_calls(f, names_py)
            if py is not None:
                seen = True
                yield f, py, None
        elif f.lexed is not None:
            js = _js_calls(f, names_js)
            if js is not None:
                seen = True
                yield f, None, js
    if not seen:
        raise NotApplicable(
            "no file imports a JWT library this rule knows (PyJWT, python-jose, jsonwebtoken, "
            "jose, express-jwt), so there is nothing to decide on"
        )


# --- 1. no unverified decode


def _unverified(scan: Scan) -> Iterable[Finding]:
    for _f, py, js in _applicable(scan, _PY_VERIFY | _PY_UNVERIFIED, _JS_VERIFY | _JS_UNVERIFIED):
        if py is not None:
            verified = {c.scope for c in py if c.name in _PY_VERIFY and not c.signature_off}
            for c in py:
                bad = c.name in _PY_UNVERIFIED or (c.name in _PY_VERIFY and c.signature_off)
                if bad and c.scope not in verified:
                    yield Finding(
                        c.path,
                        c.line,
                        f"{c.name.rsplit('.', 1)[-1]}() reads a token without verifying its "
                        "signature and nothing in the same function verifies it",
                    )
        if js is not None:
            has_verify = any(jc.name in _JS_VERIFY for jc in js)
            for jc in js:
                if jc.name in _JS_UNVERIFIED and not has_verify:
                    yield Finding(
                        jc.path,
                        jc.line,
                        f"{jc.call.last}() reads a token without verifying its signature and "
                        "this file never verifies one",
                    )


# --------------------------------------------------------------------------- 2. algorithm allowlist


def _py_alg_problem(expr: ast.expr, consts: dict[str, ast.expr]) -> str:
    if isinstance(expr, ast.Name) and expr.id in consts:
        expr = consts[expr.id]
    for n in ast.walk(expr):
        if isinstance(n, ast.Call) and py_callee(n) == "get_unverified_header":
            return "the algorithm list is read from the token's own header"
        if isinstance(n, ast.Subscript) and (py_str(n.slice) or "").lower() == "alg":
            return "the algorithm list is read from the token's own header"
    if isinstance(expr, (ast.List, ast.Tuple, ast.Set)) and any(
        (py_str(e) or "").lower() == "none" for e in expr.elts
    ):
        return "the algorithm list includes 'none'"
    return ""


def _algorithms(scan: Scan) -> Iterable[Finding]:
    for _f, py, js in _applicable(scan, _PY_VERIFY, _JS_VERIFY):
        for c in py or ():
            if c.signature_off:
                continue
            alg = c.arg("algorithms", 2)
            if alg is None:
                yield Finding(
                    c.path,
                    c.line,
                    f"{c.name.rsplit('.', 1)[-1]}() is called without an explicit algorithms list",
                )
                continue
            problem = _py_alg_problem(alg, c.consts)
            if problem:
                yield Finding(c.path, c.line, f"{problem}")
        for j in js or ():
            yield from _js_algorithms(j)


def _js_options_span(j: JsJwtCall) -> tuple[int, int] | None | str:
    """The options argument of a JS verify call: a span, None when absent, "callback" when the
    third argument is a callback instead."""
    position = 0 if j.name.startswith("express-jwt") else 2
    span = j.arg_span(position)
    if span is None:
        return None
    text = j.idx.code[span[0] : span[1]].strip()
    if re.match(r"(async\b|function\b|\(.*\)\s*=>|[\w$]+\s*=>)", text, re.S):
        return "callback"
    return span


def _js_algorithms(j: JsJwtCall) -> Iterable[Finding]:
    span = _js_options_span(j)
    label = j.call.last
    if span is None or span == "callback":
        yield Finding(
            j.path, j.line, f"{label}() is called without an options object naming algorithms"
        )
        return
    assert isinstance(span, tuple)
    text = j.idx.code[span[0] : span[1]].strip()
    if text.startswith("{") or text.startswith("..."):
        if not has_key(j.idx, span[0], span[1], "algorithms"):
            yield Finding(j.path, j.line, f"{label}() options do not set algorithms")
            return
        if any(v.lower() == "none" for v in j.idx.strings_in(span[0], span[1])):
            yield Finding(j.path, j.line, f"{label}() allows the 'none' algorithm")
        return
    # options held in a variable: look for the key anywhere in the file
    if not re.search(r"(?<![\w$.])algorithms(?![\w$])", j.idx.code):
        yield Finding(
            j.path, j.line, f"{label}() options come from a variable that never sets algorithms"
        )


# --------------------------------------------------------------------------- 3. key header


_HEADER_KEYS = frozenset({"jku", "x5u"})


def _py_header_reads(f: SourceFile) -> Iterable[tuple[int, ast.AST | None]]:
    assert f.tree is not None
    for node, scope in py_scoped(f.tree):
        key: str | None = None
        receiver: ast.expr | None = None
        if isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load):
            key, receiver = py_str(node.slice), node.value
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in ("get", "pop")
            and node.args
        ):
            key, receiver = py_str(node.args[0]), node.func.value
        if key is None:
            continue
        key = key.lower()
        header_like = False
        if receiver is not None:
            for n in ast.walk(receiver):
                if isinstance(n, ast.Name) and "header" in n.id.lower():
                    header_like = True
                if isinstance(n, ast.Call) and py_callee(n) == "get_unverified_header":
                    header_like = True
        if key in _HEADER_KEYS or (key == "jwk" and header_like):
            yield getattr(node, "lineno", 0), scope


def _key_header(scan: Scan) -> Iterable[Finding]:
    seen = False
    for f in scan.files:
        if f.tree is not None:
            if _py_imports_jwt(f) is None:
                continue
            seen = True
            module_words = None
            for line, scope in _py_header_reads(f):
                if scope is None:
                    module_words = module_words or py_words(f.tree)
                    words = module_words
                else:
                    words = py_words(scope)
                if not any(_TRUSTED.search(w) for w in words):
                    yield Finding(
                        f.path,
                        line,
                        "a verification key location (jku, x5u or jwk) is read from the token "
                        "header and no trusted-source list is named in the same function",
                    )
        elif f.lexed is not None:
            imports = js_imports(f.lexed)
            if not any(m in _JS_LIBS for m, _ in imports.values()):
                continue
            seen = True
            idx = js_index(f.lexed)
            code = f.lexed.code
            hits = [m.start() for m in re.finditer(r"\.\s*(?:jku|x5u)(?![\w$])", code)]
            hits += [
                s.offset
                for s in f.lexed.strings
                if s.kind in ("single", "double")
                and s.value in _HEADER_KEYS
                and code[max(0, s.offset - 3) : s.offset].strip().endswith("[")
            ]
            for off in sorted(hits):
                fn = idx.outermost(off)
                lo, hi = (fn.start, fn.end) if fn else (0, len(code))
                scope_text = code[lo:hi].lower() + " " + " ".join(idx.strings_in(lo, hi)).lower()
                if not _TRUSTED.search(scope_text):
                    yield Finding(
                        f.path,
                        f.lexed.line_of(off),
                        "a verification key location (jku or x5u) is read from the token header "
                        "and no trusted-source list is named in the same function",
                    )
    if not seen:
        raise NotApplicable(
            "no file imports a JWT library this rule knows (PyJWT, python-jose, jsonwebtoken, "
            "jose, express-jwt), so there is nothing to decide on"
        )


# --- 4. time claims / 5. audience


def _py_flag_off(f: SourceFile, keys: frozenset[str]) -> Iterable[tuple[int, str]]:
    """Places in a Python file that switch a verification option off: `key=False` keyword,
    `{"key": False}` entry, `opts["key"] = False`."""
    assert f.tree is not None
    for node in ast.walk(f.tree):
        pairs: list[tuple[str, ast.expr | None, int]] = []
        if isinstance(node, ast.keyword) and node.arg:
            pairs.append((node.arg, node.value, node.value.lineno))
        elif isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values, strict=True):
                name = py_str(k)
                if name is not None:
                    pairs.append((name, v, v.lineno))
        elif isinstance(node, ast.Assign) and len(node.targets) == 1:
            t = node.targets[0]
            if isinstance(t, ast.Subscript):
                name = py_str(t.slice)
                if name is not None:
                    pairs.append((name, node.value, node.lineno))
        for key, value, line in pairs:
            if key in keys and isinstance(value, ast.Constant) and value.value is False:
                yield line, key


def _time_claims(scan: Scan) -> Iterable[Finding]:
    seen = False
    for f in scan.files:
        if f.tree is not None:
            if _py_imports_jwt(f) is None:
                continue
            seen = True
            for line, key in _py_flag_off(f, frozenset({"verify_exp", "verify_nbf"})):
                yield Finding(
                    f.path, line, f"{key} is switched off: expiry or not-before is not enforced"
                )
        elif f.lexed is not None:
            imports = js_imports(f.lexed)
            if not any(m in _JS_LIBS for m, _ in imports.values()):
                continue
            seen = True
            for m in re.finditer(
                r"(?<![\w$.])(ignoreExpiration|ignoreNotBefore)\s*:\s*true\b", f.lexed.code
            ):
                yield Finding(
                    f.path,
                    f.lexed.line_of(m.start()),
                    f"{m.group(1)}: true switches off the token's time-window check",
                )
    if not seen:
        raise NotApplicable(
            "no file imports a JWT library this rule knows (PyJWT, python-jose, jsonwebtoken, "
            "jose, express-jwt), so there is nothing to decide on"
        )


def _audience(scan: Scan) -> Iterable[Finding]:
    for _f, py, js in _applicable(scan, _PY_VERIFY, _JS_VERIFY):
        for c in py or ():
            if c.signature_off:
                continue
            off = c.options.get("verify_aud")
            if isinstance(off, ast.Constant) and off.value is False:
                yield Finding(
                    c.path, c.line, "verify_aud is switched off: the audience is not checked"
                )
            elif "audience" not in c.options:
                yield Finding(
                    c.path,
                    c.line,
                    f"{c.name.rsplit('.', 1)[-1]}() is called without an audience to compare "
                    f"against",
                )
        for j in js or ():
            span = _js_options_span(j)
            label = j.call.last
            if span is None or span == "callback":
                yield Finding(
                    j.path, j.line, f"{label}() is called without options naming an audience"
                )
                continue
            assert isinstance(span, tuple)
            text = j.idx.code[span[0] : span[1]].strip()
            if text.startswith(("{", "...")):
                if not has_key(j.idx, span[0], span[1], "audience"):
                    yield Finding(j.path, j.line, f"{label}() options do not set an audience")
            elif not re.search(r"(?<![\w$.])audience(?![\w$])", j.idx.code):
                yield Finding(
                    j.path,
                    j.line,
                    f"{label}() options come from a variable that never sets audience",
                )


_BLIND_COMMON = (
    "It sees only PyJWT, python-jose, jsonwebtoken, jose and express-jwt called by name in the "
    "file that imports them; a project wrapper, a middleware or framework setting that configures "
    "the verifier elsewhere, and other libraries are not seen."
)

RULES: tuple[Rule, ...] = (
    Rule(
        id="asvsdtoken.no-unverified-decode",
        title="No token is read without verifying its signature",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_unverified,
        blind_spots=(
            "Finds decode calls that skip verification (verify_signature off, "
            "get_unverified_claims, "
            "jsonwebtoken decode, jose decodeJwt) with no verifying call in the same function or "
            "file. "
            "It does not see whether a verified token's claims are used before verification. "
            + _BLIND_COMMON
        ),
        remedy=(
            "Verify the signature (with a fixed key and algorithm list) before reading any claim."
        ),
    ),
    Rule(
        id="asvsdtoken.algorithms-allowlisted",
        title="Token verification names a fixed list of algorithms that excludes 'none'",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_algorithms,
        blind_spots=(
            "Checks that each verify call passes an algorithms list, that the list is not 'none', "
            "and that it is not taken from the token header. It does not judge whether the list "
            "mixes symmetric and asymmetric algorithms, or whether key-confusion safeguards exist. "
            + _BLIND_COMMON
        ),
        remedy="Pass an explicit algorithms list to every verify call, never including 'none'.",
    ),
    Rule(
        id="asvsdtoken.no-untrusted-key-header",
        title="A verification key is not located by the token's own jku, x5u or jwk header",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_key_header,
        blind_spots=(
            "Finds reads of the jku and x5u (and, in Python, jwk) header fields with no allow, "
            "trusted, known or pinned list named in the same function. It cannot tell whether such "
            "a list is applied, and it does not see a key fetched from a URL built another way. "
            + _BLIND_COMMON
        ),
        remedy=(
            "Take verification keys only from pre-configured sources and check any header URL "
            "against a trusted list."
        ),
    ),
    Rule(
        id="asvsdtoken.time-claims-enforced",
        title="Token verification does not switch off the expiry or not-before check",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_time_claims,
        blind_spots=(
            "Finds verify_exp or verify_nbf set to false, and ignoreExpiration or ignoreNotBefore "
            "set "
            "to true. The libraries check expiry by default, so no finding is not proof that every "
            "token carries an exp claim or that clock leeway is small. " + _BLIND_COMMON
        ),
        remedy="Remove the option that disables the expiry or not-before check.",
    ),
    Rule(
        id="asvsdtoken.audience-checked",
        title="Token verification compares the audience to a configured value",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_audience,
        blind_spots=(
            "Checks that each verify call passes an audience option and does not switch audience "
            "checking off. It does not see whether the value is a configured list, or whether the "
            "audience is compared in the project's own code after verification. " + _BLIND_COMMON
        ),
        remedy="Pass the audience this service expects to every verify call.",
    ),
)
