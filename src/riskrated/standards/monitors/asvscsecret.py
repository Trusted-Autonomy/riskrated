"""Rules about generated secrets and one-time codes (OWASP ASVS V6.4, V6.5 and V6.7).

Languages: Python (syntax tree) and JavaScript/TypeScript (lexed). A value is "a secret" when the
name it is assigned to, the function it is made in, or the keyword it is passed as holds words such
as token, otp, secret, nonce, passcode, a recovery or verification code, or a generated password.
The rules then read how it is generated (the random source, the number of random bits), how long
it lives and how a TOTP is checked.

They read names and literals. A secret made by a library with no such name, a size computed at
run time, a lifetime kept in a database or an identity provider, and a unit-less number are not
seen. Rules that need a generation or lifetime to exist report `unavailable` when they find none.
"""

from __future__ import annotations

import ast
import math
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from ..monitorkit import Arg, Finding, NotApplicable, Rule, Scan, SourceFile
from ..monitorkit.model import KIND_SOURCE
from ..monitorkit.x_c import (
    Ctx,
    Fn,
    call_name,
    const_number,
    const_str,
    enclosing_fn,
    expr_tokens,
    functions,
    js_window,
    py_walk,
    tokens,
)

LANGS = ("python", "javascript", "typescript")

# --------------------------------------------------------------------------- what is a secret

_STRONG = frozenset(
    {"otp", "hotp", "totp", "secret", "secrets", "nonce", "nonces", "passcode", "passcodes"}
    | {"challenge", "token", "tokens", "oob"}
)
_CODE_QUALIFIER = frozenset(
    {
        "otp",
        "sms",
        "verification",
        "activation",
        "recovery",
        "backup",
        "login",
        "auth",
        "authentication",
        "confirmation",
        "mfa",
        "2fa",
        "oob",
        "email",
        "security",
        "reset",
        "one",
        "invite",
    }
)
_PASSWORD_MADE = frozenset(
    {"temp", "temporary", "initial", "default", "generated", "generate", "random", "one"}
)
_NOT_A_SECRET = frozenset(
    {
        "hash",
        "hashed",
        "digest",
        "length",
        "len",
        "size",
        "count",
        "expiry",
        "expires",
        "expire",
        "expiration",
        "lifetime",
        "ttl",
        "timeout",
        "type",
        "name",
        "prefix",
        "header",
        "error",
        "errors",
        "message",
        "label",
        "mock",
        "example",
        "delay",
        "interval",
        "duration",
        "attempts",
        "limit",
        "index",
        "text",
        "display",
        "placeholder",
        "at",
        "time",
        "created",
        "issued",
        "csrf",
        "xsrf",
        "jwt",
        "bearer",
        "refresh",
    }
)


def secret_tokens(t: frozenset[str]) -> frozenset[str]:
    """The secret-ish words a name holds (empty when it is not about a generated secret)."""
    if t & _NOT_A_SECRET:
        return frozenset()
    out = set(t & _STRONG)
    if "code" in t and t & _CODE_QUALIFIER:
        out.add("code")
    if t & {"password", "passwd", "passphrase"} and t & _PASSWORD_MADE:
        out.add("password")
    if "key" in t and t & {"api", "secret", "access", "signing", "private"}:
        out.add("key")
    if t & {"recovery", "backup", "lookup"} and t & {"secret", "secrets", "codes", "code"}:
        out.add("recovery")
    return frozenset(out)


def _py_tokens(ctx: Ctx) -> frozenset[str]:
    t: set[str] = set()
    for n in ctx.local:
        t |= tokens(n)
    defs = ctx.names[: len(ctx.names) - len(ctx.local)]
    if defs:
        t |= tokens(defs[-1])
    return frozenset(t)


def _js_tokens(f: SourceFile, fns: list[Fn], offset: int) -> frozenset[str]:
    assert f.lexed is not None
    t = set(js_window(f.lexed, offset))
    fn = enclosing_fn(fns, offset)
    if fn is not None:
        t |= fn.label_tokens()
    return frozenset(t)


# --------------------------------------------------------------------------- random sources

_RANDOM_FUNCS = frozenset(
    {
        "random",
        "randint",
        "randrange",
        "choice",
        "choices",
        "sample",
        "getrandbits",
        "randbytes",
        "uniform",
        "shuffle",
        "Random",
    }
)
_STRONG_FUNCS = frozenset(
    {
        "token_hex",
        "token_bytes",
        "token_urlsafe",
        "randbelow",
        "urandom",
        "get_random_string",
        "uuid4",
        "random_base32",
        "random_hex",
        "generate_secret",
    }
)


def dotted(node: ast.AST) -> list[str]:
    """`a.b().c` -> ['a', 'b()', 'c'] (outermost last)."""
    parts: list[str] = []
    while True:
        if isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        elif isinstance(node, ast.Call):
            inner = node.func
            if isinstance(inner, ast.Name):
                parts.append(inner.id + "()")
                break
            if isinstance(inner, ast.Attribute):
                parts.append(inner.attr + "()")
                node = inner.value
            else:
                break
        elif isinstance(node, ast.Name):
            parts.append(node.id)
            break
        else:
            break
    return parts[::-1]


@dataclass
class Imports:
    random_modules: set[str]
    numpy_modules: set[str]
    random_funcs: set[str]


def _imports(tree: ast.AST) -> Imports:
    out = Imports(set(), set(), set())
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name == "random":
                    out.random_modules.add(a.asname or "random")
                elif a.name in ("numpy", "numpy.random"):
                    out.numpy_modules.add(a.asname or a.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module == "random":
            for a in node.names:
                if a.name in _RANDOM_FUNCS:
                    out.random_funcs.add(a.asname or a.name)
    return out


def random_kind(call: ast.Call, imp: Imports) -> str | None:
    """'weak' for a non-cryptographic source, 'strong' for a cryptographic one."""
    parts = dotted(call.func)
    if not parts:
        return None
    last = parts[-1]
    if any(p.startswith("SystemRandom") for p in parts):
        return "strong"
    if len(parts) == 1:
        if last in imp.random_funcs:
            return "weak"
        if last in _STRONG_FUNCS:
            return "strong"
        return "weak" if last == "uuid1" else None
    if parts[0] in imp.random_modules and last in _RANDOM_FUNCS:
        return "weak"
    if parts[0] in imp.numpy_modules and "random" in parts[:-1] + [parts[0]]:
        return "weak"
    if parts[0] in ("secrets", "os", "uuid", "pyotp") and last in _STRONG_FUNCS:
        return "strong"
    if last == "uuid1" and parts[0] == "uuid":
        return "weak"
    return "strong" if last in _STRONG_FUNCS else None


_JS_WEAK = re.compile(r"\bMath\s*\.\s*random\s*\(")
_JS_STRONG = re.compile(
    r"\b(?:randomBytes|randomInt|randomUUID|getRandomValues|nanoid|customAlphabet)\b"
)


def _csprng(scan: Scan) -> Iterable[Finding]:
    secure = False
    found: list[Finding] = []
    for f in scan.files:
        if f.tree is not None:
            imp = _imports(f.tree)
            for node, ctx in py_walk(f.tree):
                if not isinstance(node, ast.Call):
                    continue
                kind = random_kind(node, imp)
                if kind is None or not secret_tokens(_py_tokens(ctx)):
                    continue
                if kind == "strong":
                    secure = True
                else:
                    found.append(
                        Finding(
                            f.path,
                            node.lineno,
                            f"{'.'.join(dotted(node.func))} is not a cryptographic random source "
                            "but this value is a secret",
                        )
                    )
        elif f.lexed is not None:
            fns = functions(f)
            for pattern, weak in ((_JS_WEAK, True), (_JS_STRONG, False)):
                for m in pattern.finditer(f.lexed.code):
                    if not secret_tokens(_js_tokens(f, fns, m.start())):
                        continue
                    if weak:
                        found.append(
                            Finding(
                                f.path,
                                f.lexed.line_of(m.start()),
                                "Math.random is not a cryptographic random source but this "
                                "value is a secret",
                            )
                        )
                    else:
                        secure = True
    if not found and not secure:
        raise NotApplicable("no generation of a token, code or secret was recognised in source")
    return found


# --------------------------------------------------------------------------- entropy

_ALPHABETS = {
    "digits": 10,
    "ascii_letters": 52,
    "ascii_lowercase": 26,
    "ascii_uppercase": 26,
    "hexdigits": 22,
    "punctuation": 32,
    "printable": 100,
    "letters": 52,
}


class Alphabet:
    def __init__(self, tree: ast.AST) -> None:
        self.consts: dict[str, ast.AST] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                t = node.targets[0]
                if isinstance(t, ast.Name):
                    self.consts[t.id] = node.value

    def size(self, node: ast.AST | None, depth: int = 0) -> int | None:
        if node is None or depth > 4:
            return None
        s = const_str(node)
        if s is not None:
            return len(set(s)) or None
        if isinstance(node, ast.Attribute) and node.attr in _ALPHABETS:
            return _ALPHABETS[node.attr]
        if isinstance(node, ast.Name):
            if node.id in self.consts:
                return self.size(self.consts[node.id], depth + 1)
            return None
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            a, b = self.size(node.left, depth + 1), self.size(node.right, depth + 1)
            return a + b if a and b else None
        return None


def _log2(x: float) -> float | None:
    return math.log2(x) if x > 0 else None


def py_bits(call: ast.Call, alpha: Alphabet) -> float | None:
    """Random bits one generation expression yields, when its size is a constant."""
    parts = dotted(call.func)
    if not parts:
        return None
    last = parts[-1]
    args = call.args
    kws = {k.arg: k.value for k in call.keywords if k.arg}
    n0 = const_number(args[0]) if args else None
    if last in ("token_hex", "token_bytes", "token_urlsafe", "urandom", "randbytes"):
        n = n0 if args else (32.0 if last.startswith("token_") else None)
        return n * 8 if n is not None else None
    if last == "uuid4":
        return 122.0
    if last == "get_random_string" and n0 is not None:
        size = alpha.size(args[1] if len(args) > 1 else kws.get("allowed_chars")) or 62
        return n0 * math.log2(size)
    if last == "randbelow" and n0 is not None:
        return _log2(n0)
    if last == "randint" and len(args) == 2:
        a, b = const_number(args[0]), const_number(args[1])
        return _log2(b - a + 1) if a is not None and b is not None else None
    if last == "randrange" and args:
        if len(args) == 1 and n0 is not None:
            return _log2(n0)
        if len(args) >= 2:
            a, b = const_number(args[0]), const_number(args[1])
            return _log2(b - a) if a is not None and b is not None else None
    if last == "getrandbits" and n0 is not None:
        return n0
    if last == "choices" and args:
        k = const_number(kws.get("k") if "k" in kws else (args[1] if len(args) > 1 else None))
        pool = alpha.size(args[0])
        return k * math.log2(pool) if k is not None and pool else None
    if last == "join" and args and isinstance(args[0], (ast.GeneratorExp, ast.ListComp)):
        comp = args[0]
        elt = comp.elt
        if (
            isinstance(elt, ast.Call)
            and call_name(elt) == "choice"
            and elt.args
            and len(comp.generators) == 1
        ):
            it = comp.generators[0].iter
            pool = alpha.size(elt.args[0])
            n = None
            if isinstance(it, ast.Call) and call_name(it) == "range" and it.args:
                n = const_number(it.args[-1] if len(it.args) == 1 else it.args[1])
            return n * math.log2(pool) if n is not None and pool else None
    return None


_JS_BITS: tuple[tuple[re.Pattern[str], Callable[[re.Match[str]], float | None]], ...] = (
    (re.compile(r"\brandomBytes\s*\(\s*(\d+)\s*\)"), lambda m: int(m.group(1)) * 8.0),
    (
        re.compile(r"\brandomInt\s*\(\s*(?:(\d+)\s*,\s*)?(\d+)\s*\)"),
        lambda m: _log2(int(m.group(2)) - int(m.group(1) or 0)),
    ),
    (re.compile(r"\brandomUUID\s*\("), lambda m: 122.0),
    (
        re.compile(r"\bgetRandomValues\s*\(\s*new\s+Uint(8|16|32)Array\s*\(\s*(\d+)\s*\)"),
        lambda m: int(m.group(1)) * int(m.group(2)) * 1.0,
    ),
    (
        re.compile(r"\bMath\s*\.\s*random\s*\(\s*\)\s*\*\s*(\d+)\b"),
        lambda m: _log2(int(m.group(1))),
    ),
    (re.compile(r"\bnanoid\s*\(\s*(\d+)\s*\)"), lambda m: int(m.group(1)) * 6.0),
    (re.compile(r"\bnanoid\s*\(\s*\)"), lambda m: 126.0),
)


def _words(scan: Scan) -> frozenset[str]:
    return frozenset(w.lower() for w in scan.list_arg("words"))


def _min_bits(scan: Scan) -> float:
    return float(scan.arg("min_bits", 20))


def _secret_size(scan: Scan) -> Iterable[Finding]:
    words, need = _words(scan), _min_bits(scan)
    seen = False
    found: list[Finding] = []
    for f in scan.files:
        hits: list[tuple[int, float]] = []
        if f.tree is not None:
            alpha = Alphabet(f.tree)
            for node, ctx in py_walk(f.tree):
                if isinstance(node, ast.Call) and secret_tokens(_py_tokens(ctx)) & words:
                    bits = py_bits(node, alpha)
                    if bits is not None:
                        hits.append((node.lineno, bits))
        elif f.lexed is not None:
            fns = functions(f)
            for pattern, bits_of in _JS_BITS:
                for m in pattern.finditer(f.lexed.code):
                    if secret_tokens(_js_tokens(f, fns, m.start())) & words:
                        bits = bits_of(m)
                        if bits is not None:
                            hits.append((f.lexed.line_of(m.start()), bits))
        for line, bits in hits:
            seen = True
            if bits < need:
                found.append(
                    Finding(
                        f.path,
                        line,
                        f"a value of about {bits:.0f} random bits is generated here; at least "
                        f"{need:g} are wanted",
                    )
                )
    if not found and not seen:
        raise NotApplicable("no generation of a matching secret with a constant size was found")
    return found


# --------------------------------------------------------------------------- lifetimes

_LIFETIME = frozenset(
    {"expiry", "expires", "expire", "expiration", "lifetime", "ttl", "validity", "timeout", "valid"}
)
_UNITS = {
    "seconds": 1,
    "second": 1,
    "secs": 1,
    "sec": 1,
    "minutes": 60,
    "minute": 60,
    "mins": 60,
    "min": 60,
    "hours": 3600,
    "hour": 3600,
    "hrs": 3600,
    "days": 86400,
    "day": 86400,
    "ms": 0.001,
    "millis": 0.001,
    "milliseconds": 0.001,
}
_DELTA_KW = {
    "seconds": 1,
    "minutes": 60,
    "hours": 3600,
    "days": 86400,
    "weeks": 604800,
    "milliseconds": 0.001,
}
_NOW = frozenset({"now", "utcnow", "time", "today"})


def _unit(t: frozenset[str]) -> float | None:
    for k, v in _UNITS.items():
        if k in t:
            return float(v)
    return None


def delta_seconds(node: ast.AST | None) -> float | None:
    """Seconds of `timedelta(...)`, of `now() + timedelta(...)`, of `time.time() + 600`."""
    if isinstance(node, ast.Call) and call_name(node) == "timedelta":
        total = 0.0
        for k in node.keywords:
            v = const_number(k.value)
            if k.arg in _DELTA_KW and v is not None:
                total += v * _DELTA_KW[k.arg]
        for i, a in enumerate(node.args[:2]):
            v = const_number(a)
            if v is not None:
                total += v * (86400, 1)[i]
        return total or None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        for a, b in ((node.left, node.right), (node.right, node.left)):
            if isinstance(a, ast.Call) and call_name(a) in _NOW:
                inner = delta_seconds(b)
                if inner is not None:
                    return inner
                if call_name(a) == "time":  # time.time() + 600 is seconds
                    return const_number(b)
    return None


def _code_context(t: frozenset[str], words: frozenset[str]) -> bool:
    """`t` (a lifetime name's context) is about one of the selected secret words."""
    return bool(secret_tokens(t - _NOT_A_SECRET) & words)


def _lifetime_name(t: frozenset[str]) -> bool:
    return bool(t & _LIFETIME)


_JS_LIFETIME = re.compile(r"\b([A-Za-z_$][\w$]*)\s*[:=](?![=>])\s*")
_JS_VALUE_END = re.compile(r"[,;\n}]")
_JS_DURATION = re.compile(
    r"^\s*(\d+)\s*(s|sec|secs|seconds?|m|min|mins|minutes?|h|hrs?|hours?|d|days?)\s*$", re.I
)
_JS_MULT = re.compile(r"\d+(?:\s*\*\s*\d+)*")


def _js_seconds(f: SourceFile, name: str, value_start: int, value_end: int) -> float | None:
    assert f.lexed is not None
    code = f.lexed.code[value_start:value_end]
    text = f.text[value_start:value_end]
    t = tokens(name)
    d = _JS_DURATION.match(text.strip().strip("'\"` "))
    if d:
        unit = d.group(2).lower()[0]
        return int(d.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
    m = _JS_MULT.search(code)
    if not m:
        return None
    product = 1.0
    for n in m.group(0).split("*"):
        product *= int(n)
    unit = _unit(t)
    if unit is not None:
        return product * unit
    if re.search(r"Date\s*\.\s*now|getTime\s*\(", code) and re.search(r"\*\s*1000\b", code):
        return product / 1000
    return None


def _code_lifetime(scan: Scan) -> Iterable[Finding]:
    words, limit = _words(scan), float(scan.arg("max_seconds", 600))
    seen = False
    found: list[Finding] = []
    for f in scan.files:
        hits: list[tuple[int, float, str]] = []
        if f.tree is not None:
            for node, ctx in py_walk(f.tree):
                if not isinstance(node, (ast.Constant, ast.Call, ast.BinOp)):
                    continue
                if not ctx.local:
                    continue
                last = ctx.local[-1]
                t_last = tokens(last)
                if not _lifetime_name(t_last):
                    continue
                t_all = set(t_last)
                for n in ctx.local[:-1]:
                    t_all |= tokens(n)
                defs = ctx.names[: len(ctx.names) - len(ctx.local)]
                if defs:
                    t_all |= tokens(defs[-1])
                t_all_f = frozenset(t_all)
                if not _code_context(t_all_f, words):
                    continue
                if isinstance(node, ast.Constant):
                    v = const_number(node)
                    unit = _unit(t_last)
                    secs = v * unit if v is not None and unit is not None else None
                else:
                    secs = delta_seconds(node)
                    if secs is None and isinstance(node, ast.BinOp):
                        v = const_number(node)
                        unit = _unit(t_last)
                        secs = v * unit if v is not None and unit is not None else None
                if secs is not None:
                    hits.append((node.lineno, secs, last))
        elif f.lexed is not None:
            fns = functions(f)
            for m in _JS_LIFETIME.finditer(f.lexed.code):
                name = m.group(1)
                if not _lifetime_name(tokens(name)):
                    continue
                t_all = set(_js_tokens(f, fns, m.start())) | tokens(name)
                if not _code_context(frozenset(t_all), words):
                    continue
                stop = _JS_VALUE_END.search(f.lexed.code, m.end())
                secs = _js_seconds(
                    f, name, m.end(), min(stop.start() if stop else len(f.text), m.end() + 120)
                )
                if secs is not None:
                    hits.append((f.lexed.line_of(m.start()), secs, name))
        for line, secs, name in sorted(set(hits)):
            seen = True
            if secs > limit:
                found.append(
                    Finding(
                        f.path,
                        line,
                        f"{name}: a code or request that lives {secs:g} s; the limit is "
                        f"{limit:g} s",
                    )
                )
    if not found and not seen:
        raise NotApplicable("no lifetime for a one-time code with a known unit was found")
    return found


# --------------------------------------------------------------------------- TOTP

_TOTP_WORDS = frozenset({"totp", "pyotp", "speakeasy", "otplib", "otpauth"})
_INTERVAL_KW = frozenset({"interval", "step", "period"})
_JS_INTERVAL = re.compile(r"\b(step|period|interval)\b\s*[:=]\s*(\d+)\b")
_CLIENT = frozenset(
    {"request", "req", "body", "query", "params", "form", "payload", "headers", "json", "args"}
)
_JS_TOTP_VERIFY = re.compile(
    r"\b(?:totp|authenticator|speakeasy)\b[\w.]*?\.\s*(verify|verifyDelta|check|checkDelta)\s*\("
)
_JS_TIME_KEY = re.compile(r"\b(time|timestamp|epoch|ts)\b\s*:\s*([^,}]*)")


def _totp_period(scan: Scan) -> Iterable[Finding]:
    seen = False
    found: list[Finding] = []
    for f in scan.files:
        if f.tree is not None:
            for node in ast.walk(f.tree):
                if isinstance(node, (ast.Name, ast.Attribute, ast.alias, ast.ImportFrom)):
                    ident = (
                        node.id
                        if isinstance(node, ast.Name)
                        else node.attr
                        if isinstance(node, ast.Attribute)
                        else (node.name if isinstance(node, ast.alias) else node.module or "")
                    )
                    if tokens(ident) & _TOTP_WORDS:
                        seen = True
                if isinstance(node, ast.Call) and tokens(call_name(node)) & _TOTP_WORDS:
                    for k in node.keywords:
                        v = const_number(k.value)
                        if k.arg in _INTERVAL_KW and v is not None and v > 30:
                            found.append(
                                Finding(
                                    f.path, node.lineno, f"a TOTP period of {v:g} s is above 30"
                                )
                            )
        elif f.lexed is not None:
            lexed = f.lexed
            fns = functions(f)
            if any(tokens(m.group(0)) & _TOTP_WORDS for m in re.finditer(r"\w+", lexed.code)):
                seen = True
            for m in _JS_INTERVAL.finditer(lexed.code):
                if _js_tokens(f, fns, m.start()) & _TOTP_WORDS and int(m.group(2)) > 30:
                    found.append(
                        Finding(
                            f.path,
                            lexed.line_of(m.start()),
                            f"a TOTP {m.group(1)} of {m.group(2)} s is above 30",
                        )
                    )
    if not found and not seen:
        raise NotApplicable("no TOTP code was recognised in source")
    return found


def _totp_trusted_time(scan: Scan) -> Iterable[Finding]:
    seen = False
    found: list[Finding] = []
    for f in scan.files:
        if f.tree is not None:
            for node in ast.walk(f.tree):
                if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                    continue
                if node.func.attr not in ("verify", "at") or not (
                    expr_tokens(node.func.value) & _TOTP_WORDS
                ):
                    continue
                seen = True
                suspects = [k.value for k in node.keywords if k.arg in ("for_time", "at", "time")]
                if node.func.attr == "at" and node.args:
                    suspects.append(node.args[0])
                for s in suspects:
                    if expr_tokens(s) & _CLIENT:
                        found.append(
                            Finding(
                                f.path,
                                node.lineno,
                                "the time a TOTP is checked against comes from the request",
                            )
                        )
        elif f.lexed is not None:
            lexed = f.lexed
            for m in _JS_TOTP_VERIFY.finditer(lexed.code):
                seen = True
                body = f.text[m.end() : m.end() + 400]
                for k in _JS_TIME_KEY.finditer(body):
                    if tokens(k.group(2)) & _CLIENT:
                        found.append(
                            Finding(
                                f.path,
                                lexed.line_of(m.start()),
                                "the time a TOTP is checked against comes from the request",
                            )
                        )
                        break
    if not found and not seen:
        raise NotApplicable("no TOTP verification was recognised in source")
    return found


RULES: tuple[Rule, ...] = (
    Rule(
        id="asvscsecret.csprng-for-secrets",
        title="Tokens, codes and nonces are made with a cryptographic random source",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_csprng,
        blind_spots=(
            "Finds random, numpy.random, uuid1 and Math.random calls made inside something named "
            "for a token, otp, secret, nonce, passcode, challenge, recovery or verification code "
            "or a generated password, in Python and JavaScript/TypeScript. A secret made under "
            "another name, with a seeded generator held in a variable, or by a library is not "
            "seen, and evidence only means a cryptographic source was seen on a secret."
        ),
        remedy="Use secrets, os.urandom or crypto.randomBytes/randomInt for every secret.",
    ),
    Rule(
        id="asvscsecret.secret-size",
        title="Generated codes and nonces carry enough random bits",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_secret_size,
        args=(
            Arg("words", "comma-separated secret words that select the values to size", True),
            Arg("min_bits", "minimum random bits, for example 20 or 64", True),
        ),
        blind_spots=(
            "Computes bits from generation expressions with constant sizes (token_hex, "
            "randbelow, randint, randomBytes, a joined choice over a known alphabet) assigned to "
            "names holding the selected words, in Python and JavaScript/TypeScript. A size "
            "taken from a variable or a setting, a secret under another name, and entropy lost "
            "after generation are not seen."
        ),
        remedy="Generate at least the stated number of random bits.",
    ),
    Rule(
        id="asvscsecret.code-lifetime",
        title="One-time codes and out-of-band requests expire in good time",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_code_lifetime,
        args=(
            Arg("words", "comma-separated words that select the codes to check", True),
            Arg("max_seconds", "longest lifetime allowed, in seconds", True),
        ),
        blind_spots=(
            "Reads constants named expiry, ttl, lifetime or timeout in the context of a code, "
            "otp or request, in Python and JavaScript/TypeScript, when the unit is in the name, "
            "a timedelta, a duration string or a Date.now sum. A bare number with no unit, a "
            "lifetime from settings or a database, and expiry enforced elsewhere are not seen."
        ),
        remedy="Expire one-time codes and out-of-band requests within the stated time.",
    ),
    Rule(
        id="asvscsecret.totp-period",
        title="TOTP codes are valid for no more than 30 seconds",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_totp_period,
        blind_spots=(
            "Reads an interval, step or period constant on TOTP calls (pyotp, speakeasy, otplib) "
            "in Python and JavaScript/TypeScript; the library default is 30 seconds. A tolerance "
            "window that accepts neighbouring codes, a value from settings, and a verifier "
            "written by hand are not seen."
        ),
        remedy="Use a TOTP period of at most 30 seconds.",
    ),
    Rule(
        id="asvscsecret.totp-trusted-time",
        title="TOTP codes are checked against the server's own clock",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_totp_trusted_time,
        blind_spots=(
            "Flags a TOTP verify or at call whose time argument comes from a request, form or "
            "body name, in Python and JavaScript/TypeScript. A time taken from a helper with "
            "another name, a verifier written by hand, and the server's own clock being wrong "
            "(no time synchronisation) are not seen."
        ),
        remedy="Verify the TOTP against the server clock, never a time the client sends.",
    ),
)
