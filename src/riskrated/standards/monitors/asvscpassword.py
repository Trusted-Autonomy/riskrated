"""Rules about how source code treats the password a user types (OWASP ASVS V6.2).

Languages: Python (syntax tree) and JavaScript/TypeScript (lexed, so comments and string contents
do not count). A name is read as "the password a user types" by its tokens: `password`,
`newPassword` and `PASSWORD_MIN_LENGTH` are, `password_hash`, `password_hint`, `db_password` and
`password_reset_token` are not. The rules read the password policy as it is written in code:
length limits, character-class tests, expiry fields, string handling, change handlers.

They do not run the code, and they do not see a policy kept in a database, an identity provider or
a library's own defaults. Where a rule needs password-handling code to exist before its answer
means anything, it reports `unavailable` when it sees none.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable
from dataclasses import dataclass

from ..monitorkit import Finding, NotApplicable, Rule, Scan, SourceFile
from ..monitorkit.model import KIND_SOURCE
from ..monitorkit.x_c import (
    ALIAS_NAMES,
    NOT_A_TYPED_PASSWORD,
    PASSWORD,
    Fn,
    call_name,
    const_number,
    const_str,
    enclosing_fn,
    expr_tokens,
    functions,
    handles_passwords,
    is_password,
    js_window,
    names,
    pw_expr,
    py_walk,
    tokens,
)

LANGS = ("python", "javascript", "typescript")
MIN_OK = 8  # the shortest minimum the clause accepts
MAX_OK = 64  # the shortest maximum the clause accepts

# --------------------------------------------------------------------------- length declarations

_LENGTHISH = frozenset({"length", "len", "size", "chars", "characters"})
_LENGTH_CALLS = frozenset({"Length", "length", "StringLength", "isLength"})


@dataclass(frozen=True)
class Decl:
    kind: str  # "min" | "max"
    value: int
    line: int


def _key_kind(name: str) -> str | None:
    t = tokens(name)
    for kind, words in (("min", {"min", "minimum"}), ("max", {"max", "maximum"})):
        if (t & words and t & _LENGTHISH) or t & {f"{kind}length", f"{kind}len", f"{kind}size"}:
            return kind
    return None


def _from_compare(op: str, bound: float) -> tuple[str, int] | None:
    """Read `len(password) <op> bound`. The direction is inferred from the bound: small bounds
    are minimums, large ones maximums, the middle is left alone."""
    b = int(bound)
    if op in ("<", "<="):
        if b <= 16:
            return ("min", b if op == "<" else b + 1)
        if b >= 20:
            return ("max", b - 1 if op == "<" else b)
    else:
        if b <= 12:
            return ("min", b + 1 if op == ">" else b)
        if b >= 20:
            return ("max", b if op == ">" else b - 1)
    return None


_OPS = {ast.Lt: "<", ast.LtE: "<=", ast.Gt: ">", ast.GtE: ">="}
_FLIP = {"<": ">", "<=": ">=", ">": "<", ">=": "<="}


def _py_lengths(f: SourceFile) -> list[Decl]:
    assert f.tree is not None
    out: list[Decl] = []
    for node, ctx in py_walk(f.tree):
        if isinstance(node, ast.Constant) and ctx.local:
            number = node.value if isinstance(node.value, int) else None
            if number is None or isinstance(node.value, bool):
                continue
            last, before = ctx.local[-1], ctx.local[:-1]
            kind = _key_kind(last)
            if kind and (
                is_password(last)
                or any(is_password(n) or n == "MinimumLengthValidator" for n in before)
            ):
                out.append(Decl(kind, number, node.lineno))
            elif last in ("min", "max") and len(before) >= 2 and before[-1] in _LENGTH_CALLS:
                if any(is_password(n) for n in before[:-1]):
                    out.append(Decl(last, number, node.lineno))
        elif isinstance(node, ast.Dict):
            d = {const_str(k): v for k, v in zip(node.keys, node.values, strict=True)}
            name = const_str(d.get("NAME"))
            if name and "MinimumLengthValidator" in name:
                value = 8
                options = d.get("OPTIONS")
                if isinstance(options, ast.Dict):
                    for k, v in zip(options.keys, options.values, strict=True):
                        n = const_number(v)
                        if const_str(k) == "min_length" and n is not None:
                            value = int(n)
                out.append(Decl("min", value, node.lineno))
        elif isinstance(node, ast.Compare):
            operands = [node.left, *node.comparators]
            for left, op, right in zip(operands, node.ops, operands[1:], strict=False):
                sym = _OPS.get(type(op))
                if sym is None:
                    continue
                for side, other, o in ((left, right, sym), (right, left, _FLIP[sym])):
                    if not (isinstance(side, ast.Call) and call_name(side) == "len" and side.args):
                        continue
                    bound = const_number(other)
                    if bound is not None and pw_expr(side.args[0], ctx.aliases):
                        decl = _from_compare(o, bound)
                        if decl:
                            out.append(Decl(decl[0], decl[1], node.lineno))
    return out


_JS_KEY = re.compile(r"\b(min|max)(?:imum)?_?length\b\s*[:=]\s*\{?\s*(\d+)", re.I)
_JS_CALL = re.compile(r"(?:\.|@)\s*(min|max)(?:imum)?(?:length)?\s*\(\s*(\d+)\s*\)", re.I)
_JS_ISLENGTH = re.compile(r"\bisLength\s*\(\s*\{([^}]*)\}")
_JS_INNER = re.compile(r"\b(min|max)\s*:\s*(\d+)")
_JS_CMP = re.compile(r"([\w$.\[\]'\"]+)\.length\s*(<=|>=|<|>)\s*(\d+)")
_JS_CMP_REV = re.compile(r"(\d+)\s*(<=|>=|<|>)\s*([\w$.\[\]'\"]+)\.length")


def _js_is_password_window(tok: frozenset[str]) -> bool:
    return bool(tok & PASSWORD) and not tok & NOT_A_TYPED_PASSWORD


def _js_operand_is_password(f: SourceFile, fns: list[Fn], start: int, end: int) -> bool:
    operand = f.text[start:end]
    if is_password(operand):
        return True
    fn = enclosing_fn(fns, start)
    last = re.split(r"[.\[]", operand.strip("'\"]"))[0]
    return bool(
        fn is not None
        and any(is_password(label) for label in fn.labels)
        and last in ALIAS_NAMES
        and last in fn.params
    )


def _js_lengths(f: SourceFile) -> list[Decl]:
    assert f.lexed is not None
    lexed, code = f.lexed, f.lexed.code
    out: list[Decl] = []
    for m in _JS_KEY.finditer(code):
        if _js_is_password_window(js_window(lexed, m.start())):
            out.append(Decl(m.group(1).lower(), int(m.group(2)), lexed.line_of(m.start())))
    for m in _JS_CALL.finditer(code):
        if _js_is_password_window(js_window(lexed, m.start())):
            out.append(Decl(m.group(1).lower(), int(m.group(2)), lexed.line_of(m.start())))
    for m in _JS_ISLENGTH.finditer(code):
        if _js_is_password_window(js_window(lexed, m.start())):
            for kind, number in _JS_INNER.findall(m.group(1)):
                out.append(Decl(kind, int(number), lexed.line_of(m.start())))
    fns: list[Fn] | None = None
    for m in _JS_CMP.finditer(code):
        fns = functions(f) if fns is None else fns
        if _js_operand_is_password(f, fns, m.start(1), m.end(1)):
            decl = _from_compare(m.group(2), int(m.group(3)))
            if decl:
                out.append(Decl(decl[0], decl[1], lexed.line_of(m.start())))
    for m in _JS_CMP_REV.finditer(code):
        fns = functions(f) if fns is None else fns
        if _js_operand_is_password(f, fns, m.start(3), m.end(3)):
            decl = _from_compare(_FLIP[m.group(2)], int(m.group(1)))
            if decl:
                out.append(Decl(decl[0], decl[1], lexed.line_of(m.start())))
    return out


def lengths(f: SourceFile) -> list[Decl]:
    found = _py_lengths(f) if f.tree is not None else _js_lengths(f)
    return sorted(set(found), key=lambda d: (d.line, d.kind, d.value))


def _min_length(scan: Scan) -> Iterable[Finding]:
    strong = False
    found: list[Finding] = []
    for f in scan.files:
        for d in lengths(f):
            if d.kind != "min" or d.value <= 1:  # a minimum of one is an emptiness check
                continue
            if d.value < MIN_OK:
                found.append(
                    Finding(f.path, d.line, f"a password minimum length of {d.value} is below 8")
                )
            else:
                strong = True
    if found:
        return found
    if not strong:
        raise NotApplicable(
            "no password minimum length was recognised in source (a policy kept elsewhere is "
            "not seen)"
        )
    return []


def _max_length(scan: Scan) -> Iterable[Finding]:
    found: list[Finding] = []
    for f in scan.files:
        for d in lengths(f):
            if d.kind == "max" and d.value < MAX_OK:
                found.append(
                    Finding(
                        f.path,
                        d.line,
                        f"a password maximum length of {d.value} refuses 64-character passwords",
                    )
                )
    if not found and not handles_passwords(scan.files):
        raise NotApplicable("no password-handling code was recognised in source")
    return found


# --------------------------------------------------------------------------- composition rules

_CLASS_ATOM = r"(?:\[\^?(?:\\.|[^\]\\])+\]|\\[dDwWsS]|\\p\{\w+\})"
_SIMPLE_CLASS = re.compile(rf"\^?(?:{_CLASS_ATOM}(?:[+*?]|\{{\d*,?\d*\}})?)+\$?")
_LOOKAHEAD = re.compile(rf"\(\?=\.\*\??{_CLASS_ATOM}")
_CLASS_METHODS = frozenset(
    {"isupper", "islower", "isdigit", "isnumeric", "isdecimal", "isalpha", "isalnum"}
)
_CHAR_SETS = frozenset(
    {
        "punctuation",
        "ascii_uppercase",
        "ascii_lowercase",
        "ascii_letters",
        "digits",
        "uppercase",
        "lowercase",
    }
)
_RE_FUNCS = frozenset({"search", "match", "fullmatch", "findall", "finditer"})


def _compiled_patterns(tree: ast.AST) -> dict[str, str]:
    out: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            call = node.value
            if call_name(call) == "compile" and call.args:
                pat = const_str(call.args[0])
                if pat is not None and _SIMPLE_CLASS.fullmatch(pat):
                    for t in node.targets:
                        if isinstance(t, ast.Name):
                            out[t.id] = pat
                        elif isinstance(t, ast.Attribute):
                            out[t.attr] = pat
    return out


def _mentions_class_test(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if (
            isinstance(sub, ast.Call)
            and isinstance(sub.func, ast.Attribute)
            and sub.func.attr in _CLASS_METHODS
        ):
            return True
        if isinstance(sub, ast.Attribute) and sub.attr in _CHAR_SETS:
            return True
        if (
            isinstance(sub, ast.Call)
            and call_name(sub) in _RE_FUNCS
            and sub.args
            and (pat := const_str(sub.args[0])) is not None
            and _SIMPLE_CLASS.fullmatch(pat)
        ):
            return True
    return False


def _py_composition(f: SourceFile) -> Iterable[Finding]:
    assert f.tree is not None
    compiled = _compiled_patterns(f.tree)
    prose = {
        id(n.value)
        for n in ast.walk(f.tree)
        if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)
    }
    for node, ctx in py_walk(f.tree):
        line = getattr(node, "lineno", 0)
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in prose:
            n = len(_LOOKAHEAD.findall(node.value))
            if n >= 2 or (n == 1 and (ctx.password() or ctx.in_password)):
                yield Finding(
                    f.path, line, "a pattern requires particular character classes (lookahead)"
                )
        elif isinstance(node, ast.Call):
            name = call_name(node)
            func = node.func
            if (
                isinstance(func, ast.Attribute)
                and name in _CLASS_METHODS
                and pw_expr(func.value, ctx.aliases)
            ):
                yield Finding(f.path, line, f"the password is tested with str.{name}()")
            elif name in _RE_FUNCS and isinstance(func, ast.Attribute) and node.args:
                pat = const_str(node.args[0])
                target = node.args[1] if len(node.args) > 1 else None
                if pat is not None and _SIMPLE_CLASS.fullmatch(pat):
                    if pw_expr(target, ctx.aliases):
                        yield Finding(f.path, line, f"the password is matched against {pat!r}")
                elif pat is None and isinstance(func.value, (ast.Name, ast.Attribute)):
                    # compiled pattern: `UPPER.search(password)`
                    holder = func.value.id if isinstance(func.value, ast.Name) else func.value.attr
                    if holder in compiled and pw_expr(node.args[0], ctx.aliases):
                        yield Finding(
                            f.path, line, f"the password is matched against {compiled[holder]!r}"
                        )
        elif isinstance(node, (ast.GeneratorExp, ast.ListComp, ast.SetComp)):
            gen = node.generators[0]
            if pw_expr(gen.iter, ctx.aliases):
                body = [node.elt, *gen.ifs]
                if any(_mentions_class_test(b) for b in body):
                    yield Finding(f.path, line, "each character of the password is tested by class")


_JS_REGEX_USE = re.compile(r"[a-z]*\s*\.\s*(?:test|exec)\s*\(\s*([^()]*)\)")
_JS_MATCH_BEFORE = re.compile(r"([\w$.\[\]'\"]+)\s*\.\s*(?:match|matchAll|search)\s*\(\s*\Z")


def _js_composition(f: SourceFile) -> Iterable[Finding]:
    assert f.lexed is not None
    lexed, code = f.lexed, f.lexed.code
    fns: list[Fn] | None = None
    for s in lexed.strings:
        if s.kind in ("single", "double", "template", "regex"):
            n = len(_LOOKAHEAD.findall(s.value))
            if n >= 2 or (n == 1 and _js_is_password_window(js_window(lexed, s.offset))):
                yield Finding(
                    f.path, s.line, "a pattern requires particular character classes (lookahead)"
                )
                continue
        if s.kind == "regex" and _SIMPLE_CLASS.fullmatch(s.value):
            fns = functions(f) if fns is None else fns
            end = s.offset + len(s.value) + 2
            after = _JS_REGEX_USE.match(code, end)
            operand: tuple[int, int] | None = None
            if after:
                operand = (after.start(1), after.end(1))
            else:
                before = _JS_MATCH_BEFORE.search(code[: s.offset])
                if before:
                    operand = (before.start(1), before.end(1))
            if operand and _js_operand_is_password(f, fns, *operand):
                yield Finding(f.path, s.line, "the password is matched against a character class")


def _composition(scan: Scan) -> Iterable[Finding]:
    found: list[Finding] = []
    for f in scan.files:
        found.extend(_py_composition(f) if f.tree is not None else _js_composition(f))
    if not found and not handles_passwords(scan.files):
        raise NotApplicable("no password-handling code was recognised in source")
    return found


# --------------------------------------------------------------------------- periodic expiry

_EXPIRY = frozenset(
    {
        "expire",
        "expires",
        "expiry",
        "expiration",
        "expired",
        "expiring",
        "lifetime",
        "maxage",
        "rotation",
        "rotate",
        "rotates",
        "aging",
        "age",
        "validity",
    }
)
_ONE_OFF = frozenset(
    {
        "reset",
        "forgot",
        "recover",
        "recovery",
        "link",
        "code",
        "otp",
        "temporary",
        "temp",
        "initial",
        "hint",
        "hints",
        "request",
        "email",
        "cookie",
        "session",
        "token",
        "tokens",
        "db",
        "database",
        "smtp",
        "redis",
        "mongo",
        "mysql",
        "postgres",
        "env",
        "environ",
        "getenv",
        "hash",
        "hashed",
    }
)


def expiry_name(name: str) -> bool:
    """A name for a periodic password expiry or rotation (not a reset token's lifetime)."""
    t = tokens(name)
    return bool(t & PASSWORD and t & _EXPIRY and not t & _ONE_OFF)


def _no_expiry(scan: Scan) -> Iterable[Finding]:
    found: list[Finding] = []
    for f in scan.files:
        seen: set[str] = set()
        for name, line in names(f):
            if name not in seen and expiry_name(name):
                seen.add(name)
                found.append(
                    Finding(f.path, line, f"{name}: passwords appear to expire on a schedule")
                )
    if not found and not handles_passwords(scan.files):
        raise NotApplicable("no password-handling code was recognised in source")
    return found


# --------------------------------------------------------------------------- password altered

_ALTER = frozenset(
    {
        "strip",
        "lstrip",
        "rstrip",
        "lower",
        "upper",
        "casefold",
        "title",
        "capitalize",
        "swapcase",
        "replace",
    }
)
_SERVICE = frozenset({"environ", "getenv", "env", "secret", "secrets", "vault"})


def _py_altered(f: SourceFile) -> Iterable[Finding]:
    assert f.tree is not None
    for node, ctx in py_walk(f.tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in _ALTER
            and pw_expr(node.func.value, ctx.aliases)
            and not expr_tokens(node.func.value) & _SERVICE
        ):
            yield Finding(
                f.path, node.lineno, f"the password is changed with .{node.func.attr}() before use"
            )
        elif (
            isinstance(node, ast.Subscript)
            and isinstance(node.slice, ast.Slice)
            and (node.slice.lower is not None or node.slice.upper is not None)
            and pw_expr(node.value, ctx.aliases)
            and not expr_tokens(node.value) & _SERVICE
        ):
            yield Finding(f.path, node.lineno, "the password is cut to a length before use")


_JS_ALTER = re.compile(
    r"([\w$.\[\]'\"]+)\s*\.\s*(trim|trimStart|trimEnd|toLowerCase|toUpperCase|toLocaleLowerCase|"
    r"toLocaleUpperCase|substring|substr|slice|replace|replaceAll)\s*\("
)
_JS_ALTER_OR = re.compile(
    r"\(\s*([\w$.\[\]'\"]+)\s*\|\|\s*(?:'\s*'|\"\s*\"|`\s*`)\s*\)\s*\.\s*"
    r"(trim|trimStart|trimEnd|toLowerCase|toUpperCase|substring|substr|slice|replace)\s*\("
)


def _js_altered(f: SourceFile) -> Iterable[Finding]:
    assert f.lexed is not None
    lexed, code = f.lexed, f.lexed.code
    fns: list[Fn] | None = None
    for pattern in (_JS_ALTER, _JS_ALTER_OR):
        for m in pattern.finditer(code):
            fns = functions(f) if fns is None else fns
            if not _js_operand_is_password(f, fns, m.start(1), m.end(1)):
                continue
            if tokens(f.text[m.start(1) : m.end(1)]) & _SERVICE:
                continue
            yield Finding(
                f.path,
                lexed.line_of(m.start()),
                f"the password is changed with .{m.group(2)}() before use",
            )


def _unaltered(scan: Scan) -> Iterable[Finding]:
    found: list[Finding] = []
    for f in scan.files:
        found.extend(_py_altered(f) if f.tree is not None else _js_altered(f))
    if not found and not handles_passwords(scan.files):
        raise NotApplicable("no password-handling code was recognised in source")
    return found


# --------------------------------------------------------------------------- change handler

_CHANGE = frozenset({"change", "update", "edit", "modify"})
_NOT_CHANGE = frozenset(
    {
        "reset",
        "forgot",
        "recover",
        "recovery",
        "validator",
        "validators",
        "validate",
        "hash",
        "hashed",
        "hashing",
        "policy",
        "hint",
        "needs",
        "need",
        "rehash",
        "upgrade",
        "history",
    }
)
_AUTH_URL_MODULES = frozenset(
    {
        "django.contrib.auth.urls",
        "allauth.urls",
        "allauth.account.urls",
        "dj_rest_auth.urls",
        "flask_security",
    }
)


def change_name(name: str) -> bool:
    t = tokens(name)
    return bool(t & PASSWORD and t & _CHANGE and not t & _NOT_CHANGE)


def _change_present(scan: Scan) -> Iterable[Finding]:
    if not handles_passwords(scan.files):
        raise NotApplicable("no password-handling code was recognised in source")
    for f in scan.files:
        for name, _ in names(f):
            if name in _AUTH_URL_MODULES or change_name(name):
                return []
    return [
        Finding(
            "",
            0,
            "source handles passwords but no function, route or framework view for a user "
            "changing their own password was recognised",
        )
    ]


_CURRENT = frozenset({"old", "current", "existing", "previous", "original", "prior", "curr", "cur"})
_VERIFY = frozenset({"check", "verify", "compare", "authenticate"})
_HANDLER = frozenset(
    {"request", "req", "res", "response", "ctx", "form", "payload", "body", "dto", "schema"}
)
_HASH_LIBS = frozenset(
    {"bcrypt", "argon2", "scrypt", "pbkdf2", "checkpw", "comparesync", "compare"}
)


def _asks_for_current(fn: Fn) -> bool:
    pool = [*fn.params, *fn.idents, *(s for s, _ in fn.strings if len(s) <= 60 and " " not in s)]
    all_tokens: set[str] = set()
    for name in pool:
        t = tokens(name)
        all_tokens |= t
        if t & (PASSWORD | {"pass"}) and t & (_CURRENT | _VERIFY):
            return True
        if t & _CURRENT and t & {"pass", "pw"}:
            return True
    return bool(all_tokens & {"bcrypt", "argon2", "scrypt", "pbkdf2"} and all_tokens & _HASH_LIBS)


def _handlers(scan: Scan) -> list[tuple[SourceFile, Fn]]:
    out: list[tuple[SourceFile, Fn]] = []
    for f in scan.files:
        for fn in functions(f):
            if not any(change_name(label) for label in fn.labels):
                continue
            if fn.has_route or fn.all_tokens() & _HANDLER:
                out.append((f, fn))
    return out


def _current_required(scan: Scan) -> Iterable[Finding]:
    handlers = _handlers(scan)
    if not handlers:
        raise NotApplicable("no handler that changes a user's own password was recognised")
    for f, fn in handlers:
        if not _asks_for_current(fn):
            yield Finding(
                f.path,
                fn.line,
                f"{fn.name or fn.labels[-1]} changes a password but no current or old password "
                "is asked for or checked in it",
            )


RULES: tuple[Rule, ...] = (
    Rule(
        id="asvscpassword.min-length",
        title="Source enforces a password minimum length of at least 8",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_min_length,
        blind_spots=(
            "Reads length limits written in Python and JavaScript/TypeScript next to a name for "
            "the user's password (field options, Django validators, comparisons of len or "
            ".length). A policy kept in a database, an identity provider or a framework default is "
            "not seen, nor is whether the check runs on the server. Comparison direction is "
            "inferred from the bound."
        ),
        remedy="Enforce a minimum of at least 8 characters (15 preferred) on the server.",
    ),
    Rule(
        id="asvscpassword.max-length",
        title="Source does not cap passwords below 64 characters",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_max_length,
        blind_spots=(
            "Reads length limits written next to a name for the user's password in Python and "
            "JavaScript/TypeScript. It does not see a cap set by a database column, a web server, "
            "a hashing library's own input limit or a front end, nor does it test a 64-character "
            "password. Comparison direction is inferred from the bound."
        ),
        remedy="Raise the cap to at least 64 characters (128 is a common ceiling).",
    ),
    Rule(
        id="asvscpassword.no-composition-rules",
        title="Source does not demand or forbid password character classes",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_composition,
        blind_spots=(
            "Finds lookahead patterns, simple character-class regular expressions and str.isdigit "
            "style calls applied to a name for the user's password, in Python and "
            "JavaScript/TypeScript. A rule written as a loop with its own tables, a library "
            "policy object, or a policy in a database is not seen."
        ),
        remedy="Remove the composition test; accept any mix of characters and screen against "
        "common passwords instead.",
    ),
    Rule(
        id="asvscpassword.no-expiry",
        title="Source does not expire passwords on a schedule",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_no_expiry,
        blind_spots=(
            "Looks for names that tie the user's password to an expiry, age, lifetime or rotation, "
            "in Python and JavaScript/TypeScript, and skips reset-token and one-time-code "
            "lifetimes. Expiry done by a database job, an identity provider or under a name "
            "without those words is not seen."
        ),
        remedy="Remove the scheduled expiry; require a change only after evidence of exposure.",
    ),
    Rule(
        id="asvscpassword.unaltered",
        title="Source does not trim, re-case or cut the password before use",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_unaltered,
        blind_spots=(
            "Finds strip, lower, upper, replace and slice calls made directly on a name for the "
            "user's password in Python and JavaScript/TypeScript. A copy made first under another "
            "name, a change made inside a framework form field, and a hashing library that "
            "truncates its input (bcrypt at 72 bytes) are not seen."
        ),
        remedy="Verify exactly the characters the user typed; do not trim, re-case or truncate.",
    ),
    Rule(
        id="asvscpassword.change-function-present",
        title="Source offers users a way to change their own password",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_change_present,
        blind_spots=(
            "Looks for a function, route, class or framework URL module whose name says a user "
            "changes their password, in Python and JavaScript/TypeScript, once password-handling "
            "code exists. It does not see whether the feature works or is reachable, a change "
            "offered only by an identity provider's own pages, or other languages."
        ),
        remedy="Add an authenticated password-change function to the account area.",
    ),
    Rule(
        id="asvscpassword.current-password-required",
        title="Password-change handlers ask for the current password",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_current_required,
        blind_spots=(
            "Checks handlers (routes, view functions with request-like parameters) whose names "
            "say a user changes their password, in Python and JavaScript/TypeScript: the body, "
            "its parameters or its request model must mention an old or current password or a "
            "check or verify call. Class-based views, framework forms that ask by default and "
            "JavaScript functions with parentheses in their parameters are not seen."
        ),
        remedy="Require the current password alongside the new one and verify it before changing.",
    ),
)
