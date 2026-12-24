"""Rules about accounts and recovery in source (OWASP ASVS V6.3.2, V6.3.6, V6.3.8, V6.4.2, V6.4.6).

Languages: Python and JavaScript/TypeScript. The rules read names and literals: an account created
with a well-known username next to a password, a name for email-based sign-in codes or magic links,
an unknown-user message in a login handler, a password hint or security question, an
administrator handler that takes a password for another user.

They do not see accounts created in a database dump, a fixture or a migration in SQL or JSON, the
message text a template or a translation file produces, or what a framework's admin site offers.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable

from ..monitorkit import Finding, NotApplicable, Rule, Scan, SourceFile
from ..monitorkit.model import KIND_SOURCE
from ..monitorkit.x_c import (
    PASSWORD,
    call_name,
    const_str,
    functions,
    handlers,
    handles_passwords,
    names,
    py_walk,
    tokens,
)

LANGS = ("python", "javascript", "typescript")

# --------------------------------------------------------------------------- well-known accounts

WELL_KNOWN = frozenset(
    {"admin", "administrator", "root", "sa", "guest", "superuser", "default", "demo"}
)
_USER_KEY = frozenset({"username", "user", "login", "account", "uname", "userid"})
_CREATORS = frozenset({"create_user", "create_superuser", "createsuperuser", "createuser"})


def _is_user_key(name: str) -> bool:
    t = tokens(name)
    return bool(t & _USER_KEY and not t & PASSWORD)


def _py_wellknown(f: SourceFile) -> Iterable[Finding]:
    assert f.tree is not None
    for node, _ in py_walk(f.tree):
        keys: list[tuple[str, ast.AST | None]] = []
        if isinstance(node, ast.Call):
            keys = [(k.arg, k.value) for k in node.keywords if k.arg]
            name = call_name(node)
            if name.lower() in _CREATORS or name.lower().replace("_", "") in _CREATORS:
                first = const_str(node.args[0]) if node.args else None
                if first and first.lower() in WELL_KNOWN:
                    yield Finding(f.path, node.lineno, f"{name}() creates the account {first!r}")
                    continue
        elif isinstance(node, ast.Dict):
            keys = [(const_str(k) or "", v) for k, v in zip(node.keys, node.values, strict=True)]
        else:
            continue
        has_password = any(set(tokens(k)) & PASSWORD for k, _ in keys)
        if not has_password:
            continue
        for k, v in keys:
            value = const_str(v)
            if k and value and _is_user_key(k) and value.lower() in WELL_KNOWN:
                yield Finding(
                    f.path,
                    node.lineno,
                    f"an account with the well-known username {value!r} and a password is "
                    "written in source",
                )


_JS_CREATE = re.compile(r"\bcreate(?:Super)?User\w*\s*\(\s*['\"`]")
_JS_USER_KEY = re.compile(r"\b(user\w*|login|account\w*)\s*:\s*['\"`]", re.I)
_JS_PASSWORD_KEY = re.compile(r"\b(?:password|passwd|pwd)\w*\s*[:=]", re.I)


def _js_wellknown(f: SourceFile) -> Iterable[Finding]:
    assert f.lexed is not None
    lexed, code = f.lexed, f.lexed.code
    by_offset = {s.offset: s for s in lexed.strings}
    for m in _JS_CREATE.finditer(code):
        lit = by_offset.get(m.end() - 1)
        if lit and lit.value.lower() in WELL_KNOWN:
            yield Finding(f.path, lit.line, f"createUser() creates the account {lit.value!r}")
    for m in _JS_USER_KEY.finditer(code):
        lit = by_offset.get(m.end() - 1)
        if not lit or lit.value.lower() not in WELL_KNOWN or not _is_user_key(m.group(1)):
            continue
        around = code[max(0, m.start() - 160) : m.end() + 160]
        if _JS_PASSWORD_KEY.search(around):
            yield Finding(
                f.path,
                lit.line,
                f"an account with the well-known username {lit.value!r} and a password is "
                "written in source",
            )


def _wellknown(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        yield from _py_wellknown(f) if f.tree is not None else _js_wellknown(f)


# --------------------------------------------------------------------------- email as a factor

_EMAIL = frozenset({"email", "mail", "emailed", "emails"})
_FACTOR = frozenset({"otp", "2fa", "mfa", "totp", "passwordless", "passcode", "tfa"})
_OWNERSHIP = frozenset(
    {
        "verify",
        "verification",
        "verified",
        "confirm",
        "confirmation",
        "reset",
        "forgot",
        "recover",
        "recovery",
        "activation",
        "activate",
        "signup",
        "register",
        "registration",
        "subscribe",
        "newsletter",
        "template",
    }
)
_MAGIC = frozenset({"link", "links", "login", "signin", "auth", "url"})


def email_factor_name(name: str) -> bool:
    t = tokens(name)
    if t & _OWNERSHIP:
        return False
    if t & _EMAIL and t & _FACTOR:
        return True
    if "magic" in t and t & _MAGIC:
        return True
    return bool(t & {"passwordless"} and t & _EMAIL)


def _no_email_factor(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        seen: set[str] = set()
        for name, line in names(f):
            if name not in seen and email_factor_name(name):
                seen.add(name)
                yield Finding(f.path, line, f"{name}: email appears to be used to sign in")


# --------------------------------------------------------------------------- enumerating messages

_ENUM = re.compile(
    r"(?:\b(?:no|unknown|unrecogni[sz]ed|nonexistent|non-existent|invalid)\s+(?:such\s+)?"
    r"(?:user|account|email|username|e-mail)\b(?!\s+or\s+password)"
    r"|\b(?:user|account|email|username|e-mail)\b[^.]{0,20}"
    r"(?:not\s+found|does\s+not\s+exist|doesn't\s+exist|not\s+registered|not\s+recogni[sz]ed"
    r"|is\s+unknown|was\s+not\s+found)"
    r"|\b(?:wrong|incorrect|invalid|bad)\s+password\b)",
    re.I,
)
_AUTH_WORDS = frozenset(
    {"login", "signin", "logon", "authenticate", "forgot", "recover", "recovery", "reset"}
)
_NOT_AUTH = frozenset(
    {"logout", "signout", "logoff", "confirm", "confirmation", "complete", "completed", "change"}
)


def _no_enumerating(scan: Scan) -> Iterable[Finding]:
    found = handlers(scan.files, _AUTH_WORDS, _NOT_AUTH)
    if not found:
        raise NotApplicable("no login or password-recovery handler was recognised in source")
    for f, fn in found:
        for text, line in fn.strings:
            m = _ENUM.search(text)
            if m and len(text) <= 200:
                yield Finding(
                    f.path, line, f"{fn.name}: the message {text!r} tells which credential failed"
                )
                break


# --------------------------------------------------------------------------- hints and questions

_HINT_WORDS = frozenset({"hint", "hints", "reminder", "reminders"})
_QUESTION_WORDS = frozenset({"question", "questions"})
_ANSWER_WORDS = frozenset({"answer", "answers"})


def hint_name(name: str) -> bool:
    t = tokens(name)
    if t & PASSWORD and t & _HINT_WORDS:
        return True
    if t & {"security", "secret", "recovery", "verification"} and t & _QUESTION_WORDS:
        return True
    if t & {"security", "secret"} and t & _ANSWER_WORDS:
        return True
    return bool(t & {"kba", "maidenname"})


def _no_hints(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        seen: set[str] = set()
        for name, line in names(f):
            if name not in seen and hint_name(name):
                seen.add(name)
                yield Finding(f.path, line, f"{name}: a password hint or security question")


# --------------------------------------------------------------------------- admin sets password

_ADMIN = frozenset({"admin", "administrator", "staff", "superuser", "moderator", "manager"})
_SET = frozenset({"set", "change", "update", "edit", "modify", "reset", "override"})
_INITIATE = frozenset({"send", "email", "link", "invite", "initiate", "forgot", "request"})
_VALUE_FILLER = frozenset(
    {
        "new",
        "user",
        "confirm",
        "confirmation",
        "repeat",
        "again",
        "one",
        "two",
        "1",
        "2",
        "value",
        "field",
        "input",
        "raw",
        "plain",
        "plaintext",
        "clear",
        "cleartext",
        "temp",
        "temporary",
    }
)


def _is_password_value(name: str) -> bool:
    t = tokens(name)
    return bool(t & PASSWORD) and not t - PASSWORD - _VALUE_FILLER


def _admin_sets(scan: Scan) -> Iterable[Finding]:
    if not handles_passwords(scan.files):
        raise NotApplicable("no password-handling code was recognised in source")
    for f in scan.files:
        for fn in functions(f):
            if not (fn.has_route or fn.params):
                continue
            lt = fn.label_tokens()
            if not (lt & _ADMIN and lt & PASSWORD and (lt & _SET or fn.has_route)):
                continue
            if lt & _INITIATE:
                continue
            if any(_is_password_value(n) for n in (*fn.params, *fn.idents)):
                yield Finding(
                    f.path,
                    fn.line,
                    f"{fn.name}: an administrator handler takes a password value for another user",
                )


RULES: tuple[Rule, ...] = (
    Rule(
        id="asvscaccount.no-wellknown-in-code",
        title="Source does not create well-known default accounts",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_wellknown,
        blind_spots=(
            "Finds create_user style calls and objects that pair a username such as admin, root "
            "or sa with a password key, in Python and JavaScript/TypeScript. Accounts made by "
            "SQL, JSON or YAML seed files, migrations, installers, container images, environment "
            "defaults, or a name built at run time are not seen; test code is not read."
        ),
        remedy="Do not ship a default account; create the first administrator at install time "
        "with a password chosen then.",
    ),
    Rule(
        id="asvscaccount.no-email-factor",
        title="Source does not use email as a sign-in factor",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_no_email_factor,
        blind_spots=(
            "Finds names that combine email with a one-time code, two-factor or passwordless "
            "idea, or a magic login link, in Python and JavaScript/TypeScript, and skips names "
            "about address verification, signup and password reset. An email factor built "
            "under other names, in templates, or by an identity provider is not seen."
        ),
        remedy="Use an authenticator app, a hardware key or a passkey instead of email codes.",
    ),
    Rule(
        id="asvscaccount.no-enumerating-messages",
        title="Login and recovery handlers do not say which credential failed",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_no_enumerating,
        blind_spots=(
            "Reads string literals inside login, sign-in and password-recovery handlers in "
            "Python and JavaScript/TypeScript for 'user not found' or 'wrong password' style "
            "wording. It does not see messages from templates, translation files or a "
            "framework, a different status code, or a response-time difference."
        ),
        remedy="Return one generic message and the same status for every failed attempt.",
    ),
    Rule(
        id="asvscaccount.no-hints-or-questions",
        title="Source has no password hints or security questions",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_no_hints,
        blind_spots=(
            "Finds names (identifiers, and identifier-like strings such as column names) that "
            "say password hint, security question or security answer, in Python and "
            "JavaScript/TypeScript. The same feature under other words, in a database schema "
            "file, or in a template is not seen."
        ),
        remedy="Remove the hint or question and use a reset by email link or code.",
    ),
    Rule(
        id="asvscaccount.admin-cannot-set-password",
        title="Administrator handlers do not take a password for another user",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_admin_sets,
        blind_spots=(
            "Finds handlers whose name or route says an administrator sets, changes or resets a "
            "password and which take a password value as a parameter or in the request, in "
            "Python and JavaScript/TypeScript. A framework admin site, a handler without admin "
            "wording, and a handler that sets a password it reads indirectly are not seen."
        ),
        remedy="Let an administrator start a reset (a link or code to the user) instead of "
        "choosing the password.",
    ),
)
