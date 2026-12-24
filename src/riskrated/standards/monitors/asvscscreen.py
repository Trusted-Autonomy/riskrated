"""Rules about screening passwords and slowing guessing (OWASP ASVS V6.2.4, V6.2.12, V6.3.1).

Languages: Python and JavaScript/TypeScript. Each rule looks for a named piece of the control:
a common-password list or validator, a breached-password lookup, a rate limiter or lockout. A
control is accepted by name: the rules do not open a word list to count its entries, do not call a
breach service, and do not tie a rate limiter to the login route.

Each reports `unavailable` when the source shows no password handling, or no login handler, to
screen or throttle.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable

from ..monitorkit import Finding, NotApplicable, Rule, Scan
from ..monitorkit.model import KIND_SOURCE
from ..monitorkit.x_c import PASSWORD, handlers, handles_passwords, names, tokens

LANGS = ("python", "javascript", "typescript")

_COMMON = frozenset(
    {
        "common",
        "commonly",
        "blacklist",
        "blocklist",
        "denylist",
        "banned",
        "forbidden",
        "disallowed",
        "rockyou",
    }
)
_BREACH_ONLY = frozenset({"pwned", "pwnedpasswords", "haveibeenpwned", "hibp"})
_BREACH_WITH_PASSWORD = frozenset({"breach", "breached", "compromised", "leaked", "exposed"})


def _common_name(name: str) -> bool:
    t = tokens(name)
    return "zxcvbn" in t or bool(t & PASSWORD and t & _COMMON)


def _breached_name(name: str) -> bool:
    t = tokens(name)
    return bool(t & _BREACH_ONLY or (t & PASSWORD and t & _BREACH_WITH_PASSWORD))


def _screen(scan: Scan, match: Callable[[str], bool], what: str) -> Iterable[Finding]:
    if not handles_passwords(scan.files):
        raise NotApplicable("no password-handling code was recognised in source")
    for f in scan.files:
        for name, _ in names(f):
            if match(name):
                return []
    return [Finding("", 0, f"source handles passwords but no {what} was recognised")]


def _common_passwords(scan: Scan) -> Iterable[Finding]:
    return _screen(scan, _common_name, "common-password list, validator or strength library")


def _breached_passwords(scan: Scan) -> Iterable[Finding]:
    return _screen(scan, _breached_name, "breached-password lookup")


_THROTTLE = frozenset(
    {
        "ratelimit",
        "ratelimiter",
        "ratelimiting",
        "ratelimited",
        "throttle",
        "throttled",
        "throttling",
        "lockout",
        "lockedout",
        "limiter",
        "slowapi",
        "bruteforce",
        "brute",
        "captcha",
        "recaptcha",
        "hcaptcha",
        "turnstile",
    }
)
_LOGIN = frozenset({"login", "signin", "logon", "authenticate"})
_NOT_LOGIN = frozenset({"logout", "signout", "logoff"})


def _throttle_name(name: str) -> bool:
    t = tokens(name)
    if t & _THROTTLE:
        return True
    if t & {"rate"} and t & {"limit", "limits", "limiting", "limited"}:
        return True
    if t & {"failed", "login", "max", "invalid", "bad"} and t & {"attempts", "attempt", "tries"}:
        return True
    if "axes" in t and t & {"middleware", "backend", "backends", "handlers", "django"}:
        return True
    return bool(t & {"lock", "locked"} and t & {"account", "user", "out"})


def _login_throttling(scan: Scan) -> Iterable[Finding]:
    logins = handlers(scan.files, _LOGIN, _NOT_LOGIN)
    if not logins:
        raise NotApplicable("no login handler was recognised in source")
    for f in scan.files:
        for name, _ in names(f):
            if _throttle_name(name):
                return []
    f, fn = logins[0]
    return [
        Finding(
            f.path,
            fn.line,
            f"{fn.name} handles logins but no rate limiter, lockout or attempt counter was "
            "recognised anywhere in source",
        )
    ]


RULES: tuple[Rule, ...] = (
    Rule(
        id="asvscscreen.common-passwords",
        title="Source screens new passwords against a common-password list",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_common_passwords,
        blind_spots=(
            "Accepts a name that says a common, banned or blocklisted password list, a "
            "CommonPasswordValidator or zxcvbn, in Python and JavaScript/TypeScript. It does "
            "not open the list, so it cannot tell that it holds at least 3,000 entries, and it "
            "does not see a screen done by a database, a proxy or an identity provider."
        ),
        remedy="Reject passwords found in a list of at least the 3,000 most common ones.",
    ),
    Rule(
        id="asvscscreen.breached-passwords",
        title="Source screens new passwords against breached-password data",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_breached_passwords,
        blind_spots=(
            "Accepts a name that says a pwned or breached password lookup, in Python and "
            "JavaScript/TypeScript. It makes no call, so it cannot tell that the lookup runs "
            "on every new password, that a failed lookup is handled, or that the service is "
            "sound. A screen made by an identity provider is not seen."
        ),
        remedy="Check new passwords against a breached-password service or an offline list.",
    ),
    Rule(
        id="asvscscreen.login-throttling",
        title="Source slows repeated failed logins",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_login_throttling,
        blind_spots=(
            "Accepts any rate limiter, throttle, lockout, attempt counter or captcha name "
            "anywhere in Python and JavaScript/TypeScript once a login handler exists. It does "
            "not tie the control to the login route, check its limits, or see throttling done "
            "by a proxy, a gateway, a WAF or an identity provider."
        ),
        remedy="Add per-account and per-address rate limiting or lockout to the login handler.",
    ),
)
