"""Rules about password and sign-in settings kept in configuration files (OWASP ASVS V6.2-V6.8).

Languages: YAML, TOML, JSON, INI and dotenv files. These are the configuration twins of the source
rules in `asvscpassword`, `asvscaccount`, `asvscsecret` and `asvsctoken`: the same obligations read
where a project keeps them as settings, for example `password.min_length: 6`, `PASSWORD_MAX_AGE=90`,
`ADMIN_USER=admin`, `wantAssertionsSigned: false`, `otp_expiry_minutes: 30`.

A key is read by the words in its whole path (`auth.password.minLength` holds auth, password, min,
length). A rule reports `unavailable` when the files hold no setting of its kind: a policy kept in
a database, an identity provider's console or code is not seen.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from typing import Any

from ..monitorkit import Arg, Entry, Finding, NotApplicable, Rule, Scan
from ..monitorkit.model import KIND_CONFIG
from ..monitorkit.x_c import NOT_A_TYPED_PASSWORD, PASSWORD, tokens
from .asvscaccount import WELL_KNOWN
from .asvscpassword import MAX_OK, MIN_OK, expiry_name
from .asvscsecret import _UNITS, secret_tokens
from .asvsctoken import signature_flag

CONFIG = ("yaml", "toml", "json", "ini", "dotenv")
_LENGTHISH = frozenset({"length", "len", "size", "chars", "characters"})
_TRUE = {"true", "yes", "on", "enabled", "required", "1"}
_FALSE = {"false", "no", "off", "disabled", "0", "none", "null", "never", ""}


def _entries(scan: Scan) -> Iterable[tuple[str, Entry, frozenset[str]]]:
    for f in scan.files:
        if f.config is None:
            continue
        for e in f.config.entries:
            yield f.path, e, tokens(e.dotted())


def _is_password_key(t: frozenset[str]) -> bool:
    return bool(t & PASSWORD) and not t & NOT_A_TYPED_PASSWORD


def _number(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except ValueError:
            return None
    return None


def _truthy(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        v = value.strip().lower()
        if v in _TRUE:
            return True
        if v in _FALSE:
            return False
        n = _number(v)
        return None if n is None else n != 0
    if value is None:
        return False
    return None


def _kind(t: frozenset[str]) -> str | None:
    for kind, words in (("min", {"min", "minimum"}), ("max", {"max", "maximum"})):
        if (t & words and t & _LENGTHISH) or t & {f"{kind}length", f"{kind}len", f"{kind}size"}:
            return kind
    return None


def _any_password_setting(scan: Scan) -> bool:
    return any(t & PASSWORD for _, _, t in _entries(scan))


def _length(kind: str) -> Callable[[Scan], Iterable[Finding]]:
    def detect(scan: Scan) -> Iterable[Finding]:
        found: list[Finding] = []
        seen = False
        for path, e, t in _entries(scan):
            n = _number(e.value)
            if n is None or not _is_password_key(t) or _kind(t) != kind:
                continue
            if kind == "min":
                if n <= 1:
                    continue
                seen = True
                if n < MIN_OK:
                    found.append(Finding(path, e.line, f"{e.dotted()} is {n:g}: a minimum below 8"))
            else:
                seen = True
                if n < MAX_OK:
                    found.append(
                        Finding(path, e.line, f"{e.dotted()} is {n:g}: a maximum below 64")
                    )
        if not found and not seen:
            raise NotApplicable(f"no password {kind}imum length setting was found in config files")
        return found

    return detect


_COMPOSITION = frozenset(
    {"uppercase", "lowercase", "digit", "digits", "number", "numbers", "special", "symbol"}
    | {"symbols", "complexity", "complex", "numeric", "alphanumeric", "capital", "punctuation"}
)
_REQUIRE = frozenset(
    {"require", "requires", "required", "must", "need", "needs", "enforce", "enforced", "min"}
    | {"minimum", "enable", "enabled", "enforcement", "complexity", "policy", "strict"}
)


def _composition(scan: Scan) -> Iterable[Finding]:
    found: list[Finding] = []
    for path, e, t in _entries(scan):
        if not _is_password_key(t) or not t & _COMPOSITION or not t & _REQUIRE:
            continue
        if t & _LENGTHISH:
            continue
        on = _truthy(e.value)
        if on:
            found.append(Finding(path, e.line, f"{e.dotted()} requires character classes"))
    if not found and not _any_password_setting(scan):
        raise NotApplicable("no password setting was found in config files")
    return found


def _no_expiry(scan: Scan) -> Iterable[Finding]:
    found: list[Finding] = []
    for path, e, _ in _entries(scan):
        if not expiry_name(e.dotted()):
            continue
        on = _truthy(e.value)
        if on or (on is None and isinstance(e.value, str)):
            found.append(Finding(path, e.line, f"{e.dotted()} expires passwords on a schedule"))
    if not found and not _any_password_setting(scan):
        raise NotApplicable("no password setting was found in config files")
    return found


_USER_KEY = frozenset({"username", "user", "login", "account", "uname"})
_SERVICE = frozenset(
    {"db", "database", "mysql", "postgres", "postgresql", "redis", "mongo", "smtp", "ldap"}
    | {"rabbitmq", "mail", "ftp", "ssh", "sftp", "registry", "docker"}
)


def _wellknown(scan: Scan) -> Iterable[Finding]:
    by_file: dict[str, list[tuple[Entry, frozenset[str]]]] = {}
    for path, e, t in _entries(scan):
        by_file.setdefault(path, []).append((e, t))
    for path, entries in by_file.items():
        for e, t in entries:
            if not (t & _USER_KEY and not t & PASSWORD and not t & _SERVICE):
                continue
            if not isinstance(e.value, str) or e.value.strip().lower() not in WELL_KNOWN:
                continue
            parent = e.path[:-1]
            for other, ot in entries:
                if (
                    ot & PASSWORD
                    and not ot & _SERVICE
                    and other.path[:-1] == parent
                    and _real_secret(other.value)
                ):
                    yield Finding(
                        path,
                        e.line,
                        f"{e.dotted()}: a well-known account name with a password in the same file",
                    )
                    break


def _real_secret(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    v = value.strip()
    return bool(v) and not v.startswith(("${", "$", "<", "{{", "%")) and v.lower() != "null"


def _saml(scan: Scan) -> Iterable[Finding]:
    found: list[Finding] = []
    seen = False
    for path, e, _ in _entries(scan):
        if not signature_flag(e.key):
            continue
        on = _truthy(e.value)
        if on is None:
            continue
        seen = True
        if on is False:
            found.append(Finding(path, e.line, f"{e.dotted()} is off: signatures are not checked"))
    if not found and not seen:
        raise NotApplicable("no signature-check setting was found in config files")
    return found


_LIFETIME = frozenset(
    {"expiry", "expires", "expire", "expiration", "lifetime", "ttl", "validity", "timeout"}
)
_DURATION = re.compile(
    r"^\s*(\d+)\s*(s|sec|secs|seconds?|m|min|mins|minutes?|h|hrs?|hours?|d|days?)\s*$", re.I
)


def _code_lifetime(scan: Scan) -> Iterable[Finding]:
    words = frozenset(w.lower() for w in scan.list_arg("words"))
    limit = float(scan.arg("max_seconds", 600))
    found: list[Finding] = []
    seen = False
    for path, e, t in _entries(scan):
        if not t & _LIFETIME or not secret_tokens(t - _LIFETIME - {"time"}) & words:
            continue
        secs: float | None = None
        if isinstance(e.value, str) and (d := _DURATION.match(e.value)):
            secs = int(d.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[d.group(2).lower()[0]]
        else:
            n = _number(e.value)
            unit = next((v for k, v in _UNITS.items() if k in t), None)
            if n is not None and unit is not None:
                secs = n * unit
        if secs is None:
            continue
        seen = True
        if secs > limit:
            found.append(
                Finding(path, e.line, f"{e.dotted()}: {secs:g} s, the limit is {limit:g} s")
            )
    if not found and not seen:
        raise NotApplicable("no lifetime for a one-time code with a known unit was found")
    return found


RULES: tuple[Rule, ...] = (
    Rule(
        id="asvsccfg.password-min-length",
        title="Config sets a password minimum length of at least 8",
        kind=KIND_CONFIG,
        languages=CONFIG,
        detect=_length("min"),
        blind_spots=(
            "Reads keys whose path says a minimum password length in YAML, TOML, JSON, INI and "
            "dotenv files. A policy in a database, an identity provider console or code is not "
            "seen, and the application may ignore the setting."
        ),
        remedy="Set the minimum password length to at least 8 (15 preferred).",
    ),
    Rule(
        id="asvsccfg.password-max-length",
        title="Config does not cap passwords below 64 characters",
        kind=KIND_CONFIG,
        languages=CONFIG,
        detect=_length("max"),
        blind_spots=(
            "Reads keys whose path says a maximum password length in YAML, TOML, JSON, INI and "
            "dotenv files. A cap set in code, a database column or a hashing library is not "
            "seen, and the application may ignore the setting."
        ),
        remedy="Set the maximum password length to at least 64 (128 is a common ceiling).",
    ),
    Rule(
        id="asvsccfg.password-no-composition",
        title="Config does not require password character classes",
        kind=KIND_CONFIG,
        languages=CONFIG,
        detect=_composition,
        blind_spots=(
            "Reads keys whose path pairs a password with uppercase, digit, special-character or "
            "complexity wording and a true or positive value, in YAML, TOML, JSON, INI and "
            "dotenv files. A policy in code or an identity provider console is not seen."
        ),
        remedy="Turn off the character-class requirements; screen against common passwords.",
    ),
    Rule(
        id="asvsccfg.password-no-expiry",
        title="Config does not expire passwords on a schedule",
        kind=KIND_CONFIG,
        languages=CONFIG,
        detect=_no_expiry,
        blind_spots=(
            "Reads keys whose path pairs a password with expiry, max age, rotation or lifetime "
            "words and a non-zero value, in YAML, TOML, JSON, INI and dotenv files, skipping "
            "reset-token lifetimes. A schedule kept in code or an identity provider is not seen."
        ),
        remedy="Remove the schedule; require a change only after evidence of exposure.",
    ),
    Rule(
        id="asvsccfg.no-wellknown-accounts",
        title="Config does not ship a well-known account with a password",
        kind=KIND_CONFIG,
        languages=CONFIG,
        detect=_wellknown,
        blind_spots=(
            "Finds a username such as admin, root or sa next to a password value in the same "
            "mapping of a YAML, TOML, JSON, INI or dotenv file, skipping database, cache and "
            "mail-server credentials and values that are placeholders. SQL seed files, "
            "container images and accounts made at install time are not seen."
        ),
        remedy="Ship no default account; create the first administrator at install time.",
    ),
    Rule(
        id="asvsccfg.saml-signatures",
        title="Config keeps assertion and token signature checks on",
        kind=KIND_CONFIG,
        languages=CONFIG,
        detect=_saml,
        blind_spots=(
            "Reads settings named like wantAssertionsSigned, validateSignature or "
            "verify_signature in YAML, TOML, JSON, INI and dotenv files and reports those set "
            "false. A check configured in code or an identity provider is not seen, and a true "
            "value does not prove the right key is trusted."
        ),
        remedy="Turn signature validation on and trust only the issuer's key.",
    ),
    Rule(
        id="asvsccfg.code-lifetime",
        title="Config gives one-time codes and requests a short lifetime",
        kind=KIND_CONFIG,
        languages=CONFIG,
        detect=_code_lifetime,
        args=(
            Arg("words", "comma-separated words that select the codes to check", True),
            Arg("max_seconds", "longest lifetime allowed, in seconds", True),
        ),
        blind_spots=(
            "Reads expiry, ttl or lifetime keys whose path names a code, otp or request, with a "
            "unit in the key or a duration string, in YAML, TOML, JSON, INI and dotenv files. A "
            "bare number with no unit, a lifetime kept in code or a database, and expiry "
            "enforced elsewhere are not seen."
        ),
        remedy="Expire one-time codes and out-of-band requests within the stated time.",
    ),
)
