"""Rules about the settings a project ships by default.

Languages: YAML, TOML, JSON, INI and dotenv files for the settings, and documentation files
(Markdown, reStructuredText, text) for whether each setting is explained. Which files count as the
shipped defaults is a path filter: by default `*default*`, `*.example`, `*.sample`, `*.dist`,
`config/*`, `conf/*` and `settings.*`; a pack can give its own list in the `files` argument.
Keys are compared with case and `_ - .` ignored, so `SESSION_COOKIE_SECURE`,
`session-cookie-secure` and `sessionCookieSecure` are one setting.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

from riskrated.pathglob import matches

from ..monitorkit import Arg, Entry, Finding, NotApplicable, Rule, Scan, classify
from ..monitorkit.model import KIND_CONFIG

DEFAULT_FILES = (
    "**/*default*",
    "**/*.example",
    "**/*.sample",
    "**/*.dist",
    "config/*",
    "conf/*",
    "**/settings.*",
    "**/settings/*",
)
_DATA_TAGS = frozenset({"yaml", "toml", "json", "ini", "dotenv"})
_STRIP = re.compile(r"[^a-z0-9]")
_TRUE = {"true", "1", "yes", "on", "enabled"}
_FALSE = {"false", "0", "no", "off", "disabled"}
_WEAK = {
    "admin",
    "password",
    "changeme",
    "change-me",
    "secret",
    "root",
    "123456",
    "12345678",
    "default",
    "test",
    "guest",
    "letmein",
    "qwerty",
    "password123",
    "changeit",
    "admin123",
    "pass",
    "passw0rd",
    "toor",
    "1234",
    "12345",
}


def _norm(text: str) -> str:
    return _STRIP.sub("", text.lower())


def _truth(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return bool(value) if value in (0, 1) else None
    if isinstance(value, str):
        v = value.strip().lower()
        return True if v in _TRUE else False if v in _FALSE else None
    return None


_ON_IS_BAD = {  # key -> what it means when true
    "debug": "debug mode is on",
    "debugmode": "debug mode is on",
    "flaskdebug": "debug mode is on",
    "djangodebug": "debug mode is on",
    "debugenabled": "debug mode is on",
    "insecure": "an insecure mode is on",
    "allowinsecure": "an insecure mode is on",
    "insecureskipverify": "certificate verification is skipped",
    "skiptlsverify": "certificate verification is skipped",
    "tlsinsecure": "certificate verification is skipped",
    "disableauth": "authentication is disabled",
    "noauth": "authentication is disabled",
    "authdisabled": "authentication is disabled",
    "skipauth": "authentication is disabled",
    "disablecsrf": "CSRF protection is disabled",
    "csrfdisabled": "CSRF protection is disabled",
    "corsallowall": "CORS allows every origin",
    "corsallowallorigins": "CORS allows every origin",
    "corsoriginallowall": "CORS allows every origin",
    "disabletls": "TLS is disabled",
    "disablessl": "TLS is disabled",
}
_OFF_IS_BAD = {  # key -> what it means when false
    "verifyssl": "TLS certificate verification is off",
    "sslverify": "TLS certificate verification is off",
    "tlsverify": "TLS certificate verification is off",
    "verifytls": "TLS certificate verification is off",
    "verifycertificate": "TLS certificate verification is off",
    "verifycertificates": "TLS certificate verification is off",
    "sslverification": "TLS certificate verification is off",
    "verifyhost": "TLS host verification is off",
    "strictssl": "TLS certificate verification is off",
    "rejectunauthorized": "TLS certificate verification is off",
    "nodetlsrejectunauthorized": "TLS certificate verification is off",
    "sessioncookiesecure": "session cookies are not marked secure",
    "cookiesecure": "cookies are not marked secure",
    "securecookie": "cookies are not marked secure",
    "sessioncookiehttponly": "session cookies are readable by scripts",
    "cookiehttponly": "cookies are readable by scripts",
    "ssl": "TLS is off",
    "tls": "TLS is off",
    "https": "HTTPS is off",
    "usessl": "TLS is off",
    "usetls": "TLS is off",
    "sslenabled": "TLS is off",
    "tlsenabled": "TLS is off",
    "httpsonly": "HTTPS is off",
    "enablessl": "TLS is off",
    "enabletls": "TLS is off",
    "forcessl": "HTTPS is not forced",
    "forcehttps": "HTTPS is not forced",
    "requirehttps": "HTTPS is not required",
    "requiressl": "TLS is not required",
    "authenabled": "authentication is off",
    "authrequired": "authentication is off",
    "requireauth": "authentication is off",
    "authenticationrequired": "authentication is off",
    "csrfenabled": "CSRF protection is off",
    "csrfprotection": "CSRF protection is off",
    "wtfcsrfenabled": "CSRF protection is off",
    "csrf": "CSRF protection is off",
}
_WILDCARD = {
    "corsorigins": "CORS allows every origin",
    "corsalloworigins": "CORS allows every origin",
    "corsalloworigin": "CORS allows every origin",
    "alloworigins": "CORS allows every origin",
    "accesscontrolalloworigin": "CORS allows every origin",
    "corsoriginwhitelist": "CORS allows every origin",
    "allowedorigins": "CORS allows every origin",
    "allowedhosts": "every host name is accepted",
}
_SECRET_KEY_END = ("password", "passwd", "secret", "secretkey", "apikey", "token", "passphrase")
_SSL_MODE = {"sslmode": {"disable", "allow", "prefer"}}


def insecure_default(entry: Entry) -> str | None:
    """Why this setting's value is insecure as shipped, or None (also None when undecided)."""
    key = _norm(entry.key)
    value = entry.value
    truth = _truth(value)
    if key in _ON_IS_BAD and truth is True:
        return _ON_IS_BAD[key]
    if key in _OFF_IS_BAD and truth is False:
        return _OFF_IS_BAD[key]
    if key in _WILDCARD and isinstance(value, str) and value.strip() == "*":
        return _WILDCARD[key]
    if key in _SSL_MODE and isinstance(value, str) and value.strip().lower() in _SSL_MODE[key]:
        return f"the database connection does not require TLS (sslmode {value.strip().lower()})"
    if key.endswith(_SECRET_KEY_END) and isinstance(value, str) and value.strip().lower() in _WEAK:
        return "a credential is set to a well-known default value"
    return None


_RELEVANT = set(_ON_IS_BAD) | set(_OFF_IS_BAD) | set(_WILDCARD) | set(_SSL_MODE)


def is_security_key(key: str) -> bool:
    n = _norm(key)
    return n in _RELEVANT or n.endswith(_SECRET_KEY_END)


def _include(path: str, args: Mapping[str, Any]) -> bool:
    tags = classify(path).tags
    if "docs" in tags:
        return True
    patterns = args.get("files") or DEFAULT_FILES
    patterns = [patterns] if isinstance(patterns, str) else patterns
    return any(matches(path, p) for p in patterns)


def _default_files(scan: Scan) -> list[Any]:
    return [f for f in scan.files if f.tags & _DATA_TAGS and f.config is not None]


def _insecure(scan: Scan) -> Iterable[Finding]:
    files = _default_files(scan)
    if not files:
        raise NotApplicable("no shipped default configuration file was found")
    for f in files:
        assert f.config is not None
        for e in f.config.entries:
            why = insecure_default(e)
            if why:
                yield Finding(f.path, e.line, f"{e.dotted()}: {why}")


def _documented(scan: Scan) -> Iterable[Finding]:
    files = _default_files(scan)
    if not files:
        raise NotApplicable("no shipped default configuration file was found")
    docs = "".join(_norm(f.text) for f in scan.files if "docs" in f.tags)
    seen: set[str] = set()
    for f in files:
        assert f.config is not None
        for e in f.config.entries:
            key = e.key
            n = _norm(key)
            if not key or n in seen or not is_security_key(key):
                continue
            seen.add(n)
            if n not in docs:
                yield Finding(
                    f.path, e.line, f"setting {key} is not mentioned in any documentation file"
                )


_FILES_ARG = Arg("files", "globs for the shipped default files (default: see the rule's docs)")

RULES: tuple[Rule, ...] = (
    Rule(
        id="defaults.no-insecure-values",
        title="Shipped default configuration does not set a security option insecurely",
        kind=KIND_CONFIG,
        languages=("yaml", "toml", "json", "ini", "dotenv"),
        include=_include,
        args=(_FILES_ARG,),
        detect=_insecure,
        blind_spots=(
            "Reads YAML, TOML, JSON, INI and dotenv files matching the default-file globs, and "
            "judges a fixed list of setting names (debug, TLS verification, cookies, CSRF, auth "
            "switches, CORS wildcard, weak default credentials). Defaults set in source code, an "
            "unlisted setting name or a value built from another setting are not seen."
        ),
        remedy="Change the shipped default to the secure value, or remove the setting.",
    ),
    Rule(
        id="defaults.settings-documented",
        title="Each shipped security setting is mentioned in the documentation",
        kind=KIND_CONFIG,
        languages=("yaml", "toml", "json", "ini", "dotenv", "docs"),
        applies_to=("yaml", "toml", "json", "ini", "dotenv"),
        include=_include,
        args=(_FILES_ARG,),
        detect=_documented,
        blind_spots=(
            "Looks for each security-named setting's name, ignoring case and separators, anywhere "
            "in the Markdown, reStructuredText and text files read. It does not check that the "
            "mention explains the setting or its default, and settings with names outside its "
            "fixed list are not considered."
        ),
        remedy="Describe each security setting and its default in the administrator documentation.",
    ),
)
