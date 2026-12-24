"""Rules for ASVS V13.3.1 and V13.2.3: secrets written into the repository, default credentials.

Languages: Python (syntax tree), JavaScript/TypeScript (lexed) and the data files YAML, TOML, JSON,
INI, dotenv and Dockerfile. A finding never prints the secret itself, only where it is and why it
was judged one. Judging is by shape and by name: a known token format, a password inside a URL, or
a literal of some length and variety stored under a name that says password, secret, token or key.
A placeholder, an environment reference and a lower-case identifier are not secrets.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable, Iterable, Iterator, Mapping
from typing import Any

from ..monitorkit import Finding, Rule, Scan, SourceFile, classify
from ..monitorkit.model import KIND_CONFIG, KIND_SOURCE
from ..monitorkit.x_f import (
    config_pairs,
    is_secret_name,
    js_literal_before,
    non_production,
    py_strings,
    shannon,
    str_value,
    template_file,
    tokens,
)

PY_JS = ("python", "javascript", "typescript")
DATA = ("yaml", "toml", "json", "ini", "dotenv", "dockerfile")
Hit = tuple[int, str]

# ------------------------------------------------------------------ judging a literal

_KNOWN_TOKENS: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(p), label)
    for p, label in (
        (r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "an AWS access key id"),
        (r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY(?: BLOCK)?-----", "a private key block"),
        (r"\bgh[pousr]_[A-Za-z0-9]{36,}\b", "a GitHub token"),
        (r"\bgithub_pat_[A-Za-z0-9_]{50,}\b", "a GitHub token"),
        (r"\bxox[baprs]-[A-Za-z0-9-]{10,}", "a Slack token"),
        (r"\b[sr]k_live_[0-9A-Za-z]{16,}\b", "a live payment key"),
        (r"\bAIza[0-9A-Za-z_-]{35}\b", "a Google API key"),
        (r"\bglpat-[A-Za-z0-9_-]{20,}\b", "a GitLab token"),
        (r"\bnpm_[A-Za-z0-9]{36}\b", "an npm token"),
        (r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "a signed JWT"),
    )
)
_URL_CREDS = re.compile(r"\b[a-z][a-z0-9+.-]*://([^\s:/@'\"<>{}$]+):([^\s@/'\"<>{}]+)@", re.I)
_PLACEHOLDER = re.compile(
    r"(?i)change.?me|placeholder|example|your[-_ ]|<[^>]*>|\$\{|\$\(|\$[A-Za-z_]|\{\{|%\(|%s"
    r"|x{4,}|\*{3,}|todo|dummy|fake|sample|redacted|here\b|insert|replace|\.\.\.|\bnone\b|\bnull\b"
    r"|^\$|^\{|^<"
)
_IDENTIFIER = re.compile(r"\A[a-z0-9]+(?:[-_.][a-z0-9]+)+\Z")
_PATHISH = re.compile(r"\A(?:/|\./|\.\./|[a-z]+://|[A-Za-z]:\\)")
_WEAK = frozenset(
    {
        "admin", "password", "changeme", "change-me", "secret", "root", "123456", "12345678",
        "123456789", "default", "test", "guest", "letmein", "qwerty", "password1", "password123",
        "changeit", "admin123", "pass", "passw0rd", "p@ssw0rd", "toor", "1234", "12345",
        "welcome", "111111", "abc123", "master", "postgres", "mysql", "user", "demo",
        "administrator", "secret123", "1q2w3e", "pa55word", "s3cret",
    }
)  # fmt: skip
_BEARER = re.compile(r"\A(?:Bearer|Basic|token)\s+(\S{8,})\Z")
_AUTH_HEADERS = {"authorization", "x-api-key", "x-auth-token", "proxy-authorization"}
_USER_TOKENS = {"user", "username", "login", "usr", "uid"}
_PASSWORD_TOKENS = {"password", "passwd", "pwd", "passphrase"}


def known_token(text: str) -> str | None:
    for pattern, label in _KNOWN_TOKENS:
        if pattern.search(text):
            return label
    return None


def url_password(text: str) -> tuple[str, str] | None:
    """(user, password) of the first URL in `text` carrying a password that is not a reference."""
    for m in _URL_CREDS.finditer(text):
        user, password = m.group(1), m.group(2)
        if len(password) >= 4 and not _PLACEHOLDER.search(password):
            return user, password
    return None


def looks_secret(value: str) -> bool:
    """A literal that reads as a real secret: long enough, varied, and not a reference."""
    v = value.strip()
    if len(v) < 8 or len(v) > 4096 or _PLACEHOLDER.search(v) or _PATHISH.match(v):
        return False
    if " " in v and len(v.split()) > 2:
        return False
    if _IDENTIFIER.match(v):
        return False
    has_digit = any(c.isdigit() for c in v)
    has_alpha = any(c.isalpha() for c in v)
    entropy = shannon(v)
    if has_digit and has_alpha and entropy >= 2.5:
        return True
    return len(v) >= 16 and entropy >= 3.5 and " " not in v


def weak_password(value: str) -> bool:
    return value.strip().lower() in _WEAK


def _stripped(value: str) -> str:
    m = _BEARER.match(value.strip())
    return m.group(1) if m else value


def _secret_key(name: str) -> bool:
    return is_secret_name(name) or name.lower() in _AUTH_HEADERS


def _label(name: str, value: str) -> str | None:
    """Why `name = value` is an embedded secret, or None."""
    t = known_token(value)
    if t:
        return f"{name or 'a string'} holds {t}"
    cred = url_password(value)
    if cred:
        return f"{name or 'a string'} holds a URL with a password in it"
    if name and _secret_key(name) and looks_secret(_stripped(value)):
        return f"{name} is a literal value in the repository"
    return None


# ------------------------------------------------------------------ Python name/value pairs


def _target_names(t: ast.expr) -> list[str]:
    if isinstance(t, ast.Name):
        return [t.id]
    if isinstance(t, ast.Attribute):
        return [t.attr]
    if isinstance(t, ast.Subscript):
        key = str_value(t.slice) if isinstance(t.slice, ast.Constant) else None
        return [key] if key else []
    if isinstance(t, ast.Tuple | ast.List):
        return [n for e in t.elts for n in _target_names(e)]
    return []


Group = list[tuple[int, str, str]]  # (line, name, literal value)


def py_groups(tree: ast.Module) -> Iterator[Group]:
    """Name/literal pairs that sit together: one call, one dict, one block of assignments."""
    for n in ast.walk(tree):
        group: Group = []
        if isinstance(n, ast.Call):
            for k in n.keywords:
                v = str_value(k.value)
                if k.arg and v is not None:
                    group.append((k.value.lineno, k.arg, v))
        elif isinstance(n, ast.Dict):
            for key, value in zip(n.keys, n.values, strict=True):
                name, v = str_value(key) if key is not None else None, str_value(value)
                if name is not None and v is not None:
                    group.append((value.lineno, name, v))
        elif isinstance(n, ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            for stmt in n.body:
                if isinstance(stmt, ast.Assign):
                    v = str_value(stmt.value)
                    if v is not None:
                        group += [
                            (stmt.lineno, name, v)
                            for t in stmt.targets
                            for name in _target_names(t)
                        ]
                elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                    v = str_value(stmt.value)
                    if v is not None:
                        group += [(stmt.lineno, name, v) for name in _target_names(stmt.target)]
        elif isinstance(n, ast.arguments):
            positional = [*n.posonlyargs, *n.args]
            for arg, default in zip(
                positional[len(positional) - len(n.defaults) :], n.defaults, strict=True
            ):
                v = str_value(default)
                if v is not None:
                    group.append((default.lineno, arg.arg, v))
            for arg, kw_default in zip(n.kwonlyargs, n.kw_defaults, strict=True):
                v = str_value(kw_default)
                if v is not None:
                    group.append((arg.lineno, arg.arg, v))
        if group:
            yield group


def _py_secrets(f: SourceFile) -> Iterator[Hit]:
    tree = f.tree
    assert tree is not None
    for group in py_groups(tree):
        for line, name, value in group:
            why = _label(name, value)
            if why:
                yield line, why
    for line, s in py_strings(tree):
        why = _label("", s)
        if why:
            yield line, why


def _js_pairs(f: SourceFile) -> Iterator[tuple[int, int, str, str]]:
    """(line, offset, name, value) for each string literal that has a name before it."""
    lexed = f.lexed
    assert lexed is not None
    for s in lexed.strings:
        if s.kind == "regex" or (s.kind == "template" and s.interpolated):
            continue
        yield s.line, s.offset, js_literal_before(f.text, s) or "", s.value


def _js_secrets(f: SourceFile) -> Iterator[Hit]:
    for line, _offset, name, value in _js_pairs(f):
        why = _label(name, value)
        if why:
            yield line, why


def _each(
    scan: Scan,
    py: Callable[[SourceFile], Iterable[Hit]],
    js: Callable[[SourceFile], Iterable[Hit]],
) -> Iterator[Finding]:
    for f in scan.files:
        if f.tree is not None:
            hits = py(f)
        elif f.lexed is not None:
            hits = js(f)
        else:
            continue
        for line, message in sorted(set(hits)):
            yield Finding(f.path, line, message)


def _source_secrets(scan: Scan) -> Iterator[Finding]:
    yield from _each(scan, _py_secrets, _js_secrets)


# ------------------------------------------------------------------ data files


def _config_included(path: str, _args: Mapping[str, Any]) -> bool:
    return not classify(path).is_test and not template_file(path)


def _config_secrets(scan: Scan) -> Iterator[Finding]:
    for f in scan.files:
        hits: set[Hit] = set()
        for line, _group, key, value in config_pairs(f):
            why = _label(key, value)
            if why:
                hits.add((line, why))
        for line, message in sorted(hits):
            yield Finding(f.path, line, message)


# ------------------------------------------------------------------ default credentials


def _is_user(name: str) -> bool:
    return bool(set(tokens(name)) & _USER_TOKENS)


def _is_password(name: str) -> bool:
    t = tokens(name)
    return bool(t) and t[-1] in _PASSWORD_TOKENS


def _default_hits(groups: Iterable[Group]) -> Iterator[Hit]:
    for group in groups:
        users = [v.strip().lower() for _, n, v in group if _is_user(n) and v.strip()]
        for line, name, value in group:
            v = value.strip().lower()
            if not v or v == name.lower() or (v == "".join(tokens(name))):
                continue
            if (is_secret_name(name) or _is_password(name)) and weak_password(v):
                yield line, f"{name} is set to a well-known default value"
            elif _is_password(name) and v in users:
                yield line, f"{name} is the same as the user name it belongs to"
            if _weak_url_password(value):
                yield line, f"{name or 'a string'} has a URL with a default user name and password"


def _weak_url_password(text: str) -> tuple[str, str] | None:
    for m in _URL_CREDS.finditer(text):
        if weak_password(m.group(2)) or m.group(1).lower() == m.group(2).lower():
            return m.group(1), m.group(2)
    return None


def _py_defaults(f: SourceFile) -> Iterator[Hit]:
    assert f.tree is not None
    groups = list(py_groups(f.tree))
    yield from _default_hits(groups)
    for line, s in py_strings(f.tree):
        cred = _weak_url_password(s)
        if cred:
            yield line, "a URL carries a default user name and password"


def _js_defaults(f: SourceFile) -> Iterator[Hit]:
    pairs = list(_js_pairs(f))
    users = [(off, v.strip().lower()) for _l, off, n, v in pairs if n and _is_user(n)]
    for line, offset, name, value in pairs:
        v = value.strip().lower()
        if not name or not v or v == name.lower():
            continue
        if (is_secret_name(name) or _is_password(name)) and weak_password(v):
            yield line, f"{name} is set to a well-known default value"
        elif _is_password(name) and any(abs(off - offset) <= 300 and u == v for off, u in users):
            yield line, f"{name} is the same as the user name next to it"
        elif _weak_url_password(value):
            yield line, "a URL carries a default user name and password"


def _source_defaults(scan: Scan) -> Iterator[Finding]:
    yield from _each(scan, _py_defaults, _js_defaults)


def _config_defaults(scan: Scan) -> Iterator[Finding]:
    for f in scan.files:
        groups: dict[tuple[Any, ...], Group] = {}
        for line, group, key, value in config_pairs(f):
            groups.setdefault(group, []).append((line, key, value))
        for line, message in sorted(set(_default_hits(groups.values()))):
            yield Finding(f.path, line, message)


def _config_default_included(path: str, args: Mapping[str, Any]) -> bool:
    return _config_included(path, args) and not non_production(path)


def _source_default_included(path: str, _args: Mapping[str, Any]) -> bool:
    return not non_production(path)


# ------------------------------------------------------------------ the rules

_SHARED_SPOTS = (
    "A secret stored under a name the rule does not read as secret (a variable called data), "
    "a secret split across strings or encoded, and one held in a file type the kit cannot "
    "read (certificate files, binary blobs, shell scripts) are not seen. Git history and "
    "files that are ignored but present on disk are outside the scan."
)

RULES: tuple[Rule, ...] = (
    Rule(
        id="asvsfsecrets.no-embedded-secrets-source",
        title="Source code holds no literal secret, token, private key or URL password",
        kind=KIND_SOURCE,
        languages=PY_JS,
        detect=_source_secrets,
        blind_spots=(
            "Finds known token formats, URLs with a password and literals of eight or more "
            "characters stored under a name ending in password, secret, token, key or credential. "
            "A placeholder, a reference to an environment variable and a lower-case identifier "
            "are not secrets, so a weak real secret can be missed and an unusual test value "
            "flagged. " + _SHARED_SPOTS
        ),
        remedy="Move the secret to a secret store or the environment and rotate the exposed value.",
    ),
    Rule(
        id="asvsfsecrets.no-embedded-secrets-config",
        title="Configuration files hold no literal secret, token, private key or URL password",
        kind=KIND_CONFIG,
        languages=DATA,
        include=_config_included,
        detect=_config_secrets,
        blind_spots=(
            "Reads YAML, TOML, JSON, INI, dotenv and Dockerfile ENV and ARG values; files ending "
            "in .example, .sample, .dist or .template and test paths are skipped. Judges by the "
            "same name and shape tests as the source rule, so a weak real secret can be missed "
            "and a harmless long value under a secret-looking name flagged. " + _SHARED_SPOTS
        ),
        remedy="Reference the secret from the environment or a secret store and rotate the value.",
    ),
    Rule(
        id="asvsfsecrets.no-default-credentials-source",
        title="Source code sets no well-known default password or user-name-as-password",
        kind=KIND_SOURCE,
        languages=PY_JS,
        include=_source_default_included,
        detect=_source_defaults,
        blind_spots=(
            "Finds a password or secret name set to a value from a short list of well-known "
            "defaults (admin, password, changeme, root...), a password equal to the user name "
            "next to it, and the same in URLs. Paths for development, tests, examples and demos "
            "are skipped, a value equal to its own name is ignored, and a default created by an "
            "installer or a database image is not seen. Only literals count."
        ),
        remedy="Remove the default, generate a random value at install, or require one.",
    ),
    Rule(
        id="asvsfsecrets.no-default-credentials-config",
        title="Configuration sets no well-known default password or user-name-as-password",
        kind=KIND_CONFIG,
        languages=DATA,
        include=_config_default_included,
        detect=_config_defaults,
        blind_spots=(
            "Reads YAML, TOML, JSON, INI, dotenv and Dockerfile ENV and ARG values and flags the "
            "well-known defaults (admin, password, changeme, root, postgres...) under password "
            "and secret names, a password equal to a sibling user name, and URLs with such a "
            "pair. Development, test, example and demo paths and template files are skipped, "
            "so a compose file named for development is not judged; a default set outside "
            "these files is not seen."
        ),
        remedy="Remove the default, generate a random value at install, or require one.",
    ),
)
