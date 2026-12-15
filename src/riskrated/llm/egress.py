"""Consent for what may leave the machine: a path gate, a content gate and two scrubbers.

Three steps decide what a model request may hold, in this order:

1. `path_allowed` (by NAME). Built-in deny globs and the project's `deny_paths` always win; a file
   is sent only when an `allow_paths` glob matches it.
2. `withheld_reason` (by CONTENT). A file that holds a private key block, or is mostly secret
   patterns (a credentials data file, a pasted dump), is withheld whole. It is not redacted in part.
3. `scrub` (by PATTERN). In every other file, likely credentials (`scrub_secrets`) and
   personal-data-looking literals (`scrub_personal`) become `[REDACTED:kind]` in place.

Scrubbing is a best-effort pattern filter, not a guarantee. The personal-data scrubber matches
literal shapes (an email address, a card number that passes the Luhn check, an IBAN that passes
mod 97 ...). It does not find names, addresses or personal data written in free text, and a clean
result never means no personal data leaves the machine. The built-in lists and thresholds below
are set by the maintainers in code; a project can only add to them with `deny_paths`.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Iterable
from pathlib import PurePosixPath

from riskrated import pathglob, skipdirs

from .settings import LlmSettings

# Set by the maintainers, in code. A project cannot remove or override an entry (`allow_paths` and
# `--allow` lose to it); it can only add its own globs with `[llm].deny_paths`.
#
# Names that are secret stores or key material: never sent, whatever the content.
DEFAULT_DENY: tuple[str, ...] = (
    ".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "id_rsa*", "id_ed25519*", ".netrc",
    ".npmrc", ".pypirc", "*.keystore",
    # Folders: every name in the shared folder table (`skipdirs.py`), unconditionally. `rr scan`
    # skips `target` or `vendor` only when a build file sits beside it; what leaves the machine
    # never waits on a marker, so the safe default wins. Vendored, generated and build output is
    # not the project's own code, and a model request that read it would send other people's
    # code and build artefacts.
    *(f"**/{name}/**" for name in sorted(skipdirs.draft_names())),
    "*.min.js", "*.min.css", "*.lock", "package-lock.json", "pnpm-lock.yaml", "go.sum",
)

# Names that usually hold a secret when they are data (`credentials.json`, `secrets.toml`, a bare
# `credentials`) but are ordinary code when they carry a source suffix (`credentials.rs`, which
# manages credentials). Denied by name unless the file's last suffix is in `CODE_SUFFIXES`; the
# content gate and the scrubber then guard the code.
DEFAULT_DENY_UNLESS_CODE: tuple[str, ...] = ("credentials*", "secrets*")

# What counts as a source or documentation suffix for `DEFAULT_DENY_UNLESS_CODE`: the languages
# riskrated reads (`draft/languages.py`, minus `.sql`, which is as often a data dump as code), other
# common source suffixes, and prose docs. Config and data suffixes (`.json`, `.yaml`, `.toml`,
# `.ini`, `.txt`, `.enc`, ...) are not here on purpose.
CODE_SUFFIXES: frozenset[str] = frozenset({
    ".py", ".pyi", ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".c", ".h",
    ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx", ".rs", ".go", ".java", ".kt", ".kts", ".cs",
    ".swift", ".rb", ".php", ".scala", ".sh", ".bash", ".zsh", ".ps1", ".lua", ".dart", ".ex",
    ".exs", ".zig", ".pl", ".vue", ".svelte", ".md", ".rst",
})

# The content gate: a file with at least this many secret-pattern hits, and at least one hit per
# `SECRET_LINES_PER_HIT` non-blank lines, is withheld whole. Five hits in a long source file (test
# fixtures, examples) is ordinary and is scrubbed in place; five in a screenful, or one per line in
# a data file, is a credentials file or a pasted dump.
SECRET_MIN_HITS = 5
SECRET_LINES_PER_HIT = 10

def _hit(rel: str, pattern: str) -> bool:
    """Whole-path match; a pattern with no `/` is also matched against the basename."""
    if pathglob.matches(rel, pattern):
        return True
    return "/" not in pattern and pathglob.matches(rel.rsplit("/", 1)[-1], pattern)


def _first(rel: str, patterns: Iterable[str]) -> str | None:
    return next((p for p in patterns if _hit(rel, p)), None)


def path_allowed(
    rel: str, policy: LlmSettings | tuple[str, ...] | list[str] | None
) -> tuple[bool, str]:
    """(allowed, reason) for a project-relative path. `policy` is the settings or just the allow
    globs; None allows nothing."""
    rel = pathglob.normalize(rel)
    if isinstance(policy, LlmSettings):
        allow: tuple[str, ...] = policy.allow_paths
        deny: tuple[str, ...] = policy.deny_paths
    else:
        allow = tuple(policy or ())
        deny = ()
    rule = _first(rel, DEFAULT_DENY)
    if rule is not None:
        return False, f"denied by built-in rule {rule!r}"
    rule = _first(rel, DEFAULT_DENY_UNLESS_CODE)
    if rule is not None and PurePosixPath(rel).suffix.lower() not in CODE_SUFFIXES:
        return False, f"denied by built-in rule {rule!r} (a secret-store name, not a source file)"
    rule = _first(rel, deny)
    if rule is not None:
        return False, f"denied by [llm].deny_paths {rule!r}"
    rule = _first(rel, allow)
    if rule is not None:
        return True, f"allowed by [llm].allow_paths {rule!r}"
    return False, "not matched by any [llm].allow_paths glob (egress is default deny)"


# A private key block: the header, then key material (base64 or `Proc-Type`/`DEK-Info` lines). A
# header named in code, as in `HEADER = "-----BEGIN PRIVATE KEY-----"`, is not followed by key
# material and is left alone. An unterminated block runs to the end of the text.
_PEM = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"(?=[ \t]*(?:\\r)?(?:\\n|\r?\n)[ \t]*"
    r"(?:[A-Za-z0-9+/=]{4,}[ \t]*(?:\\r|\\n|\r|\n|[\"']|-----END|\Z)|Proc-Type|DEK-Info))"
    r".*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S
)
# `name = "value"`, `"name": "value"`, `const NAME: &str = "value"`, `name: string = "value"`:
# a quoted literal of 8+ characters with no space, assigned to a name that says it is a secret.
# Identifiers and type names (`password: String`, `load_credentials`, `CredentialStore`) have no
# quoted literal and are not touched.
_ASSIGN = re.compile(
    r"""(?P<head>(?i:[\w-]*(?:password|passwd|secret|token|api[_-]?key)(?:_key|_value)?)["']?"""
    r"""(?:\s*:\s*[^\s=:"']+[^=\n"']{0,30}?)?\s*[:=]\s*)"""
    r"""(?P<q>["'])(?P<val>[^"'\s]{8,})(?P=q)"""
)
# Each pattern may name a `keep` group: the text before the secret that stays readable.
_SIMPLE: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("api-key", re.compile(r"\bsk-(?:ant-)?(?=[A-Za-z0-9_\-]*\d)[A-Za-z0-9_\-]{20,}")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    # `Authorization: Bearer <token>`; needs a digit, so a long identifier after "Bearer" is safe.
    ("bearer-token", re.compile(
        r"(?P<keep>\b[Bb]earer\s+)(?=[A-Za-z0-9._~+/\-]*\d)[A-Za-z0-9._~+/\-]{20,}=*"
    )),
    # `scheme://user:password@host`: only the password goes. A placeholder (`{pw}`, `$PW`, `%s`)
    # is not a password.
    ("url-password", re.compile(
        r"""(?P<keep>\b[A-Za-z][A-Za-z0-9+.\-]*://[^\s:/@"'<>{}$]*:)"""
        r"""(?![%]|\[REDACTED:)[^\s@/"'<>{}$]{3,}(?=@)"""
    )),
)


def _replace_all(
    pattern: re.Pattern[str], kind: str, text: str, bump: Callable[[str], str]
) -> str:
    return pattern.sub(lambda m: (m.groupdict().get("keep") or "") + bump(kind), text)


def scrub_secrets(text: str, *, keep_lines: bool = False) -> tuple[str, dict[str, int]]:
    """`text` with likely secrets replaced by `[REDACTED:<kind>]`, plus counts per kind. With
    `keep_lines` a multi-line secret (a private key) leaves as many newlines as it had, so the
    line numbers of everything after it are unchanged. A best-effort pattern filter."""
    counts: dict[str, int] = {}

    def bump(kind: str) -> str:
        counts[kind] = counts.get(kind, 0) + 1
        return f"[REDACTED:{kind}]"

    def pem(m: re.Match[str]) -> str:
        return bump("private-key") + ("\n" * m[0].count("\n") if keep_lines else "")

    text = _PEM.sub(pem, text)
    for kind, pattern in _SIMPLE:
        text = _replace_all(pattern, kind, text, bump)

    def assign(m: re.Match[str]) -> str:
        if m["val"].startswith("[REDACTED:"):
            return m[0]
        return f"{m['head']}{m['q']}{bump('credential')}{m['q']}"

    text = _ASSIGN.sub(assign, text)
    return text, counts


# --- personal-data-looking literals ----------------------------------------------------------
#
# Every pattern here matches inside ONE line: the separators are the literal space, hyphen and dot,
# never `\s`, so a redaction never adds or removes a newline and quote line numbers stay stable.
# Each candidate must also pass a check (digit count, Luhn, mod 97, a real public address) before
# it is replaced. The kinds are `email`, `phone`, `card`, `iban`, `ssn` and `ip`.

# A token start and end: not inside a longer word, number, dotted name or hyphenated id (a UUID, a
# hash, a version, an import path).
_START = r"(?<![\w.+\-])"
_END = r"(?!\w)(?![.\-]\w)"

# File names that look like `name@host.ext` (`logo@2x.png`) are not addresses.
_ASSET_TLDS = frozenset({
    "png", "jpg", "jpeg", "gif", "svg", "webp", "avif", "ico", "css", "json", "yaml", "yml",
    "html", "htm", "xml", "woff", "woff2", "ttf", "eot", "mp4", "webm",
})
_EMAIL = re.compile(
    r"(?<![\w.%+\-])[A-Za-z0-9._%+\-]+@(?:[A-Za-z0-9\-]+\.)+(?P<tld>[A-Za-z]{2,})(?![A-Za-z0-9\-])"
)

# Payment cards: 13 to 19 digits, plain or in 4-4-4-n groups (or the 4-6-5 / 4-6-4 shape) joined by
# one separator, Luhn valid, and an issuer digit 2 to 6. The last rule keeps epoch timestamps
# (13 or 16 digits starting with 1) out; it also drops the few card ranges outside 2 to 6.
_CARD = re.compile(
    _START + r"(?:\d{13,19}"
    r"|\d{4}(?P<s1>[ \-])\d{4}(?P=s1)\d{4}(?P=s1)\d{1,7}"
    r"|\d{4}(?P<s2>[ \-])\d{6}(?P=s2)\d{4,5})" + _END
)

# Country -> total IBAN length. A candidate in a country not listed is not redacted.
_IBAN_LENGTHS: dict[str, int] = {
    "AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22, "BH": 22,
    "BR": 29, "BY": 28, "CH": 21, "CR": 22, "CY": 28, "CZ": 24, "DE": 22, "DK": 18, "DO": 28,
    "EE": 20, "EG": 29, "ES": 24, "FI": 18, "FO": 18, "FR": 27, "GB": 22, "GE": 22, "GI": 23,
    "GL": 18, "GR": 27, "GT": 28, "HR": 21, "HU": 28, "IE": 22, "IL": 23, "IQ": 23, "IS": 26,
    "IT": 27, "JO": 30, "KW": 30, "KZ": 20, "LB": 28, "LC": 32, "LI": 21, "LT": 20, "LU": 20,
    "LV": 21, "MC": 27, "MD": 24, "ME": 22, "MK": 19, "MR": 27, "MT": 31, "MU": 30, "NL": 18,
    "NO": 15, "PK": 24, "PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24, "RS": 22, "SA": 24,
    "SC": 31, "SE": 24, "SI": 19, "SK": 24, "SM": 27, "ST": 25, "SV": 28, "TL": 23, "TN": 24,
    "TR": 26, "UA": 29, "VA": 22, "VG": 24, "XK": 20,
}
_IBAN = re.compile(
    _START + r"[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?" + _END
)
_SSN = re.compile(_START + r"\d{3}-\d{2}-\d{4}" + _END)
_IPV4 = re.compile(_START + r"(?:\d{1,3}\.){3}\d{1,3}(?!\w)(?!\.\w)")
# The words and operators that make a four-part number a version (`version = "1.2.3.4"`,
# `pkg==1.2.3.4`, `pkg@1.2.3.4`), looked at in the text just before the candidate.
_VERSION_BEFORE = re.compile(
    r"""(?i)(?:(?:version|release|build|tag|rev|ver)\w{0,12}|\bv)[ :="'(\[,]*$"""
    r"""|(?:==|>=|<=|~=|!=|[\^~@])$"""
)

# International: a leading + then 9 to 15 digits, with or without separators.
_PHONE_PLUS = re.compile(
    _START + r"\+\d{1,3}(?:[ .\-]?\(?\d{1,5}\)?){1,6}(?!\d)(?![.\-]\w)"
)
# North American: (555) 123-4567, 555-123-4567, 555.123.4567, 555 123 4567, 1-555-123-4567.
_PHONE_NANP = re.compile(
    _START + r"(?:1[ \-])?(?:\(\d{3}\)[ .\-]?|\d{3}[ .\-])\d{3}[ .\-]\d{4}" + _END
)
# National form with a leading 0 and spaces or hyphens: 020 7946 0958, 06 12 34 56 78.
_PHONE_ZERO = re.compile(
    _START + r"0\d{1,4}(?:[ \-]\d{2,8}){1,4}" + r"(?!\w)(?![ \-]?\d)(?![.]\w)"
)
_DATE_LIKE = re.compile(r"\d{4}-\d{2}-\d{2}|\d{2}-\d{2}-\d{4}")


# Labelled health and birth-date fields: `dob: 1990-01-02`, `"date_of_birth": "02/01/1990"`,
# `MRN 00123456`, `nhs number = 943 476 5919`, `health card: 1234-567-890`. Only the VALUE is
# replaced and only when a label word is directly followed by a value of the right shape, so a name
# that merely mentions the word (`mrn_count = 3`, `# dob handling`, `born in Leeds`) is left alone.
# The separator is a colon, an equals sign, a `#`, or blanks; never a newline.
_LABEL_END = r"""["']?(?:[ \t]*[:=][ \t]*|[ \t]*\#[ \t]*|[ \t]+)["']?"""
_MONTH = (
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)[a-z]*\.?"
)
_DOB_VALUE = (
    r"(?:\d{4}[\-/.]\d{1,2}[\-/.]\d{1,2}"
    r"|\d{1,2}[\-/.]\d{1,2}[\-/.]\d{2,4}"
    rf"|\d{{1,2}}(?:st|nd|rd|th)?[ \-]{_MONTH}[ \-,]{{1,2}}\d{{2,4}}"
    rf"|{_MONTH} \d{{1,2}}(?:st|nd|rd|th)?,? \d{{4}})(?![\d\-/])"
)
# An identifier: up to four letters then 5 to 14 digits, or 2 to 4 digit groups of 3 to 5 digits.
_ID_VALUE = r"(?:[A-Za-z]{0,4}-?\d{5,14}|\d{3,5}(?:[ \-]\d{3,5}){1,3})(?![\w\-])"
_SUFFIX = r"(?:[_ \-]?(?:number|num|no|id))?"
_LABELLED: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("dob", re.compile(
        r"(?i)(?<![A-Za-z0-9])(?P<head>(?:date[ _\-]of[ _\-]birth|birth[ _\-]?date|birthday"
        r"|d\.?o\.?b\.?|born(?:[ \t]+on)?)" + _LABEL_END + r")(?P<val>" + _DOB_VALUE + r")"
    )),
    ("mrn", re.compile(
        r"(?i)(?<![A-Za-z0-9])(?P<head>(?:mrn|medical[ _\-]record(?:[ _\-]?(?:number|num|no))?"
        r"|patient[ _\-]?(?:id|number|no)|chart[ _\-]?(?:number|no))" + _SUFFIX
        + _LABEL_END + r")(?P<val>" + _ID_VALUE + r")"
    )),
    ("health-id", re.compile(
        r"(?i)(?<![A-Za-z0-9])(?P<head>(?:nhs[ _\-]?(?:number|num|no)|health[ _\-]?card"
        r"|health[ _\-]?(?:id|number)|(?:health[ _\-])?insurance[ _\-]?(?:id|number|no)"
        r"|medicare[ _\-]?(?:id|number|no))" + r"(?:[ _\-]?(?:number|num|no|id))?"
        + _LABEL_END + r")(?P<val>" + _ID_VALUE + r")"
    )),
)


def _digits(text: str) -> str:
    return "".join(ch for ch in text if ch.isdigit())


def _luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _is_card(candidate: str) -> bool:
    digits = _digits(candidate)
    return 13 <= len(digits) <= 19 and digits[0] in "23456" and _luhn(digits)


def _is_iban(candidate: str) -> bool:
    compact = candidate.replace(" ", "")
    if _IBAN_LENGTHS.get(compact[:2]) != len(compact):
        return False
    rearranged = compact[4:] + compact[:4]
    number = "".join(str(int(ch, 36)) for ch in rearranged)
    return int(number) % 97 == 1


def _is_public_ipv4(candidate: str, before: str) -> bool:
    if _VERSION_BEFORE.search(before):
        return False
    try:
        ip = ipaddress.IPv4Address(candidate)
    except ValueError:  # an octet above 255, or a leading zero
        return False
    return ip.is_global and not ip.is_multicast


def _is_phone_plus(candidate: str) -> bool:
    return 9 <= len(_digits(candidate)) <= 15


def _is_phone_zero(candidate: str) -> bool:
    digits = _digits(candidate)
    if not 9 <= len(digits) <= 13 or _DATE_LIKE.search(candidate):
        return False
    groups = [g for g in re.split(r"[ \-]", candidate) if g]
    # Two-digit groups are the French shape (06 12 34 56 78): exactly ten digits and a leading 0
    # then 1 to 9. Anything else made of them (byte dumps, tables) is left alone.
    if all(len(g) <= 2 for g in groups):
        return len(digits) == 10 and len(groups) == 5 and groups[0][1] != "0"
    return True


def scrub_personal(text: str) -> tuple[str, dict[str, int]]:
    """`text` with personal-data-looking literals replaced by `[REDACTED:<kind>]`, plus counts per
    kind: `email`, `phone`, `card`, `iban`, `ssn`, `ip`, and, only when a label word names them,
    `dob`, `mrn` and `health-id`. Best-effort pattern matching: it finds these literal shapes only,
    never names, addresses, diagnoses or other free text, and it never adds or removes a newline.

    Kept on purpose: version strings (a four-part number after `version`, `v`, `==`, `@` or inside
    a dotted name), UUIDs, hex hashes, import paths and private, loopback, link-local and
    documentation IPv4 addresses. A public-looking four-part number outside a version context (an
    OID, `1.2.3.4` in a table) is redacted as an address: that is the known residual."""
    counts: dict[str, int] = {}

    def apply(
        pattern: re.Pattern[str], kind: str, ok: Callable[[re.Match[str], str], bool], src: str
    ) -> str:
        def repl(m: re.Match[str]) -> str:
            if not ok(m, src[: m.start()]):
                return m[0]
            counts[kind] = counts.get(kind, 0) + 1
            return f"[REDACTED:{kind}]"

        return pattern.sub(repl, src)

    for kind, pattern in _LABELLED:
        def labelled(m: re.Match[str], kind: str = kind) -> str:
            counts[kind] = counts.get(kind, 0) + 1
            return f"{m['head']}[REDACTED:{kind}]"

        text = pattern.sub(labelled, text)
    text = apply(_EMAIL, "email", lambda m, _b: m["tld"].lower() not in _ASSET_TLDS, text)
    text = apply(_IBAN, "iban", lambda m, _b: _is_iban(m[0]), text)
    text = apply(_CARD, "card", lambda m, _b: _is_card(m[0]), text)
    text = apply(_SSN, "ssn", lambda _m, _b: True, text)
    text = apply(_IPV4, "ip", lambda m, b: _is_public_ipv4(m[0], b), text)
    text = apply(_PHONE_PLUS, "phone", lambda m, _b: _is_phone_plus(m[0]), text)
    text = apply(_PHONE_NANP, "phone", lambda _m, _b: True, text)
    text = apply(_PHONE_ZERO, "phone", lambda m, _b: _is_phone_zero(m[0]), text)
    return text, counts


def scrub(text: str, *, keep_lines: bool = False) -> tuple[str, dict[str, int]]:
    """`text` with likely secrets (`scrub_secrets`) and then personal-data-looking literals
    (`scrub_personal`) replaced by `[REDACTED:<kind>]`, plus the counts per kind. Line numbers are
    always kept for personal data; `keep_lines` keeps them for a multi-line private key too. This
    is the text a model is shown, and the text a model's quote is checked against. Best effort."""
    text, counts = scrub_secrets(text, keep_lines=keep_lines)
    text, personal = scrub_personal(text)
    for kind, n in personal.items():
        counts[kind] = counts.get(kind, 0) + n
    return text, counts


def withheld_reason(text: str) -> str | None:
    """Why a file must not be sent at all, or None when scrubbing it in place is enough.

    A file is withheld whole (never partly redacted) when it holds a private key block, or has at
    least `SECRET_MIN_HITS` secret-pattern hits and one per `SECRET_LINES_PER_HIT` non-blank
    lines. The reason names the counts, never the matched text."""
    _, counts = scrub_secrets(text)
    if counts.get("private-key"):
        return "holds a private key block"
    hits = sum(counts.values())
    if hits < SECRET_MIN_HITS:
        return None
    lines = sum(1 for line in text.splitlines() if line.strip())
    if hits * SECRET_LINES_PER_HIT >= lines:
        return f"{hits} secret-pattern hits in {lines} non-blank lines"
    return None
