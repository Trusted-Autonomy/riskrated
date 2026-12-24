"""Rule about hand-written cryptographic primitives.

Languages: Python (syntax tree) and JavaScript/TypeScript (lexed, so comments and strings do not
count). The rule looks for the published constants that every implementation of a hash or cipher
must contain: initial values, round constants and table entries. A source file holding several
constants of one family is, in practice, an implementation of that primitive rather than a use of
a library. It cannot see a custom protocol or scheme built from library primitives, a weak
algorithm used through a library, or a primitive in another language.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable

from ..monitorkit import Finding, Rule, Scan, SourceFile
from ..monitorkit.model import KIND_SOURCE

_FAMILIES: dict[str, frozenset[int]] = {
    "MD5 / SHA-1 initial values": frozenset(
        {
            0x67452301,
            0xEFCDAB89,
            0x98BADCFE,
            0x10325476,
            0xC3D2E1F0,
        }
    ),
    "SHA-256 constants": frozenset(
        {
            0x6A09E667,
            0xBB67AE85,
            0x3C6EF372,
            0xA54FF53A,
            0x510E527F,
            0x9B05688C,
            0x1F83D9AB,
            0x5BE0CD19,
            0x428A2F98,
            0x71374491,
            0xB5C0FBCF,
            0xE9B5DBA5,
        }
    ),
    "SHA-512 constants": frozenset(
        {
            0x6A09E667F3BCC908,
            0xBB67AE8584CAA73B,
            0x3C6EF372FE94F82B,
            0xA54FF53A5F1D36F1,
            0x510E527FADE682D1,
            0x9B05688C2B3E6C1F,
            0x1F83D9ABFB41BD6B,
            0x5BE0CD19137E2179,
            0x428A2F98D728AE22,
            0x7137449123EF65CD,
        }
    ),
    "AES table entries": frozenset({0xC66363A5, 0xF87C7C84, 0xEE777799, 0xF67B7B8D}),
    "Blowfish initial values": frozenset({0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344}),
}
_BY_VALUE: dict[int, list[str]] = {}
for _name, _values in _FAMILIES.items():
    for _v in _values:
        _BY_VALUE.setdefault(_v, []).append(_name)
_CHACHA = "expand 32-byte k"
_NUMBER = re.compile(r"\b(0[xX][0-9a-fA-F_]+|\d[\d_]{7,})n?\b")
MIN_CONSTANTS = 2


def _python_constants(f: SourceFile) -> Iterable[tuple[int, int | str]]:
    assert f.tree is not None
    for node in ast.walk(f.tree):
        if isinstance(node, ast.Constant):
            v = node.value
            if isinstance(v, int) and not isinstance(v, bool):
                yield node.lineno, v
            elif isinstance(v, (str, bytes)):
                text = v if isinstance(v, str) else v.decode("latin-1")
                if _CHACHA in text:
                    yield node.lineno, _CHACHA


def _js_constants(f: SourceFile) -> Iterable[tuple[int, int | str]]:
    assert f.lexed is not None
    for m in _NUMBER.finditer(f.lexed.code):
        raw = m.group(1).replace("_", "")
        try:
            value = int(raw, 16) if raw[:2].lower() == "0x" else int(raw)
        except ValueError:
            continue
        yield f.lexed.line_of(m.start()), value
    for s in f.lexed.strings:
        if _CHACHA in s.value:
            yield s.line, _CHACHA


def _reimplemented(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        consts = _python_constants(f) if f.tree is not None else _js_constants(f)
        seen: dict[str, dict[int | str, int]] = {}
        chacha_line = 0
        for line, value in consts:
            if value == _CHACHA:
                chacha_line = chacha_line or line
            elif isinstance(value, int):
                for family in _BY_VALUE.get(value, ()):
                    seen.setdefault(family, {}).setdefault(value, line)
        for family, hits in seen.items():
            if len(hits) >= MIN_CONSTANTS:
                first = min(hits.values())
                shown = ", ".join(hex(int(v)) for v in sorted(hits, key=lambda v: hits[v])[:3])
                yield Finding(
                    f.path,
                    first,
                    f"{len(hits)} {family} ({shown}) appear in this file: it looks like a "
                    "hand-written implementation instead of a cryptography library",
                )
        if chacha_line:
            yield Finding(
                f.path,
                chacha_line,
                "the ChaCha/Salsa constant 'expand 32-byte k' appears in this file: it looks like "
                "a hand-written implementation instead of a cryptography library",
            )


RULES: tuple[Rule, ...] = (
    Rule(
        id="crypto.no-reimplemented-primitives",
        title="Source does not contain hand-written hash or cipher implementations",
        kind=KIND_SOURCE,
        languages=("python", "javascript", "typescript"),
        detect=_reimplemented,
        blind_spots=(
            "Looks for the published initial values and table entries of MD5, SHA-1, SHA-2, AES, "
            "Blowfish and ChaCha in Python and JavaScript/TypeScript. It does not see a custom "
            "protocol built from library parts, a weak algorithm called through a library, or "
            "other languages, and a vendored copy of a library is flagged (exclude it in [scan])."
        ),
        remedy="Replace the hand-written primitive with the language's cryptography library.",
    ),
)
