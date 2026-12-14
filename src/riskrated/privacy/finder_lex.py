"""A small lexer pass for the candidate finder: finds comments and string literals so that

* the line patterns never match inside a comment or inside a string (`bare`),
* the JSON-key patterns see the strings but not the comments (`code`), and
* the `context` shown for a candidate never carries a literal value (`Scanned.display`): a string
  literal of 6 or more characters is shown as `<value>`, and comments are dropped (a comment can
  hold a pasted address as easily as a string can).

It is a lexer for the common cases, not a parser: Rust raw strings (`r#"..."#`), C++ raw strings,
C# verbatim strings and regex literals in JavaScript are not understood, and a mistake there only
affects what is matched or shown on the affected lines. Every output has the same length and the
same newlines as the input, so offsets and line numbers carry over.
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from dataclasses import dataclass

REDACT_MIN = 6
REDACTED = "<value>"


@dataclass(frozen=True)
class Quote:
    delim: str
    multiline: bool = False
    escapes: bool = True
    doubled: bool = False  # SQL: '' is a quote inside the string
    triple: bool = False   # also recognise delim*3 as a multi-line string


@dataclass(frozen=True)
class Lang:
    name: str
    line_comments: tuple[str, ...] = ()
    block_comment: tuple[str, str] | None = None
    quotes: tuple[Quote, ...] = ()
    rust_char: bool = False
    interp: re.Pattern[str] | None = None  # group 1 = expression text inside a string
    interp_prefix: str = ""                # the string must be prefixed by this char (`$"`)


_DQ = Quote('"')
_SQ = Quote("'")
_SLASH = ("//",)
_BLOCK = ("/*", "*/")

LANGS: dict[str, Lang] = {
    "python": Lang(
        "python", line_comments=("#",),
        quotes=(Quote('"', triple=True), Quote("'", triple=True)),
    ),
    "sql": Lang(
        "sql", line_comments=("--",), block_comment=_BLOCK,
        quotes=(Quote("'", multiline=True, escapes=False, doubled=True),),
    ),
    "js": Lang(
        "js", line_comments=_SLASH, block_comment=_BLOCK,
        quotes=(_DQ, _SQ, Quote("`", multiline=True)),
        interp=re.compile(r"\$\{([^}]*)\}"),
    ),
    "rust": Lang(
        "rust", line_comments=_SLASH, block_comment=_BLOCK,
        quotes=(Quote('"', multiline=True),), rust_char=True,
        interp=re.compile(r"\{([A-Za-z_]\w*)[^{}]*\}"),
    ),
    "c": Lang("c", line_comments=_SLASH, block_comment=_BLOCK, quotes=(_DQ, _SQ)),
    "cpp": Lang("cpp", line_comments=_SLASH, block_comment=_BLOCK, quotes=(_DQ, _SQ)),
    "go": Lang(
        "go", line_comments=_SLASH, block_comment=_BLOCK,
        quotes=(_DQ, _SQ, Quote("`", multiline=True, escapes=False)),
    ),
    "java": Lang(
        "java", line_comments=_SLASH, block_comment=_BLOCK,
        quotes=(Quote('"', triple=True), _SQ),
    ),
    "csharp": Lang(
        "csharp", line_comments=_SLASH, block_comment=_BLOCK,
        quotes=(Quote('"', triple=True), _SQ),
        interp=re.compile(r"\{([^{}:,]*)[^{}]*\}"), interp_prefix="$",
    ),
    "json": Lang("json", quotes=(_DQ,)),
}

_RUST_CHAR = re.compile(r"'(?:\\(?:u\{[0-9a-fA-F_]+\}|x[0-9a-fA-F]{2}|.)|[^'\\\n])'")


def _starts(lang: Lang) -> re.Pattern[str]:
    parts = [re.escape(c) for c in lang.line_comments]
    if lang.block_comment:
        parts.append(re.escape(lang.block_comment[0]))
    parts += [re.escape(q.delim) for q in lang.quotes]
    if lang.rust_char:
        parts.append("'")
    return re.compile("|".join(sorted(set(parts), key=lambda p: (-len(p), p))))


_STARTS = {name: _starts(lang) for name, lang in LANGS.items()}


def _blank(buf: list[str], start: int, end: int) -> None:
    for k in range(start, end):
        if buf[k] != "\n":
            buf[k] = " "


class Scanned:
    """The lexed file. `code`: comments blanked. `bare`: comments and string bodies blanked
    (interpolated expressions kept). `display(line, keep)`: one source line made safe to show."""

    def __init__(self, text: str, lang: Lang) -> None:
        self.text = text
        n = len(text)
        code = list(text)
        bare = list(text)
        spans: list[tuple[int, int, str | None]] = []  # (start, end, literal body or None)
        starts = _STARTS[lang.name]
        i = 0
        while i < n:
            m = starts.search(text, i)
            if m is None:
                break
            i = m.start()
            here = text[i:]
            comment = next((c for c in lang.line_comments if here.startswith(c)), None)
            if comment is not None:
                end = text.find("\n", i)
                end = n if end == -1 else end
                _blank(code, i, end)
                _blank(bare, i, end)
                spans.append((i, end, None))
                i = end
                continue
            if lang.block_comment and here.startswith(lang.block_comment[0]):
                close = text.find(lang.block_comment[1], i + len(lang.block_comment[0]))
                end = n if close == -1 else close + len(lang.block_comment[1])
                _blank(code, i, end)
                _blank(bare, i, end)
                spans.append((i, end, None))
                i = end
                continue
            if text[i] == "'" and lang.rust_char:
                char = _RUST_CHAR.match(text, i)
                if char is None:  # a lifetime such as 'a, not a literal
                    i += 1
                    continue
                spans.append((i, char.end(), text[i + 1:char.end() - 1]))
                _blank(bare, i + 1, char.end() - 1)
                i = char.end()
                continue
            quote = next(q for q in lang.quotes if text[i] == q.delim)
            i = self._string(text, i, quote, lang, bare, spans)
        self.code = "".join(code)
        self.bare = "".join(bare)
        self._spans = spans
        self._ends = [e for _, e, _ in spans]
        self._starts = [s for s, _, _ in spans]
        self._line_starts = [0]
        for k, ch in enumerate(text):
            if ch == "\n":
                self._line_starts.append(k + 1)

    @staticmethod
    def _string(
        text: str, i: int, quote: Quote, lang: Lang, bare: list[str],
        spans: list[tuple[int, int, str | None]],
    ) -> int:
        n = len(text)
        delim = quote.delim
        multiline = quote.multiline
        if quote.triple and text.startswith(delim * 3, i):
            delim, multiline = delim * 3, True
        body_start = i + len(delim)
        j = body_start
        closed = False
        while j < n:
            ch = text[j]
            if quote.escapes and ch == "\\":
                j += 2
                continue
            if text.startswith(delim, j):
                if quote.doubled and text.startswith(delim * 2, j):
                    j += 2
                    continue
                closed = True
                break
            if ch == "\n" and not multiline:
                break
            j += 1
        j = min(j, n)
        end = j + len(delim) if closed else j
        body = text[body_start:j]
        spans.append((i, end, body))
        _blank(bare, body_start, j)
        if lang.interp is not None and (
            not lang.interp_prefix or lang.interp_prefix in text[max(0, i - 2):i]
        ):
            for m in lang.interp.finditer(body):
                a, b = body_start + m.start(1), body_start + m.end(1)
                bare[a:b] = list(text[a:b])
        return end

    def line_of(self, offset: int) -> int:
        return bisect_right(self._line_starts, offset)

    def display(self, line: int, keep: str = "") -> str:
        """Source line `line` (1-based), stripped, comments dropped, each string literal of
        REDACT_MIN or more characters shown as `<value>` unless its text is exactly `keep`."""
        ls = self._line_starts[line - 1]
        le = self._line_starts[line] - 1 if line < len(self._line_starts) else len(self.text)
        out: list[str] = []
        pos = ls
        for k in range(bisect_left(self._ends, ls + 1), len(self._spans)):
            start, end, body = self._spans[k]
            if start >= le:
                break
            s0, e0 = max(start, ls), min(end, le)
            if s0 > pos:
                out.append(self.text[pos:s0])
            if body is not None:
                if len(body) >= REDACT_MIN and body != keep:
                    if start >= ls:
                        out.append(REDACTED)
                else:
                    out.append(self.text[s0:e0])
            pos = e0
        out.append(self.text[pos:le])
        return "".join(out).strip()


def scan(text: str, lang_name: str) -> Scanned:
    return Scanned(text, LANGS[lang_name])
