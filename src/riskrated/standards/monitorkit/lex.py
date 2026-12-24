"""A small lexer for JavaScript and TypeScript: blank comments, strings, templates and regexes.

`lex_js(text)` returns the source with every comment and every string, template and regular
expression *body* replaced by spaces (newlines kept, so offsets and line numbers still match
`text`). Quote characters stay, so `require("x")` reads as `require("")` in `Lexed.code`, and the
literal values are kept apart in `Lexed.strings`. A rule searches `code`, so a call named in a
comment or a string never matches.

What it does not do: it is not a parser. Template `${...}` expressions are kept as code. A regex
literal is told from a division by the previous token (the usual heuristic) and can be wrong; JSX
text containing an apostrophe starts a string that ends at the end of that line. These are the
blind spots a rule built on it should name.
"""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass, field

_REGEX_AFTER_WORDS = frozenset(
    {
        "return",
        "typeof",
        "instanceof",
        "in",
        "of",
        "new",
        "delete",
        "void",
        "throw",
        "case",
        "do",
        "else",
        "yield",
        "await",
    }
)
_REGEX_AFTER_CHARS = frozenset("(,=:[!&|?{;+-*%<>~^")
_WORD_BEFORE = re.compile(r"[A-Za-z_$][\w$]*\Z")


@dataclass(frozen=True)
class StringLit:
    offset: int  # index of the opening quote in the text
    line: int  # 1-based
    value: str  # raw text between the quotes (escapes not decoded)
    kind: str  # "single" | "double" | "template" | "regex"
    interpolated: bool = False  # a template holding `${...}`


@dataclass(frozen=True)
class Lexed:
    code: str
    strings: tuple[StringLit, ...]
    _line_starts: tuple[int, ...] = field(default=(), repr=False)
    _string_offsets: tuple[int, ...] = field(default=(), repr=False)

    def line_of(self, offset: int) -> int:
        return bisect.bisect_right(self._line_starts, offset)

    def strings_between(self, start: int, end: int) -> list[StringLit]:
        lo = bisect.bisect_left(self._string_offsets, start)
        hi = bisect.bisect_left(self._string_offsets, end)
        return list(self.strings[lo:hi])


def lex_js(text: str) -> Lexed:
    n = len(text)
    out = list(text)
    strings: list[StringLit] = []
    line_starts = [0]
    for m in re.finditer("\n", text):
        line_starts.append(m.end())

    def line_at(offset: int) -> int:
        return bisect.bisect_right(line_starts, offset)

    def blank(start: int, end: int) -> None:
        for k in range(start, end):
            if out[k] != "\n":
                out[k] = " "

    def prev_allows_regex(i: int) -> bool:
        j = i - 1
        while j >= 0 and out[j] in " \t\r\n":
            j -= 1
        if j < 0:
            return True
        c = out[j]
        if c in _REGEX_AFTER_CHARS:
            return True
        if c.isalpha() or c in "_$":
            word = _WORD_BEFORE.search("".join(out[max(0, j - 20) : j + 1]))
            return bool(word and word.group(0) in _REGEX_AFTER_WORDS)
        return False

    i = 0
    # a stack of template literals being lexed: each entry is the brace depth inside `${`
    template_stack: list[int] = []
    brace = 0
    while i < n:
        c = text[i]
        two = text[i : i + 2]
        if two == "//":
            j = text.find("\n", i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
        elif two == "/*":
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            blank(i, j)
            i = j
        elif c in "\"'":
            j = i + 1
            while j < n and text[j] != c and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            j = min(j, n)
            strings.append(
                StringLit(i, line_at(i), text[i + 1 : j], "single" if c == "'" else "double")
            )
            blank(i + 1, j)
            i = j + 1
        elif c == "`" or (c == "}" and template_stack and brace == template_stack[-1]):
            # start of a template, or the `}` closing a `${` expression: lex template text
            if c == "}":
                template_stack.pop()
            start = i + 1
            j = start
            interpolated = False
            while j < n and text[j] != "`":
                if text[j] == "\\":
                    j += 2
                elif text[j] == "$" and text[j + 1 : j + 2] == "{":
                    interpolated = True
                    break
                else:
                    j += 1
            j = min(j, n)
            strings.append(
                StringLit(start - 1, line_at(start - 1), text[start:j], "template", interpolated)
            )
            blank(start, j)
            if j < n and text[j] == "$":
                template_stack.append(brace)
                i = j + 2
            else:
                i = j + 1
        elif c == "{":
            brace += 1
            i += 1
        elif c == "}":
            brace -= 1
            i += 1
        elif c == "/" and prev_allows_regex(i):
            j = i + 1
            in_class = False
            while j < n and text[j] != "\n":
                ch = text[j]
                if ch == "\\":
                    j += 2
                    continue
                if ch == "[":
                    in_class = True
                elif ch == "]":
                    in_class = False
                elif ch == "/" and not in_class:
                    break
                j += 1
            if j < n and text[j] == "/":
                strings.append(StringLit(i, line_at(i), text[i + 1 : j], "regex"))
                blank(i + 1, j)
                i = j + 1
            else:
                i += 1  # not a regex after all
        else:
            i += 1
    strings.sort(key=lambda s: s.offset)
    return Lexed(
        "".join(out),
        tuple(strings),
        tuple(line_starts),
        tuple(s.offset for s in strings),
    )
