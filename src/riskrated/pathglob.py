"""Project-relative glob matching with `**`, on POSIX-style path strings (stdlib `re` only).

`fnmatch` lets `*` cross `/` and has no `**`; `Path.glob` walks the disk. Callers here match
*names* (a path git printed, a path a register row cites), so this module translates a glob to a
regular expression:

- `*`   any run of characters inside one path segment
- `?`   one character inside one path segment
- `[a-z]` / `[!a-z]`  a character class
- `**/` zero or more whole segments, `/**` everything below, a lone `**` everything

Matching is case-sensitive and never touches the filesystem.
"""

from __future__ import annotations

import re
from functools import lru_cache

from .errors import ConfigError


class GlobError(ConfigError):
    """A glob pattern that does not compile (`[z-a]`). Config validation reports it; a direct call
    to `matches` raises it rather than treating the pattern as one that matches nothing."""

    def __init__(self, pattern: str, reason: str) -> None:
        super().__init__(f"invalid glob pattern {pattern!r}: {reason}")
        self.reason = reason

# Token kinds. A pattern compiles to a flat tuple of (kind, arg) tokens and is matched with a
# position-set pass over the path, so a hostile pattern costs O(tokens x path length): there is no
# backtracking to blow up on stacked `**`.
_LIT = 0  # one literal character
_ONE = 1  # `?`: one character that is not `/`
_CLASS = 2  # `[...]`: one character the compiled class accepts
_STAR = 3  # `*`: any run of characters that are not `/`
_SEGS = 4  # `**/`: zero or more whole non-empty segments, each ending in `/`
_REST = 5  # `**` not followed by `/`: any run of characters except a newline

_Token = tuple[int, str | re.Pattern[str] | None]


@lru_cache(maxsize=256)
def _compile(pattern: str) -> tuple[_Token, ...]:
    out: list[_Token] = []

    def push(token: _Token) -> None:
        # Runs of `*`, of `**/` and of `**` mean the same as one: collapse them.
        if token[0] in (_STAR, _SEGS, _REST) and out and out[-1] == token:
            return
        out.append(token)

    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "*":
            if pattern.startswith("**", i):
                end = i + 2
                if end < n and pattern[end] == "/":
                    push((_SEGS, None))
                    i = end + 1
                else:
                    push((_REST, None))
                    i = end
                continue
            push((_STAR, None))
        elif ch == "?":
            push((_ONE, None))
        elif ch == "[":
            close = pattern.find("]", i + 2)
            if close == -1:
                push((_LIT, ch))
            else:
                body = pattern[i + 1:close]
                if body.startswith("!"):
                    body = "^" + body[1:]
                try:
                    cls = re.compile("[" + body.replace("\\", "\\\\") + "]")
                except re.error as exc:
                    raise GlobError(pattern, str(exc)) from exc
                push((_CLASS, cls))
                i = close
        else:
            push((_LIT, ch))
        i += 1
    return tuple(out)


def _match(tokens: tuple[_Token, ...], path: str) -> bool:
    n = len(path)
    reach = [False] * (n + 1)
    reach[0] = True
    next_slash: list[int] | None = None
    for kind, arg in tokens:
        nxt = [False] * (n + 1)
        if kind == _LIT:
            for p in range(n):
                if reach[p] and path[p] == arg:
                    nxt[p + 1] = True
        elif kind == _ONE:
            for p in range(n):
                if reach[p] and path[p] != "/":
                    nxt[p + 1] = True
        elif kind == _CLASS:
            assert isinstance(arg, re.Pattern)
            for p in range(n):
                if reach[p] and arg.fullmatch(path[p]):
                    nxt[p + 1] = True
        elif kind == _STAR or kind == _REST:
            stop = "/" if kind == _STAR else "\n"
            nxt[0] = reach[0]
            for p in range(1, n + 1):
                nxt[p] = reach[p] or (nxt[p - 1] and path[p - 1] != stop)
        else:  # _SEGS
            if next_slash is None:
                next_slash = [-1] * (n + 1)
                last = -1
                for p in range(n, -1, -1):
                    if p < n and path[p] == "/":
                        last = p
                    next_slash[p] = last
            for p in range(n + 1):
                if reach[p]:
                    nxt[p] = True
                if nxt[p] and p < n and path[p] != "/":
                    q = next_slash[p]
                    if q != -1:
                        nxt[q + 1] = True
        reach = nxt
        if not any(reach):
            return False
    return reach[n]


def normalize(path: str) -> str:
    """POSIX form without a leading `./`."""
    text = path.replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    return text


def matches(path: str, pattern: str) -> bool:
    return _match(_compile(normalize(pattern)), normalize(path))


def matches_any(path: str, patterns: tuple[str, ...] | list[str]) -> bool:
    return any(matches(path, pattern) for pattern in patterns)


def validate(pattern: str) -> str | None:
    """None when the pattern compiles, else the reason it does not."""
    try:
        _compile(normalize(pattern))
    except GlobError as exc:
        return exc.reason
    return None
