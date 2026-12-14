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


@lru_cache(maxsize=256)
def _compile(pattern: str) -> re.Pattern[str]:
    out: list[str] = []
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "*":
            if pattern.startswith("**", i):
                end = i + 2
                if end < n and pattern[end] == "/":
                    out.append("(?:[^/]+/)*")
                    i = end + 1
                else:
                    out.append(".*")
                    i = end
                continue
            out.append("[^/]*")
        elif ch == "?":
            out.append("[^/]")
        elif ch == "[":
            close = pattern.find("]", i + 2)
            if close == -1:
                out.append(re.escape(ch))
            else:
                body = pattern[i + 1:close]
                if body.startswith("!"):
                    body = "^" + body[1:]
                out.append("[" + body.replace("\\", "\\\\") + "]")
                i = close
        else:
            out.append(re.escape(ch))
        i += 1
    return re.compile("".join(out) + r"\Z")


def normalize(path: str) -> str:
    """POSIX form without a leading `./`."""
    text = path.replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    return text


def matches(path: str, pattern: str) -> bool:
    return _compile(normalize(pattern)).match(normalize(path)) is not None


def matches_any(path: str, patterns: tuple[str, ...] | list[str]) -> bool:
    return any(matches(path, pattern) for pattern in patterns)


def validate(pattern: str) -> str | None:
    """None when the pattern compiles, else the reason it does not."""
    try:
        _compile(normalize(pattern))
    except re.error as exc:
        return str(exc)
    return None
