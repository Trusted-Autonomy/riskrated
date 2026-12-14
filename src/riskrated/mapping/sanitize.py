"""Make a message from a child process or an exception safe to put in a report.

Reports are written to files that get committed and shared. A traceback or a log line can carry
absolute paths (the user's home, the temp sandbox, the interpreter) and values of environment
variables (tokens, connection strings). So a report only ever gets *one* line, with the known roots
replaced by placeholders, every other absolute path replaced, and every environment value of six
characters or more replaced. Raw log tails are never embedded.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from pathlib import Path

MAX_LEN = 300
MIN_ENV_VALUE = 6
_ABS_PATH = re.compile(r"(?<![\w:/.>])(?:[A-Za-z]:\\|/)[^\s'\",;)\]}>]+")


def _variants(path: Path) -> list[str]:
    out = {str(path)}
    try:
        out.add(str(path.resolve()))
    except OSError:
        pass
    return sorted(out, key=len, reverse=True)


def clean(
    text: object,
    roots: Mapping[str, Path] | None = None,
    env: Mapping[str, str] | None = None,
) -> str:
    """One sanitized line: first non-empty line of `text`, paths and env values replaced."""
    lines = [ln.strip() for ln in str(text).splitlines() if ln.strip()]
    line = lines[0] if lines else ""
    for label, root in (roots or {}).items():
        for variant in _variants(root):
            line = line.replace(variant, f"<{label}>")
    values = [v for v in (os.environ if env is None else env).values() if len(v) >= MIN_ENV_VALUE]
    for value in sorted(set(values), key=len, reverse=True):
        line = line.replace(value, "<env>")
    line = _ABS_PATH.sub("<path>", line)
    if len(line) > MAX_LEN:
        line = line[: MAX_LEN - 3] + "..."
    return line


def exception_line(exc: BaseException, roots: Mapping[str, Path] | None = None) -> str:
    """`ExceptionType: sanitized first line` for an exception raised in riskrated itself."""
    return f"{type(exc).__name__}: {clean(exc, roots)}".rstrip(": ")
