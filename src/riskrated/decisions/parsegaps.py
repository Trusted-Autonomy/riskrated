"""Parser gaps: places where an analyzer had to change the text it parsed so that a file could be
read at all, and the human must be told. A leaf module.

Today there is one kind: an attribute on a struct-pattern field that the tree-sitter-rust grammar
cannot parse (`analyzer_rust`, `docs/how-it-scans.md` section 7). The analyzer blanks it with
spaces (same byte length, same lines), parses again and reports each blanked attribute here.

An analyzer calls `report`; `collect()` is how a caller (the scan) receives what was reported
while it runs. With no collector active, `report` does nothing, so other readers of Rust source
(impact, the register-scope check) are not affected.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ParserGap:
    path: str  # as the decision ids spell it (relative to the scan root)
    line: int  # 1-based line where the removed attribute starts
    text: str  # the attribute as written, white space collapsed: `#[cfg(windows)]`

    def render(self) -> str:
        return (
            f"{self.path}:{self.line}: attribute {self.text} removed before parsing "
            "(parser gap); the field is still read as part of the pattern"
        )


def summary_line(gaps: list[ParserGap]) -> str | None:
    """`3 attributes stripped from struct patterns in 2 files (grammar gap)`; None when empty."""
    if not gaps:
        return None
    files = len({g.path for g in gaps})
    n = len(gaps)
    return (
        f"{n} attribute{'' if n == 1 else 's'} stripped from struct patterns in "
        f"{files} file{'' if files == 1 else 's'} (grammar gap)"
    )


_SINK: ContextVar[list[ParserGap] | None] = ContextVar("riskrated_parser_gaps", default=None)


@contextmanager
def collect() -> Iterator[list[ParserGap]]:
    """Everything reported inside the block is appended to the yielded list."""
    found: list[ParserGap] = []
    token = _SINK.set(found)
    try:
        yield found
    finally:
        _SINK.reset(token)


def report(gap: ParserGap) -> None:
    sink = _SINK.get()
    if sink is not None:
        sink.append(gap)
