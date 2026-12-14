"""Data model and vocabulary of `rr map` (provisional v1).

Vocabulary, kept in one place so the report, the docs and the tests agree.

Evidence kinds (static, no execution):

=================  =====================================================================
direct-call        the test (or a helper/fixture it uses) calls a function/class defined
                   in the target's source, resolved through its imports
route-match        the test sends an HTTP request whose method and path match a route
                   decorator in the source; the link is to the route's handler function
transitive-call    the linked function is called (up to a depth limit) by something a
                   direct-call/route-match reached. A may-call over-approximation.
reference          the source symbol is named but not called (passed, stored, patched
                   around). Weak.
patched            the test replaces the symbol (monkeypatch/mock/dependency override).
                   The real code probably does NOT run; calls to it in the same test are
                   downgraded to weak.
import-only        the test module imports the file; nothing says it is used. Weak.
name-heuristic     the test or file name resembles the source name. Never proof.
=================  =====================================================================

Dynamic evidence kind: ``executed-lines`` (line-level execution from coverage.py, per test).
It is not MC/DC and says nothing about assertions.

Strengths (static only): strong > medium > weak > heuristic. A static link is never "proof"
that a test verifies a risk; see docs/how-it-maps-tests.md.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SCHEMA = "rr-test-mapping"
SCHEMA_VERSION = 1
SCHEMA_STATUS = "provisional"

STRENGTHS = ("strong", "medium", "weak", "heuristic")
STRENGTH_RANK = {name: len(STRENGTHS) - i for i, name in enumerate(STRENGTHS)}  # strong=4

KINDS = (
    "direct-call",
    "route-match",
    "transitive-call",
    "reference",
    "patched",
    "import-only",
    "name-heuristic",
)

REACHES = ("body", "helper", "fixture", "module")

NOTICE = (
    "riskrated is an aid for software and operations auditors. These links are discovered, "
    "not asserted: a static link says a test appears to reach code, a dynamic link says lines "
    "ran during the test. Neither says the test checks the risk, and nothing here is a "
    "compliance, certification or regulatory statement. Proposed citations are not evidence."
)

# (file, qualified name); qualified name "" means the module itself.
Symbol = tuple[str, str]


def strength_at_least(strength: str, floor: str) -> bool:
    return STRENGTH_RANK[strength] >= STRENGTH_RANK[floor]


@dataclass(frozen=True, slots=True)
class Link:
    """One piece of static evidence tying a test to a source symbol or file."""

    file: str
    qual: str  # "" = file-level (import-only, name-heuristic on a file)
    kind: str
    strength: str
    reach: str  # body | helper | fixture | module
    detail: str
    via: tuple[str, ...] = ()
    line: int = 0

    def symbol(self) -> Symbol:
        return (self.file, self.qual)

    def sort_key(self) -> tuple[int, str, str, str, int]:
        return (-STRENGTH_RANK[self.strength], self.file, self.qual, self.kind, self.line)


@dataclass(slots=True)
class TestCase:
    """One collected test (pytest) or scenario (manifest layer)."""

    __test__ = False  # not a pytest class

    id: str  # citation-style local id: node id, or scenario name
    layer: str
    kind: str  # "pytest" | "scenario"
    file: str | None
    cls: str | None
    function: str | None
    params: str | None
    line: int | None
    markers: list[dict[str, Any]] = field(default_factory=list)
    fixtures: list[dict[str, Any]] | None = None
    nodeid: str = ""

    def base_id(self) -> str:
        """The node id without its parametrization suffix."""
        if self.params and self.id.endswith(f"[{self.params}]"):
            return self.id[: -(len(self.params) + 2)]
        return self.id
