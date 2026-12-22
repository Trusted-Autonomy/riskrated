"""Language-neutral instrumentation plan types shared by every tracer (provisional v1).

A tracer's `rewrite` returns a `RewriteResult`: the instrumented source, one `DecisionPlan` per
decision it instrumented, and a reason for every decision it could not. `plan.json` in the evidence
directory is the list of `DecisionPlan.to_json()` documents; the gate replays recorded observations
against `DecisionPlan.tree` and `leaves`, so a plan is the contract between a tracer and the gate.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

# Stable machine codes for the untraceable reasons a disposition may answer. Only these are ever
# waivable; every other reason has no code and the gate refuses a waiver for it.
DATABASE_EVALUATED = "database-evaluated"


class Untraceable(Exception):
    """A decision cannot be traced faithfully; the message is shown in the report.

    `code` is set only for a reason with a stable machine code (see `DATABASE_EVALUATED`); the
    gate decides on the code, never on the message text."""

    def __init__(self, message: str, code: str | None = None) -> None:
        super().__init__(message)
        self.code = code


# A positions tree: ["c", pos] | ["not", t] | ["and", [t...]] | ["or", [t...]] over leaf positions
# (left-to-right source order). It is *not* normalized: it follows the real evaluation structure.
PosTree = list[Any]


@dataclass(frozen=True, slots=True)
class Leaf:
    """One probed operand. A literal operand the scan folded out of the decision has no condition
    (`cond` is empty) and carries its constant value in `const`; `default` marks the literal
    default of a value-select (`a ?? ''`), which the scan modelled as "no operand was selected"."""

    pos: int
    cond: str
    text: str
    const: bool | None = None
    default: bool = False

    def to_json(self) -> dict[str, Any]:
        doc: dict[str, Any] = {"pos": self.pos, "cond": self.cond, "text": self.text}
        if self.const is not None:
            doc["const"] = self.const
        if self.default:
            doc["default"] = True
        return doc

    @staticmethod
    def from_json(data: Mapping[str, Any]) -> Leaf:
        const = data.get("const")
        return Leaf(
            int(data["pos"]),
            str(data["cond"]),
            str(data["text"]),
            None if const is None else bool(const),
            bool(data.get("default", False)),
        )


@dataclass(frozen=True, slots=True)
class DecisionPlan:
    k: int
    decision_id: str
    path: str
    source_hash: str
    context: str
    leaves: tuple[Leaf, ...]
    tree: PosTree
    # Where the probes of this decision live in the instrumented file: lines `line_start..line_end`
    # (1-based, inclusive; probe insertion never adds a newline). `file` is sandbox-relative POSIX
    # and is filled in by the runner. A runtime should refuse any probe call that does not come from
    # inside this span of this file, when its language lets it tell (the Python runtime checks the
    # caller frame, so a test that calls the runtime directly is rejected).
    line_start: int = 0
    line_end: int = 0
    file: str = ""

    def to_json(self) -> dict[str, Any]:
        return {
            "k": self.k,
            "decision_id": self.decision_id,
            "path": self.path,
            "file": self.file,
            "line_start": self.line_start,
            "line_end": self.line_end,
            "source_hash": self.source_hash,
            "context": self.context,
            "leaves": [x.to_json() for x in self.leaves],
            "tree": self.tree,
        }

    @staticmethod
    def from_json(data: Mapping[str, Any]) -> DecisionPlan:
        return DecisionPlan(
            k=int(data["k"]),
            decision_id=str(data["decision_id"]),
            path=str(data["path"]),
            file=str(data["file"]),
            line_start=int(data["line_start"]),
            line_end=int(data["line_end"]),
            source_hash=str(data["source_hash"]),
            context=str(data["context"]),
            leaves=tuple(Leaf.from_json(x) for x in data["leaves"]),
            tree=list(data["tree"]),
        )


@dataclass(slots=True)
class RewriteResult:
    source: str
    plans: list[DecisionPlan] = field(default_factory=list)
    untraceable: dict[str, str] = field(default_factory=dict)  # decision id -> reason
    untraceable_codes: dict[str, str] = field(default_factory=dict)  # decision id -> machine code
