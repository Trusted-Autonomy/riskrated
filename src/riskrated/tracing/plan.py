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


class Untraceable(Exception):
    """A decision cannot be traced faithfully; the message is shown in the report."""


# A positions tree: ["c", pos] | ["not", t] | ["and", [t...]] | ["or", [t...]] over leaf positions
# (left-to-right source order). It is *not* normalized: it follows the real evaluation structure.
PosTree = list[Any]


@dataclass(frozen=True, slots=True)
class Leaf:
    pos: int
    cond: str
    text: str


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
            "leaves": [{"pos": x.pos, "cond": x.cond, "text": x.text} for x in self.leaves],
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
            leaves=tuple(
                Leaf(int(x["pos"]), str(x["cond"]), str(x["text"])) for x in data["leaves"]
            ),
            tree=list(data["tree"]),
        )


@dataclass(slots=True)
class RewriteResult:
    source: str
    plans: list[DecisionPlan] = field(default_factory=list)
    untraceable: dict[str, str] = field(default_factory=dict)  # decision id -> reason
