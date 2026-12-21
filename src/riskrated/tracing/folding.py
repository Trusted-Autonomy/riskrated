"""What a tracer needs to know about literal operands the scan folded out of a decision.

The probes observe every operand in the source, literal ones included. The lock, though, models the
decision over the conditions that are left. A tracer therefore binds each source operand either to
one of the lock's conditions or to a folded literal (a leaf with a constant value and no condition);
the gate then projects each observation onto the remaining conditions (`gap.event_to_vector`).

Everything is derived from the record the scan stores: `Decision.folded` (`"<text> = true"` per
removed literal) and the same `fold.fold_expression` the analyzers used. A stale lock, or a
source that no longer folds the same way, therefore fails the `source_hash` comparison as drift; it
is never projected.
"""

from __future__ import annotations

from riskrated.decisions.fold import SWALLOWED, fold_expression
from riskrated.decisions.ir import Decision, Expr, expression_hash, normalize
from riskrated.tracing.plan import Leaf, Untraceable

CONST_PREFIX = "="  # an id no condition can have: marks a folded literal in a rebuilt expression


def parse_folded(descriptors: tuple[str, ...]) -> dict[str, bool]:
    """`"<normalized text> = true"` per literal -> {text: value}. A swallowed operand
    (`"<text> = swallowed"`) is in the hash but is not a literal: it is left out."""
    out: dict[str, bool] = {}
    for item in descriptors:
        text, sep, verdict = item.rpartition(" = ")
        if sep and verdict == SWALLOWED:
            continue
        if not sep or verdict not in ("true", "false"):
            raise Untraceable(f"unreadable folded-operand record {item!r} in the lock")
        out[text] = verdict == "true"
    return out


class Folding:
    """The condition (or folded literal) every source operand of one decision belongs to."""

    def __init__(self, decision: Decision) -> None:
        self.decision = decision
        self.consts = parse_folded(decision.folded)
        self.by_text: dict[str, str] = {c.normalized: c.id for c in decision.conditions}
        for text in self.consts:
            self.by_text[text] = CONST_PREFIX + text
        self.default_id: str | None = None

    def cond(self, text: str) -> str | None:
        """The id for an operand's normalized text; a literal gets a `CONST_PREFIX` id."""
        return self.by_text.get(text)

    def consistent(self) -> bool:
        """Does the folded record agree with `source_hash`? (For a tracer that compares the
        decision with a fresh analysis instead of re-reading the expression itself.)"""
        d = self.decision
        if not self.consts:
            return True
        return expression_hash(d.expression, d.texts, d.folded) == d.source_hash

    def reproduces(self, rebuilt: Expr) -> bool:
        """Does the expression read from the source (over `cond` ids) hash to the lock's hash?
        With folded literals it is folded first, exactly as the analyzer did."""
        d = self.decision
        if not self.consts:
            return expression_hash(rebuilt, d.texts) == d.source_hash
        consts = {CONST_PREFIX + t: v for t, v in self.consts.items()}
        folded, default = fold_expression(
            normalize(rebuilt), consts, value_select=d.value_select
        )
        if isinstance(folded, bool):
            return False
        self.default_id = default
        return expression_hash(folded, d.texts, d.folded) == d.source_hash

    def leaf(self, pos: int, cond: str, text: str) -> Leaf:
        if cond.startswith(CONST_PREFIX):
            const = self.consts[cond[len(CONST_PREFIX) :]]
            return Leaf(pos, "", text, const, cond == self.default_id)
        return Leaf(pos, cond, text)

    def untraceable_text(self, text: str) -> Untraceable:
        extra = (
            " (a literal folded away with the operand it swallowed, such as `b or true` inside an "
            "`and`, is not traced: the operand is in no condition of the lock)"
            if self.consts
            else ""
        )
        return Untraceable(f"condition `{text}` is not one of the lock's conditions{extra}")

