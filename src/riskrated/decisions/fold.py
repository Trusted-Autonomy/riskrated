"""Constant-fold literal operands out of a decision, and build its `Condition` list.

An operand that is a true literal (``''``, ``0``, ``null``, ``true``, ``[]``, an f-string with no
``{}``) has a value that is known before the program runs. Left in the expression it produces
vectors no test can reach (``x ?? ''`` modelled as ``A or B`` with ``B = '' != null``: B is never
false, so the vector ``FF`` is listed and required). This module removes such operands.

What is folded is decided by each analyzer from its own syntax tree (`LeafFacts.const`: the
condition's value, under that language's truthiness rules, or None when it is not a literal).
Nothing but a literal is ever folded: not an identifier, a constant by name, a call or a member
access. This module only simplifies the boolean tree.

Rules (`x` any other operand):

* ``x and True`` is ``x``; ``x and False`` is False; ``x or False`` is ``x``; ``x or True`` is True;
  ``not True`` is False.
* A value-selecting decision (``a ?? ''``, ``a || []``, ``x = a or {}``) whose LAST operand is a
  literal that always selects is a default: the operand is dropped instead of pinning the
  outcome True, and the decision is modelled on whether a real operand was selected.
* The remaining conditions are re-lettered A, B, ... in source order. A decision left with one
  condition stays a decision (2 vectors, 1 pair).
* An operand that a deciding literal swallows (``b`` in ``a and (b or True)``) leaves no condition,
  so its text is recorded in `Built.folded` as ``"<text> = swallowed"``: it is part of the hash, and
  editing the dead operand (``token`` to ``is_admin(user)``) changes it. A tracer never maps an
  observed operand to it (the operand is in no condition of the lock, so it is untraceable).
* If the literals decide the whole expression, nothing is folded: the caller reports the decision
  unanalyzable with `Built.constant` as the reason (the outcome never varies), keeping the
  original expression, conditions and hash.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from riskrated.decisions.ir import (
    And,
    Cond,
    Condition,
    Expr,
    Not,
    OperandTest,
    Or,
    condition_label,
    leaf_occurrences,
    normalize,
)

SWALLOWED = "swallowed"  # the verdict word of a `Built.folded` descriptor for a dead operand


def is_swallowed(descriptor: str) -> bool:
    return descriptor.endswith(f" = {SWALLOWED}")


@dataclass(frozen=True, slots=True)
class LeafFacts:
    """What an analyzer knows about one distinct condition (keyed by its normalized text)."""

    text: str
    count: int
    const: bool | None = None
    reads: tuple[str, ...] | None = None
    unread: str = ""
    test: OperandTest | None = None


def facts_of(leaf: object, text: str, count: int) -> LeafFacts:
    """`LeafFacts` from an analyzer's raw leaf (its `const`, `reads`, `unread` and `test`
    attributes)."""
    return LeafFacts(
        text,
        count,
        getattr(leaf, "const", None),
        getattr(leaf, "reads", None),
        getattr(leaf, "unread", ""),
        getattr(leaf, "test", None),
    )


@dataclass(frozen=True, slots=True)
class Built:
    expression: Expr
    conditions: tuple[Condition, ...]
    folded: tuple[str, ...]
    notes: tuple[str, ...]
    constant: bool | None  # set only when the literals decide the whole expression


def _fold(expr: Expr, consts: Mapping[str, bool]) -> Expr | bool:
    if isinstance(expr, Cond):
        return consts.get(expr.id, expr)
    if isinstance(expr, Not):
        inner = _fold(expr.child, consts)
        return (not inner) if isinstance(inner, bool) else Not(inner)
    is_and = isinstance(expr, And)
    kept: list[Expr] = []
    for child in expr.children:
        got = _fold(child, consts)
        if isinstance(got, bool):
            if got is (not is_and):  # False under `and`, True under `or`: decides the whole
                return got
            continue  # True under `and`, False under `or`: no effect
        kept.append(got)
    if not kept:
        return is_and
    if len(kept) == 1:
        return kept[0]
    return And(tuple(kept)) if is_and else Or(tuple(kept))


def fold_expression(
    expr: Expr, consts: Mapping[str, bool], *, value_select: bool
) -> tuple[Expr | bool, str | None]:
    """The folded, normalized expression (or the constant the literals decide), and the id of the
    literal default that was dropped, if any. `expr` is normalized; `consts` maps the ids of the
    literal conditions to their value. The scan and the tracers both call this, so a tracer
    rebuilds exactly the expression the scan hashed."""
    default: str | None = None
    work: Expr = expr
    if (
        value_select
        and isinstance(expr, Or)
        and isinstance(expr.children[-1], Cond)
        and consts.get(expr.children[-1].id) is True
    ):
        default = expr.children[-1].id
        work = Or(expr.children[:-1]) if len(expr.children) > 2 else expr.children[0]
    folded_expr = _fold(work, consts)
    if isinstance(folded_expr, bool):
        return folded_expr, default
    return normalize(folded_expr), default


def _relabel(expr: Expr, rename: Mapping[str, str]) -> Expr:
    if isinstance(expr, Cond):
        return Cond(rename[expr.id])
    if isinstance(expr, Not):
        return Not(_relabel(expr.child, rename))
    kids = tuple(_relabel(c, rename) for c in expr.children)
    return And(kids) if isinstance(expr, And) else Or(kids)


def _verdict(value: bool) -> str:
    return "true" if value else "false"


def build(
    expr: Expr,
    ids: Mapping[str, str],
    leaves: Mapping[str, LeafFacts],
    *,
    value_select: bool,
) -> Built:
    """`ids` maps each normalized condition text to its id (insertion order = first occurrence);
    `leaves` has the facts per normalized text; `expr` is already normalized."""
    by_id = {ids[n]: n for n in leaves}
    all_conditions = tuple(
        Condition(ids[n], f.text, n, f.count, f.reads, f.unread, f.test) for n, f in leaves.items()
    )
    consts = {ids[n]: f.const for n, f in leaves.items() if f.const is not None}
    if not consts:
        return Built(expr, all_conditions, (), (), None)

    outcome, default_id = fold_expression(expr, consts, value_select=value_select)
    if isinstance(outcome, bool):
        return Built(expr, all_conditions, (), (), outcome)
    default = by_id[default_id] if default_id is not None else None
    folded_expr = outcome
    occurrences = leaf_occurrences(folded_expr)
    survivors = [n for n in leaves if ids[n] in occurrences]
    # everything removed, in source order: literal operands (and the default, if any)
    gone = [n for n in leaves if ids[n] in consts]
    const_descriptors = tuple(f"{n} = {_verdict(bool(consts[ids[n]]))}" for n in gone)
    # operands that neither survive nor are literals: a deciding literal removed them with it
    swallowed = [n for n in leaves if ids[n] not in occurrences and ids[n] not in consts]
    descriptors = (*const_descriptors, *(f"{n} = {SWALLOWED}" for n in swallowed))
    rename = {ids[n]: condition_label(k) for k, n in enumerate(survivors)}
    relabeled = _relabel(folded_expr, rename)
    conditions = tuple(
        Condition(
            rename[ids[n]],
            leaves[n].text,
            n,
            occurrences[ids[n]],
            leaves[n].reads,
            leaves[n].unread,
            leaves[n].test,
        )
        for n in survivors
    )
    notes: list[str] = []
    if default is not None:
        notes.append(
            f"constant folded: literal default `{leaves[default].text}` removed: it is always the "
            "value when no other operand is selected, so T means a real operand was selected and "
            "F means the default was used"
        )
    others = [d for n, d in zip(gone, const_descriptors, strict=True) if n != default]
    if others:
        notes.append(
            "constant folded: literal operand(s) removed from the expression: "
            + ", ".join(f"`{d}`" for d in others)
            + ". A literal is read with the language's own truth rules; vectors that needed it to "
            "change are not listed"
        )
    if swallowed:
        notes.append(
            "constant folded: operand(s) removed together with the literal that decides their "
            "branch: " + ", ".join(f"`{n}`" for n in swallowed) + ". They never affect the "
            "outcome, but their text is part of the hash"
        )
    return Built(relabeled, conditions, descriptors, tuple(notes), None)


def constant_reason(built: Built, leaves: Mapping[str, LeafFacts]) -> str:
    """Why a decision whose outcome the literals fix is not analyzed."""
    assert built.constant is not None
    literal = [
        f"`{n}` = {_verdict(bool(f.const))}" for n, f in leaves.items() if f.const is not None
    ]
    return (
        "constant after folding literal operand(s) "
        + ", ".join(literal)
        + f": the outcome is always {_verdict(built.constant)}, so no vector varies it "
        "(dead or deactivated code, or a placeholder condition)"
    )
