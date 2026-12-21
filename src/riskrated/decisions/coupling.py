"""Coupling classification and vector feasibility (plan 02 section 4, task T7).

For Python and Rust the IR stores each condition's *normalized Python text*; this module re-parses
it to see what each condition is "about". Classes (a decision gets the most severe one that
applies):

1. ``uncoupled``                 nothing shared between conditions
2. ``identical-condition-repeat`` the same normalized condition occurs more than once
3. ``shared-variable``           two conditions mention the same variable (or one dereferences
                                 another's operand, the classic ``x is None or x.attr`` guard)
4. ``value-coupled``             conditions constrain each other: same operand compared with
                                 constants (``x > 5 and x < 3``), complementary tests
                                 (``x > 0 or x <= 0``, ``x or not x``), or the same pair of operands
                                 compared twice (``a < b or a >= b``). Found by *same-operand
                                 comparison analysis* only.
5. ``unknown``                  at least one condition could not be read by its language's reader
                                 (`Condition.unread`, or text Python cannot parse when the
                                 analyzer supplied no reads). Independence is then not
                                 established. Only said for decisions with two or more conditions.

"Mentions the same variable" uses `Condition.reads` (see ``reads.py``) when the analyzer supplied
it, else the names in the Python parse of the condition text. Aliasing is not modelled.

Feasibility per vector: only conditions that are *evaluated* in the vector (T or F) constrain it;
unevaluated ones (U) impose nothing. Verdicts:

* ``infeasible-by-coupling``  proven contradictory (with the constraint named);
* ``unknown``                 not proven either way (e.g. a relation between two terms that are
                              each also constrained elsewhere, ordering over non-numeric constants,
                              or satisfiable only by non-integer values);
* ``feasible``                no contradiction found by the analysis above. This is *absence of a
                              recognized contradiction*, not a reachability proof: nothing here
                              sees constraints that live outside the expression, or arbitrary
                              function calls. Calls are treated as pure and deterministic (so two
                              textually identical calls are one operand).

Numbers are modeled as reals unless every numeric constant is an integer, in which case an integer
witness is required for ``feasible`` and a real-only witness gives ``unknown``.

No total order is assumed (review item 6). Operands may be unordered (NaN, partial orders, sets
under
``<=``): ``a < b or a >= b`` can be F/F, so that vector is ``unknown`` ("satisfiable only if the
operands can be unordered"), not infeasible; so is ``x > 5 or x <= 5`` (NaN). Only contradictions
that hold even for unordered operands are ``infeasible-by-coupling`` (``a < b and a >= b``,
``a == b and a != b``, ``x > 5 and x < 3``). ``is`` / ``is not`` are object identity, never ``==``:
they are related only to each other (``a is b and a is not b``) and, against the singletons
None/True/False, to ``x == c`` through the value ``c`` itself (``x is None and x == 5`` is
contradictory, ``a is not b and a == b`` is not: equal lists are distinct objects). Identity tests
against other constants are opaque. ``==`` is assumed well behaved (reflexive, ``!=`` its
complement);
a custom ``__eq__`` / ``__ne__`` / ``__bool__`` is invisible here.

TypeScript / JavaScript. The analyzer supplies each condition's structural reading
(`Condition.test`, an `OperandTest`) instead of text, because JavaScript's ``==``, ``<`` and
``typeof`` are not Python's. Feasibility is then decided by ``jsvalues``: a finite pool of
candidate values covering every equivalence class of the ECMAScript operators involved (numbers,
NaN, +-0, strings that do and do not convert, bigints, symbols, ``undefined``, ``null``, objects
and functions with primitive conversions), evaluated with the spec's exact comparison algorithms.
A vector is ``infeasible-by-coupling`` only when no candidate satisfies it. Reading the same
operand twice is assumed to give the same value (no side-effecting getters, ``valueOf`` or
proxies), and a condition that calls, awaits, assigns, or updates ends the stretch in which
operand names are the same value. A TypeScript condition never falls back to the Python reading.
"""

from __future__ import annotations

import ast
import math
import warnings
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from itertools import combinations, product

from riskrated.decisions.ir import (
    COUPLING_CLASSES,
    COUPLING_IDENTICAL,
    COUPLING_SHARED,
    COUPLING_UNKNOWN,
    COUPLING_VALUE,
    Condition,
    OperandTest,
)
from riskrated.decisions.jsvalues import term_feasible as js_term_feasible
from riskrated.decisions.solver import Feasibility, FeasibilityFn, Vector

_NOT_CONST = object()
_ORDERING = {"<", "<=", ">", ">="}
_FLIP = {
    "<": ">",
    "<=": ">=",
    ">": "<",
    ">=": "<=",
    "==": "==",
    "!=": "!=",
    "is": "is",
    "is not": "is not",
}
_OP_TEXT: dict[type[ast.cmpop], str] = {
    ast.Eq: "==",
    ast.NotEq: "!=",
    ast.Lt: "<",
    ast.LtE: "<=",
    ast.Gt: ">",
    ast.GtE: ">=",
    ast.Is: "is",
    ast.IsNot: "is not",
    ast.In: "in",
    ast.NotIn: "not in",
}
# Relation between two operands a, b as a set of possible states. "?" is *unordered*: neither
# a < b, a == b nor a > b (NaN, partial orders, sets under <=). Trichotomy is NOT assumed.
_STATES = frozenset("<=>?")
_REL_SET = {
    "<": frozenset("<"),
    "<=": frozenset("<="),
    ">": frozenset(">"),
    ">=": frozenset(">="),
    "==": frozenset("="),
    "!=": frozenset("<>?"),
}
_FLIP_STATE = {"<": ">", ">": "<", "=": "=", "?": "?"}


class _Other:
    """A value that equals nothing but itself; orders against nothing."""

    def __init__(self, truthy: bool) -> None:
        self.truthy = truthy

    def __bool__(self) -> bool:
        return self.truthy

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<other truthy={self.truthy}>"


def _literal(node: ast.expr) -> object:
    try:
        value = ast.literal_eval(node)
    except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
        return _NOT_CONST
    scalar = (int, float, str, bytes, bool, type(None))
    if isinstance(value, scalar):
        return value
    if isinstance(value, tuple | list | set | frozenset) and all(
        isinstance(v, scalar) for v in value
    ):
        return tuple(value)
    return _NOT_CONST


@dataclass(frozen=True, slots=True)
class Atom:
    """What one condition is about. `kind` is ``const`` (term vs constant), ``truthy`` (bare
    term), ``relation`` (term vs term) or ``opaque``."""

    kind: str
    negated: bool  # leading `not`s, parity
    term: str = ""
    op: str = ""
    const: object = None
    left: str = ""
    right: str = ""
    names: frozenset[str] = frozenset()
    derefs: frozenset[str] = frozenset()
    null_test: str = ""  # "is-none" | "not-none" | "" (only for term vs None)
    parsed: bool = True  # False: the text is not Python, so `names` is empty because unread
    test: OperandTest | None = None  # the analyzer's own reading (JS semantics), not Python text


def _names(node: ast.AST) -> frozenset[str]:
    call_funcs = {
        id(n.func)
        for n in ast.walk(node)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
    }
    return frozenset(
        n.id for n in ast.walk(node) if isinstance(n, ast.Name) and id(n) not in call_funcs
    )


def _derefs(node: ast.AST) -> frozenset[str]:
    bases: set[str] = set()
    for n in ast.walk(node):
        if isinstance(n, ast.Attribute | ast.Subscript):
            cur: ast.expr = n.value
            while True:
                bases.add(ast.unparse(cur))
                if isinstance(cur, ast.Attribute | ast.Subscript):
                    cur = cur.value
                else:
                    break
    return frozenset(bases)


def atom_of(normalized: str) -> Atom:
    try:
        # Non-Python condition text (`-1isize`, `0x1fif`) makes the compiler warn on stderr; the
        # text is opaque to this analysis, not a mistake in the scanned source.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            body = ast.parse(normalized, mode="eval").body
    except (SyntaxError, RecursionError, MemoryError, ValueError):
        return Atom("opaque", False, parsed=False)
    negated = False
    while isinstance(body, ast.UnaryOp) and isinstance(body.op, ast.Not):
        negated = not negated
        body = body.operand
    names, derefs = _names(body), _derefs(body)
    if isinstance(body, ast.Compare) and len(body.ops) == 1:
        op = _OP_TEXT.get(type(body.ops[0]))
        left, right = body.left, body.comparators[0]
        if op in ("in", "not in"):
            const = _literal(right)
            if const is not _NOT_CONST and isinstance(const, tuple):
                return Atom(
                    "const", negated, ast.unparse(left), op, const, names=names, derefs=derefs
                )
            return Atom("opaque", negated, names=names, derefs=derefs)
        if op is not None:
            lc, rc = _literal(left), _literal(right)
            is_identity = isinstance(body.ops[0], ast.Is | ast.IsNot)
            if is_identity and (lc is not _NOT_CONST) != (rc is not _NOT_CONST):
                # `is` is object identity, not ==; only the singletons None/True/False are modeled
                singleton = lc if lc is not _NOT_CONST else rc
                if not (singleton is None or isinstance(singleton, bool)):
                    return Atom("opaque", negated, names=names, derefs=derefs)
            if rc is not _NOT_CONST and not isinstance(rc, tuple) and lc is _NOT_CONST:
                null = ""
                if rc is None and op in ("==", "!=", "is", "is not"):
                    null = "is-none" if op in ("==", "is") else "not-none"
                return Atom(
                    "const",
                    negated,
                    ast.unparse(left),
                    op,
                    rc,
                    names=names,
                    derefs=derefs,
                    null_test=null,
                )
            if lc is not _NOT_CONST and not isinstance(lc, tuple) and rc is _NOT_CONST:
                null = ""
                if lc is None and op in ("==", "!=", "is", "is not"):
                    null = "is-none" if op in ("==", "is") else "not-none"
                return Atom(
                    "const",
                    negated,
                    ast.unparse(right),
                    _FLIP[op],
                    lc,
                    names=names,
                    derefs=derefs,
                    null_test=null,
                )
            if lc is _NOT_CONST and rc is _NOT_CONST:
                return Atom(
                    "relation",
                    negated,
                    op=op,
                    left=ast.unparse(left),
                    right=ast.unparse(right),
                    names=names,
                    derefs=derefs,
                )
        return Atom("opaque", negated, names=names, derefs=derefs)
    if isinstance(body, ast.Constant):
        return Atom("opaque", negated)
    return Atom("truthy", negated, ast.unparse(body), names=names, derefs=derefs)


# Term-vs-term operators of an analyzer-supplied test, as the relation model below knows them:
# ordering stays ordering; strict equality is its own family (`is`); loose equality another, because
# JavaScript's `==` coerces and does not line up with `<=` (`null >= 0` but `null != 0`).
_JS_RELATION_OP = {
    "<": "<",
    "<=": "<=",
    ">": ">",
    ">=": ">=",
    "===": "is",
    "!==": "is not",
    "==": "js==",
    "!=": "js!=",
}


def _test_atom(test: OperandTest) -> Atom:
    if test.kind in ("const", "typeof"):
        return Atom("const", False, test.term, test.op, test.const, test=test)
    if test.kind == "truthy":
        return Atom("truthy", False, test.term, test=test)
    if test.kind == "relation":
        return Atom(
            "relation",
            False,
            op=_JS_RELATION_OP[test.op],
            left=test.left,
            right=test.right,
            test=test,
        )
    return Atom("opaque", False, test=test)


def atom_for(cond: Condition) -> Atom:
    """What `cond` is about: the analyzer's own structural reading when it supplied one (it is
    never second-guessed by parsing text under another language's rules), else the Python parse
    of its normalized text."""
    if cond.test is not None:
        return _test_atom(cond.test)
    return atom_of(cond.normalized)


# --------------------------------------------------------------------------------------------
# Constraint satisfaction over one term
# --------------------------------------------------------------------------------------------


def _is_number(value: object) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)


def _holds(atom: Atom, candidate: object) -> bool | None:
    """Truth of the *un-negated* test for a candidate value; None when undefined (would raise)."""
    if atom.kind == "truthy":
        return bool(candidate)
    op, const = atom.op, atom.const
    if op in ("in", "not in"):
        assert isinstance(const, tuple)
        found = any(candidate == c for c in const)
        return found if op == "in" else not found
    if op in ("is", "is not"):
        same = candidate is const
        return same if op == "is" else not same
    if op == "==":
        return bool(candidate == const)
    if op == "!=":
        return bool(candidate != const)
    both_numbers = _is_number(candidate) and _is_number(const)
    both_text = isinstance(candidate, str) and isinstance(const, str)
    if not (both_numbers or both_text):
        return None
    a: object = candidate
    b: object = const
    if op == "<":
        return bool(a < b)  # type: ignore[operator]
    if op == "<=":
        return bool(a <= b)  # type: ignore[operator]
    if op == ">":
        return bool(a > b)  # type: ignore[operator]
    return bool(a >= b)  # type: ignore[operator]


def _candidates(atoms: Sequence[Atom]) -> list[object]:
    consts: list[object] = []
    for atom in atoms:
        if atom.kind != "const":
            continue
        if isinstance(atom.const, tuple) and atom.op in ("in", "not in"):
            consts.extend(atom.const)
        else:
            consts.append(atom.const)
    cands: list[object] = list(consts)
    nums = sorted({c for c in consts if _is_number(c)})  # type: ignore[type-var]
    if nums:
        cands.extend([nums[0] - 1, nums[-1] + 1, nums[0] - 0.5, nums[-1] + 0.5])  # type: ignore[operator]
        for c in nums:
            if isinstance(c, int):
                cands.extend([c - 1, c + 1])
        for lo, hi in zip(nums, nums[1:], strict=False):
            cands.append((lo + hi) / 2)  # type: ignore[operator]
            if isinstance(lo, int) and isinstance(hi, int) and hi - lo >= 2:
                cands.append(lo + 1)
    if any(a.kind == "truthy" for a in atoms) or nums:
        cands.append(0)
    if nums:
        cands.append(math.nan)  # unordered: every ordering test is False, == is False
    cands.extend([_Other(True), _Other(False)])
    return cands


def _term_feasible(
    items: Sequence[tuple[str, Atom, bool]],
) -> tuple[Feasibility, str]:
    """`items`: (condition label, atom, required value of the condition)."""
    if len(items) < 2:
        return Feasibility.FEASIBLE, ""
    if all(a.test is not None for _, a, _ in items):
        return js_term_feasible(
            [(label, a.test, v != a.negated) for label, a, v in items if a.test is not None]
        )
    atoms = [a for _, a, _ in items]
    wants = [(v != a.negated) for _, a, v in items]  # required truth of the un-negated test
    witnesses = [
        c
        for c in _candidates(atoms)
        if all(_holds(a, c) is w for a, w in zip(atoms, wants, strict=True))
    ]
    consts = [a.const for a in atoms if a.kind == "const"]
    numeric = [c for c in consts if _is_number(c)]
    real = [w for w in witnesses if not (isinstance(w, float) and math.isnan(w))]
    if witnesses and not real:
        return (
            Feasibility.UNKNOWN,
            "satisfiable only if the operand can be NaN (unordered); operand type not known",
        )
    if real:
        all_int = bool(numeric) and all(isinstance(c, int) for c in numeric)
        needs_int = all_int and any(a.op in _ORDERING for a in atoms if a.kind == "const")
        if needs_int and not any(
            isinstance(w, int) and not isinstance(w, bool) or not _is_number(w) for w in real
        ):
            return (
                Feasibility.UNKNOWN,
                "satisfiable only by non-integer values; operand type not known",
            )
        return Feasibility.FEASIBLE, ""
    nonnumeric_order = any(
        a.kind == "const" and a.op in _ORDERING and not _is_number(a.const) for a in atoms
    )
    if nonnumeric_order:
        return Feasibility.UNKNOWN, "ordering over non-numeric constants is not analyzed"
    parts = " and ".join(f"{label}{'' if v else ' (negated)'}" for (label, _, v) in items)
    return Feasibility.INFEASIBLE, f"conditions on the same operand cannot hold together: {parts}"


def _relation_feasible(items: Sequence[tuple[str, Atom, bool]]) -> tuple[Feasibility, str]:
    """Order relations use states {<,=,>,?}; `is`/`is not` form their own two-state family that
    is never related to ==. FEASIBLE when a state satisfies all; UNKNOWN when only the unordered
    state does (trichotomy is not assumed); INFEASIBLE only when even that is excluded."""
    if len(items) < 2:
        return Feasibility.FEASIBLE, ""
    parts = " and ".join(f"{label}{'' if v else ' (negated)'}" for (label, _, v) in items)
    identity = [it for it in items if it[1].op in ("is", "is not")]
    loose = [it for it in items if it[1].op in ("js==", "js!=")]
    ordering = [it for it in items if it[1].op not in ("is", "is not", "js==", "js!=")]
    for family, positive, what in ((identity, "is", "identity"), (loose, "js==", "equality")):
        if len(family) >= 2:
            wanted = {(a.op == positive) == (v != a.negated) for _, a, v in family}
            if len(wanted) > 1:
                return (
                    Feasibility.INFEASIBLE,
                    f"conditions testing {what} of the same operands contradict: {parts}",
                )
    if len(ordering) < 2:
        return Feasibility.FEASIBLE, ""
    allowed = _STATES
    for _, atom, value in ordering:
        rel = _REL_SET[atom.op]
        truth = value != atom.negated
        sub = rel if truth else _STATES - rel
        if atom.left > atom.right:  # orient so (left, right) is sorted
            sub = frozenset(_FLIP_STATE[s] for s in sub)
        allowed &= sub
    if allowed - {"?"}:
        return Feasibility.FEASIBLE, ""
    if allowed:
        return (
            Feasibility.UNKNOWN,
            "satisfiable only if the operands can be unordered (NaN, partial order); "
            f"operand types not known: {parts}",
        )
    return Feasibility.INFEASIBLE, f"conditions comparing the same operands contradict: {parts}"


# --------------------------------------------------------------------------------------------
# Decision-level API
# --------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class CouplingDetail:
    kind: str
    conditions: tuple[str, ...]
    note: str


@dataclass(frozen=True, slots=True)
class CouplingReport:
    coupling_class: str
    details: tuple[CouplingDetail, ...]


def _label(cond: Condition) -> str:
    return f"{cond.id} (`{cond.normalized}`)"


def _groups(
    conditions: Sequence[Condition], atoms: Sequence[Atom]
) -> tuple[dict[str, list[int]], dict[tuple[str, str], list[int]]]:
    by_term: dict[str, list[int]] = {}
    by_pair: dict[tuple[str, str], list[int]] = {}
    for k, atom in enumerate(atoms):
        if atom.kind in ("const", "truthy") and atom.term:
            by_term.setdefault(atom.term, []).append(k)
        elif atom.kind == "relation":
            pair = (min(atom.left, atom.right), max(atom.left, atom.right))
            by_pair.setdefault(pair, []).append(k)
    return by_term, by_pair


def condition_reads(cond: Condition, atom: Atom) -> tuple[frozenset[str] | None, str]:
    """Variables `cond` reads, or (None, why) when nothing can say."""
    if cond.unread:
        return None, cond.unread
    if cond.reads is not None:
        return frozenset(cond.reads), ""
    if not atom.parsed:
        return None, "its text is not an expression the Python reader parses"
    return atom.names, ""


def classify(conditions: Sequence[Condition]) -> CouplingReport:
    atoms = [atom_for(c) for c in conditions]
    reads = [condition_reads(c, a) for c, a in zip(conditions, atoms, strict=True)]
    details: list[CouplingDetail] = []
    severity = 0

    for c in conditions:
        if c.occurrences > 1:
            details.append(
                CouplingDetail(
                    COUPLING_IDENTICAL,
                    (c.id,),
                    f"{_label(c)} occurs {c.occurrences} times and is treated as one condition; "
                    "unique-cause MC/DC is impossible, masking applies",
                )
            )
            severity = max(severity, 1)

    by_term, by_pair = _groups(conditions, atoms)
    for term, members in sorted(by_term.items()):
        if len(members) < 2:
            continue
        # every joint assignment is tried up to 8 conditions on one operand. Beyond that, a
        # JavaScript operand is checked pair by pair (2**n assignments is not affordable), so a
        # decision whose feasibility prunes vectors is never classed below value-coupled; Python's
        # and Rust's larger groups are left as they were.
        if len(members) <= 8:
            groups = [members]
        elif all(atoms[k].test is not None for k in members):
            groups = [list(pair) for pair in combinations(members, 2)]
        else:
            continue
        for group in groups:
            broken: list[str] = []
            for values in product((True, False), repeat=len(group)):
                items = [
                    (conditions[k].id, atoms[k], v) for k, v in zip(group, values, strict=True)
                ]
                verdict, _ = _term_feasible(items)
                if verdict is Feasibility.INFEASIBLE:
                    broken.append("".join("T" if v else "F" for v in values))
            if broken:
                ids = tuple(conditions[k].id for k in group)
                details.append(
                    CouplingDetail(
                        COUPLING_VALUE,
                        ids,
                        f"conditions {', '.join(ids)} test the same operand `{term}`; "
                        f"assignments {', '.join(broken)} (in that order) are contradictory",
                    )
                )
                severity = max(severity, 3)
    for (left, right), members in sorted(by_pair.items()):
        if len(members) < 2:
            continue
        broken = []
        for values in product((True, False), repeat=len(members)):
            items = [(conditions[k].id, atoms[k], v) for k, v in zip(members, values, strict=True)]
            if _relation_feasible(items)[0] is Feasibility.INFEASIBLE:
                broken.append("".join("T" if v else "F" for v in values))
        if broken:
            ids = tuple(conditions[k].id for k in members)
            details.append(
                CouplingDetail(
                    COUPLING_VALUE,
                    ids,
                    f"conditions {', '.join(ids)} compare the same operands `{left}`, `{right}`; "
                    f"assignments {', '.join(broken)} are contradictory",
                )
            )
            severity = max(severity, 3)

    # shared variable / dereference guards
    for a in range(len(conditions)):
        for b in range(a + 1, len(conditions)):
            names_a, names_b = reads[a][0], reads[b][0]
            shared = names_a & names_b if names_a is not None and names_b is not None else None
            if shared:
                details.append(
                    CouplingDetail(
                        COUPLING_SHARED,
                        (conditions[a].id, conditions[b].id),
                        f"{conditions[a].id} and {conditions[b].id} both use "
                        + ", ".join(f"`{s}`" for s in sorted(shared)),
                    )
                )
                severity = max(severity, 2)

    # a condition no reader could read: independence is not established (two or more conditions)
    unread = [(c, why) for c, (names, why) in zip(conditions, reads, strict=True) if names is None]
    if unread and len(conditions) >= 2:
        details.append(
            CouplingDetail(
                COUPLING_UNKNOWN,
                tuple(c.id for c, _ in unread),
                "; ".join(f"{_label(c)} could not be read: {why}" for c, why in unread)
                + ". Whether these conditions share a variable is not known",
            )
        )
        severity = len(COUPLING_CLASSES) - 1
    return CouplingReport(COUPLING_CLASSES[severity], tuple(details))


def make_feasibility(conditions: Sequence[Condition]) -> FeasibilityFn:
    """Feasibility callback for `solver.solve`, closed over the decision's conditions."""
    atoms = [atom_for(c) for c in conditions]
    by_term, by_pair = _groups(conditions, atoms)

    def feasibility(vector: Vector) -> tuple[Feasibility, str]:
        evaluated = [
            (k, vector.values[k] == "T") for k in range(len(conditions)) if vector.values[k] != "U"
        ]
        verdicts: list[tuple[Feasibility, str]] = []

        for _term, members in by_term.items():
            items = [
                (_label(conditions[k]) + f"={'T' if v else 'F'}", atoms[k], v)
                for k, v in evaluated
                if k in members
            ]
            if len(items) >= 2:
                verdicts.append(_term_feasible(items))
        for _pair, members in by_pair.items():
            items = [
                (_label(conditions[k]) + f"={'T' if v else 'F'}", atoms[k], v)
                for k, v in evaluated
                if k in members
            ]
            if len(items) >= 2:
                verdicts.append(_relation_feasible(items))

        # None-dereference: `t is None` effectively true while another evaluated condition
        # dereferences `t` would raise instead of evaluating.
        for k, v in evaluated:
            atom = atoms[k]
            if not atom.null_test:
                continue
            truth = v != atom.negated
            is_none = truth if atom.null_test == "is-none" else not truth
            if not is_none:
                continue
            for j, _vj in evaluated:
                if j != k and atom.term in atoms[j].derefs:
                    verdicts.append(
                        (
                            Feasibility.INFEASIBLE,
                            f"`{atom.term}` is None in {conditions[k].id}="
                            f"{'T' if v else 'F'} but {conditions[j].id} dereferences it "
                            "(would raise)",
                        )
                    )

        # chains of relations whose both endpoints are constrained elsewhere: not analyzed
        for k, _v in evaluated:
            atom = atoms[k]
            if atom.kind != "relation":
                continue
            pair = (min(atom.left, atom.right), max(atom.left, atom.right))
            pinned = 0
            for end in (atom.left, atom.right):
                if any(
                    j != k
                    and (
                        (atoms[j].kind in ("const", "truthy") and atoms[j].term == end)
                        or (
                            atoms[j].kind == "relation"
                            and (
                                min(atoms[j].left, atoms[j].right),
                                max(atoms[j].left, atoms[j].right),
                            )
                            != pair
                            and end in (atoms[j].left, atoms[j].right)
                        )
                    )
                    for j, _ in evaluated
                ):
                    pinned += 1
            if pinned == 2:
                verdicts.append(
                    (
                        Feasibility.UNKNOWN,
                        f"{conditions[k].id} relates `{atom.left}` and `{atom.right}`, each also "
                        "constrained by another evaluated condition; transitive constraints "
                        "are not analyzed",
                    )
                )

        for kind in (Feasibility.INFEASIBLE, Feasibility.UNKNOWN):
            notes = [note for verdict, note in verdicts if verdict is kind]
            if notes:
                return kind, "; ".join(dict.fromkeys(notes))
        return Feasibility.FEASIBLE, ""

    return feasibility


def uncoupled_feasibility() -> FeasibilityFn:
    def feasibility(vector: Vector) -> tuple[Feasibility, str]:
        return Feasibility.FEASIBLE, ""

    return feasibility


FeasibilityFactory = Callable[[Sequence[Condition]], FeasibilityFn]
__all__ = [
    "Atom",
    "CouplingDetail",
    "CouplingReport",
    "atom_for",
    "atom_of",
    "classify",
    "make_feasibility",
    "uncoupled_feasibility",
]
