"""Golden fixtures: the engine must reproduce hand-derived MC/DC tables for three small decisions.

The snippets are invented. Their shapes are the ones the tables cover: a two-condition AND whose
conditions share a variable, a two-condition OR whose conditions share a variable, and a
three-condition AND chain whose conditions are value-coupled.
"""

from __future__ import annotations

import pytest

from riskrated.decisions import analyzer_python as ap
from riskrated.decisions.engine import DecisionAnalysis, analyze_decision

GATE_AND = (
    "def f(owner, caller):\n"
    "    if owner is not None and owner != caller:\n"
    "        raise PermissionError('not found')\n"
)
GATE_OR = (
    "def f(user):\n"
    '    if user is None or user.state != "enabled":\n'
    '        raise PermissionError("user is disabled")\n'
)
SCOPE3 = (
    "def f(rule, req):\n"
    '    if rule.scope and rule.scope != "*" and rule.scope != req.scope:\n'
    "        pass\n"
)

# (vector as T/F/U per condition, decision outcome) exactly as in the hand tables.
GOLDEN: dict[str, tuple[str, set[tuple[str, bool]]]] = {
    # GATE-OR: rows #1 FF->No, #2 T,(B unread)->Yes, #3 F,T->Yes
    "GATE-OR": (GATE_OR, {("FF", False), ("TU", True), ("FT", True)}),
    # GATE-AND: rows #1 TT->Yes, #2 TF->No, #3 F,(B unread)->No
    "GATE-AND": (GATE_AND, {("TT", True), ("TF", False), ("FU", False)}),
    # product scope: rows #1 TTT->Yes, #2 F,n/a->No, #3 T,F,n/a->No, #4 TTF->No
    "scope-3": (
        SCOPE3,
        {("TTT", True), ("FUU", False), ("TFU", False), ("TTF", False)},
    ),
}

# Pairs the hand tables claim isolate each condition: condition -> (true-side, false-side) vectors.
GOLDEN_PAIRS: dict[str, dict[str, tuple[str, str]]] = {
    "GATE-OR": {"A": ("TU", "FF"), "B": ("FT", "FF")},
    "GATE-AND": {"A": ("TT", "FU"), "B": ("TT", "TF")},
    "scope-3": {"A": ("TTT", "FUU"), "B": ("TTT", "TFU"), "C": ("TTT", "TTF")},
}


def analyze(source: str) -> DecisionAnalysis:
    (d,) = ap.extract(source, "gates.py")
    return analyze_decision(d)


def selected(a: DecisionAnalysis) -> set[tuple[str, bool]]:
    assert a.result is not None
    return {
        ("".join(a.result.universe[i].vector.values), a.result.universe[i].vector.outcome)
        for i in a.result.selected
    }


def pairs(a: DecisionAnalysis) -> dict[str, tuple[str, str]]:
    assert a.result is not None
    r = a.result
    return {
        p.condition: (
            "".join(r.universe[p.true_vector].vector.values),
            "".join(r.universe[p.false_vector].vector.values),
        )
        for p in r.pairs
    }


@pytest.mark.parametrize("name", list(GOLDEN))
def test_vector_set_equals_the_hand_written_table(name: str) -> None:
    source, expected = GOLDEN[name]
    a = analyze(source)
    assert selected(a) == expected
    assert a.result is not None and a.result.uncovered == ()
    assert a.result.minimality == "minimum"


@pytest.mark.parametrize("name", list(GOLDEN_PAIRS))
def test_each_condition_pair_matches_the_one_the_hand_table_names(name: str) -> None:
    assert pairs(analyze(GOLDEN[name][0])) == GOLDEN_PAIRS[name]


@pytest.mark.parametrize("name", list(GOLDEN))
def test_vector_count_is_n_plus_one(name: str) -> None:
    a = analyze(GOLDEN[name][0])
    assert a.result is not None
    assert len(a.result.selected) == len(a.decision.conditions) + 1


def test_the_engine_reports_two_facts_a_hand_table_leaves_out() -> None:
    """Not a difference in the vectors: extra information. The scope-3 decision is
    value-coupled (A=F forces B=T) yet all four vectors stay feasible, and the two
    gates share a variable between their conditions."""
    assert analyze(SCOPE3).coupling.coupling_class == "value-coupled"
    assert analyze(GATE_AND).coupling.coupling_class == "shared-variable"
    assert analyze(GATE_OR).coupling.coupling_class == "shared-variable"
