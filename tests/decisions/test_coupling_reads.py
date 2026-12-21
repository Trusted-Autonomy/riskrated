"""Coupling from the variables each language's own reader finds in a condition, and `unknown`.

Every case is an invented snippet. `shared-variable` means two conditions read one variable (root
of a member chain, a closure's free variable, a pattern binder). `uncoupled` means they do not.
Aliasing (two names for one value) is not modelled and stays `uncoupled`.
"""

from __future__ import annotations

import importlib
from dataclasses import replace
from typing import Any

import pytest

from riskrated.decisions import analyzer_python as ap
from riskrated.decisions.coupling import classify
from riskrated.decisions.engine import Config, analyze_decision
from riskrated.decisions.ir import COUPLING_CLASSES, COUPLING_UNKNOWN, Condition, Decision

_MODULES = {
    "ts": ("analyzer_typescript", "tree_sitter_typescript", "t.ts"),
    "rust": ("analyzer_rust", "tree_sitter_rust", "t.rs"),
    "go": ("analyzer_go", "tree_sitter_go", "t.go"),
    "java": ("analyzer_java", "tree_sitter_java", "T.java"),
    "kotlin": ("analyzer_kotlin", "tree_sitter_kotlin", "t.kt"),
    "c": ("analyzer_c", "tree_sitter_c", "t.c"),
}


def decisions(lang: str, code: str) -> list[Decision]:
    if lang == "py":
        return ap.extract(code, "t.py")
    module, grammar, name = _MODULES[lang]
    pytest.importorskip(grammar)
    mod: Any = importlib.import_module(f"riskrated.decisions.{module}")
    return list(mod.extract(code, name))


def only(lang: str, code: str) -> Decision:
    found = decisions(lang, code)
    assert len(found) == 1, [d.id for d in found]
    return found[0]


SHARED = "shared-variable"
UNCOUPLED = "uncoupled"

PY = "def f(a, b, g, h, xs):\n    if {}:\n        pass\n"
TS = "export function f(a: any, b: any, xs: any[]) { if (%s) { return 1; } return 0; }"
RUST = (
    "fn f(a: i32, b: i32, o: Option<i32>, v: Vec<i32>, w: Vec<i32>, c: Cfg, d: Cfg) -> bool "
    "{ %s }"
)


@pytest.mark.parametrize(
    ("lang", "code", "expected"),
    [
        # Python: walrus, comprehension variable, is / in, attribute chains, lambda parameters
        ("py", PY.format("(n := a.get()) and n > 3"), SHARED),
        ("py", "def f(xs):\n    return [x for x in xs if x and x.ok]\n", SHARED),
        ("py", PY.format("a is not None and a in b"), SHARED),
        ("py", PY.format("a is None or b is None"), UNCOUPLED),
        ("py", PY.format("a.b.c and a.b.d"), SHARED),
        ("py", PY.format("a.x(1) and a.y(2)"), SHARED),
        ("py", PY.format("g(lambda x: x) and h(lambda x: x)"), UNCOUPLED),
        # TypeScript / JavaScript: ?., instanceof, typeof, as, arrow parameters, null checks
        ("ts", TS % "a?.x && a.y", SHARED),
        ("ts", TS % "a instanceof Error && a.message", SHARED),
        ("ts", TS % "typeof a === 'string' && a.length > 1", SHARED),
        ("ts", TS % "(a as any).x && !a.y", SHARED),
        ("ts", TS % "(a!).x && a.y", SHARED),
        ("ts", TS % "xs.some((x) => x.ok) && xs.every((x) => x.n)", SHARED),
        ("ts", TS % "xs.some((x) => x.ok) && b.some((x) => x.n)", UNCOUPLED),
        ("ts", TS % "`${a}x` && b", UNCOUPLED),
        ("ts", TS % "`${a}x` && a.y", SHARED),
        ("ts", TS % "a == null || b == null", UNCOUPLED),
        # Rust: closure parameters, method chains, matches!, if let, ?, as, & and * prefixes
        ("rust", RUST % "v.iter().any(|x| *x > 0) && w.iter().any(|x| *x > 0)", UNCOUPLED),
        ("rust", RUST % "v.iter().any(|x| *x > 0) && v.len() > 2", SHARED),
        ("rust", RUST % "matches!(c.mode, Mode::A | Mode::B) && c.limit > 0", SHARED),
        ("rust", RUST % "matches!(c.mode, Mode::A) && matches!(d.mode, Mode::B)", UNCOUPLED),
        ("rust", RUST % "if let Some(x) = o && x > 3 { true } else { false }", SHARED),
        ("rust", RUST % "(a as i64) > 0 && (b as i64) > 0", UNCOUPLED),
        ("rust", RUST % "(a as i64) > 0 && a < 10", SHARED),
        ("rust", RUST % "*&a > 0 && &b > &a", SHARED),
        ("rust", RUST % "Ok::<_, ()>(a?).is_ok() && a > 0", SHARED),
        ("rust", RUST % "o.is_some() && *o.as_ref().unwrap() > 0", SHARED),
        ("rust", RUST % "a != None && b != None", UNCOUPLED),
        # Go / Java / Kotlin / C: a null check against another variable is not a shared variable
        ("go", "package p\nfunc f(a *T, b *T) bool { return a != nil && a.ok }", SHARED),
        ("go", "package p\nfunc f(a *T, b *T) bool { return a == nil || b == nil }", UNCOUPLED),
        ("java", "class T { boolean f(T a, T b) { return a != null && a.ok; } }", SHARED),
        ("java", "class T { boolean f(T a, T b) { return a == null || b == null; } }", UNCOUPLED),
        ("kotlin", "fun f(a: T?): Boolean { return !a.ok && a.n > 1 }", SHARED),
        ("kotlin", "fun f(a: T?, b: T?): Boolean { return a == null || b == null }", UNCOUPLED),
        ("c", "int f(struct T *a, struct T *b) { return a && a->ok; }", SHARED),
        ("c", "int f(struct T *a, struct T *b) { return a == NULL || b == NULL; }", UNCOUPLED),
    ],
)
def test_coupling_class_from_each_languages_reader(lang: str, code: str, expected: str) -> None:
    d = only(lang, code)
    assert d.coupling_class == expected, [c.text for c in d.conditions]


def test_the_closure_method_chain_and_optional_chain_regressions_share_a_variable() -> None:
    # Before the readers these two were `uncoupled`: `|l|` and `?.` hid the variable from the
    # Python-text reader.
    rust = only("rust", RUST % "matches!(c.mode, Mode::A) && c.limit.map(|l| l > 0).is_some()")
    ts = only("ts", TS % "a?.agent_ok === false && a.agent != null")
    assert rust.coupling_class == SHARED
    assert ts.coupling_class == SHARED


def test_two_nulls_are_not_one_variable() -> None:
    # `null` / `nil` / `None` were counted as a shared name before.
    for lang, code in [
        ("ts", TS % "a == null || b == null"),
        ("go", "package p\nfunc f(a *T, b *T) bool { return a == nil || b == nil }"),
        ("rust", RUST % "a != None && b != None"),
    ]:
        assert only(lang, code).coupling_class == UNCOUPLED, lang


def test_aliasing_is_not_modelled() -> None:
    # `b` is `a` under another name: the two conditions are one value, but coupling is by name.
    code = "def f(a):\n    b = a\n    if a > 0 and b < 3:\n        pass\n"
    assert only("py", code).coupling_class == UNCOUPLED


# --------------------------------------------------------------------------------------------
# unknown
# --------------------------------------------------------------------------------------------


def test_unknown_is_a_coupling_class_and_the_last_in_severity() -> None:
    assert COUPLING_UNKNOWN == "unknown"
    assert COUPLING_CLASSES[-1] == COUPLING_UNKNOWN


def test_a_rust_macro_the_reader_does_not_know_is_unknown() -> None:
    d = only("rust", RUST % "my_macro!(c, 1) && c.x > 0")
    assert d.coupling_class == COUPLING_UNKNOWN
    analysis = analyze_decision(d, Config())
    unknown = [x for x in analysis.coupling.details if x.kind == COUPLING_UNKNOWN]
    assert [x.conditions for x in unknown] == [("A",)]
    assert "my_macro" in unknown[0].note


def _hand_built(text_a: str, text_b: str) -> Decision:
    (base,) = ap.extract("def f(a, b):\n    if a and b:\n        pass\n", "t.py")
    conditions = (
        Condition("A", text_a, text_a, 1),
        Condition("B", text_b, text_b, 1),
    )
    return replace(base, conditions=conditions)


def test_condition_text_no_reader_can_parse_is_unknown() -> None:
    result = classify(_hand_built(")(", "b").conditions)
    assert result.coupling_class == COUPLING_UNKNOWN
    assert [x.conditions for x in result.details if x.kind == COUPLING_UNKNOWN] == [("A",)]


def test_one_readable_pair_does_not_hide_an_unreadable_condition() -> None:
    # A and B share `x`, C is unreadable: the class is unknown, not shared-variable.
    (base,) = ap.extract("def f(x, y, z):\n    if x and y and z:\n        pass\n", "t.py")
    conditions = (
        Condition("A", "x > 1", "x > 1", 1),
        Condition("B", "x < 5", "x < 5", 1),
        Condition("C", ")(", ")(", 1),
    )
    result = classify(replace(base, conditions=conditions).conditions)
    assert result.coupling_class == COUPLING_UNKNOWN


def test_a_decision_with_one_condition_is_never_unknown() -> None:
    one = (Condition("A", ")(", ")(", 1),)
    assert classify(one).coupling_class != COUPLING_UNKNOWN


def test_unknown_keeps_every_vector_and_says_so() -> None:
    """Fail closed: nothing is pruned on a coupling nobody could read, and a note says why."""
    unknown = only("rust", RUST % "my_macro!(c, 1) && c.x > 0")
    plain = only("rust", RUST % "d.f() && c.x > 0")
    a_unknown = analyze_decision(unknown, Config())
    a_plain = analyze_decision(plain, Config())
    assert a_unknown.result is not None and a_plain.result is not None
    assert len(a_unknown.result.universe) == len(a_plain.result.universe) == 3
    assert all(i.feasibility.name == "FEASIBLE" for i in a_unknown.result.universe)
    assert any("coupling unknown" in n for n in a_unknown.result.notes)
    assert not any("coupling unknown" in n for n in a_plain.result.notes)
