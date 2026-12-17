"""A boolean assigned and tested next (`let ok = a && b; if ok { .. }`) in the Rust tracer.

The scan merges the `let` and its read into one decision. The tracer records it at the assignment,
and only where it can prove from the source that the read is the very next thing that runs. These
tests cover the rewrite alone (tree-sitter-rust only), the shapes that must stay "not traceable"
each with its own reason, a forged analyzer whose merge claim is wrong, and end-to-end traced runs
(real `cargo test`, real gate) on an invented crate.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from riskrated.decisions import analyzer_rust as ar
from riskrated.decisions import languages as langs
from riskrated.decisions.ir import Decision
from riskrated.tracing import evidence as ev
from riskrated.tracing.gate import GateResult
from riskrated.tracing.langs import _rust_rewrite, rust
from riskrated.tracing.plan import RewriteResult, Untraceable

from .test_rust_tracer import (
    NO_CARGO,
    needs_cargo,
    reasons,
    rust_trace,
    status,
    trace_lines,
    write_crate,
)

if "rust" not in langs.known():
    pytest.skip("tree-sitter-rust is not installed (riskrated[rust])", allow_module_level=True)

AND = ["and", [["c", 0], ["c", 1]]]
NOT_AND = ["not", AND]
OR = ["or", [["c", 0], ["c", 1]]]
NOT_OR = ["not", OR]
PARAMS = "a: bool, b: bool, c: bool"
JOINED = "merged from two statements"
NEXT = "very next statement"
INSIDE = "sits inside another statement"


def rs_fn(*lines: str) -> str:
    """A function `f` whose body is `lines` (the first one is on line 2)."""
    body = "\n".join(f"    {line}" for line in lines)
    return f"pub fn f({PARAMS}) -> i32 {{\n{body}\n}}\n"


def rewrite(text: str) -> tuple[RewriteResult, list[Decision]]:
    found = ar.extract(text, "src/lib.rs")
    k_of = {d.id: i for i, d in enumerate(sorted(found, key=lambda d: d.id))}
    return rust.TRACER.rewrite(text, found, k_of), found


def has_reason(result: RewriteResult, needle: str) -> bool:
    return any(needle in why for why in result.untraceable.values())


# --------------------------------------------------------------------------------------------
# What is rewritten
# --------------------------------------------------------------------------------------------


def test_the_probes_sit_on_the_assignment_and_the_read_is_left_alone() -> None:
    text = rs_fn("let ok = a && b;", "if ok {", "    return 1;", "}", "0")
    result, _ = rewrite(text)
    assert result.untraceable == {}
    (plan,) = result.plans
    assert plan.tree == AND
    assert (plan.line_start, plan.line_end) == (2, 2)
    assert result.source.count("\n") == text.count("\n")
    probed = "::rr_trace_rt::cond(0, 0, a) && ::rr_trace_rt::cond(0, 1, b)"
    assert (
        f"    let ok = ::rr_trace_rt::end(::rr_trace_rt::begin(0), {probed});\n    if ok {{\n"
        in (result.source)
    )
    assert result.source.count("rr_trace_rt") == 4  # begin/end and two conditions: none at the read


def test_a_negated_read_records_the_negation_and_stores_the_value_unchanged() -> None:
    text = rs_fn("let bad = a || b;", "if !bad {", "    return 1;", "}", "0")
    result, _ = rewrite(text)
    assert result.untraceable == {}
    (plan,) = result.plans
    assert plan.tree == NOT_OR  # the decision the lock holds is `!(a || b)`
    probed = "::rr_trace_rt::cond(0, 0, a) || ::rr_trace_rt::cond(0, 1, b)"
    assert (
        f"    let bad = !::rr_trace_rt::end(::rr_trace_rt::begin(0), !({probed}));\n"
        "    if !bad {\n"
    ) in result.source


@pytest.mark.parametrize(
    ("lines", "tree", "needle"),
    [
        (("let ok = a && b;", "if ok { return 1; }", "0"), AND, "let ok = ::rr_trace_rt::end("),
        (("let ok = a && b;", "if (ok) { return 1; }", "0"), AND, "if (ok)"),
        (("let ok = a && b;", "if !ok { return 1; }", "0"), NOT_AND, "let ok = !::rr_trace_rt"),
        (("let ok = a && b;", "if !!ok { return 1; }", "0"), AND, "let ok = ::rr_trace_rt::end("),
        (("let ok = a && b;", "if !(ok) { return 1; }", "0"), NOT_AND, "let ok = !::rr_trace_rt"),
        (("let ok = a && b;", "if ok { 1 } else { 0 }"), AND, "if ok { 1 }"),
        (("let ok = a && b;", "if ok { return 1; } else if c { return 2; }", "0"), AND, "if ok"),
        (("let ok = a && b;", "while ok { return 1; }", "0"), AND, "while ok"),
        (("let ok = a && b;", "return if ok { 1 } else { 2 };"), AND, "return if ok"),
        (("let ok = a && b;", "let r = if ok { 1 } else { 2 };", "r"), AND, "let r = if ok"),
        (("let ok = a && b;", "let r = if !ok { 1 } else { 2 };", "r"), NOT_AND, "let ok = !::"),
        (("let ok = a && b;", "if ok { 1 } else { 0 }"), AND, "if ok"),
        (("let ok = (a && b);", "if ok { 1 } else { 0 }"), AND, "let ok = (::rr_trace_rt::end("),
        # comments and empty statements between are not statements
        (("let ok = a && b; // set", "// and test it", ";", "if ok { 1 } else { 0 }"), AND, "ok {"),
        (
            ("let ok = (a && b) || (c && a);", "if ok { 1 } else { 0 }"),
            ["or", [AND, ["and", [["c", 2], ["c", 3]]]]],
            "cond(0, 3, a)",
        ),
        # an initializer that starts with a bang, read as `!ok`: two negations, outcome recorded
        # negated and the stored value the initializer's own
        (
            ("let bad = !(a || b);", "if !bad { 1 } else { 0 }"),
            ["not", ["not", OR]],
            "let bad = !::rr_trace_rt::end(::rr_trace_rt::begin(0), !(!(::rr_trace_rt::cond",
        ),
        (
            ("let bad = !(a || b);", "if bad { 1 } else { 0 }"),
            NOT_OR,
            "let bad = ::rr_trace_rt::end(",
        ),
        (("let ok: bool = a && b;", "if ok { 1 } else { 0 }"), AND, "let ok: bool = ::rr_trace_rt"),
        (("let r#ok = a && b;", "if r#ok { 1 } else { 0 }"), AND, "if r#ok"),
        # a loop that repeats the assignment, each time followed by its read
        (
            (
                "let mut s = 0;",
                "let mut i = 0;",
                "while i < 3 {",
                "    let ok = a && b;",
                "    if ok { s += 1; }",
                "    i += 1;",
                "}",
                "s",
            ),
            AND,
            "    let ok = ::rr_trace_rt::end(",
        ),
    ],
)
def test_the_traceable_shapes(lines: tuple[str, ...], tree: list[object], needle: str) -> None:
    result, found = rewrite(rs_fn(*lines))
    assert result.untraceable == {}, result.untraceable
    merged = [d for d in found if d.merged_from]
    assert len(merged) == 1 and len(result.plans) == len(found)
    plan = next(p for p in result.plans if p.decision_id == merged[0].id)
    assert plan.tree == tree
    assert needle in result.source


# --------------------------------------------------------------------------------------------
# What stays not traceable, each with its own reason
# --------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("lines", "needle"),
    [
        # combined with another condition: one vector split between two evaluations
        (("let ok = a && b;", "if ok && c { 1 } else { 0 }"), JOINED),
        (("let ok = a && b;", "if c || !ok { 1 } else { 0 }"), JOINED),
        (("let ok = a && b;", "return (ok || c) as i32;"), JOINED),
        # a chain of assigned booleans
        (("let ok = a && b;", "let both = ok && c;", "if both { 1 } else { 0 }"), JOINED),
        (("let ok = a && b;", "let both = c || ok;", "if both { 1 } else { 0 }"), JOINED),
        # a let chain holds the read
        (
            ("let ok = a && b;", "let o = Some(1);", "if ok && let Some(x) = o { x } else { 0 }"),
            "`let` chain",
        ),
        # something between the assignment and the read can panic or leave
        (
            ("let ok = a && b;", "let v = [1, 2, 3];", "let n = v[2];", "if ok { n } else { 0 }"),
            NEXT,
        ),
        (("let ok = a && b;", "g();", "if ok { 1 } else { 0 }"), NEXT),
        (("let ok = a && b;", "assert!(c);", "if ok { 1 } else { 0 }"), NEXT),
        (("let ok = a && b;", "if c { return 9; }", "if ok { 1 } else { 0 }"), NEXT),
        (("let ok = a && b;", "let n = 1;", "if ok { n } else { 0 }"), NEXT),
        (
            (
                "loop {",
                "    let ok = a && b;",
                "    if c { continue; }",
                "    if ok { break; }",
                "}",
                "0",
            ),
            NEXT,
        ),
        # the read is inside another statement
        (("let ok = a && b;", "if c { if ok { return 1; } }", "0"), INSIDE),
        (("let ok = a && b;", "if c { 3 } else if ok { 1 } else { 0 }"), INSIDE),
        (("let ok = a && b;", "if c { return 3; } else { if ok { return 1; } }", "0"), INSIDE),
        (("let ok = a && b;", "for _ in 0..3 { if ok { return 1; } }", "0"), INSIDE),
        (("let ok = a && b;", "g(if ok { 1 } else { 0 })"), INSIDE),
        (("let ok = a && b;", "let r = 1 + if ok { 1 } else { 0 };", "r"), INSIDE),
        # not a branch test: a guard, a tail of a nested block
        (("let ok = a && b;", "match c { true if ok => 1, _ => 0 }"), "match pattern"),
        # the variable can change
        (("let mut ok = a && b;", "if ok { 1 } else { 0 }"), "let mut"),
        # a closure that defines the boolean runs on its own: not followed
        (("let f = || { let ok = a && b; if ok { 1 } else { 0 } };", "f()"), "closure"),
    ],
)
def test_the_unprovable_shapes_stay_untraceable_with_their_reason(
    lines: tuple[str, ...], needle: str
) -> None:
    text = rs_fn(*lines)
    result, found = rewrite(text)
    assert result.plans == [], result.untraceable
    assert has_reason(result, needle), result.untraceable
    assert result.untraceable and set(result.untraceable) <= {d.id for d in found}
    assert result.source == text  # nothing is written for a file with no traced decision


# --------------------------------------------------------------------------------------------
# The tracer re-derives the merge: a wrong claim from the analyzer is refused
# --------------------------------------------------------------------------------------------


def forge_analyzer(monkeypatch: pytest.MonkeyPatch) -> None:
    """An analyzer that merges the name's FIRST use after the `let` with none of its own checks (no
    binding count, no read count, no closure or format-string rule): every wrong claim it makes
    must still be refused by the tracer."""

    def forced(self: ar._Extractor, raw: ar._Raw, scope: ar._Scope) -> str | None:
        var = raw.assign_var
        assert var is not None and raw.assign_stmt is not None and scope.node is not None
        uses = [
            n for n in self._fn_idents(scope.node)[var] if n.start_byte > raw.assign_stmt.end_byte
        ]
        load = min(uses, key=lambda n: n.start_byte)
        parents, fields = self.main.parents, self.main.fields
        slot, parity = load, 0
        while True:
            up = parents.get(slot.id)
            if up is not None and up.type == "parenthesized_expression":
                slot = up
            elif up is not None and self._bang_operand(up) is not None:
                slot, parity = up, parity + 1
            else:
                break
        raw.form = self._form(slot, parents.get(slot.id), fields.get(slot.id))
        if parity % 2:
            raw.tree = ar._N(raw.tree)
        raw.merged_from.append(self._span(load))
        return None

    monkeypatch.setattr(ar._Extractor, "_try_merge", forced)


@pytest.mark.parametrize(
    ("lines", "needle"),
    [
        # a name bound before, or bound or assigned again after the read
        (("let ok = 1;", "let ok = a && b;", "if ok { 1 } else { 0 }"), "appears again"),
        (
            ("let ok = a && b;", "if ok { return 1; }", "let ok = c;", "if ok { 2 } else { 0 }"),
            "appears again",
        ),
        (("let mut ok = a && b;", "if ok { return 1; }", "ok = c;", "0"), "let mut"),
        (
            ("let ok = a && b;", "if ok { return 1; }", "let mut ok = c;", "ok = !ok;", "0"),
            "appears again",
        ),
        # a second read, in a macro, a closure, a tuple or a format string
        (("let ok = a && b;", "if ok { return 1; }", 'println!("{}", ok);', "0"), "appears again"),
        (("let ok = a && b;", "if ok { return 1; }", "let g = || ok;", "0"), "appears again"),
        (("let ok = a && b;", "if ok { return 1; }", "let t = (ok, 1);", "0"), "appears again"),
        (("let ok = a && b;", "if ok { return 1; }", 'println!("{ok}");', "0"), "format string"),
        (("let ok = a && b;", "if ok { return 1; }", 'println!("{ok:?}");', "0"), "format string"),
        (("let ok = a && b;", "if ok { return 1; }", 'println!("{ ok }");', "0"), "format string"),
        # a read inside a closure runs when the closure is called, not after the assignment
        (("let ok = a && b;", "let g = || if ok { 1 } else { 0 };", "g()"), INSIDE),
        # not the next statement, whatever the analyzer says
        (("let ok = a && b;", "g();", "if ok { 1 } else { 0 }"), NEXT),
    ],
)
def test_the_tracer_checks_the_merged_shape_itself(
    monkeypatch: pytest.MonkeyPatch, lines: tuple[str, ...], needle: str
) -> None:
    forge_analyzer(monkeypatch)
    text = rs_fn(*lines)
    result, found = rewrite(text)
    assert any(d.merged_from for d in found), "the forged analyzer must have claimed a merge"
    assert result.plans == [], result.untraceable
    assert has_reason(result, needle), result.untraceable


def test_a_merge_the_lock_claims_and_the_source_does_not_is_refused() -> None:
    text = rs_fn("let ok = a && b;", "if ok { 1 } else { 0 }")
    (decision,) = ar.extract(text, "src/lib.rs")
    assert decision.merged_from
    edited = text.replace("if ok", "if c")  # `ok` is never read now: the source has no merge
    result = rust.TRACER.rewrite(edited, [decision], {decision.id: 0})
    assert result.plans == []
    assert has_reason(result, "disagree")
    forged = replace(decision, merged_from=())  # the other way round
    result = rust.TRACER.rewrite(text, [forged], {forged.id: 0})
    assert result.plans == [] and has_reason(result, "disagree")


def test_a_source_edited_since_the_lock_is_not_traced_at_the_assignment() -> None:
    text = rs_fn("let ok = a && b;", "if ok { 1 } else { 0 }")
    (decision,) = ar.extract(text, "src/lib.rs")
    edited = text.replace("if ok", "if !ok")  # the read now negates
    result = rust.TRACER.rewrite(edited, [decision], {decision.id: 0})
    assert result.plans == []
    assert has_reason(result, "source_hash")


def test_self_check_rejects_a_negated_rewrite_whose_shape_is_wrong(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    text = rs_fn("let bad = a || b;", "if !bad { 1 } else { 0 }")
    real = _rust_rewrite._splice

    def corrupt(data: bytes, inserts: list[_rust_rewrite._Insert]) -> bytes:
        # drop the outer `!`: the stored value would be the negation of the initializer
        return real(data, inserts).replace(b"= !::rr_trace_rt::end(", b"= ::rr_trace_rt::end(")

    monkeypatch.setattr(_rust_rewrite, "_splice", corrupt)
    result, _ = rewrite(text)
    assert result.plans == []
    assert has_reason(result, "self-check failed")


def test_self_check_rejects_a_plain_rewrite_that_negates() -> None:
    original = rs_fn("let ok = a && b;", "if ok { 1 } else { 0 }").encode()
    good = original.replace(
        b"a && b",
        b"::rr_trace_rt::end(::rr_trace_rt::begin(0), ::rr_trace_rt::cond(0, 0, a) && "
        b"::rr_trace_rt::cond(0, 1, b))",
    )
    expected = [("end", 0, None), ("cond", 0, 0), ("cond", 0, 1)]
    assert _rust_rewrite._verify(original, good, expected) is None
    bad = good.replace(b"::rr_trace_rt::end(", b"!::rr_trace_rt::end(")
    assert _rust_rewrite._verify(original, bad, expected) is not None


def test_mutation_of_a_merged_decision_changes_the_assignment_only() -> None:
    text = rs_fn("let ok = a && b;", "if ok { 1 } else { 0 }")
    (decision,) = ar.extract(text, "src/lib.rs")
    out = rust.TRACER.mutate(text, decision, "A")
    assert out == rs_fn("let ok = !(a) && b;", "if ok { 1 } else { 0 }")
    with pytest.raises(Untraceable):
        rust.TRACER.mutate(rs_fn("let ok = a && b;", "if ok && c { 1 } else { 0 }"), decision, "A")


# --------------------------------------------------------------------------------------------
# End to end: a real `cargo test`, the probes, the real gate
# --------------------------------------------------------------------------------------------


def _tests(*cases: tuple[str, str, str]) -> str:
    out = []
    for name, call, want in cases:
        out.append(
            f"    // vv: req:REQ-1\n    #[test]\n    fn {name}() {{\n"
            f"        assert_eq!({call}, {want});\n    }}\n"
        )
    return "\n".join(out)


MERGED_BODY = """\
pub fn gate(active: bool, admin: bool) -> &'static str {
    let ok = active && admin;
    if ok {
        "yes"
    } else {
        "no"
    }
}

pub fn blocked(a: bool, b: bool) -> bool {
    let bad = a || b;
    if !bad {
        return false;
    }
    true
}

pub fn tail(a: bool, b: bool) -> bool {
    let ok = a && b;
    ok
}

pub fn not_tail(a: bool, b: bool) -> bool {
    let ok = a || b;
    !ok
}

pub fn label(a: bool, b: bool) -> i32 {
    let ok = !(a && b);
    let r = if !ok { 7 } else { 8 };
    r
}

pub fn count(a: bool, b: bool, n: u32) -> u32 {
    let mut total = 0;
    let mut i = 0;
    while i < n {
        let ok = a && b;
        if ok {
            total += 1;
        }
        i += 1;
    }
    total
}

pub fn joined(a: bool, b: bool, c: bool) -> i32 {
    let ok = a && b;
    if ok && c {
        1
    } else {
        0
    }
}

pub fn between(v: &[i32], a: bool, b: bool) -> i32 {
    let ok = a && b;
    let first = v[0];
    if ok {
        first
    } else {
        0
    }
}
"""

MERGED_TESTS = (
    ("gate_both", "gate(true, true)", '"yes"'),
    ("gate_first_off", "gate(false, true)", '"no"'),
    ("gate_second_off", "gate(true, false)", '"no"'),
    ("blocked_neither", "blocked(false, false)", "false"),
    ("blocked_first", "blocked(true, false)", "true"),
    ("blocked_second", "blocked(false, true)", "true"),
    ("tail_both", "tail(true, true)", "true"),
    ("tail_first_off", "tail(false, true)", "false"),
    ("tail_second_off", "tail(true, false)", "false"),
    ("not_tail_neither", "not_tail(false, false)", "true"),
    ("not_tail_first", "not_tail(true, false)", "false"),
    ("not_tail_second", "not_tail(false, true)", "false"),
    ("label_both", "label(true, true)", "7"),
    ("label_first_off", "label(false, true)", "8"),
    ("label_second_off", "label(true, false)", "8"),
    ("count_both", "count(true, true, 2)", "2"),
    ("count_first_off", "count(false, true, 2)", "0"),
    ("count_second_off", "count(true, false, 2)", "0"),
    ("joined_all", "joined(true, true, true)", "1"),
    ("joined_off", "joined(true, true, false)", "0"),
    ("between_both", "between(&[5], true, true)", "5"),
)


def merged_lib(drop: str | None = None) -> str:
    cases = tuple(case for case in MERGED_TESTS if case[0] != drop)
    return (
        MERGED_BODY + "\n#[cfg(test)]\nmod tests {\n    use super::*;\n\n" + _tests(*cases) + "}\n"
    )


def merged_crate(root: Path, drop: str | None = None) -> Path:
    return write_crate(root, lib=merged_lib(drop), other="pub fn unused() {}\n", it=None)


def rid(name: str) -> str:
    return f"src/lib.rs::{name}::1"


TRACED = ("gate", "blocked", "tail", "not_tail", "label", "count")


def conditions(gate: GateResult, decision_id: str) -> dict[str, str]:
    d = next(d for d in gate.decisions if d.decision_id == decision_id)
    assert d.trace is not None
    return {c.condition: c.status for c in d.trace.conditions}


@pytest.fixture(scope="module")
def merged_green(
    tmp_path_factory: pytest.TempPathFactory,
) -> tuple[Path, Path, GateResult]:
    if NO_CARGO is not None:
        pytest.skip(f"no usable Rust toolchain: {NO_CARGO}")
    root = tmp_path_factory.mktemp("rust-merged-green")
    lock = merged_crate(root)
    run_dir, gate = rust_trace(root, lock)
    return root, run_dir, gate


@needs_cargo
def test_merged_booleans_are_traced_and_pass(merged_green: tuple[Path, Path, GateResult]) -> None:
    _, _, gate = merged_green
    got = status(gate)
    for name in TRACED:
        assert got[rid(name)] == "PASS", (name, reasons(gate, rid(name)))
        assert set(conditions(gate, rid(name)).values()) == {"PAIR"}, name


@needs_cargo
def test_a_merged_boolean_combined_with_another_condition_still_fails_closed(
    merged_green: tuple[Path, Path, GateResult],
) -> None:
    _, _, gate = merged_green
    assert status(gate)[rid("joined")] != "PASS"
    assert any(JOINED in r for r in reasons(gate, rid("joined"))), reasons(gate, rid("joined"))
    assert not gate.passed  # no waiver: these two decisions alone keep the gate red


@needs_cargo
def test_a_merged_boolean_with_a_panicking_statement_between_is_not_traced(
    merged_green: tuple[Path, Path, GateResult],
) -> None:
    _, _, gate = merged_green
    assert status(gate)[rid("between")] != "PASS"
    assert any(NEXT in r for r in reasons(gate, rid("between"))), reasons(gate, rid("between"))


@needs_cargo
def test_merged_instrumented_run_behaves_like_the_plain_run(
    merged_green: tuple[Path, Path, GateResult],
) -> None:
    root, run_dir, _ = merged_green

    def outcomes(role: str) -> dict[str, str]:
        return {
            str(line["test"]): line["phases"]["call"]  # type: ignore[index]
            for line in trace_lines(run_dir, role)
            if line["t"] == "result" and not str(line["test"]).startswith("doctest::")
        }

    plain, traced = outcomes("plain"), outcomes("traced")
    assert len(plain) == len(MERGED_TESTS) and plain == traced
    assert set(plain.values()) == {"passed"}
    text = (run_dir / ev.INSTRUMENTED_DIR / "src" / "lib.rs").read_text(encoding="utf-8")
    assert "let bad = !::rr_trace_rt::end(::rr_trace_rt::begin(" in text and "if !bad {" in text
    assert "let ok = ::rr_trace_rt::end(::rr_trace_rt::begin(" in text and "if ok {" in text
    assert "    !ok\n" in text  # the read is not touched
    assert "rr_trace_rt" not in (root / "src" / "lib.rs").read_text(encoding="utf-8")


@needs_cargo
def test_merged_missing_pair_is_reported_not_hidden(tmp_path: Path) -> None:
    lock = merged_crate(tmp_path, drop="gate_second_off")
    _, gate = rust_trace(tmp_path, lock, flake_reruns=0)
    got = conditions(gate, rid("gate"))
    assert got["A"] == "PAIR" and got["B"] != "PAIR"
    assert status(gate)[rid("gate")] != "PASS"
    assert not any("not traceable" in r for r in reasons(gate, rid("gate")))
    assert status(gate)[rid("blocked")] == "PASS"


@needs_cargo
def test_merged_missing_pair_of_a_negated_read_is_reported(tmp_path: Path) -> None:
    lock = merged_crate(tmp_path, drop="blocked_first")
    _, gate = rust_trace(tmp_path, lock, flake_reruns=0)
    got = conditions(gate, rid("blocked"))
    assert got["A"] != "PAIR" and got["B"] == "PAIR"
    assert status(gate)[rid("gate")] == "PASS"


@needs_cargo
def test_merged_decision_is_mutated_and_killed_through_the_assignment(tmp_path: Path) -> None:
    lock = merged_crate(tmp_path)
    _, gate = rust_trace(
        tmp_path,
        lock,
        flake_reruns=0,
        mutation="listed",
        mutation_decisions=(rid("gate"), rid("blocked"), rid("count")),
    )
    for name in ("gate", "blocked", "count"):
        d = next(d for d in gate.decisions if d.decision_id == rid(name))
        assert d.mutation is not None, name
        assert {v["status"] for v in d.mutation["conditions"].values()} == {"killed"}, name
