"""A boolean assigned and tested later (`int ok = a && b; ... if (ok)`) in the C/C++ tracer.

The scan merges the declaration and the test into one decision. The tracer records it at the
assignment, and only where it can prove from the source that the read is what runs next after every
execution of the assignment. These tests cover the rewrite alone (no build), the shapes that must
stay "not traceable" each with its own reason, and end-to-end traced runs through the real gate.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from riskrated.decisions.ir import Span
from riskrated.tracing import evidence as ev
from riskrated.tracing import tracers
from riskrated.tracing.gate import GateResult
from riskrated.tracing.langs import _cfamily
from riskrated.tracing.plan import Untraceable

from .c_fixture import (
    C_HEADER,
    C_OPTIONS,
    C_RULES,
    C_TESTS_BODY,
    CPP_HEADER,
    CPP_OPTIONS,
    CPP_RULES,
    CPP_TESTS_BODY,
    by_id,
    c_project,
    cpp_project,
    need_toolchain,
    trace,
)
from .test_c_rewrite import reason, rewrite, scan

need_toolchain()

AND = ["and", [["c", 0], ["c", 1]]]
NOT_AND = ["not", AND]
NOT_OR = ["not", ["or", [["c", 0], ["c", 1]]]]
PARAMS = "int a, int b, int c"


def c_fn(*lines: str) -> str:
    """A C function `f` whose body is `lines` (the first one is on line 2)."""
    body = "\n".join(f"    {line}" for line in lines)
    return f"int f({PARAMS}) {{\n{body}\n}}\n"


def cpp_fn(*lines: str) -> str:
    body = "\n".join(f"    {line}" for line in lines)
    return f"bool f({PARAMS}) {{\n{body}\n}}\n"


# --------------------------------------------------------------------------------------------
# What is rewritten
# --------------------------------------------------------------------------------------------


def test_the_probes_sit_on_the_assignment_and_the_read_is_left_alone(tmp_path: Path) -> None:
    text = c_fn("int ok = a && b;", "if (ok) {", "    return 1;", "}", "return 0;")
    result, _ = rewrite(tmp_path, "a.c", text, "c")
    assert result.untraceable == {}
    (plan,) = result.plans
    assert plan.tree == AND
    assert (plan.line_start, plan.line_end) == (2, 2)
    body = result.source.partition("#line 1\n")[2]
    probed = "(RRP_C(0, 0, 2, (a)) && RRP_C(0, 1, 2, (b)))"
    assert f"    int ok = (RRP_BEGIN(0), RRP_END(0, 2, {probed}));\n    if (ok) {{\n" in body
    assert body.count("RRP_") == 4  # begin, end and the two conditions: nothing at the read


def test_a_negated_read_records_the_negation_and_stores_the_value_unchanged(
    tmp_path: Path,
) -> None:
    text = c_fn("int bad = a || b;", "if (!bad) {", "    return 1;", "}", "return 0;")
    result, _ = rewrite(tmp_path, "a.c", text, "c")
    assert result.untraceable == {}
    (plan,) = result.plans
    assert plan.tree == NOT_OR  # the decision the lock holds is `!(a || b)`
    body = result.source.partition("#line 1\n")[2]
    probed = "(!(RRP_C(0, 0, 2, (a)) || RRP_C(0, 1, 2, (b))))"
    assert f"    int bad = !(RRP_BEGIN(0), RRP_END(0, 2, {probed}));\n    if (!bad) {{\n" in body


@pytest.mark.parametrize(
    ("language", "text", "tree"),
    [
        ("c", c_fn("int ok = a && b;", "return ok;"), AND),
        ("c", c_fn("int ok = a && b;", "return (ok);"), AND),
        ("c", c_fn("int ok = a && b;", "return !ok;"), NOT_AND),
        ("c", c_fn("int ok = a && b;", "if (!!ok) return 1;", "return 0;"), AND),
        ("c", c_fn("int ok = a && b;", "if (!(ok)) return 1;", "return 0;"), NOT_AND),
        ("c", c_fn("int ok = a && b;", "if (ok) g(); else if (c) h();", "return 0;"), AND),
        ("c", c_fn("int ok = a && b;", "while (ok) { g(); }", "return 0;"), AND),
        ("c", c_fn("int ok = a && b;", "for (int i = 0; ok; i++) { g(); }", "return 0;"), AND),
        ("c", c_fn("int ok = a && b;", "return ok ? 7 : 8;"), AND),
        ("c", c_fn("int ok = a && b;", "int r = ok ? 7 : 8;", "return r;"), AND),
        ("c", c_fn("int r;", "int ok = a && b;", "r = ok ? 7 : 8;", "return r;"), AND),
        ("c", c_fn("const int ok = a && b;", "if (ok) return 1;", "return 0;"), AND),
        ("c", c_fn("unsigned ok = a && b;", "if (ok) return 1;", "return 0;"), AND),
        # a call between is allowed in C (a documented limit: exit or longjmp inside it)
        ("c", c_fn("int ok = a && b;", "g();", "if (ok) return 1;", "return 0;"), AND),
        # a break that ends inside the statement between does not leave the block
        (
            "c",
            c_fn(
                "int ok = a && b;",
                "for (int i = 0; i < 3; i++) { if (i) break; }",
                "if (ok) return 1;",
                "return 0;",
            ),
            AND,
        ),
        # the assignment repeated by a loop, each time followed by its read
        (
            "c",
            c_fn(
                "int s = 0;",
                "while (c--) {",
                "    int ok = a && b; /* test it */",
                "    if (ok) s++;",
                "}",
                "return s;",
            ),
            AND,
        ),
        (
            "c",
            c_fn("int ok = (a && b) || (c && a);", "if (ok) return 1;", "return 0;"),
            ["or", [AND, ["and", [["c", 2], ["c", 3]]]]],
        ),
        ("cpp", cpp_fn("bool ok = a && b;", "if (ok) { return true; }", "return false;"), AND),
        (
            "cpp",
            cpp_fn("auto bad = a > 0 || b > 0;", "if (!bad) { return true; }", "return false;"),
            NOT_OR,
        ),
        ("cpp", cpp_fn("const bool ok = a && b;", "return ok;"), AND),
        ("cpp", cpp_fn("[[maybe_unused]] bool ok = a && b;", "return ok;"), AND),
        ("cpp", cpp_fn("bool ok = a && b;", "while (ok) { return true; }", "return c;"), AND),
        (
            "cpp",
            cpp_fn("bool ok = a && b;", "for (int i = 0; ok; ++i) { return true; }", "return c;"),
            AND,
        ),
        (
            "cpp",
            cpp_fn("bool ok = a && b;", "int n = 4;", "if (ok) { return n; }", "return c;"),
            AND,
        ),
        (
            "cpp",
            "template <class T>\nbool f(T a, T b) {\n"
            "    bool ok = a > 0 && b > 0;\n    return ok;\n}\n",
            AND,
        ),
    ],
)
def test_the_traceable_shapes(tmp_path: Path, language: str, text: str, tree: list[object]) -> None:
    result, _ = rewrite(tmp_path, "a.c" if language == "c" else "a.cpp", text, language)
    assert result.untraceable == {}
    assert [plan.tree for plan in result.plans] == [tree]


# --------------------------------------------------------------------------------------------
# What stays "not traceable", and why
# --------------------------------------------------------------------------------------------

JOINED = "merged from two statements"
NESTED = "sits inside another statement"


@pytest.mark.parametrize(
    ("language", "text", "needle"),
    [
        # the boolean is one operand of a larger decision: one vector, two evaluations
        ("c", c_fn("int ok = a && b;", "if (ok && c) return 1;", "return 0;"), JOINED),
        ("c", c_fn("int ok = a && b;", "if (c || ok) return 1;", "return 0;"), JOINED),
        (
            "c",
            c_fn("int ok = a && b;", "int ok2 = ok && c;", "if (ok2) return 1;", "return 0;"),
            JOINED,
        ),
        # the read is not what runs right after the assignment
        ("c", c_fn("int ok = a && b;", "if (c) { if (ok) return 1; }", "return 0;"), NESTED),
        (
            "c",
            c_fn("int ok = a && b;", "if (c) { g(); } else { if (ok) return 1; }", "return 0;"),
            NESTED,
        ),
        ("c", c_fn("int ok = a && b;", "{ if (ok) return 1; }", "return 0;"), NESTED),
        (
            "c",
            c_fn("int ok = a && b;", "for (int i = 0; i < c; i++) { if (ok) g(); }", "return 0;"),
            NESTED,
        ),
        ("c", c_fn("int ok = a && b;", "do { g(); } while (ok);", "return 0;"), "do-while"),
        (
            "c",
            c_fn("int ok = a && b;", "int r = g() + (ok ? 1 : 2);", "return r;"),
            "not the whole value of its statement",
        ),
        # something between the assignment and the read can leave first
        (
            "c",
            c_fn("int ok = a && b;", "if (c) return 5;", "if (ok) g();", "return 0;"),
            "`return`",
        ),
        (
            "c",
            c_fn(
                "for (int i = 0; i < 3; i++) {",
                "    int ok = a && b;",
                "    if (c) continue;",
                "    if (ok) g();",
                "}",
                "return 0;",
            ),
            "`continue`",
        ),
        (
            "c",
            c_fn(
                "for (int i = 0; i < 3; i++) {",
                "    int ok = a && b;",
                "    if (c) break;",
                "    if (ok) g();",
                "}",
                "return 0;",
            ),
            "`break`",
        ),
        ("c", c_fn("int ok = a && b;", "exit(1);", "if (ok) g();", "return 0;"), "exit()"),
        (
            "c",
            c_fn("int ok = a && b;", "longjmp(env, 1);", "if (ok) g();", "return 0;"),
            "longjmp()",
        ),
        (
            "c",
            c_fn("int ok = a && b;", "for (int i = exit(c); ok; i++) { g(); }", "return 0;"),
            "exit()",
        ),
        ("c", c_fn("int ok = a && b, n = exit(c);", "if (ok) g();", "return n;"), "exit()"),
        (
            "c",
            c_fn("setjmp(env);", "int ok = a && b;", "if (ok) g();", "return 0;"),
            "calls setjmp()",
        ),
        # what is assigned, and how
        ("c", c_fn("volatile int ok = a && b;", "if (ok) g();", "return 0;"), "`volatile`"),
        ("c", c_fn("static int ok = a && b;", "if (ok) g();", "return 0;"), "static storage"),
        ("c", c_fn("int ok = a && b;", "return ok + 1;"), "escapes"),
        ("c", c_fn("int ok = a && b;", "g(ok);", "return 0;"), "escapes"),
        ("c", c_fn("int ok = a && b;", "ok = c;", "if (ok) g();", "return 0;"), "2 times"),
        (
            "c",
            c_fn("int ok = IS_SET(a) && b;", "if (ok) g();", "return 0;"),
            "macro-like call IS_SET",
        ),
        ("c", c_fn("int ok = a && b;", "assert(ok);", "return 0;"), "escapes"),
        ("c", c_fn("assert(a && b);", "return 0;"), "assert"),
        (
            "c",
            "#define BOTH(a, b) int ok = (a) && (b)\n"
            "int f(int x, int y) {\n    BOTH(x, y);\n    if (ok) return 1;\n    return 0;\n}\n",
            "macro",
        ),
        # C++ only
        (
            "cpp",
            cpp_fn("std::optional<bool> ok = a && b;", "if (ok) { return true; }", "return c;"),
            "built-in scalar type",
        ),
        (
            "cpp",
            cpp_fn("bool ok = a && b;", "if (int n = c; ok) { return n; }", "return false;"),
            "with an initializer",
        ),
        (
            "cpp",
            cpp_fn("bool ok = a && b;", "int n = h(c);", "if (ok) { return n; }", "return c;"),
            "can throw",
        ),
        (
            "cpp",
            cpp_fn("bool ok = a && b;", "std::string s;", "if (ok) { return true; }", "return c;"),
            "can throw",
        ),
        (
            "cpp",
            cpp_fn("bool ok = a && b;", "delete p;", "if (ok) { return true; }", "return c;"),
            "can throw",
        ),
        (
            "cpp",
            cpp_fn(
                "bool ok = a && b;", "for (int i = h(c); ok; ++i) { return true; }", "return c;"
            ),
            "can throw",
        ),
        (
            "cpp",
            cpp_fn("bool ok = a && b;", "throw 1;", "if (ok) { return true; }", "return c;"),
            "`throw`",
        ),
        (
            "cpp",
            cpp_fn("bool ok = a && b;", "auto l = [&]() { return ok; };", "return l();"),
            "nested function or lambda",
        ),
        (
            "cpp",
            "constexpr bool f(int a, int b) {\n    bool ok = a && b;\n    return ok;\n}\n",
            "constexpr or consteval",
        ),
        (
            "cpp",
            "struct F { bool v; };\nbool operator&&(const F &a, const F &b);\n"
            "bool f(int a, int b) {\n    bool ok = a && b;\n    return ok;\n}\n",
            "operator&&, operator|| or operator!",
        ),
    ],
)
def test_the_unprovable_shapes_stay_untraceable_with_their_reason(
    tmp_path: Path, language: str, text: str, needle: str
) -> None:
    name = "a.c" if language == "c" else "a.cpp"
    result, ids = rewrite(tmp_path, name, text, language)
    assert result.plans == [], result.untraceable
    assert reason(result, needle), result.untraceable
    assert result.untraceable and set(result.untraceable) <= set(ids)
    assert result.source == text  # nothing is written for a file with no traced decision


def span_of(text: str, needle: str, inside: str) -> Span:
    """The span of `needle` in the last `inside` of `text` (1-based line, 0-based column)."""
    at = text.rindex(inside) + inside.index(needle)
    line = text.count("\n", 0, at)
    col = at - (text.rfind("\n", 0, at) + 1)
    return Span(line + 1, col, line + 1, col + len(needle))


@pytest.mark.parametrize(
    ("text", "needle"),
    [
        # the analyzer refuses a name bound twice; the tracer must not rely on that
        (c_fn("int ok = a && b;", "ok = c;", "if (ok) g();", "return 0;"), "appears again"),
        # ... or a name whose address is taken
        (c_fn("int ok = a && b;", "int *p = &ok;", "if (ok) g();", "return 0;"), "appears again"),
        # ... or a function with a label
        (
            c_fn(
                "again: g();", "int ok = a && b;", "if (ok) g();", "if (c) goto again;", "return 0;"
            ),
            "uses a label",
        ),
    ],
)
def test_the_tracer_checks_the_merged_shape_itself(tmp_path: Path, text: str, needle: str) -> None:
    """A decision the analyzer wrongly marks merged is still refused by the tracer's own proof."""
    lines = text.splitlines()
    (decision,) = [
        d for d in scan(tmp_path, "a.c", text, "c") if "&&" in lines[d.span.start_line - 1]
    ]
    forged = replace(
        decision,
        analyzable=True,
        unanalyzable_reason=None,
        merged_from=[span_of(text, "ok", "if (ok)")],
    )
    tracer = tracers.get("c")
    assert tracer is not None
    result = tracer.rewrite(text, [forged], {forged.id: 0})
    assert result.plans == []
    assert reason(result, needle), result.untraceable


def test_a_merged_read_that_is_not_a_plain_name_is_refused(tmp_path: Path) -> None:
    text = c_fn("int ok = a && b;", "if (ok) return 1;", "return 0;")
    (decision,) = scan(tmp_path, "a.c", text, "c")
    forged = replace(decision, merged_from=[decision.span])  # not an identifier
    tracer = tracers.get("c")
    assert tracer is not None
    result = tracer.rewrite(text, [forged], {forged.id: 0})
    assert result.plans == [] and reason(result, JOINED)


def test_a_source_edited_since_the_lock_is_not_traced_at_the_assignment(tmp_path: Path) -> None:
    text = c_fn("int ok = a && b;", "if (ok) return 1;", "return 0;")
    (decision,) = scan(tmp_path, "a.c", text, "c")
    tracer = tracers.get("c")
    assert tracer is not None
    edited = text.replace("if (ok) return 1;", "if (!ok) return 1;")  # the read now negates
    result = tracer.rewrite(edited, [decision], {decision.id: 0})
    assert result.plans == []
    assert result.untraceable


def test_self_check_rejects_a_negated_rewrite_whose_shape_is_wrong(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    text = c_fn("int bad = a || b;", "if (!bad) return 1;", "return 0;")
    decisions = scan(tmp_path, "a.c", text, "c")
    real = _cfamily._apply

    def corrupt(source: bytes, wraps: object) -> bytes:
        # drop the outer `!`: the stored value would be the negation of the initializer
        return real(source, wraps).replace(b"!(RRP_BEGIN(", b"(RRP_BEGIN(")  # type: ignore[arg-type]

    monkeypatch.setattr(_cfamily, "_apply", corrupt)
    tracer = tracers.get("c")
    assert tracer is not None
    with pytest.raises(Untraceable, match="self-check"):
        tracer.rewrite(text, decisions, {decisions[0].id: 0})


def test_self_check_accepts_a_negated_rewrite_of_an_initializer_that_starts_with_a_bang(
    tmp_path: Path,
) -> None:
    text = c_fn("int bad = !(a || b);", "if (!bad) return 1;", "return 0;")
    result, _ = rewrite(tmp_path, "a.c", text, "c")
    assert result.untraceable == {}
    assert len(result.plans) == 1


def test_mutation_of_a_merged_decision_changes_the_assignment_only(tmp_path: Path) -> None:
    text = c_fn("int ok = a && b;", "if (ok) return 1;", "return 0;")
    (decision,) = scan(tmp_path, "a.c", text, "c")
    tracer = tracers.get("c")
    assert tracer is not None
    out = tracer.mutate(text, decision, "A")
    assert out == c_fn("int ok = (!(a)) && b;", "if (ok) return 1;", "return 0;")


# --------------------------------------------------------------------------------------------
# End to end: a real build, the probes, the real gate
# --------------------------------------------------------------------------------------------

C_MERGED_RULES = """
int gate(int active, int admin) {
    int ok = active && admin;
    if (ok) {
        return 1;
    }
    return 0;
}

int blocked(int a, int b) {
    int bad = a || b;
    if (!bad) {
        return 1;
    }
    return 0;
}

int label(int a, int b) {
    int both = a && b;
    return both ? 7 : 8;
}

int count(const int *a, const int *b, int n) {
    int hits = 0;
    while (n--) {
        int hit = a[n] && b[n];
        if (hit) {
            hits++;
        }
    }
    return hits;
}

int viaother(int a, int b, int c) {
    int ok = a && b;
    if (ok || c) {
        return 1;
    }
    return 0;
}

int either(int a, int b) {
    int none = !(a || b);
    if (!none) {
        return 1;
    }
    return 0;
}
"""

C_MERGED_DECLS = (
    "int gate(int active, int admin);\nint blocked(int a, int b);\nint label(int a, int b);\n"
    "int count(const int *a, const int *b, int n);\nint viaother(int a, int b, int c);\n"
    "int either(int a, int b);\n"
)

C_MERGED_BODY = """\
    CHECK("gate_both", gate(1, 1) == 1);
    CHECK("gate_first_off", gate(0, 1) == 0);
    CHECK("gate_second_off", gate(1, 0) == 0);
    CHECK("blocked_neither", blocked(0, 0) == 1);
    CHECK("blocked_first", blocked(1, 0) == 0);
    CHECK("blocked_second", blocked(0, 1) == 0);
    CHECK("label_both", label(1, 1) == 7);
    CHECK("label_first_off", label(0, 1) == 8);
    CHECK("label_second_off", label(1, 0) == 8);
    {
        int a[3] = {1, 1, 0};
        int b[3] = {1, 0, 1};
        CHECK("count_mixed", count(a, b, 3) == 1);
    }
    CHECK("viaother_c", viaother(0, 0, 1) == 1);
    CHECK("either_neither", either(0, 0) == 0);
    CHECK("either_first", either(1, 0) == 1);
    CHECK("either_second", either(0, 1) == 1);
"""

GATE = "rules.c::gate::1"
EITHER = "rules.c::either::1"
BLOCKED = "rules.c::blocked::1"
LABEL = "rules.c::label::1"
COUNT = "rules.c::count::1"
VIAOTHER = "rules.c::viaother::1"


def c_merged_project(root: Path, body: str = C_MERGED_BODY) -> None:
    c_project(
        root,
        rules=C_RULES + C_MERGED_RULES,
        body=C_TESTS_BODY + body,
        header=C_HEADER.replace("#endif", C_MERGED_DECLS + "#endif"),
    )


def witnesses(gate: GateResult, decision_id: str) -> set[str]:
    d = by_id(gate, decision_id)
    assert d.trace is not None
    return {t for c in d.trace.conditions for t in c.true_tests + c.false_tests}


@pytest.fixture(scope="module")
def c_merged_green(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path, GateResult]:
    root = tmp_path_factory.mktemp("c_merged_green")
    c_merged_project(root)
    run_dir, gate = trace(root, "c", C_OPTIONS, flake_reruns=0)
    return root, run_dir, gate


def test_c_merged_booleans_are_traced_and_pass(
    c_merged_green: tuple[Path, Path, GateResult],
) -> None:
    _, _, gate = c_merged_green
    for decision_id in (GATE, BLOCKED, LABEL, COUNT, EITHER):
        result = by_id(gate, decision_id)
        assert result.status == "PASS", (decision_id, result.reasons)
        assert result.trace is not None
        assert all(c.status == "PAIR" for c in result.trace.conditions), decision_id
    assert witnesses(gate, GATE) == {"gate_both", "gate_first_off", "gate_second_off"}
    assert witnesses(gate, BLOCKED) == {"blocked_neither", "blocked_first", "blocked_second"}
    assert witnesses(gate, COUNT) == {"count_mixed"}


def test_c_a_merged_boolean_combined_with_another_condition_still_fails_closed(
    c_merged_green: tuple[Path, Path, GateResult],
) -> None:
    _, _, gate = c_merged_green
    result = by_id(gate, VIAOTHER)
    assert result.status != "PASS"
    assert any(JOINED in r for r in result.reasons), result.reasons
    assert not gate.passed  # no waiver: this decision alone keeps the gate red


def test_c_merged_instrumented_run_behaves_like_the_plain_run(
    c_merged_green: tuple[Path, Path, GateResult],
) -> None:
    root, run_dir, _ = c_merged_green
    logs = run_dir / ev.LOGS_DIR
    assert (logs / "plain.log").read_bytes() == (logs / "traced.log").read_bytes()
    assert b"blocked_neither ok" in (logs / "traced.log").read_bytes()
    assert b"FAIL" not in (logs / "traced.log").read_bytes()
    text = next((run_dir / "instrumented").rglob("rules.c")).read_text(encoding="utf-8")
    assert "int bad = !(RRP_BEGIN(" in text and "if (!bad) {" in text
    assert "int ok = (RRP_BEGIN(" in text and "if (ok) {" in text
    assert "RRP_" not in (root / "src" / "rules.c").read_text(encoding="utf-8")


def test_c_merged_missing_pair_is_reported_not_hidden(tmp_path: Path) -> None:
    body = C_MERGED_BODY.replace('    CHECK("gate_second_off", gate(1, 0) == 0);\n', "")
    c_merged_project(tmp_path, body)
    _, gate = trace(tmp_path, "c", C_OPTIONS, flake_reruns=0)
    result = by_id(gate, GATE)
    assert result.status != "PASS"
    assert result.trace is not None
    status = {c.condition: c.status for c in result.trace.conditions}
    assert status["A"] == "PAIR" and status["B"] != "PAIR"
    assert not any(JOINED in r or "not traceable" in r for r in result.reasons), result.reasons
    assert by_id(gate, BLOCKED).status == "PASS"


def test_c_merged_missing_pair_of_a_negated_read_is_reported(tmp_path: Path) -> None:
    body = C_MERGED_BODY.replace('    CHECK("blocked_first", blocked(1, 0) == 0);\n', "")
    c_merged_project(tmp_path, body)
    _, gate = trace(tmp_path, "c", C_OPTIONS, flake_reruns=0)
    result = by_id(gate, BLOCKED)
    assert result.status != "PASS"
    assert result.trace is not None
    status = {c.condition: c.status for c in result.trace.conditions}
    assert status["A"] != "PAIR" and status["B"] == "PAIR"


def test_c_merged_decision_is_mutated_and_killed_through_the_assignment(tmp_path: Path) -> None:
    c_merged_project(tmp_path)
    _, gate = trace(
        tmp_path,
        "c",
        C_OPTIONS,
        flake_reruns=0,
        mutation="listed",
        mutation_decisions=(GATE, BLOCKED),
    )
    for decision_id in (GATE, BLOCKED):
        mutation = by_id(gate, decision_id).mutation
        assert mutation is not None, decision_id
        assert {v["status"] for v in mutation["conditions"].values()} == {"killed"}, decision_id


CPP_MERGED_RULES = """
bool open_gate(bool active, bool admin) {
    bool ok = active && admin;
    if (ok) {
        return true;
    }
    return false;
}

bool all_clear(int a, int b) {
    auto bad = a < 0 || b < 0;
    if (!bad) {
        return true;
    }
    return false;
}

bool viaother(bool a, bool b, bool c) {
    bool ok = a && b;
    if (ok || c) {
        return true;
    }
    return false;
}
"""

CPP_MERGED_DECLS = (
    "bool open_gate(bool active, bool admin);\nbool all_clear(int a, int b);\n"
    "bool viaother(bool a, bool b, bool c);\n"
)

CPP_MERGED_BODY = """\
    CHECK("open_both", open_gate(true, true));
    CHECK("open_first_off", !open_gate(false, true));
    CHECK("open_second_off", !open_gate(true, false));
    CHECK("clear_none", all_clear(1, 1));
    CHECK("clear_first", !all_clear(-1, 1));
    CHECK("clear_second", !all_clear(1, -1));
    CHECK("viaother_c", viaother(false, false, true));
"""

OPEN = "rules.cpp::open_gate::1"
CLEAR = "rules.cpp::all_clear::1"


@pytest.fixture(scope="module")
def cpp_merged_green(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path, GateResult]:
    root = tmp_path_factory.mktemp("cpp_merged_green")
    cpp_project(
        root,
        rules=CPP_RULES + CPP_MERGED_RULES,
        body=CPP_TESTS_BODY + CPP_MERGED_BODY,
        header=CPP_HEADER.replace("#endif", CPP_MERGED_DECLS + "#endif"),
    )
    run_dir, gate = trace(root, "cpp", CPP_OPTIONS, flake_reruns=0)
    return root, run_dir, gate


def test_cpp_merged_bool_and_auto_are_traced_and_pass(
    cpp_merged_green: tuple[Path, Path, GateResult],
) -> None:
    _, run_dir, gate = cpp_merged_green
    for decision_id in (OPEN, CLEAR):
        result = by_id(gate, decision_id)
        assert result.status == "PASS", (decision_id, result.reasons)
        assert result.trace is not None
        assert all(c.status == "PAIR" for c in result.trace.conditions)
    logs = run_dir / ev.LOGS_DIR
    assert (logs / "plain.log").read_bytes() == (logs / "traced.log").read_bytes()
    text = next((run_dir / "instrumented").rglob("rules.cpp")).read_text(encoding="utf-8")
    assert "auto bad = !(RRP_BEGIN(" in text and "bool ok = (RRP_BEGIN(" in text


def test_cpp_a_merged_boolean_combined_with_another_condition_still_fails_closed(
    cpp_merged_green: tuple[Path, Path, GateResult],
) -> None:
    _, _, gate = cpp_merged_green
    result = by_id(gate, "rules.cpp::viaother::1")
    assert result.status != "PASS"
    assert any(JOINED in r for r in result.reasons), result.reasons
    assert not gate.passed
