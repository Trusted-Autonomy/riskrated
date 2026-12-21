"""The Go source rewrite and mutation (tree-sitter only: no `go` needed).

The shapes are the contract of the Go tracer: every traceable decision becomes one closure with one
probe per condition, line numbers never move, and every shape the rewrite cannot keep identical is
reported untraceable with its reason.
"""

# ruff: noqa: E501  (one-line Go sources are the readable form of these cases)

from __future__ import annotations

import dataclasses
from typing import Any

import pytest

pytest.importorskip(
    "tree_sitter_go", reason="the Go grammar extra (riskrated[go]) is not installed"
)

from riskrated.decisions import analyzer_go as ag  # noqa: E402
from riskrated.tracing.langs import _go_rewrite as rw  # noqa: E402
from riskrated.tracing.langs import go  # noqa: E402
from riskrated.tracing.plan import RewriteResult, Untraceable  # noqa: E402

IMPORT = 'import rr_trace_rt "rr.invalid/rt"'
E = "rr_trace_rt.E"


def rewrite(src: str, path: str = "a.go") -> tuple[RewriteResult, list[Any]]:
    found = ag.extract(src, path)
    k_of = {d.id: i for i, d in enumerate(sorted(found, key=lambda d: d.id))}
    return go.TRACER.rewrite(src, found, k_of), found


def wrapped(k: int, body: str) -> str:
    return f"{E}({k}, func(rr_f *rr_trace_rt.F) bool {{ return {body} }})"


def test_an_if_condition_is_one_closure_with_a_probe_per_condition() -> None:
    src = "package x\nfunc f(a, b bool) int {\n\tif a && b {\n\t\treturn 1\n\t}\n\treturn 0\n}\n"
    result, _ = rewrite(src)
    probes = "rr_trace_rt.C(rr_f, 0, a) && rr_trace_rt.C(rr_f, 1, b)"
    assert result.source.splitlines()[2] == f"\tif {wrapped(0, probes)} {{"
    assert result.untraceable == {}
    plan = result.plans[0]
    assert plan.tree == ["and", [["c", 0], ["c", 1]]]
    assert (plan.line_start, plan.line_end) == (3, 3)


def test_no_line_moves_and_the_import_shares_the_package_line() -> None:
    src = "package x\nfunc f(a, b bool) bool {\n\treturn a &&\n\t\tb\n}\n"
    result, _ = rewrite(src)
    lines = result.source.splitlines()
    assert lines[0] == f"package x; {IMPORT}"
    assert lines[1] == "func f(a, b bool) bool {"
    # The multi-line condition keeps its two lines; only the registration is appended at the end.
    assert lines[2].startswith("\treturn rr_trace_rt.E(0, ")
    assert lines[3].endswith("})")
    assert lines[4] == "}"
    assert lines[5] == "var _ = rr_trace_rt.Loaded(0)"
    assert len(lines) == 6


def test_a_file_without_a_final_newline_and_a_bom_with_crlf_still_rewrite() -> None:
    result, _ = rewrite("package x\nfunc f(a, b bool) bool { return a && b }")
    assert result.untraceable == {} and result.source.endswith("Loaded(0)\n")
    crlf, _ = rewrite("\ufeffpackage x\r\nfunc f(a, b bool) bool {\r\n\treturn a && b\r\n}\r\n")
    assert crlf.untraceable == {}
    assert crlf.source.startswith(f"\ufeffpackage x; {IMPORT}\r\n")
    assert [p.line_start for p in crlf.plans] == [3]


def test_a_value_context_is_wrapped_and_short_circuit_is_kept_by_the_closure() -> None:
    src = "package x\nfunc f(a, b, c bool) bool {\n\treturn a || b && c\n}\n"
    result, _ = rewrite(src)
    body = "rr_trace_rt.C(rr_f, 0, a) || rr_trace_rt.C(rr_f, 1, b) && rr_trace_rt.C(rr_f, 2, c)"
    assert wrapped(0, body) in result.source
    assert result.plans[0].tree == ["or", [["c", 0], ["and", [["c", 1], ["c", 2]]]]]


def test_a_side_effecting_condition_is_probed_as_tainted() -> None:
    src = "package x\nfunc f(c chan bool, a bool) bool { return a && <-c }\n"
    result, _ = rewrite(src)
    assert "rr_trace_rt.CT(rr_f, 1, <-c)" in result.source
    assert "rr_trace_rt.C(rr_f, 0, a)" in result.source


def test_a_case_list_becomes_one_or_decision() -> None:
    src = "package x\nfunc f(n int) int {\n\tswitch {\n\tcase n < 0, n == 7:\n\t\treturn 1\n\t}\n\treturn 0\n}\n"
    result, _ = rewrite(src)
    body = "rr_trace_rt.C(rr_f, 0, n < 0) || rr_trace_rt.C(rr_f, 1, n == 7)"
    assert f"\tcase {wrapped(0, body)}:" in result.source
    assert result.plans[0].tree == ["or", [["c", 0], ["c", 1]]]


def test_a_compound_item_in_a_case_list_is_untraceable() -> None:
    src = "package x\nfunc f(n int) int {\n\tswitch {\n\tcase n < 0 || n > 3, n == 7:\n\t\treturn 1\n\t}\n\treturn 0\n}\n"
    result, _ = rewrite(src)
    assert result.plans == []
    assert "commas would have to become" in result.untraceable["a.go::f::1"]


@pytest.mark.parametrize(
    ("src", "tree", "stored"),
    [
        (
            "package x\nfunc f(a, b bool) bool {\n\tok := a && b\n\treturn ok\n}\n",
            ["and", [["c", 0], ["c", 1]]],
            "\tok := " + wrapped(0, "rr_trace_rt.C(rr_f, 0, a) && rr_trace_rt.C(rr_f, 1, b)"),
        ),
        (
            "package x\nfunc f(a, b bool) bool {\n\tok := a || b\n\treturn !ok\n}\n",
            ["not", ["or", [["c", 0], ["c", 1]]]],
            "\tok := !" + wrapped(0, "!(rr_trace_rt.C(rr_f, 0, a) || rr_trace_rt.C(rr_f, 1, b))"),
        ),
        (
            "package x\nfunc f(a, b bool) bool {\n\tvar ok = a && b\n\t// note\n\tif ok {\n\t\treturn true\n\t}\n\treturn false\n}\n",
            ["and", [["c", 0], ["c", 1]]],
            "\tvar ok = " + wrapped(0, "rr_trace_rt.C(rr_f, 0, a) && rr_trace_rt.C(rr_f, 1, b)"),
        ),
        (
            "package x\nfunc f(a, b bool) int {\n\tif ok := a && b; ok {\n\t\treturn 1\n\t}\n\treturn 0\n}\n",
            ["and", [["c", 0], ["c", 1]]],
            "\tif ok := "
            + wrapped(0, "rr_trace_rt.C(rr_f, 0, a) && rr_trace_rt.C(rr_f, 1, b)")
            + "; ok {",
        ),
    ],
    ids=["return", "negated-read", "var-and-comment", "if-init"],
)
def test_a_boolean_assigned_then_tested_is_one_decision_at_the_assignment(
    src: str, tree: list[Any], stored: str
) -> None:
    result, _ = rewrite(src)
    assert result.untraceable == {}, result.untraceable
    assert result.plans[0].tree == tree
    # The value stored is the original one (for `!ok` the closure returns the negation and the
    # assignment negates it back), so later uses of `ok` are unchanged.
    assert any(line == stored for line in result.source.splitlines()), result.source


@pytest.mark.parametrize(
    ("src", "needle"),
    [
        (
            "package x\nfunc f(a, b, c bool) bool {\n\tok := a && b\n\treturn ok && c\n}\n",
            "merged from two statements",
        ),
        (
            "package x\nfunc f(a, b bool) bool {\n\tok := a && b\n\tprintln(1)\n\treturn ok\n}\n",
            "not the very next statement",
        ),
        (
            "package x\nfunc f(a, b, c bool) int {\n\tok := a && b\n\tif c {\n\t\treturn 2\n\t} else if ok {\n\t\treturn 1\n\t}\n\treturn 0\n}\n",
            "sits inside another statement",
        ),
        (
            "package x\nfunc f(a, b bool) func() bool {\n\tok := a && b\n\treturn func() bool { return ok }\n}\n",
            "inside a func literal",
        ),
        (
            "package x\nfunc f(a, b bool) bool {\n\tok := a && b\n\tif ok {\n\t\tok = false\n\t}\n\treturn ok\n}\n",
            "bound 2 times",
        ),
        (
            "package x\nfunc f(a, b bool) int {\n\tok := a && b\n\tswitch {\n\tcase ok:\n\t\treturn 1\n\t}\n\treturn 0\n}\n",
            "not the whole condition of an if",
        ),
    ],
    ids=["joined", "statement-between", "else-if", "func-literal", "reassigned", "case-guard"],
)
def test_every_merged_boolean_shape_it_cannot_prove_is_refused_with_a_reason(
    src: str, needle: str
) -> None:
    result, found = rewrite(src)
    assert result.plans == []
    assert needle in result.untraceable[found[0].id], result.untraceable
    assert E not in result.source  # untraceable decisions are left exactly as written


@pytest.mark.parametrize(
    ("src", "needle"),
    [
        ("package x\nvar A, B = true, false\nvar R = A && B\n", "package level"),
        (
            "package x\nvar P, Q bool\nfunc init() {\n\tif P && Q {\n\t}\n}\n",
            "inside an init function",
        ),
        (
            "package x\nvar A, B = true, false\nvar F = func(a, b bool) bool { return a && b }\nvar G = func() bool { return A || B }()\n",
            "",
        ),
        (
            "package x\nfunc f(g func(), a bool) {\n\tdefer func() {\n\t\tif recover() != nil && a {\n\t\t}\n\t}()\n\tg()\n}\n",
            "recover()",
        ),
    ],
    ids=["package-level", "init", "package-level-func-literal-is-fine", "recover"],
)
def test_decisions_that_run_before_a_test_or_break_recover_are_untraceable(
    src: str, needle: str
) -> None:
    result, found = rewrite(src)
    if needle == "":
        assert result.untraceable == {} and len(result.plans) == len(found) == 2
        return
    assert result.plans == []
    assert any(needle in r for r in result.untraceable.values()), result.untraceable


def test_testmain_is_untraceable_only_in_a_test_file() -> None:
    src = 'package x\nimport "testing"\nfunc TestMain(m *testing.M) {\n\tif len(m.String()) > 1 && m != nil {\n\t}\n}\n'
    in_test, _ = rewrite(src, "a_test.go")
    assert "inside TestMain" in next(iter(in_test.untraceable.values()))
    elsewhere, _ = rewrite(src, "a.go")
    assert elsewhere.untraceable == {} and len(elsewhere.plans) == 1


@pytest.mark.parametrize("name", ["rr_trace_rt", "rr_f"])
def test_a_file_using_a_reserved_name_is_refused(name: str) -> None:
    src = f"package x\nvar {name} = 1\nfunc f(a, b bool) bool {{ return a && b }}\n"
    found = ag.extract(src, "a.go")
    with pytest.raises(Untraceable, match="reserved name"):
        go.TRACER.rewrite(src, found, {found[0].id: 0})


def test_a_decision_whose_lock_hash_does_not_match_the_source_is_untraceable() -> None:
    src = "package x\nfunc f(a, b bool) bool { return a && b }\n"
    stale = ag.extract(src.replace("a && b", "a || b"), "a.go")
    result = go.TRACER.rewrite(src, stale, {stale[0].id: 0})
    assert result.plans == []
    assert "no longer matches the lock" in result.untraceable[stale[0].id]


def test_a_rewrite_that_drifts_from_the_source_fails_its_own_self_check(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Sabotage: drop one probe from what is spliced in; the self-check must notice."""
    real = rw._inserts

    def broken(*args: Any, **kwargs: Any) -> Any:
        out, probes = real(*args, **kwargs)
        for i, ins in enumerate(out):
            if b"rr_trace_rt.C(rr_f, 1, " in ins.text:
                out[i] = dataclasses.replace(ins, text=b"")
                break
        return out, probes

    monkeypatch.setattr(rw, "_inserts", broken)
    src = "package x\nfunc f(a, b bool) bool { return a && b }\n"
    result, found = rewrite(src)
    assert result.plans == []
    assert "rewrite self-check failed" in result.untraceable[found[0].id]


def test_a_negation_that_is_dropped_fails_the_self_check(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Sabotage: lose the `!` the merged read needs; the self-check must notice."""
    real = rw._inserts

    def broken(*args: Any, **kwargs: Any) -> Any:
        out, probes = real(*args, **kwargs)
        for i, ins in enumerate(out):
            if ins.text.startswith(b"!"):
                out[i] = dataclasses.replace(ins, text=ins.text[1:])
        return out, probes

    monkeypatch.setattr(rw, "_inserts", broken)
    src = "package x\nfunc f(a, b bool) bool {\n\tok := a || b\n\treturn !ok\n}\n"
    result, found = rewrite(src)
    assert result.plans == []
    assert "rewrite self-check failed" in result.untraceable[found[0].id]


def test_mutation_negates_exactly_one_condition_and_adds_no_probe() -> None:
    src = "package x\nfunc f(a, b bool) bool {\n\treturn a && b\n}\n"
    found = ag.extract(src, "a.go")
    first = go.TRACER.mutate(src, found[0], "A")
    second = go.TRACER.mutate(src, found[0], "B")
    assert first == "package x\nfunc f(a, b bool) bool {\n\treturn !(a) && b\n}\n"
    assert second == "package x\nfunc f(a, b bool) bool {\n\treturn a && !(b)\n}\n"
    assert "rr_trace_rt" not in first


def test_mutating_a_merged_read_negates_at_the_assignment() -> None:
    src = "package x\nfunc f(a, b bool) bool {\n\tok := a && b\n\treturn ok\n}\n"
    found = ag.extract(src, "a.go")
    assert go.TRACER.mutate(src, found[0], "A") == src.replace("a && b", "!(a) && b")
