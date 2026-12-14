"""The C/C++ rewriter alone (no build): what it instruments, what it refuses, and its self-check."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from riskrated.decisions.ir import Decision
from riskrated.decisions.scan import scan_path
from riskrated.tracing import tracers
from riskrated.tracing.langs import _cfamily
from riskrated.tracing.plan import RewriteResult, Untraceable

from .c_fixture import need_toolchain

need_toolchain()


def scan(tmp_path: Path, name: str, text: str, language: str) -> list[Decision]:
    (tmp_path / name).write_text(text, encoding="utf-8")
    return list(scan_path(tmp_path, tmp_path, languages=[language]).decisions)


def rewrite(tmp_path: Path, name: str, text: str, language: str) -> tuple[RewriteResult, list[str]]:
    decisions = scan(tmp_path, name, text, language)
    tracer = tracers.get(language)
    assert tracer is not None
    k_of = {d.id: i for i, d in enumerate(sorted(decisions, key=lambda d: d.id))}
    result = tracer.rewrite(text, decisions, k_of)
    return result, [d.id for d in decisions]


def reason(result: RewriteResult, needle: str) -> bool:
    return any(needle in why for why in result.untraceable.values())


def test_line_numbers_do_not_move(tmp_path: Path) -> None:
    text = (
        "int f(int a, int b) {\n    if (a &&\n        b) {\n        return 1;\n    }\n"
        "    return 0;\n}\n"
    )
    result, _ = rewrite(tmp_path, "a.c", text, "c")
    assert len(result.plans) == 1
    preamble, _, body = result.source.partition("#line 1\n")
    assert body.count("\n") == text.count("\n")
    plan = result.plans[0]
    assert (plan.line_start, plan.line_end) == (2, 3)
    assert [leaf.text for leaf in plan.leaves] == ["a", "b"]
    assert plan.tree == ["and", [["c", 0], ["c", 1]]]
    assert "RRP_LOADED" in preamble


def test_every_leaf_is_wrapped_once_and_operators_are_untouched(tmp_path: Path) -> None:
    text = "int f(int a, int b, int c) {\n    return !(a && (b || !c));\n}\n"
    result, _ = rewrite(tmp_path, "a.c", text, "c")
    body = result.source.partition("#line 1\n")[2]
    assert body.count("RRP_C(") == 3
    assert "&&" in body and "||" in body
    assert result.plans[0].tree == [
        "not",
        ["and", [["c", 0], ["or", [["c", 1], ["not", ["c", 2]]]]]],
    ]


def test_byte_order_mark_is_kept_in_front_of_the_preamble(tmp_path: Path) -> None:
    text = "\ufeffint f(int a, int b) { return a && b; }\n"
    result, _ = rewrite(tmp_path, "a.c", text, "c")
    assert result.source.startswith("\ufeff#include <riskrated_probe.h>")


def test_constructor_initializer_lambda_and_template_are_traced(tmp_path: Path) -> None:
    text = (
        "struct S {\n    bool v;\n    S(bool a, bool b) : v(a && b) {}\n};\n"
        "bool g(int a, int b) {\n    auto l = [](int x, int y) { return x > 0 && y > 0; };\n"
        "    return l(a, b);\n}\n"
        "template <typename T>\nbool h(T a, T b) { return a > 0 && b > 0; }\n"
    )
    result, ids = rewrite(tmp_path, "a.cpp", text, "cpp")
    assert result.untraceable == {}
    assert len(result.plans) == len(ids) == 3


@pytest.mark.parametrize(
    ("language", "name", "text", "needle"),
    [
        (
            "cpp",
            "a.cpp",
            "bool f();\nbool h();\nbool g = f() && h();\n",
            "at file or namespace level",
        ),
        (
            "cpp",
            "a.cpp",
            "constexpr bool both(int a, int b) { return a > 0 && b > 0; }\n",
            "constexpr or consteval function",
        ),
        (
            "cpp",
            "a.cpp",
            "bool f(int a) {\n    auto l = [](int x, int y) constexpr { return x > 0 && y > 0; };\n"
            "    return l(a, a);\n}\n",
            "constexpr lambda",
        ),
        (
            "c",
            "a.c",
            "enum { N = 2, M = 3 };\nint f(void) {\n    static int v = (N > 1 && M > 2);\n"
            "    return v;\n}\n",
            "has static storage",
        ),
        (
            "c",
            "a.c",
            "int f(int a, int b) {\n    if ((a > 0) & (b > 0)) {\n        return 1;\n    }\n"
            "    return 0;\n}\n",
            "non-short-circuit",
        ),
        (
            "c",
            "a.c",
            "int f(int a, int b, int c) {\n    int ok = a && b;\n    if (ok || c) {\n"
            "        return 1;\n    }\n    return 0;\n}\n",
            "merged",
        ),
        (
            "c",
            "a.c",
            "int f(int a, int b) {\n    if (a && ({ int t = b; t > 0; })) {\n        return 1;\n"
            "    }\n    return 0;\n}\n",
            "statement expression",
        ),
        (
            "c",
            "a.c",
            "#include <stdlib.h>\nint f(int a, int b) {\n    if (a && (b > 0 || (exit(1), 0))) {\n"
            "        return 1;\n    }\n    return 0;\n}\n",
            "exit()",
        ),
        (
            "c",
            "a.c",
            "int rrp_mine;\nint f(int a, int b) { return a && b; }\n",
            "reserved for the probe runtime",
        ),
        (
            "cpp",
            "a.cpp",
            "struct F { bool v; };\nbool operator!(const F &f) { return !f.v; }\n"
            "bool g(bool a, bool b) { return a && b; }\n",
            "operator&&, operator|| or operator!",
        ),
    ],
)
def test_untraceable_decisions_fail_closed_with_a_reason(
    tmp_path: Path, language: str, name: str, text: str, needle: str
) -> None:
    result, ids = rewrite(tmp_path, name, text, language)
    assert result.plans == [], result.untraceable
    assert reason(result, needle), result.untraceable
    assert set(result.untraceable) <= set(ids)
    assert result.source == text  # nothing is written for a file with no traced decision


def test_a_decision_inside_if_branches_is_still_traced(tmp_path: Path) -> None:
    text = (
        "int f(int a, int b) {\n#if defined(FAST)\n    return a && b;\n#else\n"
        "    return a || b;\n#endif\n}\n"
    )
    result, ids = rewrite(tmp_path, "a.c", text, "c")
    assert len(result.plans) == len(ids) >= 1


def test_mutate_negates_every_leaf_of_the_condition_only(tmp_path: Path) -> None:
    text = "int f(int a, int b) {\n    return a && b && a;\n}\n"
    decisions = scan(tmp_path, "a.c", text, "c")
    tracer = tracers.get("c")
    assert tracer is not None
    d = decisions[0]
    assert d.condition_ids[:2] == ["A", "B"]
    out = tracer.mutate(text, d, "A")
    assert out == "int f(int a, int b) {\n    return (!(a)) && b && (!(a));\n}\n"
    assert "RRP_" not in out


def test_self_check_rejects_a_rewrite_that_changes_the_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    text = "int f(int a, int b) { return a && b; }\n"
    decisions = scan(tmp_path, "a.c", text, "c")
    real = _cfamily._apply

    def corrupt(source: bytes, wraps: object) -> bytes:
        return real(source, wraps).replace(b"&&", b"||")  # type: ignore[arg-type]

    monkeypatch.setattr(_cfamily, "_apply", corrupt)
    tracer = tracers.get("c")
    assert tracer is not None
    with pytest.raises(Untraceable, match="self-check"):
        tracer.rewrite(text, decisions, {decisions[0].id: 0})


def test_a_source_that_does_not_match_the_lock_is_not_traced(tmp_path: Path) -> None:
    text = "int f(int a, int b) { return a && b; }\n"
    decisions = scan(tmp_path, "a.c", text, "c")
    tracer = tracers.get("c")
    assert tracer is not None
    edited = text.replace("a && b", "a && !b")
    result = tracer.rewrite(edited, decisions, {decisions[0].id: 0})
    assert result.plans == []
    assert result.untraceable


@pytest.mark.parametrize(
    ("language", "name", "text", "needle"),
    [
        ("cpp", "a.cpp", "bool f();\nbool h();\nbool g = f() && h();\n", "outside any function"),
        (
            "c",
            "a.c",
            "enum { N = 2, M = 3 };\nint f(void) {\n    static int v = (N > 1 && M > 2);\n"
            "    return v;\n}\n",
            "static storage duration",
        ),
    ],
)
def test_the_tracer_checks_the_context_itself(
    tmp_path: Path, language: str, name: str, text: str, needle: str
) -> None:
    """The analyzer already refuses these; the tracer must not depend on that."""
    decisions = [
        replace(d, analyzable=True, unanalyzable_reason=None)
        for d in scan(tmp_path, name, text, language)
    ]
    tracer = tracers.get(language)
    assert tracer is not None
    result = tracer.rewrite(text, decisions, {d.id: i for i, d in enumerate(decisions)})
    assert result.plans == []
    assert reason(result, needle), result.untraceable
