"""Kotlin: what a lambda body and a string template read counts toward coupling.

The reader used to skip every node whose type ends in `_literal`, which also swallowed
`lambda_literal` and string literals, so `xs.any { it > a } && a > 3` read `xs` and `a` as two
unrelated conditions. Every snippet is invented; the cases are the product of a few lambda
shapes, a few places for the shared variable and both boolean operators.
"""

from __future__ import annotations

import itertools

import pytest

pytest.importorskip("tree_sitter_kotlin")

from riskrated.decisions import analyzer_kotlin as ak  # noqa: E402

SIG = "fun f(a: Int, b: Int, xs: List<Int>, ys: List<Int>): Boolean {{ return {} }}"

# each shape reads `a` inside a lambda or a string template
SHARED_SHAPES = [
    "xs.any {{ it > {v} }}",
    "xs.all {{ x -> x > {v} }}",
    "xs.filter {{ it > {v} }}.isNotEmpty()",
    "xs.any {{ x -> ys.any {{ y -> y > x + {v} }} }}",
    "run {{ {v} > 1 }}",
    'xs.map {{ "$it$" + "${{{v}}}" }}.isEmpty()',
    '"${{{v}}}".isEmpty()',
    '"$' + '{v}".isEmpty()',
    '"n=$' + '{v}!".isEmpty()',
]
OTHER = ["{v} > 3", "{v} != 0", "!({v} < 0)"]


def coupling(condition: str) -> str:
    (decision,) = ak.extract(SIG.format(condition), "t.kt")
    return str(decision.coupling_class)


@pytest.mark.parametrize(
    ("shape", "other", "op", "flip"),
    list(itertools.product(SHARED_SHAPES, OTHER, ("&&", "||"), (False, True))),
)
def test_a_variable_read_inside_a_lambda_or_template_is_shared(
    shape: str, other: str, op: str, flip: bool
) -> None:
    left, right = shape.format(v="a"), other.format(v="a")
    condition = f"{right} {op} {left}" if flip else f"{left} {op} {right}"
    assert coupling(condition) == "shared-variable", condition


@pytest.mark.parametrize(
    "condition",
    [
        "xs.any { a -> a > 1 } && a > 3",            # the lambda's own parameter
        "xs.any { it > 1 } && a > 3",                # `it` is the lambda's own
        "xs.any { it > 1 } && it > 3",               # `it` outside a lambda is not the same name
        '"$b".isEmpty() && a > 3',                   # a different variable
        '"\\$a".isEmpty() && a > 3',                 # an escaped dollar is text
        "ys.any { y -> xs.any { it > y } } && b > 1",
    ],
)
def test_names_that_are_not_shared_stay_uncoupled(condition: str) -> None:
    assert coupling(condition) == "uncoupled", condition


def test_the_reported_case_is_shared() -> None:
    assert coupling("xs.any { it > a } && a > 3") == "shared-variable"
