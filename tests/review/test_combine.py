"""The deterministic combiner: documented rules, min-confidence, contradictory answers."""

from __future__ import annotations

import pytest

from riskrated.review.combine import VERDICTS, combine

OUT, WEAK, NONE = "asserts_outcome", "asserts_weak", "no_meaningful_assertion"

# (relevance, assertion_strength, would_catch) -> verdict: all twelve combinations
TABLE = {
    (True, OUT, True): "supports",
    (True, OUT, False): "weak",
    (True, WEAK, True): "weak",
    (True, WEAK, False): "weak",
    (True, NONE, True): "unclear",
    (True, NONE, False): "weak",
    (False, OUT, True): "unclear",
    (False, OUT, False): "contradicts",
    (False, WEAK, True): "unclear",
    (False, WEAK, False): "contradicts",
    (False, NONE, True): "unclear",
    (False, NONE, False): "contradicts",
}


@pytest.mark.parametrize(("answers", "expected"), list(TABLE.items()))
def test_every_answer_combination_has_the_documented_verdict(
    answers: tuple[bool, str, bool], expected: str
) -> None:
    assert combine(*answers, (0.9, 0.9, 0.9)).verdict == expected


def test_all_four_verdicts_are_reachable() -> None:
    assert set(TABLE.values()) == set(VERDICTS)


def test_confidence_is_the_minimum_of_the_three_not_the_mean() -> None:
    v = combine(True, OUT, True, (0.99, 0.55, 0.9))
    assert v.verdict == "supports" and v.confidence == 0.55


def test_a_test_judged_irrelevant_yet_able_to_catch_the_failure_is_unclear_not_supported() -> None:
    # the model contradicts itself: say so instead of picking a side
    assert combine(False, OUT, True, (0.9, 0.9, 0.9)).verdict == "unclear"
