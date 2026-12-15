"""The combiner is plain code: two independent confident signals demote, one never does, and
anything that kept the check from looking properly means a person decides."""

from __future__ import annotations

import pytest

from riskrated.draft import groom_combine as gc
from riskrated.draft.groom_bank import SIGNALS


def flag(signal: str, *, evidence: str = "callers", target: str | None = None) -> gc.Hit:
    return gc.Hit(signal, f"flag:{signal}", SIGNALS[signal].strength, True,
                  frozenset({evidence}), "detail", target)


def ask(signal: str, qid: str, p: float = 0.97, *, evidence: tuple[str, ...] = ("snippet",),
        target: str | None = None, conf: bool | None = None) -> gc.Hit:
    return gc.Hit(signal, f"question:{qid}", p, p >= 0.85 if conf is None else conf,
                  frozenset(evidence), f"{qid}=x", target)


def test_nothing_argued_is_keep() -> None:
    out = gc.combine([ask("reachable", "reach"), ask("not_mitigated", "mit")])
    assert out.groom == gc.KEEP and "nothing argues against" in out.reason


def test_one_confident_signal_is_needs_human_not_a_demotion() -> None:
    out = gc.combine([ask("mitigated", "mit")])
    assert out.groom == gc.NEEDS_HUMAN and out.confidence == 0.5
    assert "one signal is not enough" in out.reason


def test_two_independent_signals_for_the_same_class_demote() -> None:
    out = gc.combine([ask("unreachable", "reach", evidence=("snippet", "callers")),
                      flag("no_callers")])
    assert out.groom == "likely-dead-code"
    assert out.signals == ("question:reach=unreachable", "flag:no_callers=no_callers") or \
        set(out.signals) == {"question:reach=unreachable", "flag:no_callers=no_callers"}
    assert 0.8 < out.confidence <= 0.99


def test_two_signals_for_different_classes_do_not_add_up() -> None:
    out = gc.combine([ask("mitigated", "mit"), ask("intended", "doc", evidence=("docs_intent",))])
    assert out.groom == gc.NEEDS_HUMAN


def test_two_questions_resting_on_the_same_evidence_are_one_signal() -> None:
    a = ask("mitigated", "mit", evidence=("snippet",))
    b = ask("record_reliable", "rec", evidence=("snippet",))
    assert gc.combine([a, b]).groom == gc.NEEDS_HUMAN
    c = ask("record_reliable", "rec", evidence=("snippet", "docs_intent"))
    assert gc.combine([a, c]).groom == "likely-mitigated"


def test_the_same_signal_twice_is_one_signal() -> None:
    out = gc.combine([ask("mitigated", "a"), ask("mitigated", "b", evidence=("docs_intent",))])
    assert out.groom == gc.NEEDS_HUMAN


def test_a_signal_below_the_confidence_threshold_does_not_count() -> None:
    out = gc.combine([ask("mitigated", "mit", 0.6), ask("record_reliable", "rec", 0.7,
                                                         evidence=("callers",))])
    assert out.groom == gc.KEEP and "Weak signals" in out.reason


def test_a_confident_answer_the_other_way_blocks_a_demotion_and_is_flagged() -> None:
    out = gc.combine([ask("unreachable", "reach", evidence=("snippet", "callers")),
                      flag("no_callers"), ask("reachable", "reach2", evidence=("docs_intent",))])
    assert out.groom == gc.NEEDS_HUMAN
    assert gc.ANSWERS_DISAGREE in out.flags and "other way" in out.reason


def test_duplicates_need_the_same_target() -> None:
    near = flag("near_duplicate", evidence="cluster", target="DR-b")
    same = ask("same_risk", "same_risk_as", evidence=("other_snippet",), target="DR-b")
    out = gc.combine([near, same], flags=[gc.NEAR_DUPLICATE])
    assert out.groom == "duplicate-of:DR-b"
    other = ask("same_risk", "same_risk_as", evidence=("other_snippet",), target="DR-z")
    assert gc.combine([near, other]).groom == gc.NEEDS_HUMAN
    assert gc.combine([same]).groom == gc.NEEDS_HUMAN  # a lone model answer is not enough


def test_a_pair_answer_of_different_risk_blocks_a_duplicate_demotion() -> None:
    near = flag("near_duplicate", evidence="cluster", target="DR-b")
    same = ask("same_risk", "q1", target="DR-b", evidence=("other_snippet",))
    no = ask("different_risk", "q2", target="DR-b", evidence=("snippet",))
    assert gc.combine([near, same, no]).groom == gc.NEEDS_HUMAN


@pytest.mark.parametrize("problem", list(gc.PROBLEM_FLAGS))
def test_any_problem_means_needs_human_even_when_signals_agree(problem: str) -> None:
    hits = [ask("unreachable", "reach", evidence=("snippet", "callers")), flag("no_callers")]
    out = gc.combine(hits, [problem], problem_notes=["why"])
    assert out.groom == gc.NEEDS_HUMAN and problem in out.flags
    assert "could not look properly" in out.reason and "why" in out.reason


def test_a_problem_also_stops_keep() -> None:
    assert gc.combine([ask("reachable", "r")], [gc.SERVER_UNAVAILABLE]).groom == gc.NEEDS_HUMAN


def test_the_class_with_most_signals_wins_then_the_strongest() -> None:
    hits = [ask("unreachable", "reach", 0.99, evidence=("snippet", "callers")),
            flag("test_only", evidence="test_location"),
            ask("mitigated", "mit", 0.9), ask("record_reliable", "rec", 0.9,
                                              evidence=("docs_intent",))]
    out = gc.combine(hits)
    assert out.groom == "likely-dead-code" and "Also argued: likely-mitigated" in out.reason
    three = hits + [ask("bounded", "b", 0.86, evidence=("callers",))]
    assert gc.combine(three).groom == "likely-mitigated"  # three signals beat two


def test_flags_come_out_in_a_fixed_order() -> None:
    out = gc.combine([], [gc.QUESTION_ERROR, gc.SNIPPET_TRUNCATED],
                     flags=[gc.TEST_ONLY, gc.NO_CALLERS])
    assert list(out.flags) == [gc.NO_CALLERS, gc.TEST_ONLY, gc.SNIPPET_TRUNCATED,
                               gc.QUESTION_ERROR]


def test_unwired_public_code_is_needs_human_with_a_reason_and_never_a_demotion() -> None:
    out = gc.combine([], flags=[gc.NO_CALLERS, gc.UNWIRED_PUBLIC])
    assert out.groom == gc.NEEDS_HUMAN and out.confidence == 0.5
    assert out.flags == ("no_callers", "unwired_public")
    assert "unwired" in out.reason and "not yet called" in out.reason


def test_unwired_public_plus_an_unreachable_answer_is_still_needs_human() -> None:
    # the model sees the same context as the caller search, so it is not a second signal here
    out = gc.combine([ask("unreachable", "reach", evidence=("snippet", "callers"))],
                     flags=[gc.NO_CALLERS, gc.UNWIRED_PUBLIC])
    assert out.groom == gc.NEEDS_HUMAN and "unwired" in out.reason


def test_unwired_public_does_not_block_a_demotion_two_other_signals_earn() -> None:
    out = gc.combine([ask("intended", "doc", evidence=("docs_intent",)),
                      ask("internal_only", "boundary", evidence=("snippet",))],
                     flags=[gc.NO_CALLERS, gc.UNWIRED_PUBLIC])
    assert out.groom == "likely-by-design" and "unwired_public" in out.flags


def test_a_problem_still_beats_the_unwired_note() -> None:
    out = gc.combine([], [gc.EVIDENCE_MISSING], flags=[gc.NO_CALLERS, gc.UNWIRED_PUBLIC])
    assert out.groom == gc.NEEDS_HUMAN and "could not look properly" in out.reason
