"""Scoring model (plan 01 5.3): the rubric property, the matrix validator and the gate."""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from riskrated.assurance.model import (
    DEFAULT_DETECTABILITY_RAISE,
    DEFAULT_MATRIX,
    DETECTABILITIES,
    IMPACT_CLASSES,
    LIKELIHOODS,
    MIN_TIER,
    TIERS,
    ScoringSettings,
    derive_tier,
    tier_rank,
    validate_matrix,
)
from riskrated.errors import ConfigError

from ..conftest import MakeProject, good_row
from .conftest import MakeV2, rr, v2_row


def _monotone_row(floor: int) -> st.SearchStrategy[tuple[str, ...]]:
    """A matrix row: non-decreasing in likelihood, each cell the minimum tier or one above."""
    return st.lists(st.integers(0, 1), min_size=5, max_size=5).map(
        lambda bumps: tuple(
            TIERS[min(floor + b, 3)]
            for b in sorted(bumps)
        )
    )


@st.composite
def valid_matrices(draw: st.DrawFn) -> dict[str, tuple[str, ...]]:
    return {k: draw(_monotone_row(tier_rank(MIN_TIER[k]))) for k in IMPACT_CLASSES}


@st.composite
def valid_detectability(draw: st.DrawFn) -> dict[int, int]:
    raises = sorted(draw(st.lists(st.integers(0, 1), min_size=3, max_size=3)))
    return dict(zip(DETECTABILITIES, raises, strict=True))


def test_default_matrix_is_itself_valid() -> None:
    validate_matrix(dict(DEFAULT_MATRIX), dict(DEFAULT_DETECTABILITY_RAISE))


@given(valid_matrices(), valid_detectability())
def test_likelihood_and_detectability_only_raise_by_at_most_one_tier(
    matrix: dict[str, tuple[str, ...]], detect: dict[int, int]
) -> None:
    """The plan 5.3 property, over every valid matrix and not just the shipped one:
    impact sets the minimum, nothing lowers it, nothing raises it by more than one tier, and a
    higher likelihood or worse detectability never lowers the result."""
    validate_matrix(matrix, detect)
    settings = ScoringSettings("impact-led-v2", matrix, detect)
    for klass in IMPACT_CLASSES:
        floor = tier_rank(MIN_TIER[klass])
        previous_l = -1
        for lk in LIKELIHOODS:
            previous_d = -1
            for d in (None, *DETECTABILITIES):
                tier = tier_rank(derive_tier(settings, klass, lk, d))
                assert floor <= tier <= min(floor + 1, 3)
                if d is not None:
                    assert tier >= tier_rank(derive_tier(settings, klass, lk, None))
                    assert tier >= previous_d
                    previous_d = tier
            base = tier_rank(derive_tier(settings, klass, lk, None))
            assert base >= previous_l
            previous_l = base


@given(
    st.sampled_from(IMPACT_CLASSES),
    st.sampled_from(LIKELIHOODS),
    st.sampled_from(LIKELIHOODS),
    st.sampled_from((None, *DETECTABILITIES)),
)
def test_default_matrix_monotone_in_likelihood(
    klass: str, a: int, b: int, d: int | None
) -> None:
    settings = ScoringSettings("impact-led-v2")
    lo, hi = sorted((a, b))
    assert tier_rank(derive_tier(settings, klass, lo, d)) <= tier_rank(
        derive_tier(settings, klass, hi, d)
    )


def test_impact_class_alone_decides_the_floor() -> None:
    s = ScoringSettings("impact-led-v2")
    assert derive_tier(s, "I4", 1, 1) == "CRITICAL"  # catastrophic impact, rare: still CRITICAL
    assert derive_tier(s, "I1", 5, 3) == "MEDIUM"  # trivial impact never reaches HIGH


@pytest.mark.parametrize(
    "klass, cells, message",
    [
        ("I3", ("MEDIUM",) * 5, "below"),  # lowers I3 under its floor
        ("I1", ("HIGH",) * 5, "more than one"),  # raises I1 by two tiers
        ("I2", ("HIGH", "MEDIUM", "MEDIUM", "HIGH", "HIGH"), "never give a lower tier"),
    ],
)
def test_validator_rejects_matrices_that_break_the_rule(
    klass: str, cells: tuple[str, ...], message: str
) -> None:
    matrix = {k: tuple(v) for k, v in DEFAULT_MATRIX.items()}
    matrix[klass] = cells
    with pytest.raises(ConfigError, match=message):
        validate_matrix(matrix, dict(DEFAULT_DETECTABILITY_RAISE))


def test_scoring_gate_green_and_derived_values_are_never_trusted(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_v2()
    assert rr(cfg, "check", "scoring") == 0
    # a declared tier that disagrees with the derived one is a finding
    cfg = make_v2([v2_row(tier="LOW")])
    assert rr(cfg, "check", "scoring") == 1
    assert "declared tier LOW disagrees with the derived HIGH" in capsys.readouterr().out


@pytest.mark.parametrize(
    "over, needle",
    [
        ({"score": 25}, "recorded score 25 is in band CRITICAL"),  # tampered score
        ({"impact_class": "I4"}, "derived from the ratings is CRITICAL"),
        ({"impact_class": "I9"}, "is not one of I1"),
        ({"likelihood": 7, "score": 35}, "likelihood 7 is not one of 1..5"),
        ({"rater": ""}, "no `rater`"),
        ({"rationale": None}, "no `rationale`"),
        ({"rated_on": "31/01/2025"}, "not an ISO date"),
    ],
)
def test_scoring_gate_is_red_on_each_violation(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str], over: dict[str, object], needle: str
) -> None:
    cfg = make_v2([v2_row(**over)])
    assert rr(cfg, "check", "scoring") == 1
    assert needle in capsys.readouterr().out


def test_legacy_scoring_checks_the_product(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_project([good_row(score=24)])
    assert rr(cfg, "check", "scoring") == 1
    assert "score 24 is not likelihood 5 x impact 5 = 25" in capsys.readouterr().out
    cfg = make_project([good_row()])
    assert rr(cfg, "check", "scoring") == 0


def test_hook_fields_are_shape_checked_not_enforced(make_v2: MakeV2) -> None:
    ok = v2_row(
        classification={"asset": "payments", "likelihood": 3},
        clauses=["ISO-X-1"],
        evidence=[{"kind": "pytest", "ref": "a", "period": {"start": "2025-01-01"}}],
    )
    assert rr(make_v2([ok]), "check", "scoring") == 0
    bad = v2_row(evidence=[{"kind": "pytest", "ref": "a", "period": {"start": "yesterday"}}])
    assert rr(make_v2([bad]), "check", "scoring") == 2
    assert rr(make_v2([v2_row(classification="nope")]), "check", "scoring") == 2
    assert rr(make_v2([ok]), "check", "profile") == 0

