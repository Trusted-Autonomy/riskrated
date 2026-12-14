"""`rr check scoring`: derived values are recomputed, never trusted (plan 01 1b-T2).

legacy-product
    When a row records both `likelihood` and `impact`, `score` must equal their product (the
    old register stored the score by hand and nothing checked it). A declared `tier`/`band`
    must match the band of the score.

impact-led-v2
    Each row needs a valid `impact_class` (I1..I4), `likelihood` (1..5), optional
    `detectability` (1..3), and a `rater`, an ISO `rated_on` and a `rationale`. The tier is
    derived from the lookup matrix. The legacy `score` field stays required by the 1a loader;
    here it must land in the derived tier's band, so the old gates and the new tier agree. A
    declared `tier`/`band` that disagrees with the derived one is a finding.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import date

from ..bands import band_for_score
from .model import (
    DETECTABILITIES,
    IMPACT_CLASSES,
    IMPACT_LED_V2,
    LIKELIHOODS,
    TIERS,
    ScoringSettings,
    derive_tier,
    tier_for_score,
)
from .ratings import Rating


@dataclass(frozen=True)
class GateResult:
    """Outcome of one assurance gate: `problems` fail it, `notes` are informational."""

    name: str
    problems: tuple[str, ...]
    notes: tuple[str, ...] = field(default=())
    # Shown after PASS: what the pass does not establish (for coverage, layers not executed).
    qualifier: str = ""

    @property
    def passed(self) -> bool:
        return not self.problems

    @property
    def headline(self) -> str:
        state = "PASS" if self.passed else "FAIL"
        if self.passed and self.qualifier:
            state += f" ({self.qualifier})"
        return f"rr check {self.name}: {state}"


def render_gate(result: GateResult) -> str:
    head = result.headline
    lines = [head, *(f"  - {p}" for p in result.problems)]
    lines += [f"  note: {n}" for n in result.notes]
    return "\n".join(lines)


def _rating_problems(settings: ScoringSettings, r: Rating) -> list[str]:
    problems: list[str] = []
    if r.impact_class is None:
        problems.append(f"{r.id}: impact-led-v2 needs `impact_class` (one of "
                        f"{', '.join(IMPACT_CLASSES)})")
    elif r.impact_class not in IMPACT_CLASSES:
        problems.append(f"{r.id}: impact_class {r.impact_class!r} is not one of "
                        f"{', '.join(IMPACT_CLASSES)}")
    if r.likelihood is None:
        problems.append(f"{r.id}: impact-led-v2 needs `likelihood` (1..5)")
    elif r.likelihood not in LIKELIHOODS:
        problems.append(f"{r.id}: likelihood {r.likelihood} is not one of 1..5")
    if r.detectability is not None and r.detectability not in DETECTABILITIES:
        problems.append(f"{r.id}: detectability {r.detectability} is not one of 1..3")
    if not (r.rater or "").strip():
        problems.append(f"{r.id}: no `rater` recorded")
    if not (r.rationale or "").strip():
        problems.append(f"{r.id}: no `rationale` recorded")
    if r.rated_on is None:
        problems.append(f"{r.id}: no `rated_on` date recorded")
    else:
        try:
            date.fromisoformat(r.rated_on)
        except ValueError:
            problems.append(f"{r.id}: rated_on {r.rated_on!r} is not an ISO date (YYYY-MM-DD)")
    return problems


def derived_tier(settings: ScoringSettings, r: Rating) -> str | None:
    """The tier the model derives for this row, or None when its ratings are unusable."""
    if settings.model != IMPACT_LED_V2:
        return tier_for_score(r.score)
    if (
        r.impact_class not in IMPACT_CLASSES
        or r.likelihood not in LIKELIHOODS
        or (r.detectability is not None and r.detectability not in DETECTABILITIES)
    ):
        return None
    assert r.impact_class is not None and r.likelihood is not None
    return derive_tier(settings, r.impact_class, r.likelihood, r.detectability)


def row_tier(settings: ScoringSettings, r: Rating) -> str:
    """Tier used by profile and baseline. Unusable v2 ratings fall back to the score's band
    (the scoring gate fails such a row on its own)."""
    return derived_tier(settings, r) or tier_for_score(r.score)


def row_tiers(settings: ScoringSettings, ratings: Mapping[str, Rating]) -> dict[str, str]:
    return {rid: row_tier(settings, r) for rid, r in ratings.items()}


def check_scoring(settings: ScoringSettings, ratings: Mapping[str, Rating]) -> GateResult:
    problems: list[str] = []
    for r in ratings.values():
        band = band_for_score(r.score)
        if settings.model == IMPACT_LED_V2:
            problems.extend(_rating_problems(settings, r))
            tier = derived_tier(settings, r)
            if tier is not None and band != tier:
                problems.append(
                    f"{r.id}: recorded score {r.score} is in band {band} but the "
                    f"{IMPACT_LED_V2} tier derived from the ratings is {tier}"
                )
            expected = tier
        else:
            expected = band
            if r.likelihood is not None and r.impact is not None:
                product = r.likelihood * r.impact
                if product != r.score:
                    problems.append(
                        f"{r.id}: score {r.score} is not likelihood {r.likelihood} x impact "
                        f"{r.impact} = {product}"
                    )
        for label, declared in (("tier", r.declared_tier), ("band", r.declared_band)):
            if declared is None:
                continue
            if declared not in TIERS:
                problems.append(f"{r.id}: declared {label} {declared!r} is not one of "
                                f"{', '.join(TIERS)}")
            elif expected is not None and declared != expected:
                problems.append(
                    f"{r.id}: declared {label} {declared} disagrees with the derived {expected} "
                    f"(derived values are never trusted from the file)"
                )
    notes = []
    if settings.model != IMPACT_LED_V2:
        unrated = sum(1 for r in ratings.values() if not (r.rater or "").strip())
        notes.append(
            f"scoring model legacy-product: {unrated} of {len(ratings)} row(s) record no rater, "
            f"rated_on or rationale (required only by impact-led-v2)"
        )
    return GateResult("scoring", tuple(problems), tuple(notes))
