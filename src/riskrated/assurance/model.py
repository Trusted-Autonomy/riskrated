"""Scoring models (plan 01, section 5.3). Schema provisional v1: frozen only at milestone 1.2.

Two models turn a row's ratings into a rigor *tier* (CRITICAL > HIGH > MEDIUM > LOW, the same
names the legacy bands use, so reports and gates read the same):

``legacy-product``
    The 1a behavior. The tier is the legacy band of the row's recorded ``score`` (likelihood x
    impact, CRITICAL >= 20 ... LOW <= 5). Nothing here changes what the 1a gates do.

``impact-led-v2``
    The impact class sets the *minimum* tier (I1 -> LOW ... I4 -> CRITICAL). Likelihood
    (L1..L5) and detectability (D1..D3) may raise the tier by at most one level and can never
    lower it below the impact tier. Lowering a likelihood therefore cannot silently lower the
    evidence a risk requires. The lookup matrix (impact class x likelihood -> tier) is data in
    config; ``validate_matrix`` rejects a matrix that would break the rule, so the property
    holds for every accepted configuration, not only for the shipped default.

Detectability is optional. Controllability is deliberately excluded from the core model (it is
pack-defined, plan 01 5.3); the rubric document records the reason.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..bands import band_for_score
from ..errors import ConfigError

LEGACY_PRODUCT = "legacy-product"
IMPACT_LED_V2 = "impact-led-v2"
MODELS = (LEGACY_PRODUCT, IMPACT_LED_V2)

TIERS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
IMPACT_CLASSES = ("I1", "I2", "I3", "I4")
LIKELIHOODS = (1, 2, 3, 4, 5)
DETECTABILITIES = (1, 2, 3)

MIN_TIER = {"I1": "LOW", "I2": "MEDIUM", "I3": "HIGH", "I4": "CRITICAL"}

# impact class -> tier at L1..L5. Each cell is the minimum tier or one above it.
DEFAULT_MATRIX: dict[str, tuple[str, ...]] = {
    "I1": ("LOW", "LOW", "LOW", "LOW", "MEDIUM"),
    "I2": ("MEDIUM", "MEDIUM", "MEDIUM", "HIGH", "HIGH"),
    "I3": ("HIGH", "HIGH", "HIGH", "CRITICAL", "CRITICAL"),
    "I4": ("CRITICAL", "CRITICAL", "CRITICAL", "CRITICAL", "CRITICAL"),
}
# detectability -> levels of raise (D3: failures are likely to go unnoticed).
DEFAULT_DETECTABILITY_RAISE: dict[int, int] = {1: 0, 2: 0, 3: 1}


def tier_rank(tier: str) -> int:
    return TIERS.index(tier)


@dataclass(frozen=True)
class ScoringSettings:
    model: str = LEGACY_PRODUCT
    matrix: dict[str, tuple[str, ...]] | None = None
    detectability_raise: dict[int, int] | None = None

    @property
    def effective_matrix(self) -> dict[str, tuple[str, ...]]:
        return self.matrix if self.matrix is not None else DEFAULT_MATRIX

    @property
    def effective_detectability(self) -> dict[int, int]:
        return (
            self.detectability_raise
            if self.detectability_raise is not None
            else DEFAULT_DETECTABILITY_RAISE
        )


def validate_matrix(matrix: dict[str, tuple[str, ...]], detectability: dict[int, int]) -> None:
    """Reject any matrix or detectability table that could lower a tier below the impact tier
    or raise it by more than one level (so the plan's 5.3 rule is a property of the config)."""
    if set(matrix) != set(IMPACT_CLASSES):
        raise ConfigError(
            f"[scoring.matrix] must define exactly {', '.join(IMPACT_CLASSES)}, "
            f"got {', '.join(sorted(matrix)) or 'nothing'}"
        )
    for klass in IMPACT_CLASSES:
        cells = matrix[klass]
        if len(cells) != len(LIKELIHOODS):
            raise ConfigError(
                f"[scoring.matrix].{klass} needs {len(LIKELIHOODS)} entries (L1..L5), "
                f"got {len(cells)}"
            )
        floor = tier_rank(MIN_TIER[klass])
        ceiling = min(floor + 1, len(TIERS) - 1)
        previous = floor
        for likelihood, tier in zip(LIKELIHOODS, cells, strict=True):
            if tier not in TIERS:
                raise ConfigError(
                    f"[scoring.matrix].{klass}[L{likelihood}] must be one of "
                    f"{', '.join(TIERS)}, got {tier!r}"
                )
            rank = tier_rank(tier)
            if rank < floor:
                raise ConfigError(
                    f"[scoring.matrix].{klass}[L{likelihood}] = {tier} is below the minimum tier "
                    f"{MIN_TIER[klass]} that impact class {klass} sets (a likelihood may never "
                    f"lower the tier)"
                )
            if rank > ceiling:
                raise ConfigError(
                    f"[scoring.matrix].{klass}[L{likelihood}] = {tier} raises the tier by more "
                    f"than one level above {MIN_TIER[klass]}"
                )
            if rank < previous:
                raise ConfigError(
                    f"[scoring.matrix].{klass} falls from L{likelihood - 1} to L{likelihood}: a "
                    f"higher likelihood must never give a lower tier"
                )
            previous = rank
    if set(detectability) != set(DETECTABILITIES):
        raise ConfigError("[scoring.detectability] must define D1, D2 and D3")
    last = 0
    for d in DETECTABILITIES:
        raise_by = detectability[d]
        if raise_by not in (0, 1):
            raise ConfigError(f"[scoring.detectability].D{d} must be 0 or 1, got {raise_by!r}")
        if raise_by < last:
            raise ConfigError("[scoring.detectability] must not decrease from D1 to D3")
        last = raise_by


def derive_tier(
    settings: ScoringSettings,
    impact_class: str,
    likelihood: int,
    detectability: int | None = None,
) -> str:
    """Tier for an impact-led-v2 rating. Raises ValueError on out-of-range inputs."""
    if impact_class not in IMPACT_CLASSES:
        raise ValueError(f"impact class {impact_class!r} is not one of {IMPACT_CLASSES}")
    if likelihood not in LIKELIHOODS:
        raise ValueError(f"likelihood {likelihood!r} is not one of {LIKELIHOODS}")
    if detectability is not None and detectability not in DETECTABILITIES:
        raise ValueError(f"detectability {detectability!r} is not one of {DETECTABILITIES}")
    floor = tier_rank(MIN_TIER[impact_class])
    rank = tier_rank(settings.effective_matrix[impact_class][likelihood - 1])
    if detectability is not None:
        raised = floor + settings.effective_detectability[detectability]
        rank = max(rank, min(raised, len(TIERS) - 1))
    return TIERS[max(rank, floor)]


def explain_tier(
    settings: ScoringSettings,
    impact_class: str,
    likelihood: int,
    detectability: int | None = None,
) -> str:
    """One sentence saying how the tier came about (used by calibration and report text)."""
    tier = derive_tier(settings, impact_class, likelihood, detectability)
    floor = MIN_TIER[impact_class]
    text = f"impact {impact_class} sets minimum {floor}"
    if tier == floor:
        return f"{text}; likelihood L{likelihood}" + (
            f" and detectability D{detectability}" if detectability is not None else ""
        ) + " do not raise it"
    by_matrix = settings.effective_matrix[impact_class][likelihood - 1] == tier
    by_detect = detectability is not None and (
        min(
            tier_rank(floor) + settings.effective_detectability[detectability],
            len(TIERS) - 1,
        )
        == tier_rank(tier)
    )
    causes = []
    if by_matrix:
        causes.append(f"likelihood L{likelihood}")
    if by_detect:
        causes.append(f"detectability D{detectability}")
    return f"{text}; {' and '.join(causes)} raise it one tier to {tier}"


def tier_for_score(score: int) -> str:
    """The legacy-product tier: the band of the recorded score."""
    return band_for_score(score)
