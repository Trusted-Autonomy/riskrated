"""Severity bands for the legacy product score (likelihood x impact).

Ported unchanged from the first adopter's register renderer: CRITICAL >= 20,
HIGH 12-19, MEDIUM 6-11, LOW <= 5. Checked in order, highest severity first.
"""

from __future__ import annotations

BANDS: list[tuple[str, float, float]] = [
    ("CRITICAL", 20, float("inf")),
    ("HIGH", 12, 19),
    ("MEDIUM", 6, 11),
    ("LOW", float("-inf"), 5),
]

BAND_RANGE_LABELS: dict[str, str] = {
    "CRITICAL": "score >= 20",
    "HIGH": "score 12-19",
    "MEDIUM": "score 6-11",
    "LOW": "score <= 5",
}


def band_for_score(score: float) -> str:
    """Return the severity band name for a numeric risk score."""
    for name, low, high in BANDS:
        if low <= score <= high:
            return name
    raise ValueError(f"score {score!r} did not match any band")


def gated_band_label(min_score: int) -> str:
    """Name the bands a coverage threshold gates, lowest first ("HIGH/CRITICAL" for 12).

    Falls back to "score >= N" when the threshold does not sit on a band boundary, so the
    label never overstates what is gated.
    """
    aligned = [name for name, low, _ in BANDS if low >= min_score and low != float("-inf")]
    boundaries = {low for _, low, _ in BANDS}
    if min_score not in boundaries:
        return f"score >= {min_score}"
    return "/".join(reversed(aligned))
