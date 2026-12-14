"""Two-rater calibration tooling (plan 01 5.3, 1b-T4): compare, export, map-legacy.

This is the *tool*. A real calibration needs two human raters scoring the rows independently;
nothing here produces one. The mechanical legacy -> v2 mapping below exists to demonstrate the
tooling and to show which rows a model switch would move, never as a rating of record.

A ratings file (provisional v1) is JSON:

    {"format": "riskrated-ratings/provisional-v1", "rater": "<name>", "model": "impact-led-v2",
     "ratings": [{"id": "SEC-04", "impact_class": "I3", "likelihood": 3, "detectability": 2,
                  "rationale": "...", "rated_on": "2025-01-31"}]}

`rr score compare` also accepts a register YAML as either side (its rows' v2 fields are read the
way `rr check scoring` reads them).
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from ..errors import ConfigError
from ..register import Register
from .model import (
    DETECTABILITIES,
    IMPACT_CLASSES,
    LIKELIHOODS,
    TIERS,
    ScoringSettings,
    derive_tier,
    explain_tier,
    tier_for_score,
    tier_rank,
)
from .ratings import Rating

FORMAT = "riskrated-ratings/provisional-v1"
LEGACY_MAP_RATER = "legacy-map-v0 (mechanical, not a human)"
# legacy impact 1-5 -> v2 class; likelihood carries over unchanged.
LEGACY_IMPACT_TO_CLASS = {1: "I1", 2: "I1", 3: "I2", 4: "I3", 5: "I4"}


@dataclass(frozen=True)
class RaterScoring:
    rater: str
    model: str
    ratings: dict[str, dict[str, object]]


def load_ratings_file(path: Path) -> RaterScoring:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConfigError(f"{path}: unreadable ratings file: {exc}") from exc
    if not isinstance(data, dict) or data.get("format") != FORMAT:
        raise ConfigError(f"{path}: not a {FORMAT} file")
    rater = data.get("rater")
    if not isinstance(rater, str) or not rater.strip():
        raise ConfigError(f"{path}: `rater` must be a non-empty string")
    items = data.get("ratings")
    if not isinstance(items, list):
        raise ConfigError(f"{path}: `ratings` must be a list")
    ratings: dict[str, dict[str, object]] = {}
    for item in items:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str):
            raise ConfigError(f"{path}: every rating needs a string `id`")
        if item["id"] in ratings:
            raise ConfigError(f"{path}: duplicate rating for {item['id']}")
        klass, likelihood = item.get("impact_class"), item.get("likelihood")
        det = item.get("detectability")
        if klass not in IMPACT_CLASSES or likelihood not in LIKELIHOODS:
            raise ConfigError(
                f"{path}: {item['id']}: needs impact_class in {IMPACT_CLASSES} and likelihood "
                f"in 1..5"
            )
        if det is not None and det not in DETECTABILITIES:
            raise ConfigError(f"{path}: {item['id']}: detectability must be 1..3 or absent")
        ratings[item["id"]] = item
    return RaterScoring(rater, str(data.get("model", "impact-led-v2")), ratings)


def from_register_ratings(label: str, ratings: Mapping[str, Rating]) -> RaterScoring:
    names = sorted({r.rater for r in ratings.values() if r.rater})
    out: dict[str, dict[str, object]] = {}
    for rid, r in ratings.items():
        if r.impact_class is None or r.likelihood is None:
            continue
        out[rid] = {
            "id": rid, "impact_class": r.impact_class, "likelihood": r.likelihood,
            "detectability": r.detectability, "rationale": r.rationale,
        }
    return RaterScoring(", ".join(names) or label, "impact-led-v2", out)


def export_ratings(rater: str, ratings: Mapping[str, Rating]) -> str:
    items = []
    for rid, r in ratings.items():
        if r.impact_class is None or r.likelihood is None:
            continue
        item: dict[str, object] = {
            "id": rid, "impact_class": r.impact_class, "likelihood": r.likelihood,
        }
        for key, value in (
            ("detectability", r.detectability), ("rationale", r.rationale),
            ("rated_on", r.rated_on),
        ):
            if value is not None:
                item[key] = value
        items.append(item)
    payload = {"format": FORMAT, "rater": rater, "model": "impact-led-v2", "ratings": items}
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def _tier(settings: ScoringSettings, item: Mapping[str, object]) -> str:
    det = item.get("detectability")
    return derive_tier(
        settings, str(item["impact_class"]), int(item["likelihood"]),  # type: ignore[call-overload]
        int(det) if isinstance(det, int) else None,
    )


def cohen_kappa(a: Sequence[str], b: Sequence[str]) -> float | None:
    n = len(a)
    if n == 0:
        return None
    observed = sum(x == y for x, y in zip(a, b, strict=True)) / n
    ca, cb = Counter(a), Counter(b)
    expected = sum((ca[k] / n) * (cb[k] / n) for k in set(ca) | set(cb))
    if expected == 1:
        return None
    return (observed - expected) / (1 - expected)


@dataclass(frozen=True)
class Disagreement:
    id: str
    tier_a: str
    tier_b: str
    fields: tuple[str, ...]


@dataclass(frozen=True)
class Comparison:
    rater_a: str
    rater_b: str
    common: int
    only_a: tuple[str, ...]
    only_b: tuple[str, ...]
    field_agreement: dict[str, int]
    tier_agreement: int
    disagreements: tuple[Disagreement, ...]
    kappa_tier: float | None
    kappa_class: float | None


def compare(settings: ScoringSettings, a: RaterScoring, b: RaterScoring) -> Comparison:
    if a.rater.strip().lower() == b.rater.strip().lower():
        raise ConfigError(
            f"both scorings name the same rater ({a.rater!r}); calibration needs two raters"
        )
    ids = sorted(set(a.ratings) & set(b.ratings))
    agree = {"impact_class": 0, "likelihood": 0, "detectability": 0}
    tiers_a: list[str] = []
    tiers_b: list[str] = []
    classes_a: list[str] = []
    classes_b: list[str] = []
    disagreements: list[Disagreement] = []
    for rid in ids:
        ra, rb = a.ratings[rid], b.ratings[rid]
        differing = []
        for key in agree:
            if ra.get(key) == rb.get(key):
                agree[key] += 1
            else:
                differing.append(key)
        ta, tb = _tier(settings, ra), _tier(settings, rb)
        tiers_a.append(ta)
        tiers_b.append(tb)
        classes_a.append(str(ra["impact_class"]))
        classes_b.append(str(rb["impact_class"]))
        if differing or ta != tb:
            disagreements.append(Disagreement(rid, ta, tb, tuple(differing)))
    return Comparison(
        rater_a=a.rater, rater_b=b.rater, common=len(ids),
        only_a=tuple(sorted(set(a.ratings) - set(b.ratings))),
        only_b=tuple(sorted(set(b.ratings) - set(a.ratings))),
        field_agreement=agree,
        tier_agreement=sum(x == y for x, y in zip(tiers_a, tiers_b, strict=True)),
        disagreements=tuple(disagreements),
        kappa_tier=cohen_kappa(tiers_a, tiers_b),
        kappa_class=cohen_kappa(classes_a, classes_b),
    )


def render_comparison(c: Comparison) -> str:
    def pct(n: int) -> str:
        return f"{n}/{c.common}" + (f" ({100 * n / c.common:.0f}%)" if c.common else "")

    def kappa(k: float | None) -> str:
        return "n/a (no variation to measure agreement against)" if k is None else f"{k:.3f}"

    lines = [
        f"rr score compare: rater A = {c.rater_a}; rater B = {c.rater_b}",
        f"rows rated by both: {c.common}; only A: {len(c.only_a)}; only B: {len(c.only_b)}",
        f"agreement: impact_class {pct(c.field_agreement['impact_class'])}, "
        f"likelihood {pct(c.field_agreement['likelihood'])}, "
        f"detectability {pct(c.field_agreement['detectability'])}, tier {pct(c.tier_agreement)}",
        f"Cohen's kappa: tier {kappa(c.kappa_tier)}; impact_class {kappa(c.kappa_class)}",
        f"disagreements: {len(c.disagreements)}",
    ]
    for d in c.disagreements:
        tier = f"{d.tier_a} vs {d.tier_b}" if d.tier_a != d.tier_b else f"{d.tier_a} (same tier)"
        lines.append(f"  {d.id}: {tier}; differ in {', '.join(d.fields) or 'detectability'}")
    for label, ids in (("A", c.only_a), ("B", c.only_b)):
        if ids:
            lines.append(f"  rated only by {label}: {', '.join(ids)}")
    return "\n".join(lines)


# --------------------------------------------------------------------------------------
# mechanical legacy -> v2 mapping (a demonstration of the tooling, not a calibration)


def map_legacy(register: Register, ratings: Mapping[str, Rating]) -> RaterScoring:
    out: dict[str, dict[str, object]] = {}
    for row in register.rows:
        r = ratings[row.id]
        if r.likelihood is None or r.impact is None:
            raise ConfigError(
                f"{row.id}: legacy mapping needs both likelihood and impact on every row"
            )
        out[row.id] = {
            "id": row.id,
            "impact_class": LEGACY_IMPACT_TO_CLASS[r.impact],
            "likelihood": r.likelihood,
            "rationale": f"mechanical map of legacy impact {r.impact}",
        }
    return RaterScoring(LEGACY_MAP_RATER, "impact-led-v2", out)


def dump_scoring(s: RaterScoring) -> str:
    payload = {
        "format": FORMAT, "rater": s.rater, "model": s.model,
        "ratings": [s.ratings[k] for k in sorted(s.ratings)],
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


@dataclass(frozen=True)
class RowShift:
    id: str
    score: int
    legacy_tier: str
    v2_tier: str
    reason: str


def rescore_report(
    settings: ScoringSettings, register: Register, ratings: Mapping[str, Rating],
    scoring: RaterScoring,
) -> tuple[list[RowShift], dict[str, Counter[str]]]:
    shifts: list[RowShift] = []
    movement: dict[str, Counter[str]] = {"up": Counter(), "down": Counter(), "same": Counter()}
    for row in register.rows:
        item = scoring.ratings[row.id]
        legacy = tier_for_score(row.score)
        v2 = _tier(settings, item)
        direction = ("same" if legacy == v2
                     else "up" if tier_rank(v2) > tier_rank(legacy) else "down")
        movement[direction][f"{legacy}->{v2}"] += 1
        if legacy == v2:
            continue
        r = ratings[row.id]
        det = item.get("detectability")
        why = explain_tier(
            settings, str(item["impact_class"]), int(item["likelihood"]),  # type: ignore[call-overload]
            int(det) if isinstance(det, int) else None,
        )
        shifts.append(RowShift(
            row.id, row.score, legacy, v2,
            f"legacy {r.likelihood} x {r.impact} = {row.score} is {legacy} by score band; "
            f"v2: {why}",
        ))
    return shifts, movement


def render_rescore(
    shifts: Sequence[RowShift], movement: Mapping[str, Counter[str]], total: int
) -> str:
    changed = len(shifts)
    lines = [
        f"rows: {total}; tier unchanged: {total - changed}; tier changes: {changed}",
        "tier movement (legacy -> v2): "
        + ", ".join(
            f"{direction} {sum(c.values())}"
            for direction, c in movement.items()
        ),
    ]
    for direction in ("up", "down"):
        for transition, count in sorted(movement[direction].items(), key=lambda kv: kv[0]):
            lines.append(f"  {direction}: {transition} x{count}")
    lines.append("")
    lines.append("rows whose tier changes, and why:")
    order = {t: i for i, t in enumerate(TIERS)}
    for s in sorted(shifts, key=lambda s: (-order[s.v2_tier], s.id)):
        lines.append(f"  {s.id}: {s.legacy_tier} -> {s.v2_tier} -- {s.reason}")
    return "\n".join(lines)
