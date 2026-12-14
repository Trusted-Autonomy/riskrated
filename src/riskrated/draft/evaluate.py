"""Score model drafts against a hand-written register (plan 11, task A8).

The gold set is an existing register a person wrote (recall: did a draft land on the code of each
known row?). Precision needs a person: `labels` says which drafts are real. Thresholds must be
supplied from a file written BEFORE the first run; without it this refuses, so a threshold cannot
be fitted to the result.

This is a measurement report, not a gate and not a compliance claim.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from riskrated.register import Register, load_register
from riskrated.standards.yamlio import load_strict_yaml

from .model import DraftError

LABELS = ("real", "partly", "invented", "duplicate", "not-a-risk")
THRESHOLD_KEYS = (
    "recall_file_min", "precision_lenient_min", "invented_quote_rate_max", "agreement_min",
    "domain_agreement_min",  # optional like the others; judged apart from `metrics`
)
DOMAIN_CAVEAT = (
    "A draft is matched to a gold row because their implementation files overlap. File overlap "
    "is not risk equivalence: a draft can sit on the same file as a gold row and describe a "
    "different risk, so this fraction measures how the domain label lines up on shared code, "
    "not whether the draft found that gold risk."
)


@dataclass(frozen=True)
class Metric:
    name: str
    value: float | None  # None: not measured
    detail: str
    threshold: float | None
    passed: bool | None  # None: not measured or no threshold


@dataclass(frozen=True)
class DomainAgreement:
    """How often a draft's domain equals the domain of the gold row(s) it shares a file with.

    A draft agrees when its domain is the domain of at least one gold row it overlaps; `mixed`
    counts matched drafts whose overlapping gold rows span more than one domain, where that
    leniency matters."""

    value: float | None  # agreed / matched; None when nothing could be compared
    matched: int  # drafts with a domain that overlap a gold row that has a domain
    agreed: int
    mixed: int
    drafts_without_domain: int  # drafts from files written before domains existed
    unmatched: int  # drafts with a domain and no overlapping gold row with a domain
    gold_without_domain: int  # gold rows with code but no domain: never compared
    disagreements: tuple[dict[str, Any], ...]
    threshold: float | None
    passed: bool | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "value": self.value, "matched": self.matched, "agreed": self.agreed,
            "mixed_gold_domains": self.mixed,
            "drafts_without_domain": self.drafts_without_domain, "unmatched": self.unmatched,
            "gold_without_domain": self.gold_without_domain,
            "disagreements": list(self.disagreements),
            "threshold": self.threshold, "passed": self.passed, "caveat": DOMAIN_CAVEAT,
        }


DOMAIN_CHECK_CAVEAT = (
    "The domain check is a second model's opinion (TypedAsk Decider). Agreement means two models "
    "gave the same domain, not that the domain is right; disagreement means a person should "
    "look. It is measured against the drafting model, not against a gold label."
)


@dataclass(frozen=True)
class DomainCheckStats:
    """How often the optional TypedAsk domain check agrees with the model's own domain."""

    value: float | None  # agreed / answered; None when no check answered
    answered: int
    agreed: int
    disagreed: int
    unavailable: int  # the server could not be reached
    invalid: int  # the server answered in a form that was rejected
    unchecked: int  # drafts with a domain and no domain_check
    by_form: dict[str, int]
    disagreements: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "value": self.value, "answered": self.answered, "agreed": self.agreed,
            "disagreed": self.disagreed, "unavailable": self.unavailable,
            "invalid": self.invalid, "unchecked": self.unchecked, "by_form": dict(self.by_form),
            "disagreements": list(self.disagreements), "caveat": DOMAIN_CHECK_CAVEAT,
        }


def _domain_check_stats(items: Sequence[dict[str, Any]]) -> DomainCheckStats | None:
    """None when no draft carries a domain check at all (the check was never run)."""
    answered = agreed = unavailable = invalid = unchecked = 0
    forms: dict[str, int] = {}
    disagreements: list[dict[str, Any]] = []
    for p in items:
        if not p.get("domain"):
            continue
        check = p.get("domain_check")
        if not check:
            unchecked += 1
            continue
        status = check.get("status")
        if status == "unavailable":
            unavailable += 1
        elif status != "answered":
            invalid += 1
        else:
            answered += 1
            forms[check["form"]] = forms.get(check["form"], 0) + 1
            if check["agrees"]:
                agreed += 1
            else:
                disagreements.append({
                    "draft": p["id"], "model_domain": p["domain"], "answer": check["answer"],
                    "form": check["form"],
                })
    if not (answered or unavailable or invalid):
        return None
    return DomainCheckStats(
        value=agreed / answered if answered else None, answered=answered, agreed=agreed,
        disagreed=answered - agreed, unavailable=unavailable, invalid=invalid,
        unchecked=unchecked, by_form=forms, disagreements=tuple(disagreements),
    )


DOMAIN_LABELS_CAVEAT = (
    "One rater's labels, matched to drafts by shared files (file overlap is not risk "
    "equivalence). `primary` counts the model's primary domain; `either` also counts its "
    "secondary. A person's resolution is not used: this measures the model and the code signals. "
    "`agreed` means no extra signal disagreed, not that the domain is right. Never a gate."
)
LABEL_GROUPS = ("agreed", "needs-human", "model-only", "no status")


@dataclass(frozen=True)
class LabelRow:
    group: str
    drafts: int
    matched: int  # drafts that share a file with a gold row that has a domain
    primary: int  # of those, the model's primary is a gold domain
    either: int  # of those, the primary or the secondary is a gold domain

    def rate(self, count: int) -> float | None:
        return count / self.matched if self.matched else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "group": self.group, "drafts": self.drafts, "matched": self.matched,
            "primary": self.primary, "primary_rate": self.rate(self.primary),
            "either": self.either, "either_rate": self.rate(self.either),
        }


def _rate_text(rate: float | None) -> str:
    return "n/a" if rate is None else f"{rate:.2f}"


def _fmt(count: int, rate: float | None) -> str:
    return f"{count} ({'n/a' if rate is None else f'{rate:.2f}'})"


@dataclass(frozen=True)
class DomainLabels:
    """How the model's primary and secondary domains line up with the register owner's, split by
    the status code gave each draft. `all` comes first; the status groups follow."""

    rows: tuple[LabelRow, ...]
    with_status: int  # drafts that carry a computed status

    def _row(self, group: str) -> LabelRow | None:
        return next((r for r in self.rows if r.group == group), None)

    def share(self, group: str) -> float | None:
        row = self._row(group)
        return row.drafts / self.with_status if row and self.with_status else None

    def agreed_accuracy(self) -> float | None:
        row = self._row("agreed")
        return row.rate(row.primary) if row else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "rows": [r.to_dict() for r in self.rows], "with_status": self.with_status,
            "agreed_share": self.share("agreed"), "needs_human_share": self.share("needs-human"),
            "agreed_accuracy": self.agreed_accuracy(), "caveat": DOMAIN_LABELS_CAVEAT,
        }

    def render_lines(self) -> list[str]:
        lines = [
            "  domain labels vs the register owner (one rater; file overlap; a measurement)",
            f"    {'group':<12}{'drafts':>7}{'matched':>9}{'primary':>13}{'either':>13}",
        ]
        for r in self.rows:
            lines.append(
                f"    {r.group:<12}{r.drafts:>7}{r.matched:>9}"
                f"{_fmt(r.primary, r.rate(r.primary)):>13}{_fmt(r.either, r.rate(r.either)):>13}"
            )
        if self.with_status:
            agreed, human = self._row("agreed"), self._row("needs-human")
            lines.append(
                f"    auto-labelled (agreed): {agreed.drafts if agreed else 0} of "
                f"{self.with_status} ({_rate_text(self.share('agreed'))}), primary right on "
                f"{_rate_text(self.agreed_accuracy())} of those matched; needs-human: "
                f"{human.drafts if human else 0} of {self.with_status} "
                f"({_rate_text(self.share('needs-human'))})"
            )
        lines.append(f"    caveat: {DOMAIN_LABELS_CAVEAT}")
        return lines


def _domain_labels(
    items: Sequence[dict[str, Any]], gold: Register, gold_code: dict[str, set[str]]
) -> DomainLabels | None:
    """None when no draft carries a computed `domain_signals` (a file from before secondaries)."""
    gold_domain = {r.id: r.domain for r in gold.rows if r.domain}
    tally: dict[str, list[int]] = {g: [0, 0, 0, 0] for g in ("all", *LABEL_GROUPS)}
    with_status = 0
    for p in items:
        domain = p.get("domain")
        if not domain:
            continue
        status = (p.get("domain_signals") or {}).get("status")
        with_status += status is not None
        paths = _paths(p["draft_row"]["implementation"])
        domains = {gold_domain[rid] for rid, gp in gold_code.items()
                   if gp & paths and rid in gold_domain}
        second = p.get("secondary_domain")
        for group in ("all", status or "no status"):
            t = tally[group]
            t[0] += 1
            if domains:
                t[1] += 1
                t[2] += domain in domains
                t[3] += domain in domains or (second is not None and second in domains)
    if not with_status:
        return None
    rows = tuple(
        LabelRow(g, *tally[g]) for g in ("all", *LABEL_GROUPS) if tally[g][0]
    )
    return DomainLabels(rows=rows, with_status=with_status)


@dataclass(frozen=True)
class EvalReport:
    thresholds_sha256: str
    gold_rows: int
    gold_with_code: int
    drafts: int
    runs: int
    raters: int
    metrics: tuple[Metric, ...]
    missed: tuple[str, ...]  # gold row ids no draft landed on
    domain_agreement: DomainAgreement | None = None
    domain_check: DomainCheckStats | None = None
    domain_labels: DomainLabels | None = None

    @property
    def failed(self) -> bool:
        """A threshold was set and a measured value fell on the wrong side of it."""
        da = self.domain_agreement
        return any(m.passed is False for m in self.metrics) or (
            da is not None and da.passed is False
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "rr-draft-eval", "schema_version": 1,
            "thresholds_sha256": self.thresholds_sha256,
            "gold_rows": self.gold_rows, "gold_with_code": self.gold_with_code,
            "drafts": self.drafts, "runs": self.runs, "raters": self.raters,
            "metrics": [
                {"name": m.name, "value": m.value, "detail": m.detail,
                 "threshold": m.threshold, "passed": m.passed}
                for m in self.metrics
            ],
            "missed": list(self.missed),
            "domain_agreement": self.domain_agreement.to_dict() if self.domain_agreement else None,
            "domain_check": self.domain_check.to_dict() if self.domain_check else None,
            "domain_labels": self.domain_labels.to_dict() if self.domain_labels else None,
        }

    def render(self) -> str:
        lines = [
            "Draft evaluation (a measurement, not a gate and not a compliance claim)",
            f"gold rows {self.gold_rows} ({self.gold_with_code} with code paths), "
            f"drafts {self.drafts} from {self.runs} run(s), thresholds sha256 "
            f"{self.thresholds_sha256[:12]}",
        ]
        if self.raters < 2:
            lines.append(
                "ONE RATER ONLY: precision is one person's judgment; a calibration or accuracy "
                "claim needs two."
            )
        for m in self.metrics:
            value = "not measured" if m.value is None else f"{m.value:.3f}"
            verdict = {True: "PASS", False: "FAIL", None: "n/a"}[m.passed]
            limit = "" if m.threshold is None else f" (threshold {m.threshold})"
            lines.append(f"  {m.name}: {value}{limit} {verdict}  {m.detail}")
        da = self.domain_agreement
        if da is not None:
            value = "not measured" if da.value is None else f"{da.value:.3f}"
            verdict = {True: "PASS", False: "FAIL", None: "n/a"}[da.passed]
            limit = "" if da.threshold is None else f" (threshold {da.threshold})"
            lines.append(
                f"  domain agreement (file overlap, optional): {value}{limit} {verdict}  "
                f"{da.agreed} of {da.matched} matched drafts have the domain of a gold row on "
                f"their files; {da.mixed} matched mixed gold domains, {da.unmatched} had no gold "
                f"row with a domain, {da.drafts_without_domain} drafts carry no domain"
            )
            for d in da.disagreements:
                lines.append(
                    f"    {d['draft']} says {d['draft_domain']}; gold "
                    f"{', '.join(d['gold_rows'])} say {', '.join(d['gold_domains'])}"
                )
            lines.append(f"  caveat: {DOMAIN_CAVEAT}")
        dc = self.domain_check
        if dc is not None:
            rate = "not measured" if dc.value is None else f"{dc.value:.3f}"
            forms = ", ".join(f"{n} {f}" for f, n in sorted(dc.by_form.items())) or "none"
            lines.append(
                f"  domain check (TypedAsk, advisory): agrees with the model on {dc.agreed} of "
                f"{dc.answered} answered ({rate}; {forms}); {dc.unavailable} not checked "
                f"(server unavailable), {dc.invalid} answer(s) rejected as invalid, "
                f"{dc.unchecked} draft(s) never checked"
            )
            for d in dc.disagreements:
                lines.append(
                    f"    {d['draft']}: model says {d['model_domain']}; check "
                    f"({d['form']}) answered {d['answer']}"
                )
            lines.append(f"  caveat: {DOMAIN_CHECK_CAVEAT}")
        dl = self.domain_labels
        if dl is not None:
            lines += dl.render_lines()
        if self.missed:
            lines.append("gold rows with no draft on their code: " + ", ".join(self.missed))
        return "\n".join(lines)


def load_thresholds(path: Path | None) -> tuple[dict[str, float], str]:
    if path is None:
        raise DraftError(
            "thresholds are required: write a thresholds file before the first run "
            f"(keys: {', '.join(THRESHOLD_KEYS)}) so a threshold cannot be fitted to a result"
        )
    raw = path.read_bytes()
    doc = load_strict_yaml(path)
    if not isinstance(doc, dict):
        raise DraftError(f"{path}: thresholds must be a mapping")
    unknown = set(doc) - set(THRESHOLD_KEYS)
    if unknown:
        raise DraftError(f"{path}: unknown threshold key(s): {', '.join(sorted(unknown))}")
    out: dict[str, float] = {}
    for key, value in doc.items():
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 1:
            raise DraftError(f"{path}: {key} must be a number between 0 and 1")
        out[key] = float(value)
    if not out:
        raise DraftError(f"{path}: no thresholds set")
    return out, hashlib.sha256(raw).hexdigest()


def load_labels(path: Path | None) -> tuple[dict[str, str], int]:
    if path is None:
        return {}, 0
    doc = load_strict_yaml(path)
    if not isinstance(doc, dict) or not isinstance(doc.get("labels"), dict):
        raise DraftError(f"{path}: expected `labels:` mapping of draft id to a label")
    labels: dict[str, str] = {}
    for key, value in doc["labels"].items():
        if value not in LABELS:
            raise DraftError(f"{path}: label for {key} must be one of {', '.join(LABELS)}")
        labels[str(key)] = value
    raters = doc.get("raters", [])
    if not isinstance(raters, list) or not all(isinstance(r, str) and r.strip() for r in raters):
        raise DraftError(f"{path}: `raters` must be a list of names")
    return labels, len(set(raters))


def _paths(implementation: Sequence[str]) -> set[str]:
    return {i.split("::", 1)[0] for i in implementation}


def _key(doc: dict[str, Any]) -> tuple[str, str]:
    impl = doc["draft_row"]["implementation"]
    return doc["outcome"], sorted(_paths(impl))[0] if impl else ""


def _domain_agreement(
    items: Sequence[dict[str, Any]], gold: Register, gold_code: dict[str, set[str]],
    threshold: float | None,
) -> DomainAgreement:
    gold_domain = {r.id: r.domain for r in gold.rows if r.domain}
    matched = agreed = mixed = unmatched = no_domain = 0
    disagreements: list[dict[str, Any]] = []
    for p in items:
        draft_domain = p.get("domain")
        if not draft_domain:
            no_domain += 1
            continue
        paths = _paths(p["draft_row"]["implementation"])
        overlap = sorted(rid for rid, gp in gold_code.items() if gp & paths and rid in gold_domain)
        if not overlap:
            unmatched += 1
            continue
        matched += 1
        domains = sorted({gold_domain[rid] for rid in overlap})
        mixed += len(domains) > 1
        if draft_domain in domains:
            agreed += 1
        else:
            disagreements.append({
                "draft": p["id"], "draft_domain": draft_domain,
                "gold_rows": overlap, "gold_domains": domains,
            })
    value = agreed / matched if matched else None
    passed = None if value is None or threshold is None else value >= threshold
    return DomainAgreement(
        value=value, matched=matched, agreed=agreed, mixed=mixed,
        drafts_without_domain=no_domain, unmatched=unmatched,
        gold_without_domain=sum(1 for rid in gold_code if rid not in gold_domain),
        disagreements=tuple(disagreements), threshold=threshold, passed=passed,
    )


def evaluate(
    drafts: Sequence[dict[str, Any]], gold_register: Path, *, thresholds: dict[str, float],
    thresholds_sha256: str, labels: dict[str, str], raters: int,
) -> EvalReport:
    gold = load_register(gold_register, "legacy-v0")
    gold_code = {r.id: _paths(r.implementation) for r in gold.rows if r.implementation}
    drafted_paths: set[str] = set()
    all_items: list[dict[str, Any]] = []
    for doc in drafts:
        for p in doc["proposals"]:
            all_items.append(p)
            drafted_paths |= _paths(p["draft_row"]["implementation"])
    hit = {rid for rid, paths in gold_code.items() if paths & drafted_paths}
    missed = tuple(sorted(set(gold_code) - hit))
    recall = len(hit) / len(gold_code) if gold_code else None

    labelled = [labels[p["id"]] for p in all_items if p["id"] in labels]
    strict = labelled.count("real") / len(labelled) if labelled else None
    good = labelled.count("real") + labelled.count("partly")
    lenient = good / len(labelled) if labelled else None

    rejected = [r for doc in drafts for r in doc["rejected"]]
    total = len(all_items) + len(rejected)
    quote_rej = sum(1 for r in rejected if any("quote" in x for x in r["reasons"]))
    invented = quote_rej / total if total else None

    agreement: float | None = None
    if len(drafts) >= 2:
        sets = [{_key(p) for p in d["proposals"]} for d in drafts]
        pairs = [(a, b) for i, a in enumerate(sets) for b in sets[i + 1:]]
        scores = [len(a & b) / len(a | b) for a, b in pairs if a | b]
        agreement = sum(scores) / len(scores) if scores else None

    domain_agreement = _domain_agreement(
        all_items, gold, gold_code, thresholds.get("domain_agreement_min")
    )

    def metric(name: str, value: float | None, detail: str, key: str, *, upper: bool) -> Metric:
        threshold = thresholds.get(key)
        passed = None
        if value is not None and threshold is not None:
            passed = value <= threshold if upper else value >= threshold
        return Metric(name, value, detail, threshold, passed)

    metrics = (
        metric("recall (file level)", recall,
               f"{len(hit)} of {len(gold_code)} gold rows have a draft on their code",
               "recall_file_min", upper=False),
        metric("precision (lenient: real or partly)", lenient,
               f"{len(labelled)} drafts labelled of {len(all_items)}; strict "
               f"{'n/a' if strict is None else f'{strict:.3f}'}",
               "precision_lenient_min", upper=False),
        metric("invented quote rate", invented,
               f"{quote_rej} of {total} drafts rejected for a quote not in the source",
               "invented_quote_rate_max", upper=True),
        metric("run to run agreement", agreement,
               f"mean overlap (outcome, file) across {len(drafts)} run(s)",
               "agreement_min", upper=False),
    )
    return EvalReport(
        thresholds_sha256=thresholds_sha256, gold_rows=len(gold.rows),
        gold_with_code=len(gold_code), drafts=len(all_items), runs=len(drafts), raters=raters,
        metrics=metrics, missed=missed, domain_agreement=domain_agreement,
        domain_check=_domain_check_stats(all_items),
        domain_labels=_domain_labels(all_items, gold, gold_code),
    )
