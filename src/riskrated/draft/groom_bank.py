"""The question bank for `rr draft groom`, and the fixed table of signals it may produce.

A bank is a YAML file (`groom_bank.yaml` ships in the package; `--bank FILE` replaces it). Each
question is closed (yes/no or a choice from a fixed list), says which evidence sections it relies
on, which domains it applies to, and what signal each answer means:

    schema: rr-groom-bank
    version: 1
    questions:
      - id: reachable
        text: "..."                    # the exact text sent to the server; unique in the bank
        schema: yesno                  # or a list of options: [a, b, c]
        evidence: [candidate, snippet, callers]
        categories: ["*"]              # domain codes (SEC, AUD, ...) or "*"
        signal: {"yes": reachable, "no": unreachable}
        pairwise: false                # true: asked about two candidates (needs other_candidate)

The signal NAMES are fixed in code (`SIGNALS`): what a signal means for the outcome is a decision
the combiner makes in code, never one the bank (or the model) makes. A bank can add questions and
choose which of the known signals an answer stands for; it cannot invent a new demotion rule.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from riskrated.domain_settings import BRIEF_DOMAIN_RE
from riskrated.review.questions import Schema
from riskrated.standards.yamlio import load_strict_yaml

from .model import DraftError

BANK_SCHEMA = "rr-groom-bank"
BANK_VERSION = 1
SHIPPED_BANK = Path(__file__).resolve().parent / "groom_bank.yaml"

# What a candidate can be demoted to. `keep` and `needs-human` are never demotions.
DEAD = "likely-dead-code"
DESIGN = "likely-by-design"
MITIGATED = "likely-mitigated"
DUP = "duplicate-of"
DEMOTIONS = (DEAD, DUP, MITIGATED, DESIGN)  # also the tie-break order

# Evidence sections a question may rely on.
SECTIONS = (
    "candidate", "snippet", "callers", "docs_intent", "test_location",
    "other_candidate", "other_snippet",
)
PAIR_SECTIONS = ("other_candidate", "other_snippet")


@dataclass(frozen=True)
class SignalDef:
    """`klass` is the demotion this signal argues for (None: it only informs). `opposite` is the
    signal that contradicts it. `strength` is the fixed weight of a deterministic hit (a question's
    hit takes the server's probability instead)."""

    klass: str | None
    opposite: str | None = None
    strength: float = 0.0


SIGNALS: Mapping[str, SignalDef] = {
    # deterministic (code) signals
    # only for private definitions; public ones with no callers get the flag `unwired_public`
    "no_callers": SignalDef(DEAD, "reachable", 0.7),
    "test_only": SignalDef(DEAD, None, 0.9),
    "near_duplicate": SignalDef(DUP, "different_risk", 0.7),
    # signals a question answer may stand for
    "reachable": SignalDef(None, "no_callers"),
    "unreachable": SignalDef(DEAD, "reachable"),
    "intended": SignalDef(DESIGN, "not_intended"),
    "not_intended": SignalDef(None, "intended"),
    "mitigated": SignalDef(MITIGATED, "not_mitigated"),
    "not_mitigated": SignalDef(None, "mitigated"),
    "same_risk": SignalDef(DUP, "different_risk"),
    "different_risk": SignalDef(None, "same_risk"),
    "internal_only": SignalDef(DESIGN, "crosses_boundary"),
    "crosses_boundary": SignalDef(None, "internal_only"),
    "record_reliable": SignalDef(MITIGATED, "record_unreliable"),
    "record_unreliable": SignalDef(None, "record_reliable"),
    "bounded": SignalDef(MITIGATED, "unbounded"),
    "unbounded": SignalDef(None, "bounded"),
    "amount_fixed": SignalDef(MITIGATED, "amount_controlled"),
    "amount_controlled": SignalDef(None, "amount_fixed"),
}

# Opposition is stated once above and read both ways.
def _opposes(name: str, d: SignalDef) -> frozenset[str]:
    out = {n for n, o in SIGNALS.items() if o.opposite == name}
    if d.opposite is not None:
        out.add(d.opposite)
    return frozenset(out)


OPPOSES: Mapping[str, frozenset[str]] = {name: _opposes(name, d) for name, d in SIGNALS.items()}


@dataclass(frozen=True)
class BankQuestion:
    id: str
    text: str
    schema: Schema
    evidence: tuple[str, ...]
    categories: tuple[str, ...]
    signal: Mapping[str, str]  # answer ("yes"/"no" for a bool, or an option) -> signal name
    pairwise: bool = False

    def applies_to(self, domain: str | None) -> bool:
        return "*" in self.categories or (domain or "") in self.categories

    @property
    def independent_evidence(self) -> frozenset[str]:
        """What the answer rests on besides the candidate's own text. Two questions that rest on
        the same set are not independent of each other."""
        return frozenset(self.evidence) - {"candidate"}


@dataclass(frozen=True)
class Bank:
    questions: tuple[BankQuestion, ...]
    sha256: str
    source: str

    def for_domain(self, domain: str | None, *, pairwise: bool) -> list[BankQuestion]:
        return [q for q in self.questions if q.pairwise == pairwise and q.applies_to(domain)]

    def by_id(self, qid: str) -> BankQuestion:
        for q in self.questions:
            if q.id == qid:
                return q
        raise KeyError(qid)


_ID_RE = re.compile(r"^[a-z][a-z0-9_]{1,40}$")
_KEYS = {"id", "text", "schema", "evidence", "categories", "signal", "pairwise"}


def _bad(where: str, message: str) -> DraftError:
    return DraftError(f"question bank {where}: {message}")


def _parse_question(raw: Any, index: int, source: str) -> BankQuestion:
    where = f"{source} question #{index + 1}"
    if not isinstance(raw, dict):
        raise _bad(where, "must be a mapping")
    unknown = sorted(set(raw) - _KEYS)
    if unknown:
        raise _bad(
            where, f"unknown key(s): {', '.join(unknown)} (allowed: {', '.join(sorted(_KEYS))})"
        )
    qid = raw.get("id")
    if not isinstance(qid, str) or not _ID_RE.match(qid):
        raise _bad(where, f"id must match {_ID_RE.pattern}, got {qid!r}")
    where = f"{source} question {qid!r}"
    text = raw.get("text")
    if not isinstance(text, str) or not 10 <= len(text.strip()) <= 500:
        raise _bad(where, "text must be a string of 10 to 500 characters")
    spec = raw.get("schema")
    if spec == "yesno":
        schema = Schema(qid, "bool")
        answers = ("yes", "no")
    elif isinstance(spec, list) and 2 <= len(spec) <= 10 and all(
            isinstance(o, str) and o.strip() for o in spec) and len(set(spec)) == len(spec):
        schema = Schema(qid, "choice", tuple(spec))
        answers = tuple(spec)
    else:
        raise _bad(
            where,
            f"schema must be 'yesno' or a list of 2 to 10 distinct non-empty options, got {spec!r}",
        )
    evidence = raw.get("evidence")
    if not isinstance(evidence, list) or not evidence or not all(
            isinstance(e, str) for e in evidence):
        raise _bad(where, "evidence must be a non-empty list of section names")
    for section in evidence:
        if section not in SECTIONS:
            raise _bad(
                where, f"unknown evidence section {section!r} (known: {', '.join(SECTIONS)})"
            )
    if len(set(evidence)) != len(evidence):
        raise _bad(where, "evidence lists a section twice")
    if "candidate" not in evidence:
        raise _bad(where, "evidence must include 'candidate' (the text of the risk)")
    pairwise = raw.get("pairwise", False)
    if not isinstance(pairwise, bool):
        raise _bad(where, "pairwise must be true or false")
    has_other = any(e in PAIR_SECTIONS for e in evidence)
    if pairwise and "other_candidate" not in evidence:
        raise _bad(where, "a pairwise question must list 'other_candidate' in evidence")
    if not pairwise and has_other:
        raise _bad(where, "only a pairwise question may use other_candidate or other_snippet")
    cats = raw.get("categories")
    if not isinstance(cats, list) or not cats or not all(isinstance(c, str) for c in cats):
        raise _bad(where, "categories must be a non-empty list of domain codes or '*'")
    for cat in cats:
        if cat != "*" and not BRIEF_DOMAIN_RE.match(cat):
            raise _bad(where, f"category {cat!r} is not a domain code or '*'")
    signal = raw.get("signal")
    if not isinstance(signal, dict) or not signal:
        raise _bad(where, "signal must map at least one answer to a signal name")
    for answer, name in signal.items():
        if answer not in answers:
            raise _bad(where, f"signal answer {answer!r} is not one of {list(answers)}")
        if name not in SIGNALS:
            raise _bad(where, f"unknown signal {name!r} (known: {', '.join(sorted(SIGNALS))})")
    return BankQuestion(
        id=qid, text=text.strip(), schema=schema, evidence=tuple(evidence),
        categories=tuple(cats), signal=dict(signal), pairwise=pairwise,
    )


def parse_bank(doc: Any, *, source: str, sha256: str) -> Bank:
    if not isinstance(doc, dict) or doc.get("schema") != BANK_SCHEMA:
        raise _bad(source, f"not a {BANK_SCHEMA} file")
    if doc.get("version") != BANK_VERSION:
        raise _bad(source, f"version must be {BANK_VERSION}, got {doc.get('version')!r}")
    extra = sorted(set(doc) - {"schema", "version", "questions", "notes"})
    if extra:
        raise _bad(source, f"unknown top-level key(s): {', '.join(extra)}")
    raw_questions = doc.get("questions")
    if not isinstance(raw_questions, list) or not raw_questions:
        raise _bad(source, "questions must be a non-empty list")
    questions = tuple(_parse_question(q, i, source) for i, q in enumerate(raw_questions))
    for label, values in (("id", [q.id for q in questions]), ("text", [q.text for q in questions])):
        dup = sorted({v for v in values if values.count(v) > 1})
        if dup:
            # the server keys its reply by question text; equal texts cannot be told apart
            raise _bad(source, f"duplicate question {label}: {dup[0]!r}")
    return Bank(questions, sha256, source)


def load_bank(path: Path | None = None) -> Bank:
    """The bank at `path`, or the one shipped with riskrated."""
    target = path or SHIPPED_BANK
    try:
        raw = target.read_bytes()
    except OSError as exc:
        raise DraftError(f"cannot read the question bank {target}: {exc}") from exc
    return parse_bank(
        load_strict_yaml(target), source=str(target), sha256=hashlib.sha256(raw).hexdigest()
    )


def answer_key(result: bool | str) -> str:
    """The key a bank's `signal` map uses for an answer."""
    if isinstance(result, bool):
        return "yes" if result else "no"
    return result


def describe(questions: Sequence[BankQuestion]) -> str:
    return ", ".join(q.id for q in questions)
