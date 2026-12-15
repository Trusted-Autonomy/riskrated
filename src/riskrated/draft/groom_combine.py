"""The combiner for `rr draft groom`: deterministic code, never a model.

Inputs per candidate: hits (a deterministic flag or a question's answer, each mapped to a signal
name from `groom_bank.SIGNALS`) and problems (server unavailable, a rejected answer, evidence cut
or missing). Output: one of

    keep                  nothing argued against it
    duplicate-of:<id>     a lower-ranked twin of <id>
    likely-by-design | likely-mitigated | likely-dead-code
    needs-human           something argued against it but not enough to demote, or the run could
                          not look properly

THE RECALL RULE. A candidate leaves `keep` for a demotion only when TWO independent signals agree
on the same demotion (and, for a duplicate, on the same other candidate), each confident, with
nothing confident arguing the other way. One signal gives `needs-human`. Any problem (an error, a
rejected answer, cut or missing evidence) gives `needs-human`, never a demotion and never `keep`.
Independent means: two different signals, and not two questions that rest on the same evidence.
The model is asked closed questions; this module decides.

UNWIRED PUBLIC CODE. Nothing calling a public, exported or unknown-visibility definition does not
make it dead: it may be a library API, a plugin entry point, or code ready and not yet wired in,
and the risk starts when someone wires it in. Plain code then sets the flag `unwired_public` and
gives it no demotion signal; the outcome is `needs-human` (unless two other independent signals
demote it) with a reason that says it looks unwired. `likely-dead-code` is for private code.

`confidence` is a ranking aid derived from signal agreement and server probabilities. It is not a
probability and has not been calibrated.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field

from .groom_bank import DEMOTIONS, DUP, OPPOSES, SIGNALS

KEEP = "keep"
NEEDS_HUMAN = "needs-human"

# flags (machine-checkable)
NO_CALLERS = "no_callers"
UNWIRED_PUBLIC = "unwired_public"
TEST_ONLY = "test_only"
DOCS_INTENT_SEEN = "docs_intent_seen"
SNIPPET_TRUNCATED = "snippet_truncated"
SERVER_UNAVAILABLE = "server_unavailable"
ANSWERS_DISAGREE = "answers_disagree"
EVIDENCE_MISSING = "evidence_missing"
QUESTION_ERROR = "question_error"
CLAIM_TRUNCATED = "claim_truncated"
NEAR_DUPLICATE = "near_duplicate"
PROBLEM_FLAGS = (
    SNIPPET_TRUNCATED, SERVER_UNAVAILABLE, EVIDENCE_MISSING, QUESTION_ERROR, CLAIM_TRUNCATED,
)
FLAG_ORDER = (
    NO_CALLERS, UNWIRED_PUBLIC, TEST_ONLY, DOCS_INTENT_SEEN, NEAR_DUPLICATE, SNIPPET_TRUNCATED,
    CLAIM_TRUNCATED, EVIDENCE_MISSING, SERVER_UNAVAILABLE, QUESTION_ERROR, ANSWERS_DISAGREE,
)
UNWIRED_NOTE = (
    "the cited code is public, exported or of unknown visibility and nothing outside tests names "
    "it, so it looks unwired (ready, not yet called) rather than dead; the risk may start when "
    "someone wires it in"
)


@dataclass(frozen=True)
class Hit:
    """One piece of evidence: a flag the code computed, or a question's answer."""

    signal: str
    source: str  # "flag:no_callers" or "question:<id>"
    strength: float  # a flag: the fixed weight of its signal; a question: the answer's probability
    confident: bool
    evidence: frozenset[str]  # what it rests on besides the candidate's text
    detail: str  # words for the reason
    target: str | None = None  # the other candidate, for a duplicate signal

    @property
    def is_question(self) -> bool:
        return self.source.startswith("question:")


@dataclass(frozen=True)
class Outcome:
    groom: str
    confidence: float
    flags: tuple[str, ...]
    reason: str
    signals: tuple[str, ...] = ()  # the hits that decided it, as "source=signal"


@dataclass
class _Group:
    klass: str
    target: str | None
    hits: list[Hit] = field(default_factory=list)


def _independent_count(hits: Sequence[Hit]) -> int:
    """How many hits stand on their own: one per distinct signal, and a question that rests on
    exactly the evidence another question already used does not count again."""
    seen_signals: set[str] = set()
    seen_evidence: set[frozenset[str]] = set()
    count = 0
    for h in hits:
        if h.signal in seen_signals:
            continue
        if h.is_question and h.evidence in seen_evidence:
            continue
        seen_signals.add(h.signal)
        if h.is_question:
            seen_evidence.add(h.evidence)
        count += 1
    return count


def _word(h: Hit) -> str:
    if h.is_question:
        return f"{h.source.split(':', 1)[1]} -> {h.signal} (p={h.strength:.2f})"
    return f"{h.source.split(':', 1)[1]} ({h.detail})" if h.detail else h.source.split(":", 1)[1]


def combine(
    hits: Sequence[Hit], problems: Sequence[str] = (), *, flags: Sequence[str] = (),
    problem_notes: Sequence[str] = (),
) -> Outcome:
    """The outcome for one candidate. `flags` are the deterministic flags that fired; `problems`
    are names from `PROBLEM_FLAGS` (each one makes the outcome `needs-human`)."""
    flagset = {*flags, *problems}
    groups: dict[tuple[str, str | None], _Group] = {}
    for h in hits:
        klass = SIGNALS[h.signal].klass
        if klass is None:
            continue
        key = (klass, h.target if klass == DUP else None)
        groups.setdefault(key, _Group(*key)).hits.append(h)

    demotions: list[tuple[int, float, int, _Group, list[Hit]]] = []
    argued: list[_Group] = []
    disagree = False
    for group in groups.values():
        confident = [h for h in group.hits if h.confident]
        if not confident:
            continue
        argued.append(group)
        # a keep-side hit is one whose signal opposes a signal in this group
        opposing = [
            h for h in hits
            if h.confident and SIGNALS[h.signal].klass is None
            and any(h.signal in OPPOSES.get(c.signal, frozenset()) for c in confident)
            and (group.klass != DUP or h.target in (None, group.target))
        ]
        if opposing:
            disagree = True
            continue
        n = _independent_count(confident)
        if n >= 2:
            mean = sum(h.strength for h in confident) / len(confident)
            demotions.append((n, mean, -DEMOTIONS.index(group.klass), group, confident))
    if disagree:
        flagset.add(ANSWERS_DISAGREE)
    ordered_flags = tuple(f for f in FLAG_ORDER if f in flagset)
    notes = list(problem_notes)

    if problems:
        why = "; ".join(notes) if notes else ", ".join(problems)
        extra = ""
        if argued:
            extra = " Signals seen: " + "; ".join(
                _word(h) for g in argued for h in g.hits if h.confident) + "."
        return Outcome(
            NEEDS_HUMAN, 0.5, ordered_flags,
            f"Not demoted: the check could not look properly ({why}); a person decides.{extra}",
        )
    unwired = UNWIRED_PUBLIC in flagset
    if demotions:
        # most independent signals first, then mean strength, then the fixed class order
        demotions.sort(key=lambda d: (-d[0], -d[1], -d[2]))
        _, mean, _, group, used = demotions[0]
        label = f"{DUP}:{group.target}" if group.klass == DUP else group.klass
        others = [d[3].klass for d in demotions[1:]]
        tail = f" Also argued: {', '.join(others)}." if others else ""
        return Outcome(
            label, round(min(mean, 0.99), 2), ordered_flags,
            f"Demoted to {label}: two independent signals agree: "
            + "; ".join(_word(h) for h in used) + f".{tail}",
            tuple(f"{h.source}={h.signal}" for h in used),
        )
    if argued:
        seen = "; ".join(_word(h) for g in argued for h in g.hits if h.confident)
        if disagree:
            why = "a confident answer argues the other way"
        else:
            why = "one signal is not enough to demote (two independent ones are required)"
        extra = f" Also: {UNWIRED_NOTE}." if unwired else ""
        return Outcome(
            NEEDS_HUMAN, 0.5, ordered_flags, f"Needs a person: {why}. Signals: {seen}.{extra}",
            tuple(f"{h.source}={h.signal}" for g in argued for h in g.hits if h.confident),
        )
    if unwired:
        return Outcome(NEEDS_HUMAN, 0.5, ordered_flags, f"Needs a person: {UNWIRED_NOTE}.")
    answered = [h for h in hits if h.is_question and h.confident]
    weak = [h for h in hits if SIGNALS[h.signal].klass is not None and not h.confident]
    conf = sum(h.strength for h in answered) / len(answered) if answered else 0.5
    conf = max(0.0, conf - 0.1 * len(weak))
    if weak:
        note = " Weak signals (not confident enough to count): " + "; ".join(
            _word(h) for h in weak) + "."
    else:
        note = ""
    detail = (
        "Confident answers: " + "; ".join(_word(h) for h in answered) + "."
        if answered else "No question was answered confidently."
    )
    return Outcome(
        KEEP, round(conf, 2), ordered_flags, f"Kept: nothing argues against it. {detail}{note}"
    )


def hits_by_group(hits: Sequence[Hit]) -> dict[str, list[Hit]]:
    out: dict[str, list[Hit]] = defaultdict(list)
    for h in hits:
        out[h.signal].append(h)
    return out
