"""The deterministic combiner: three answers to one advisory per-test verdict.

Verdicts: `supports | weak | unclear | contradicts`. The rules, in order (docs/review.md):

1. relevance no AND would_catch no                          -> contradicts
2. relevance yes AND asserts_outcome AND would_catch yes     -> supports
3. would_catch yes but relevance no, or but no_meaningful_assertion
   (the answers disagree with each other)                    -> unclear
4. relevance yes (and none of the above)                     -> weak

Every one of the 12 answer combinations lands in exactly one rule (docs/review.md has the table).
The confidence is the **minimum** of the three: the verdict is only as sure as its least sure
answer. It is a model number, not a probability.
"""

from __future__ import annotations

from dataclasses import dataclass

VERDICTS = ("supports", "weak", "unclear", "contradicts")


@dataclass(frozen=True)
class Verdict:
    verdict: str
    confidence: float


def combine(
    relevance: bool, assertion_strength: str, would_catch: bool,
    confidences: tuple[float, float, float],
) -> Verdict:
    confidence = min(confidences)
    if not relevance and not would_catch:
        return Verdict("contradicts", confidence)
    if relevance and assertion_strength == "asserts_outcome" and would_catch:
        return Verdict("supports", confidence)
    if would_catch and (not relevance or assertion_strength == "no_meaningful_assertion"):
        return Verdict("unclear", confidence)
    return Verdict("weak", confidence)  # relevance is yes: rules 1 and 3 took every "no" case
