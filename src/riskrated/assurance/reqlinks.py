"""`rr check req-links`: every MC/DC-scoped decision cites a requirement (plan 02 task T10).

The scope is the decisions lockfile (`riskrated.decisions.lock.json`, written by
`rr scan --update`), read ONLY through its public reader `riskrated.decisions.lockfile.loads`:
every entry of the lock is an in-scope decision. A decision is linked when its entry's
`requirement_ids` holds at least one id. Ids come from the scope entry that selected the
decision (`requirement_ids` in the scan scope) and are spelled as the `req:` tag spells them;
a leading `req:` is accepted and ignored.

Findings:
  * a scoped decision with no requirement id (the tag convention is `req: <id>`; scaffolds that
    say `req: UNASSIGNED` never satisfy this gate);
  * an empty or blank id;
  * when a requirements file is configured: a cited id no requirement defines (a dangling link
    would let a typo satisfy the gate).

Not covered here: whether the requirement is a good one, or whether tests tagged with it drive
the decision's vectors (phase 4).
"""

from __future__ import annotations

from collections.abc import Collection

from ..decisions.lockfile import Lock
from .requirements import normalize_requirement_id
from .scoring import GateResult

UNASSIGNED = "UNASSIGNED"


def check_requirement_links(lock: Lock, known_requirements: Collection[str] | None) -> GateResult:
    problems: list[str] = []
    unlinked = 0
    for entry in lock.decisions:
        decision_id = entry["id"]
        raw_ids = entry.get("requirement_ids") or []
        ids = [normalize_requirement_id(str(r)) for r in raw_ids]
        if any(not i for i in ids):
            problems.append(f"{decision_id}: has a blank requirement id")
        ids = [i for i in ids if i]
        cited = [i for i in ids if i != UNASSIGNED]
        if not cited:
            unlinked += 1
            problems.append(
                f"{decision_id}: MC/DC-scoped decision cites no requirement "
                f"(add `requirement_ids` to its scan scope entry; the test tag is `req: <id>`)"
            )
            continue
        if known_requirements is not None:
            for rid in cited:
                if rid not in known_requirements:
                    problems.append(
                        f"{decision_id}: cites requirement {rid!r}, which the requirements "
                        f"file does not define"
                    )
    scoped = len(lock.decisions)
    notes = [f"{scoped} scoped decision(s) checked"]
    if unlinked:
        notes.append(
            f"{unlinked} decision(s) cite no requirement: put `requirement_ids` on the scan scope "
            "and tag tests `req: <id>` (docs/vv-tags.md); `rr trace run --allow-untagged-tests` "
            "traces without tags"
        )
    return GateResult("req-links", tuple(problems), tuple(notes))
