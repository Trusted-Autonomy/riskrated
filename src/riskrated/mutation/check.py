"""Does mutation testing of the security decisions show the tests would notice a flipped condition?

For each mutation-required decision (the `[authz]` decisions, plus `[mutation].decisions`) the
stored `rr trace mutate` result is read and judged. Finding codes (exit 1):

    mutation-not-run             no stored result for the decision
    mutation-stale               the decision or the test inputs changed since the run
    mutant-survived              negating a condition left every exercising test green
    mutation-tool-error          a result is unusable, or a mutant could not be built/run
    mutation-decision-not-found  a configured decision id matches nothing in the tree
    invalid-disposition / expired-waiver / orphaned-disposition   as for `rr scan`

A survivor is accepted only by a disposition under key `<decision>#mutant:<condition>`: kind
`equivalent-mutant` (with `equivalence_argument` and the `source_hash` prefix reviewed) or
`waived` (with `expires`).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

from riskrated.authz.check import Finding
from riskrated.decisions.dispositions import (
    MIN_HASH_PIN,
    MUTANT_FIELDS,
    MUTANT_KEY_FRAGMENT,
    MUTANT_KINDS,
    Gap,
    evaluate_records,
)
from riskrated.decisions.ir import Decision
from riskrated.mutation.settings import MutationSettings
from riskrated.mutation.store import Stored, staleness
from riskrated.register import Row

KILLED, SURVIVED, ERROR = "killed", "survived", "error"
EQUIVALENT, WAIVED, TOLERATED = "equivalent", "waived", "tolerated"


@dataclass
class MutantRow:
    condition: str
    status: str
    detail: str = ""
    key: str | None = None


@dataclass
class MutationDecision:
    decision_id: str
    why: list[str]
    stored: Stored | None = None
    stale: list[str] = field(default_factory=list)
    mutants: list[MutantRow] = field(default_factory=list)
    required_ratio: float = 1.0
    ratio: float | None = None
    findings: list[Finding] = field(default_factory=list)

    @property
    def status(self) -> str:
        if any(not f.disposed for f in self.findings):
            return "FAIL"
        return "DISPOSED" if self.findings else "PASS"

    def count(self, *statuses: str) -> int:
        return sum(1 for m in self.mutants if m.status in statuses)


@dataclass
class MutationResult:
    settings: MutationSettings
    decisions: list[MutationDecision]
    global_findings: list[Finding]
    warnings: list[str]

    @property
    def findings(self) -> list[Finding]:
        out = list(self.global_findings)
        for d in self.decisions:
            out.extend(d.findings)
        return out

    @property
    def open_findings(self) -> list[Finding]:
        return [f for f in self.findings if not f.disposed]

    @property
    def passed(self) -> bool:
        return not self.open_findings


def _short(text: str, limit: int = 200) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def evaluate(
    project: Path,
    settings: MutationSettings,
    decisions: Mapping[str, Decision],
    required: Mapping[str, Sequence[str]],
    results: Mapping[str, Stored],
    *,
    records: Sequence[Mapping[str, Any]] = (),
    rows: Sequence[Row] | None = None,
    path_prefix: str = "",
    today: date | None = None,
    warnings: Sequence[str] = (),
) -> MutationResult:
    out: list[MutationDecision] = []
    global_findings: list[Finding] = []
    survivors: dict[str, tuple[MutationDecision, MutantRow]] = {}
    for did in sorted(required):
        md = MutationDecision(did, list(required[did]), required_ratio=settings.ratio_for(did))
        out.append(md)
        decision = decisions.get(did)
        if decision is None:
            md.findings.append(
                Finding(
                    "mutation-decision-not-found",
                    did,
                    f"{did}: no such decision under source_root {settings.source_root!r} "
                    f"(renamed, removed, or ids are relative to a different root); fix "
                    f"[mutation].decisions",
                )
            )
            continue
        stored = results.get(did)
        md.stored = stored
        if stored is None:
            md.findings.append(
                Finding(
                    "mutation-not-run",
                    did,
                    f"{did}: no stored mutation result; run `rr trace run` then "
                    f"`rr mutation run --decision {did}`",
                )
            )
            continue
        if stored.payload is None:
            md.findings.append(
                Finding(
                    "mutation-tool-error",
                    did,
                    f"{did}: {_short(stored.problem or 'unusable result')} (run {stored.run_id}); "
                    f"re-run `rr mutation run --decision {did}`",
                )
            )
            continue
        md.stale = staleness(stored, project, decision.source_hash, decision.condition_ids)
        for cid in sorted(stored.conditions):
            entry = stored.conditions[cid]
            status = str(entry.get("status"))
            killed_by = entry.get("killed_by") or []
            detail = (
                f"killed by {', '.join(killed_by[:2])}"
                + (f" (+{len(killed_by) - 2})" if len(killed_by) > 2 else "")
                if status == KILLED and killed_by
                else _short(str(entry.get("note", "")))
            )
            md.mutants.append(MutantRow(cid, status, detail))
        if md.stale:
            md.findings.append(
                Finding(
                    "mutation-stale",
                    did,
                    f"{did}: mutation result of run {stored.run_id} no longer describes the "
                    f"tree: {_short('; '.join(md.stale), 300)}; re-run `rr trace run` and "
                    f"`rr mutation run --decision {did}`",
                )
            )
            continue
        for m in md.mutants:
            if m.status == ERROR:
                md.findings.append(
                    Finding(
                        "mutation-tool-error",
                        did,
                        f"{did}: mutant for condition {m.condition} could not be run "
                        f"({m.detail or 'no reason recorded'}); fix the cause and re-run "
                        f"`rr mutation run --decision {did}`",
                    )
                )
            elif m.status == SURVIVED:
                m.key = f"{did}#mutant:{m.condition}"
                survivors[m.key] = (md, m)
            elif m.status != KILLED:
                md.findings.append(
                    Finding(
                        "mutation-tool-error",
                        did,
                        f"{did}: condition {m.condition} has unknown mutant status {m.status!r}",
                    )
                )
    _dispositions(survivors, decisions, records, rows, path_prefix, today, global_findings, out)
    for md in out:
        _ratio_and_findings(md)
    return MutationResult(settings, out, global_findings, list(warnings))


def _dispositions(
    survivors: dict[str, tuple[MutationDecision, MutantRow]],
    decisions: Mapping[str, Decision],
    records: Sequence[Mapping[str, Any]],
    rows: Sequence[Row] | None,
    path_prefix: str,
    today: date | None,
    global_findings: list[Finding],
    out: list[MutationDecision],
) -> None:
    owned = [r for r in records if MUTANT_KEY_FRAGMENT in str(r.get("gap", ""))]
    gaps = {
        key: Gap(
            key, md.decision_id, "mutant-survived", f"{m.condition}: {m.detail}",
            decisions[md.decision_id].path, decisions[md.decision_id].function,
        )
        for key, (md, m) in survivors.items()
    }  # fmt: skip
    found, accepted, _ = evaluate_records(
        owned, gaps, MUTANT_KINDS, MUTANT_FIELDS, rows, path_prefix, today,
        orphan_hint="no such surviving mutant now (decision changed, mutant killed, or the "
        "decision is no longer mutation-required)",
    )  # fmt: skip
    by_key = {str(r.get("gap")): r for r in owned}
    by_id = {md.decision_id: md for md in out}
    for key in sorted(accepted):
        md, mutant = survivors[key]
        rec = by_key[key]
        kind = str(rec.get("kind"))
        if kind == "equivalent-mutant":
            pin = str(rec.get("source_hash", "")).strip().lower()
            current = decisions[md.decision_id].source_hash
            if len(pin) < MIN_HASH_PIN or not current.startswith(pin):
                md.findings.append(
                    Finding(
                        "invalid-disposition",
                        md.decision_id,
                        f"disposition for gap `{key}`: `source_hash` must be a prefix "
                        f"(>= {MIN_HASH_PIN} hex digits) of the decision's current hash "
                        f"{current[:12]}; the equivalence argument was reviewed against another "
                        f"version, re-review it",
                    )
                )
                continue
            mutant.status = EQUIVALENT
        else:
            mutant.status = WAIVED
        disposition = {
            "kind": kind,
            "reviewer": str(rec.get("reviewer")),
            "register_row": str(rec.get("register_row")),
            "date": str(rec.get("date")),
        }
        if kind == "waived":
            disposition["expires"] = str(rec.get("expires"))
        else:
            disposition["equivalence_argument"] = _short(str(rec.get("equivalence_argument")), 120)
        md.findings.append(
            Finding(
                "mutant-survived",
                md.decision_id,
                f"{md.decision_id}: negating condition {mutant.condition} left the tests green",
                key=key,
                disposition=disposition,
            )
        )
    for f in found:
        target = by_id.get(f.decision_id)
        finding = Finding(f.kind, f.decision_id, f.message)
        (target.findings if target is not None else global_findings).append(finding)


def _ratio_and_findings(md: MutationDecision) -> None:
    if md.stored is None or md.stale or not md.mutants:
        return
    killed = md.count(KILLED)
    equivalent = md.count(EQUIVALENT)
    survived = md.count(SURVIVED, EQUIVALENT, WAIVED) - equivalent
    denominator = killed + survived
    md.ratio = 1.0 if denominator == 0 else killed / denominator
    open_survivors = [m for m in md.mutants if m.status == SURVIVED]
    if not open_survivors:
        return
    if md.ratio >= md.required_ratio:
        for m in open_survivors:
            m.status = TOLERATED
        return
    for m in open_survivors:
        md.findings.append(
            Finding(
                "mutant-survived",
                md.decision_id,
                f"{md.decision_id}: negating condition {m.condition} left every exercising "
                f"test green (kill ratio {md.ratio:.2f} < required {md.required_ratio:.2f}); "
                f"add a test that fails when {m.condition} is wrong, or record "
                f"`{m.key}` as equivalent-mutant/waived",
                key=m.key,
            )
        )
