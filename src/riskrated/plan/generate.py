"""`rr plan apply`: turn an edited, checked plan into scaffolds, proposals and a report.

Hard rules (tested):

* the register, config and every project file are never written; output goes to one directory;
* every scaffold test is a failing stub carrying the not-satisfying marker and sentinel;
* every proposal has `status: proposed` and `evidence_status: not-evidence`;
* a rejected action, an excluded clause and anything a plan constraint filters out generate nothing
  and are listed as skipped, with the reason;
* an action the user edited (`modified`, or added with targets) is generated from the EDITED
  targets.
"""

from __future__ import annotations

import fnmatch
import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from riskrated.decisions.engine import analyze_decision
from riskrated.decisions.scaffold import (
    SCAFFOLD_MARKER,
    SENTINEL,
    ScaffoldError,
    generate_pytest_scaffold,
)
from riskrated.errors import RiskratedError
from riskrated.patterns.registry import Registry as PatternRegistry
from riskrated.standards.model import Pack
from riskrated.standards.yamlio import dump_yaml

from .collectors import (
    K_FIX_CITATIONS,
    K_PROMOTE,
    K_PROPOSE_REQ_LINKS,
    K_PROPOSE_ROWS,
    K_SCAFFOLD_DECISION,
    K_SCAFFOLD_PATTERN,
    K_SCAFFOLD_ROW,
    candidates,
)
from .facts import ProjectFacts, impl_matchers, rows_for_decision
from .planfile import (
    A_REJECTED,
    C_EXCLUDED,
    EFFORTS,
    PRIORITIES,
    Plan,
    PlanAction,
    PlanClause,
)
from .report import ACTIVE_ACTION_STATUSES, Skipped, render_report

MAX_CITATIONS_PER_ROW = 5
PROPOSALS_NAME = "proposals/register-proposals.yaml"
MANIFEST_NAME = "apply-manifest.yaml"
REPORT_NAME = "standards-report.md"
NOTICE = (
    "PROPOSED ONLY. Nothing in this file is evidence. riskrated did not edit the register; a "
    "person must review each entry and, if they agree, make the change themselves. No gate reads "
    "this file."
)


def _slug(text: str) -> str:
    return re.sub(r"[^0-9a-zA-Z]+", "_", text).strip("_").lower()


@dataclass
class ApplyResult:
    files: dict[str, str] = field(default_factory=dict)  # relative path -> text
    skipped: list[Skipped] = field(default_factory=list)
    proposals: dict[str, dict[str, Any]] = field(default_factory=dict)
    manifest_entries: list[dict[str, Any]] = field(default_factory=list)
    inputs_needed: list[tuple[str, str, str]] = field(default_factory=list)
    questions: int = 0


def _skip(res: ApplyResult, clause: str, action: PlanAction, target: str, reason: str) -> None:
    res.skipped.append(Skipped(clause, action.id, action.kind, target, reason))


def _constraint_reason(plan: Plan, action: PlanAction) -> str | None:
    c = plan.constraints
    if PRIORITIES.index(action.priority) > PRIORITIES.index(c.min_priority):
        return f"constraint min_priority={c.min_priority} filters {action.priority}"
    if EFFORTS.index(action.effort) > EFFORTS.index(c.max_effort):
        return f"constraint max_effort={c.max_effort} filters effort {action.effort}"
    return None


def _path_excluded(plan: Plan, paths: list[str]) -> str | None:
    for pattern in plan.constraints.exclude_paths:
        for path in paths:
            if fnmatch.fnmatchcase(path, pattern):
                return f"constraint exclude_paths matches {pattern!r}"
    return None


def _rows_excluded(plan: Plan, rows: list[str]) -> str | None:
    ex = set(plan.constraints.exclude_rows)
    if rows and all(r in ex for r in rows):
        return f"constraint exclude_rows lists {', '.join(sorted(rows))}"
    return None


def _proposal(
    res: ApplyResult, kind: str, key: str, clause: str, action: PlanAction, fields: dict[str, Any]
) -> None:
    pid = "P-" + hashlib.sha256(f"{kind}|{key}".encode()).hexdigest()[:10]
    entry = res.proposals.get(pid)
    if entry is None:
        entry = {
            "id": pid, "kind": kind, "status": "proposed", "evidence_status": "not-evidence",
            "clause_ids": [], "action_ids": [], **fields,
        }  # fmt: skip
        res.proposals[pid] = entry
    if clause not in entry["clause_ids"]:
        entry["clause_ids"] = sorted([*entry["clause_ids"], clause])
    if action.id not in entry["action_ids"]:
        entry["action_ids"] = sorted([*entry["action_ids"], action.id])


def _write(res: ApplyResult, rel: str, text: str, clause: str, action: PlanAction) -> None:
    if rel in res.files:
        if res.files[rel] != text:
            _skip(
                res, clause, action, rel,
                "another target already generates this file name (ids that differ only in "
                "punctuation or case collapse to one name); rename one or generate it by hand",
            )  # fmt: skip
            return
        for e in res.manifest_entries:
            if e["path"] == rel:
                e["clause_ids"] = sorted({*e["clause_ids"], clause})
                e["action_ids"] = sorted({*e["action_ids"], action.id})
        return
    res.files[rel] = text
    res.manifest_entries.append(
        {
            "path": rel,
            "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
            "clause_ids": [clause],
            "action_ids": [action.id],
            "satisfies_gate": False,
            "evidence_status": "not-evidence",
        }
    )


def _row_stub(facts: ProjectFacts, row_id: str) -> str | None:
    row = facts.row(row_id)
    if row is None:
        return None
    layers = [ly.name for ly in facts.config.layers]
    lines = [
        f'"""Row scaffold for risk row `{row.id}` (generated by riskrated; starting aid only).',
        "",
        f"EVERY TEST BELOW IS A FAILING STUB ({SENTINEL}).",
        f"Stubs carry the `{SCAFFOLD_MARKER}` marker and do not satisfy any gate.",
        "Replace each body with a reviewed test that exercises the risk below, remove the marker,",
        "and only then cite the test from the register.",
        "",
        f"Row: {row.id} (tier {facts.tier(row.id)}, score {row.score})",
        f"Risk: {' '.join(row.description.split())}",
        f"Implementation: {', '.join(row.implementation) or '(none listed)'}",
        f"Evidence layers the gate requires: {', '.join(layers)}",
        '"""',
        "",
        "import pytest",
        "",
        "",
        f"@pytest.mark.{SCAFFOLD_MARKER}  # NOT SATISFYING: unfilled stub",
        f"def test_rr_row_{_slug(row.id)}() -> None:",
        f'    """Exercise the risk of row {row.id} and assert the safe outcome."""',
        f'    pytest.fail("{SENTINEL}: replace this stub for row {row.id}")',
    ]
    return "\n".join(lines) + "\n"


def _decision_targets(
    plan: Plan, facts: ProjectFacts, res: ApplyResult, clause: PlanClause, action: PlanAction
) -> None:
    by_id = {d.id: d for d in facts.decisions}
    reqs: dict[str, list[str]] = {}
    if facts.inputs.lock is not None:
        reqs = {e["id"]: list(e.get("requirement_ids") or []) for e in facts.inputs.lock.decisions}
    root = facts.decisions_root_rel or "."
    for target in action.targets:
        d = by_id.get(target)
        if d is None:
            _skip(res, clause.id, action, target, "decision not found in the current scan")
            continue
        file = d.path if root in ("", ".") else f"{root.rstrip('/')}/{d.path}"
        rows = list(rows_for_decision(_matchers(facts), file, d.function))
        reason = _path_excluded(plan, [file]) or _rows_excluded(plan, rows)
        if reason:
            _skip(res, clause.id, action, target, reason)
            continue
        try:
            text = generate_pytest_scaffold(analyze_decision(d), reqs.get(d.id, d.requirement_ids))
        except ScaffoldError as exc:
            _skip(res, clause.id, action, target, str(exc))
            continue
        _write(
            res, f"scaffolds/decisions/test_rr_scaffold_{_slug(d.id)}.py", text, clause.id, action
        )


def _matchers(facts: ProjectFacts) -> list[tuple[str, str, str | None]]:
    return impl_matchers(facts.register.rows)


def _row_targets(
    plan: Plan, facts: ProjectFacts, res: ApplyResult, clause: PlanClause, action: PlanAction
) -> None:
    cands = candidates(facts) if facts.map is not None and facts.map.usable else {}
    for target in action.targets:
        row = facts.row(target)
        if row is None:
            _skip(res, clause.id, action, target, "row not found in the register")
            continue
        paths = [e.partition("::")[0] for e in row.implementation]
        reason = _path_excluded(plan, paths) or _rows_excluded(plan, [row.id])
        if reason:
            _skip(res, clause.id, action, target, reason)
            continue
        if action.kind == K_SCAFFOLD_ROW:
            stub = _row_stub(facts, row.id)
            assert stub is not None
            _write(
                res,
                f"scaffolds/rows/test_rr_scaffold_row_{_slug(row.id)}.py",
                stub,
                clause.id,
                action,
            )
            continue
        existing = set(row.covering_tests)
        picks = [e for e in cands.get(row.id, []) if e not in existing][:MAX_CITATIONS_PER_ROW]
        if not picks:
            _skip(res, clause.id, action, target, "no discovered, uncited test to propose")
        for entry in picks:
            _proposal(
                res, "add_covering_test", f"{row.id}|{entry}", clause.id, action,
                {"row": row.id, "entry": entry,
                 "note": "found by rr map; review that it really tests the row before adding"},
            )  # fmt: skip


def _citation_targets(
    plan: Plan, facts: ProjectFacts, res: ApplyResult, clause: PlanClause, action: PlanAction
) -> None:
    for target in action.targets:
        row_id, sep, entry = target.partition(" <- ")
        row = facts.row(row_id)
        if not sep or row is None:
            _skip(res, clause.id, action, target, "target is not `ROW <- entry` for a known row")
            continue
        reason = _rows_excluded(plan, [row_id]) or _path_excluded(
            plan, [e.partition("::")[0] for e in row.implementation]
        )
        if reason:
            _skip(res, clause.id, action, target, reason)
            continue
        _proposal(
            res, "review_citation", f"{row_id}|{entry}", clause.id, action,
            {"row": row_id, "entry": entry, "note": action.title},
        )  # fmt: skip


def _row_proposals(
    plan: Plan, facts: ProjectFacts, res: ApplyResult, clause: PlanClause, action: PlanAction
) -> None:
    by_id = {d.id: d for d in facts.decisions}
    root = facts.decisions_root_rel or "."
    groups: dict[tuple[str, str], list[str]] = {}
    for target in action.targets:
        d = by_id.get(target)
        if d is None:
            _skip(res, clause.id, action, target, "decision not found in the current scan")
            continue
        file = d.path if root in ("", ".") else f"{root.rstrip('/')}/{d.path}"
        reason = _path_excluded(plan, [file])
        if reason:
            _skip(res, clause.id, action, target, reason)
            continue
        groups.setdefault((file, d.function), []).append(d.id)
    for (file, function), ids in sorted(groups.items()):
        _proposal(
            res, "add_row", f"{file}::{function}", clause.id, action,
            {
                "draft_row": {
                    "description": f"UNRATED: guard decision(s) in {function} deny or assert; "
                    f"a person must say what risk they protect",
                    "implementation": [f"{file}::{function}"],
                    "impact_class": None, "likelihood": None, "covering_tests": [],
                },
                "decisions": sorted(ids),
            },
        )  # fmt: skip


def _link_proposals(
    plan: Plan, facts: ProjectFacts, res: ApplyResult, clause: PlanClause, action: PlanAction
) -> None:
    for target in action.targets:
        _proposal(
            res, "add_requirement_link", target, clause.id, action,
            {"decision": target, "requirement_id": None,
             "note": "riskrated cannot invent a requirement id; a person must name it"},
        )  # fmt: skip


def _pattern_targets(res: ApplyResult, clause: PlanClause, action: PlanAction) -> None:
    """A pattern pack is not run here: write its starter spec for a person to fill in, then
    `rr pattern apply` does the generating. The starter is a file, never evidence."""
    registry = PatternRegistry()
    for pack_id in action.targets:
        try:
            pack = registry.load(pack_id)
        except RiskratedError as exc:
            _skip(res, clause.id, action, pack_id, f"pattern pack unavailable: {exc}")
            continue
        banner = (
            f"# STARTER spec written by `rr plan apply` for clause {clause.id}. It holds EXAMPLE\n"
            f"# VALUES: edit it, then run `rr pattern apply {pack.id} --spec <this file> --out "
            f"<tests dir>`.\n# Not evidence, and no gate reads it.\n"
        )
        _write(
            res,
            f"scaffolds/patterns/{pack.id}.spec.yaml",
            banner + pack.templates[pack.spec_example],
            clause.id,
            action,
        )


def apply_plan(pack: Pack, plan: Plan, facts: ProjectFacts, *, only_accepted: bool) -> ApplyResult:
    res = ApplyResult()
    runnable = ("accepted", "modified", "added") if only_accepted else ACTIVE_ACTION_STATUSES
    for clause in plan.clauses:
        if clause.status == C_EXCLUDED:
            for a in clause.actions:
                _skip(res, clause.id, a, "", f"clause excluded: {clause.exclude_reason}")
            continue
        for action in clause.actions:
            if action.status == A_REJECTED:
                _skip(res, clause.id, action, "", f"rejected: {action.reason}")
                continue
            if action.status not in runnable:
                _skip(res, clause.id, action, "", f"status {action.status} (--only-accepted)")
                continue
            blocked = _constraint_reason(plan, action)
            if blocked:
                _skip(res, clause.id, action, "", blocked)
                continue
            if action.kind == K_SCAFFOLD_DECISION:
                _decision_targets(plan, facts, res, clause, action)
            elif action.kind in (K_SCAFFOLD_ROW, K_PROMOTE):
                _row_targets(plan, facts, res, clause, action)
            elif action.kind == K_FIX_CITATIONS:
                _citation_targets(plan, facts, res, clause, action)
            elif action.kind == K_PROPOSE_ROWS:
                _row_proposals(plan, facts, res, clause, action)
            elif action.kind == K_PROPOSE_REQ_LINKS:
                _link_proposals(plan, facts, res, clause, action)
            elif action.kind == K_SCAFFOLD_PATTERN:
                _pattern_targets(res, clause, action)
            elif action.kind == "judgment_question":
                res.questions += 1
            else:
                res.inputs_needed.append((clause.id, action.title, action.rationale))
    return res


def finish(pack: Pack, plan: Plan, res: ApplyResult, plan_sha256: str) -> dict[str, str]:
    """Final text of every output file, relative path -> content."""
    files = dict(res.files)
    draft: dict[str, str] = {}
    if pack.status != "practitioner-reviewed":
        draft["unverified"] = (
            "The standard pack is not practitioner-reviewed: every mapping, rubric and "
            "paraphrase these outputs were derived from is UNVERIFIED."
        )
    proposals = {
        "schema": "rr-standards-proposals",
        "schema_version": 1,
        "notice": NOTICE,
        "pack_status": pack.status,
        **draft,
        "plan_sha256": plan_sha256,
        "standard": {"id": pack.id, "version": pack.version, "pack_sha256": pack.sha256},
        "proposals": [res.proposals[k] for k in sorted(res.proposals)],
    }
    files[PROPOSALS_NAME] = dump_yaml(proposals)
    manifest = {
        "schema": "rr-standards-apply-manifest",
        "schema_version": 1,
        "notice": "Every generated file is a starting aid; satisfies_gate is false for all.",
        "pack_status": pack.status,
        **draft,
        "plan_sha256": plan_sha256,
        "files": sorted(res.manifest_entries, key=lambda e: e["path"]),
        "skipped": [
            {"clause": s.clause, "action": s.action, "kind": s.kind, "target": s.target,
             "reason": s.reason}
            for s in res.skipped
        ],
        "inputs_needed": [
            {"clause": c, "title": t, "why": w} for c, t, w in res.inputs_needed
        ],
    }  # fmt: skip
    files[MANIFEST_NAME] = dump_yaml(manifest)
    generated = sorted(files)
    files[REPORT_NAME] = render_report(
        pack, plan, plan_sha256=plan_sha256, skipped=res.skipped,
        generated_files=[*generated, REPORT_NAME], rederived=True,
    )  # fmt: skip
    return files


def write_outputs(out_dir: Path, files: dict[str, str]) -> list[str]:
    """Write every file, but never over a scaffold a person has changed: a stub says to replace
    its body in place, so a re-run must not throw that work away. Nothing is written if any
    scaffold would be lost."""
    changed = [
        rel
        for rel in sorted(files)
        if rel.startswith("scaffolds/")
        and (out_dir / rel).is_file()
        and (out_dir / rel).read_text(encoding="utf-8") != files[rel]
    ]
    if changed:
        raise RiskratedError(
            f"refusing to overwrite {len(changed)} scaffold file(s) in {out_dir} that differ "
            f"from what this plan would generate (they may hold your work): "
            + ", ".join(changed[:5])
            + ("..." if len(changed) > 5 else "")
            + ". Move or delete them, or use another --out-dir, and run apply again. "
            "Nothing was written."
        )
    written: list[str] = []
    for rel in sorted(files):
        path = out_dir / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(files[rel], encoding="utf-8", newline="\n")
        written.append(rel)
    return written
