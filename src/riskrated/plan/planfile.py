"""The editable `riskrated.plan.yaml`: schema `rr-standards-plan`, provisional v1.

Ownership is split in the file itself. Tool-owned: the `generated` block, each clause's evidence,
gap and `recommended_action_ids`, and each action's kind/title/rationale/targets/priority/effort.
Human-owned: `constraints`, clause `status`/`owner`/`notes`/`exclude_reason`, action
`status`/`reason`/`owner`/`notes`, and any action you add (id starting `U-`, status `added`).
`rr plan check` enforces that split and records the edited file's hash.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from riskrated.standards.yamlio import YamlError, canonical_json, dump_yaml, load_strict_yaml

PLAN_SCHEMA = "rr-standards-plan"
PLAN_SCHEMA_VERSION = 1
PLAN_FILE_NAME = "riskrated.plan.yaml"

# clause status
C_RECOMMENDED = "recommended"
C_ACCEPTED = "accepted"
C_EXCLUDED = "excluded"
CLAUSE_STATUSES = (C_RECOMMENDED, C_ACCEPTED, C_EXCLUDED)
# action status
A_RECOMMENDED = "recommended"
A_ACCEPTED = "accepted"
A_MODIFIED = "modified"
A_REJECTED = "rejected"
A_ADDED = "added"
ACTION_STATUSES = (A_RECOMMENDED, A_ACCEPTED, A_MODIFIED, A_REJECTED, A_ADDED)
USER_ACTION_PREFIX = "U-"

PRIORITIES = ("P1", "P2", "P3", "P4")
EFFORTS = ("S", "M", "L")

EVIDENCE_STATES = (
    "evidence-found", "gap", "input-missing", "needs-human-judgment", "out-of-scope",
)  # fmt: skip

HEADER = """\
# riskrated.plan.yaml - a RECOMMENDED coverage plan. It is NOT evidence and NOT a compliance claim.
#
# EDIT THIS FILE. What you may change:
#   constraints:            exclude_paths / exclude_rows / max_effort / min_priority
#   per clause:             status (recommended | accepted | excluded), owner, notes,
#                           exclude_reason (REQUIRED when status is excluded)
#   per action:             status (recommended | accepted | modified | rejected), owner, notes,
#                           reason (REQUIRED when rejected or modified)
#   add your own actions:   id U-<anything>, kind custom, status added, title, rationale
# What you may not change silently: evidence, gap, recommended_action_ids, and an action's
# kind/title/rationale/targets/priority/effort. Changing one of those needs status: modified plus a
# reason. Deleting a clause or a recommended action is an error: reject it with a reason instead.
#
# Then run `rr plan check` and `rr plan apply`. apply writes scaffold stubs and PROPOSED register
# changes into an output directory. It never edits the register and never satisfies a gate.
"""


@dataclass
class PlanAction:
    id: str
    kind: str
    title: str
    rationale: str
    targets: list[str]
    targets_total: int
    priority: str
    priority_basis: str
    effort: str
    status: str = A_RECOMMENDED
    reason: str = ""
    owner: str = ""
    notes: str = ""
    fingerprint: str = ""

    def tool_fields(self) -> dict[str, Any]:
        return {
            "kind": self.kind, "title": self.title, "rationale": self.rationale,
            "targets": list(self.targets), "targets_total": self.targets_total,
            "priority": self.priority, "priority_basis": self.priority_basis,
            "effort": self.effort,
        }  # fmt: skip

    def compute_fingerprint(self) -> str:
        return hashlib.sha256(canonical_json(self.tool_fields()).encode()).hexdigest()[:16]

    def to_data(self) -> dict[str, Any]:
        return {
            "id": self.id, "kind": self.kind, "title": self.title, "rationale": self.rationale,
            "targets": list(self.targets), "targets_total": self.targets_total,
            "priority": self.priority, "priority_basis": self.priority_basis,
            "effort": self.effort, "status": self.status, "reason": self.reason,
            "owner": self.owner, "notes": self.notes, "fingerprint": self.fingerprint,
        }  # fmt: skip


@dataclass
class PlanClause:
    id: str
    title: str
    disposition: str
    status: str = C_RECOMMENDED
    exclude_reason: str = ""
    owner: str = ""
    notes: str = ""
    evidence_state: str = "gap"
    evidence: list[dict[str, Any]] = field(default_factory=list)
    context: list[dict[str, Any]] = field(default_factory=list)
    gap: str = ""
    evidence_hash: str = ""
    recommended_action_ids: list[str] = field(default_factory=list)
    actions: list[PlanAction] = field(default_factory=list)

    def tool_evidence(self) -> dict[str, Any]:
        return {
            "disposition": self.disposition, "evidence_state": self.evidence_state,
            "evidence": self.evidence, "context": self.context, "gap": self.gap,
            "recommended_action_ids": list(self.recommended_action_ids),
        }  # fmt: skip

    def compute_evidence_hash(self) -> str:
        return hashlib.sha256(canonical_json(self.tool_evidence()).encode()).hexdigest()

    def to_data(self) -> dict[str, Any]:
        return {
            "id": self.id, "title": self.title, "disposition": self.disposition,
            "status": self.status, "exclude_reason": self.exclude_reason, "owner": self.owner,
            "notes": self.notes, "evidence_state": self.evidence_state,
            "evidence": self.evidence, "context": self.context, "gap": self.gap,
            "evidence_hash": self.evidence_hash,
            "recommended_action_ids": list(self.recommended_action_ids),
            "actions": [a.to_data() for a in self.actions],
        }  # fmt: skip


@dataclass
class Constraints:
    exclude_paths: list[str] = field(default_factory=list)
    exclude_rows: list[str] = field(default_factory=list)
    max_effort: str = "L"
    min_priority: str = "P4"

    def to_data(self) -> dict[str, Any]:
        return {
            "exclude_paths": list(self.exclude_paths),
            "exclude_rows": list(self.exclude_rows),
            "max_effort": self.max_effort,
            "min_priority": self.min_priority,
        }


@dataclass
class Plan:
    standard: dict[str, Any]
    inputs: dict[str, Any]
    limits: dict[str, Any]
    tool_version: str
    generation_hash: str
    constraints: Constraints
    clauses: list[PlanClause]

    def compute_generation_hash(self) -> str:
        payload = {
            "standard": self.standard,
            "inputs": self.inputs,
            "limits": self.limits,
            "tool_version": self.tool_version,
            "clauses": [
                {
                    "id": c.id,
                    "evidence_hash": c.evidence_hash,
                    "actions": [
                        {"id": a.id, "fingerprint": a.fingerprint}
                        for a in c.actions
                        if a.id in c.recommended_action_ids
                    ],
                }
                for c in self.clauses
            ],
        }
        return hashlib.sha256(canonical_json(payload).encode()).hexdigest()

    def to_data(self) -> dict[str, Any]:
        return {
            "schema": PLAN_SCHEMA,
            "schema_version": PLAN_SCHEMA_VERSION,
            "schema_status": "provisional",
            "generated": {
                "standard": self.standard,
                "inputs": self.inputs,
                "limits": self.limits,
                "tool_version": self.tool_version,
                "generation_hash": self.generation_hash,
            },
            "constraints": self.constraints.to_data(),
            "clauses": [c.to_data() for c in self.clauses],
        }

    def clause(self, clause_id: str) -> PlanClause | None:
        for c in self.clauses:
            if c.id == clause_id:
                return c
        return None


def dumps(plan: Plan) -> str:
    return HEADER + dump_yaml(plan.to_data())


def write_plan(path: Path, plan: Plan) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dumps(plan), encoding="utf-8", newline="\n")


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


_TOP_KEYS = {"schema", "schema_version", "schema_status", "generated", "constraints", "clauses"}
_GENERATED_KEYS = {"standard", "inputs", "limits", "tool_version", "generation_hash"}
_CONSTRAINT_KEYS = {"exclude_paths", "exclude_rows", "max_effort", "min_priority"}
_CLAUSE_KEYS = {
    "id", "title", "disposition", "status", "exclude_reason", "owner", "notes", "evidence_state",
    "evidence", "context", "gap", "evidence_hash", "recommended_action_ids", "actions",
}  # fmt: skip
_ACTION_KEYS = {
    "id", "kind", "title", "rationale", "targets", "targets_total", "priority", "priority_basis",
    "effort", "status", "reason", "owner", "notes", "fingerprint",
}  # fmt: skip


def _str(problems: list[str], where: str, data: dict[str, Any], key: str, default: str = "") -> str:
    value = data.get(key, default)
    if value is None:
        return default
    if not isinstance(value, str):
        problems.append(f"{where}: {key!r} must be a string")
        return default
    return value


def _str_list(problems: list[str], where: str, data: dict[str, Any], key: str) -> list[str]:
    value = data.get(key, [])
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        problems.append(f"{where}: {key!r} must be a list of strings")
        return []
    return list(value)


def _unknown(problems: list[str], where: str, data: dict[str, Any], allowed: set[str]) -> None:
    for key in sorted(set(data) - allowed):
        problems.append(f"{where}: unknown key {key!r}")


def parse_plan(raw: Any) -> tuple[Plan | None, list[str]]:
    """Strict structural parse. Returns (plan or None, problems). Never raises on bad content."""
    problems: list[str] = []
    if not isinstance(raw, dict):
        return None, ["the plan must be a YAML mapping"]
    _unknown(problems, "plan", raw, _TOP_KEYS)
    if raw.get("schema") != PLAN_SCHEMA:
        problems.append(f"plan: schema must be {PLAN_SCHEMA!r}")
    version = raw.get("schema_version")
    if version != PLAN_SCHEMA_VERSION or isinstance(version, bool):
        problems.append(
            f"plan: unsupported schema_version {version!r} (supports {PLAN_SCHEMA_VERSION}; "
            f"fail closed)"
        )
    generated = raw.get("generated")
    if not isinstance(generated, dict):
        return None, [*problems, "plan: generated must be a mapping"]
    _unknown(problems, "generated", generated, _GENERATED_KEYS)
    constraints_raw = raw.get("constraints")
    if not isinstance(constraints_raw, dict):
        return None, [*problems, "plan: constraints must be a mapping"]
    _unknown(problems, "constraints", constraints_raw, _CONSTRAINT_KEYS)
    constraints = Constraints(
        exclude_paths=_str_list(problems, "constraints", constraints_raw, "exclude_paths"),
        exclude_rows=_str_list(problems, "constraints", constraints_raw, "exclude_rows"),
        max_effort=_str(problems, "constraints", constraints_raw, "max_effort", "L"),
        min_priority=_str(problems, "constraints", constraints_raw, "min_priority", "P4"),
    )
    if constraints.max_effort not in EFFORTS:
        problems.append(f"constraints: max_effort must be one of {', '.join(EFFORTS)}")
    if constraints.min_priority not in PRIORITIES:
        problems.append(f"constraints: min_priority must be one of {', '.join(PRIORITIES)}")

    clauses: list[PlanClause] = []
    clauses_raw = raw.get("clauses")
    if not isinstance(clauses_raw, list):
        return None, [*problems, "plan: clauses must be a list"]
    for i, craw in enumerate(clauses_raw):
        if not isinstance(craw, dict):
            problems.append(f"clause #{i + 1}: must be a mapping")
            continue
        cid = _str(problems, f"clause #{i + 1}", craw, "id")
        where = f"clause {cid or '#' + str(i + 1)}"
        _unknown(problems, where, craw, _CLAUSE_KEYS)
        actions: list[PlanAction] = []
        actions_raw = craw.get("actions", [])
        if not isinstance(actions_raw, list):
            problems.append(f"{where}: actions must be a list")
            actions_raw = []
        for j, araw in enumerate(actions_raw):
            if not isinstance(araw, dict):
                problems.append(f"{where}: action #{j + 1} must be a mapping")
                continue
            aid = _str(problems, f"{where} action #{j + 1}", araw, "id")
            awhere = f"{where} action {aid or '#' + str(j + 1)}"
            _unknown(problems, awhere, araw, _ACTION_KEYS)
            total = araw.get("targets_total", 0)
            if not isinstance(total, int) or isinstance(total, bool):
                problems.append(f"{awhere}: targets_total must be an integer")
                total = 0
            actions.append(
                PlanAction(
                    id=aid,
                    kind=_str(problems, awhere, araw, "kind"),
                    title=_str(problems, awhere, araw, "title"),
                    rationale=_str(problems, awhere, araw, "rationale"),
                    targets=_str_list(problems, awhere, araw, "targets"),
                    targets_total=total,
                    priority=_str(problems, awhere, araw, "priority"),
                    priority_basis=_str(problems, awhere, araw, "priority_basis"),
                    effort=_str(problems, awhere, araw, "effort"),
                    status=_str(problems, awhere, araw, "status", A_RECOMMENDED),
                    reason=_str(problems, awhere, araw, "reason"),
                    owner=_str(problems, awhere, araw, "owner"),
                    notes=_str(problems, awhere, araw, "notes"),
                    fingerprint=_str(problems, awhere, araw, "fingerprint"),
                )
            )
        evidence = craw.get("evidence", [])
        context = craw.get("context", [])
        if not isinstance(evidence, list) or not isinstance(context, list):
            problems.append(f"{where}: evidence and context must be lists")
            evidence, context = [], []
        clauses.append(
            PlanClause(
                id=cid,
                title=_str(problems, where, craw, "title"),
                disposition=_str(problems, where, craw, "disposition"),
                status=_str(problems, where, craw, "status", C_RECOMMENDED),
                exclude_reason=_str(problems, where, craw, "exclude_reason"),
                owner=_str(problems, where, craw, "owner"),
                notes=_str(problems, where, craw, "notes"),
                evidence_state=_str(problems, where, craw, "evidence_state"),
                evidence=evidence,
                context=context,
                gap=_str(problems, where, craw, "gap"),
                evidence_hash=_str(problems, where, craw, "evidence_hash"),
                recommended_action_ids=_str_list(problems, where, craw, "recommended_action_ids"),
                actions=actions,
            )
        )
    standard = generated.get("standard")
    inputs = generated.get("inputs")
    limits = generated.get("limits")
    if not (isinstance(standard, dict) and isinstance(inputs, dict) and isinstance(limits, dict)):
        return None, [*problems, "generated: standard, inputs and limits must be mappings"]
    plan = Plan(
        standard=standard,
        inputs=inputs,
        limits=limits,
        tool_version=_str(problems, "generated", generated, "tool_version"),
        generation_hash=_str(problems, "generated", generated, "generation_hash"),
        constraints=constraints,
        clauses=clauses,
    )
    return plan, problems


def read_plan(path: Path) -> tuple[Plan | None, list[str]]:
    try:
        data = load_strict_yaml(path)
    except YamlError as exc:
        return None, [str(exc)]
    return parse_plan(data)
