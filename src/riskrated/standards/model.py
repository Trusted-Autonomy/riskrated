"""Standard pack data model (plan 09 sections 4.1 and 4.2). Provisional v1.

A pack is two YAML files in one directory: `pack.yaml` (envelope: id, version, status, source,
clause inventory, non-claims) and `constitution.yaml` (the clause ledger). Parsing never raises on
a semantic problem: it collects every problem so `rr check standard` can print all of them, and a
clause with no disposition is a problem, not an exception.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from riskrated.errors import RiskratedError

PACK_SCHEMA = "rr-standard-pack"
CONSTITUTION_SCHEMA = "rr-standard-constitution"
SCHEMA_VERSION = 1

COMPILED = "compiled"
JUDGMENT = "judgment"
OUT_OF_SCOPE = "out_of_scope"
DISPOSITIONS = (COMPILED, JUDGMENT, OUT_OF_SCOPE)

# What kind of thing a judgment or out_of_scope clause asks for (see docs/standards-and-choices.md).
# `compiled` clauses carry no nature: they are encoded, so code-verifiable by definition.
NATURE_CODE_CHECKABLE = "code-checkable"
NATURE_SYSTEM = "system-behaviour"
NATURE_PROCESS = "process"
NATURE_PEOPLE = "people"
NATURE_NOT_A_REQUIREMENT = "not-a-requirement"
NATURES = (
    NATURE_CODE_CHECKABLE,
    NATURE_SYSTEM,
    NATURE_PROCESS,
    NATURE_PEOPLE,
    NATURE_NOT_A_REQUIREMENT,
)
NATURE_NOTE_MIN_WORDS = 10
NATURE_NOTE_MAX_WORDS = 30

STATUS_DRAFT = "unreviewed-draft"
STATUS_REVIEWED = "practitioner-reviewed"
PACK_STATUSES = (STATUS_DRAFT, STATUS_REVIEWED)

ID_VERIFIED = "verified"
ID_UNVERIFIED = "unverified"
ID_STATUSES = (ID_VERIFIED, ID_UNVERIFIED)

MAP_UNVERIFIED = "unverified"
MAP_REVIEWED = "practitioner-reviewed"
MAP_STATUSES = (MAP_UNVERIFIED, MAP_REVIEWED)

ROLE_REQUIRED = "required"
ROLE_SUPPORTING = "supporting"
ROLES = (ROLE_REQUIRED, ROLE_SUPPORTING)

GROUP_RE = re.compile(r"[a-z][a-z0-9-]*\Z")

PENDING_APPROVER = "PENDING"
MAX_PARAPHRASE_CHARS = 420
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
PACK_ID_RE = re.compile(r"[a-z0-9][a-z0-9._-]*\Z")


class StandardError(RiskratedError):
    """A standard pack cannot be loaded or is invalid (exit 2, the tool cannot give a verdict)."""


@dataclass(frozen=True)
class MappingSpec:
    """One compiled mapping: a clause is evidenced against by one collector's result.

    `group` (YAML `any_of_group`) names alternative routes to one obligation: the required
    mappings of a clause that share a group are satisfied when any one of them is. Empty: the
    mapping stands alone, and every standing-alone required mapping must be satisfied.
    """

    id: str
    collector: str
    role: str
    suggest: bool
    verification: str
    rationale: str
    params: dict[str, Any] = field(default_factory=dict)
    group: str = ""


@dataclass(frozen=True)
class Rubric:
    question: str
    look_for: tuple[str, ...]
    gap_signs: tuple[str, ...]
    reviewer_role: str


@dataclass(frozen=True)
class Clause:
    id: str
    practice: str
    title: str
    paraphrase: str
    source_sha256: str
    id_status: str
    disposition: str | None
    mappings: tuple[MappingSpec, ...] = ()
    context: tuple[MappingSpec, ...] = ()
    automated_scope: str = ""
    human_review: str = ""
    rubric: Rubric | None = None
    reason: str = ""
    approver: str = ""
    approved_on: str = ""
    nature: str = ""
    nature_note: str = ""
    candidate_monitor: str = ""


@dataclass(frozen=True)
class Practice:
    id: str
    group: str
    title: str


@dataclass(frozen=True)
class Pack:
    path: Path
    id: str
    version: str
    title: str
    short_title: str
    status: str
    owner: str
    authority: str
    edition: str
    source_url: str
    id_pattern: str
    inventory_ids: tuple[str, ...]
    inventory_count: int
    practices: tuple[Practice, ...]
    groups: tuple[tuple[str, str], ...]
    non_claims: tuple[str, ...]
    default_scoring: str
    id_verification_status: str
    id_verified_by: str
    clauses: tuple[Clause, ...]
    sha256: str

    def clause(self, clause_id: str) -> Clause:
        for clause in self.clauses:
            if clause.id == clause_id:
                return clause
        raise KeyError(clause_id)

    def counts(self) -> dict[str, int]:
        out = dict.fromkeys(DISPOSITIONS, 0)
        out["undisposed"] = 0
        for clause in self.clauses:
            if clause.disposition in out:
                out[clause.disposition] += 1
            else:
                out["undisposed"] += 1
        return out

    def coverage(self) -> dict[str, Any]:
        """How many clauses a monitor could decide. Counts come from the pack data only.

        `encoded` is every compiled clause; `could_be_encoded` is the code-checkable clauses that
        have no monitor yet; `code_verifiable` is the two together. A judgment or out_of_scope
        clause with no valid nature (a pack that fails its check) is `unclassified`.
        """
        encoded = sum(1 for c in self.clauses if c.disposition == COMPILED)
        by_nature = dict.fromkeys(NATURES, 0)
        unclassified = 0
        for clause in self.clauses:
            if clause.disposition in (JUDGMENT, OUT_OF_SCOPE):
                if clause.nature in by_nature:
                    by_nature[clause.nature] += 1
                else:
                    unclassified += 1
        could = by_nature[NATURE_CODE_CHECKABLE]
        return {
            "total": len(self.clauses),
            "code_verifiable": encoded + could,
            "encoded": encoded,
            "could_be_encoded": could,
            "not_code_verifiable": {
                "people": by_nature[NATURE_PEOPLE],
                "process": by_nature[NATURE_PROCESS],
                "system_behaviour": by_nature[NATURE_SYSTEM],
                "not_a_requirement": by_nature[NATURE_NOT_A_REQUIREMENT],
            },
            "unclassified": unclassified,
        }

    def coverage_line(self) -> str:
        c = self.coverage()
        n = c["not_code_verifiable"]
        line = (
            f"{c['encoded']} of {c['code_verifiable']} code-verifiable clauses have an encoded "
            f"monitor ({c['could_be_encoded']} more could be encoded); not code-verifiable: "
            f"{n['people']} people, {n['process']} process, {n['system_behaviour']} system "
            f"behaviour, {n['not_a_requirement']} not a requirement (total {c['total']})"
        )
        if c["unclassified"]:
            line += f"; {c['unclassified']} without a valid nature"
        return line

    def summary(self) -> dict[str, Any]:
        """The numbers `rr standard list|show` and `rr check standard` print as JSON."""
        return {
            "id": self.id,
            "version": self.version,
            "status": self.status,
            "sha256": self.sha256,
            "dispositions": self.counts(),
            "coverage": self.coverage(),
        }

    def unverified_ids(self) -> list[str]:
        return [c.id for c in self.clauses if c.id_status != ID_VERIFIED]

    def unverified_mappings(self) -> list[str]:
        return [
            m.id
            for c in self.clauses
            for m in (*c.mappings, *c.context)
            if m.verification != MAP_REVIEWED
        ]
