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

PENDING_APPROVER = "PENDING"
MAX_PARAPHRASE_CHARS = 420
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
PACK_ID_RE = re.compile(r"[a-z0-9][a-z0-9._-]*\Z")


class StandardError(RiskratedError):
    """A standard pack cannot be loaded or is invalid (exit 2, the tool cannot give a verdict)."""


@dataclass(frozen=True)
class MappingSpec:
    """One compiled mapping: a clause is evidenced against by one collector's result."""

    id: str
    collector: str
    role: str
    suggest: bool
    verification: str
    rationale: str
    params: dict[str, Any] = field(default_factory=dict)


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

    def unverified_ids(self) -> list[str]:
        return [c.id for c in self.clauses if c.id_status != ID_VERIFIED]

    def unverified_mappings(self) -> list[str]:
        return [
            m.id
            for c in self.clauses
            for m in (*c.mappings, *c.context)
            if m.verification != MAP_REVIEWED
        ]
