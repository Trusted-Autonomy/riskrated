"""Findings, claims and targets of `rr vv check` (provisional v1)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from riskrated.vvtags.grammar import Ref, Tag

SCHEMA = "rr-vv-check"
SCHEMA_VERSION = 1

ERROR = "error"
WARN = "warn"
INFO = "info"
SEVERITIES = (ERROR, WARN, INFO)

# target kinds
ROW = "row"
REQ = "req"
DEC = "dec"
VEC = "vec"

# claim statuses
RESOLVED = "resolved"
DEAD = "dead"  # a harness-form id the spec/plan catalogue does not define
UNRESOLVED = "unresolved"  # a native id that names nothing in the register/requirements/lock
UNBOUND = "unbound"  # a defined harness-form id with no riskrated binding (cannot be cross-checked)


@dataclass(frozen=True, slots=True)
class Finding:
    code: str
    severity: str
    message: str
    path: str | None = None
    line: int | None = None
    col: int | None = None
    subject: str = ""

    def location(self) -> str:
        if self.path is None:
            return "-"
        return f"{self.path}:{self.line}:{self.col}" if self.line else self.path

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
        }
        if self.path is not None:
            out["path"] = self.path
            out["line"] = self.line
            out["col"] = self.col
        if self.subject:
            out["subject"] = self.subject
        return out

    def sort_key(self) -> tuple[int, str, int, int, str, str]:
        return (
            SEVERITIES.index(self.severity),
            self.path or "",
            self.line or 0,
            self.col or 0,
            self.code,
            self.message,
        )


@dataclass(frozen=True, slots=True)
class Target:
    kind: str  # row | req | dec | vec
    id: str  # register row id / requirement id / decision id (lock id)
    vector: str | None = None  # vec only: "v3"
    pin: str | None = None  # dec / vec: source_hash prefix the claim was written against

    def label(self) -> str:
        if self.kind == VEC:
            return f"dec:{self.id}#{self.vector}"
        return f"{self.kind}:{self.id}"


@dataclass(slots=True)
class Claim:
    """One id of one tag, resolved."""

    tag: Tag
    ref: Ref
    status: str
    targets: tuple[Target, ...] = ()
    via: str = ""  # native | binding | exchange | ancestor:<id> | catalogue
    note: str = ""

    def to_json(self) -> dict[str, Any]:
        return {
            "path": self.tag.path,
            "line": self.tag.line,
            "col": self.ref.col,
            "id": self.ref.raw,
            "status": self.status,
            "via": self.via,
            "targets": [t.label() for t in self.targets],
            "test": self.tag.attached.qualname or self.tag.attached.name,
        }


@dataclass(slots=True)
class Reach:
    """Static reach of one (test, target) claim."""

    test: str
    target: str
    verdict: str  # strong | medium | weak | none | cannot-assess
    detail: str = ""


@dataclass(slots=True)
class CheckResult:
    tags: int = 0
    refs: int = 0
    files_scanned: int = 0
    findings: list[Finding] = field(default_factory=list)
    claims: list[Claim] = field(default_factory=list)
    reaches: list[Reach] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)

    def count(self, severity: str) -> int:
        return sum(1 for f in self.findings if f.severity == severity)

    def by_code(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in self.findings:
            out[f.code] = out.get(f.code, 0) + 1
        return dict(sorted(out.items()))
