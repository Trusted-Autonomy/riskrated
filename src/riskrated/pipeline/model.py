"""The result of one `rr ci` run: steps, findings, and the verdict. Plain data, no I/O."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from typing import Any

SCHEMA = "riskrated-ci/1"


@dataclass
class Finding:
    step: str
    gate: str
    message: str
    accepted: bool = False  # recorded in the ratchet: reported, never blocking
    row: str | None = None
    file: str | None = None
    line: int | None = None
    touched: bool | None = None  # PR mode: True/False, None = cannot tell
    blocking: bool = False
    # extra lines shown under the finding (the names of failing tests); not part of its identity,
    # so the same failed layer keeps its fingerprint when the failing tests change
    detail: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        return f"{self.gate}: {self.message}"

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(self.key.encode("utf-8")).hexdigest()[:32]

    @property
    def level(self) -> str:
        if self.blocking:
            return "error"
        return "note" if self.accepted else "warning"


@dataclass
class StepResult:
    name: str
    argv: list[str]
    exit_code: int
    seconds: float
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    log: str | None = None  # path of the full output, relative to the output directory

    @property
    def errored(self) -> bool:
        """Exit 2 (or no exit): the tool could not give a verdict. Never read as a pass."""
        return self.exit_code not in (0, 1)


@dataclass
class CiReport:
    mode: str  # "pr" or "gate"
    project: str
    sha: str
    stage: str
    base: str | None
    changed_files: int | None
    fail_on: str
    steps: list[StepResult] = field(default_factory=list)
    enforced: bool = True
    problems: list[str] = field(default_factory=list)  # tool-level problems (exit 2 reasons)
    version: str = ""
    # PR mode only: the `waived` records this change adds or extends (None: not a PR run), each
    # {gap, expires, source_hash, reviewer, reason, file}. Listed so a reviewer sees them.
    new_waivers: list[dict[str, str]] | None = None

    @property
    def findings(self) -> list[Finding]:
        return [f for s in self.steps for f in s.findings]

    @property
    def blocking(self) -> list[Finding]:
        return [f for f in self.findings if f.blocking]

    @property
    def exit_code(self) -> int:
        if self.problems or any(s.errored for s in self.steps):
            return 2
        if self.blocking and self.enforced:
            return 1
        return 0

    @property
    def verdict(self) -> str:
        code = self.exit_code
        if code == 2:
            return "ERROR"
        if self.blocking:
            return "FAIL" if self.enforced else "REPORT-ONLY"
        return "PASS"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["schema"] = SCHEMA
        d["verdict"] = self.verdict
        d["exit_code"] = self.exit_code
        d["counts"] = {
            "blocking": len(self.blocking),
            "accepted": sum(1 for f in self.findings if f.accepted),
            "other": sum(1 for f in self.findings if not f.blocking and not f.accepted),
        }
        if self.new_waivers is not None:
            d["counts"]["new_waivers"] = len(self.new_waivers)
        for step, raw in zip(self.steps, d["steps"], strict=True):
            raw["errored"] = step.errored
            raw["findings"] = [
                {**asdict(f), "key": f.key, "fingerprint": f.fingerprint, "level": f.level}
                for f in step.findings
            ]
        return d
