"""Evidence resolver interface (plan 01, section 4.2).

A resolver answers, for one evidence layer: does this citation point at something real right
now (`resolve`), and what happens when the layer's tests are run (`run`). It never imports
the target's code into the riskrated process; it asks a command, out of process.
"""

from __future__ import annotations

import subprocess
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from ..config import Layer
from ..errors import ResolverError
from ..failed_tests import UNKNOWN, FailedTests


@dataclass(frozen=True)
class Resolved:
    """The citation points at something that currently exists."""

    entry: str


@dataclass(frozen=True)
class Dead:
    """The citation points at nothing. `reason` is the human-readable problem text."""

    reason: str


@dataclass(frozen=True)
class RunResult:
    """What happened when a layer's evidence was run (or deliberately not run)."""

    layer: str
    kind: str
    command: tuple[str, ...]
    status: str  # "passed" | "failed" | "not-run"
    exit_code: int | None
    summary: str
    elapsed_s: float
    output: str
    failed_tests: FailedTests = UNKNOWN  # which tests failed, when the runner's output says


class EvidenceResolver(Protocol):
    layer: Layer
    layer_kind: str
    warnings: list[str]

    def prepare(self) -> None:
        """Take the inventory (runs the layer's command once). Raises ResolverError."""

    def resolve(self, entry: str) -> Resolved | Dead: ...

    def known_count(self) -> int:
        """How many real items the inventory holds (tests, scenarios)."""

    def unscoped(self, cited: Iterable[str]) -> list[str]:
        """Inventory items no citation reaches (informational; may be empty)."""

    def run(self, refs: Sequence[str]) -> RunResult: ...


def run_command(
    command: Sequence[str], cwd: Path, *, what: str
) -> subprocess.CompletedProcess[str]:
    """Run a layer command, capture output. A missing binary or directory is a ResolverError."""
    try:
        return subprocess.run(
            list(command), cwd=cwd, capture_output=True, text=True, check=False
        )
    except OSError as exc:
        raise ResolverError(f"{what}: cannot run {list(command)!r} in {cwd}: {exc}") from exc
