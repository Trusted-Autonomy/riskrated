"""Read stored mutation results out of `rr trace` evidence and decide whether they are fresh.

Results are the files `rr trace mutate` writes (`<run>/mutation/<slug>.json`, schema
`rr-trace-mutation-v1`), listed with their SHA-256 in `<run>/run-record.json`. For each decision
the NEWEST run that holds a result wins. A result is fresh only if

* its recorded `source_hash` equals the decision's hash in the tree now, and
* every test input the run bound (`run-record.json` `binding.test_files`: test files, conftest,
  pyproject) still has the recorded SHA-256.

Not bound: modules the decision calls, other source files, the Python environment.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from riskrated.tracing import evidence as ev


@dataclass(frozen=True)
class Stored:
    decision_id: str
    run_dir: Path
    run_id: str
    source_root: str
    payload: dict[str, Any] | None  # None: the result file is unusable (see `problem`)
    problem: str | None
    test_files: Mapping[str, str] = field(default_factory=dict)

    @property
    def conditions(self) -> dict[str, dict[str, Any]]:
        return dict(self.payload.get("conditions", {})) if self.payload else {}


def run_dirs(evidence_root: Path | None, run: Path | None) -> list[Path]:
    if run is not None:
        return [run]
    if evidence_root is None or not evidence_root.is_dir():
        return []
    if (evidence_root / ev.RECORD_FILE).is_file():  # the evidence dir IS one run
        return [evidence_root]
    return sorted(p for p in evidence_root.iterdir() if (p / ev.RECORD_FILE).is_file())


def load_results(
    evidence_root: Path | None, run: Path | None = None
) -> tuple[dict[str, Stored], list[str], int]:
    """(newest result per decision id, warnings, number of run records read)."""
    results: dict[str, Stored] = {}
    warnings: list[str] = []
    runs = run_dirs(evidence_root, run)
    read = 0
    for run_dir in runs:
        try:
            record = ev.load_record(run_dir)
        except ev.EvidenceError as exc:
            warnings.append(f"{run_dir}: {exc} (skipped)")
            continue
        read += 1
        listed = record.get("mutation", {})
        try:
            found, problems = ev.load_mutation(run_dir, record)
        except (KeyError, TypeError, ValueError, OSError) as exc:
            found, problems = {}, [f"unreadable mutation listing: {exc}"]
        binding = record.get("binding", {})
        test_files = binding.get("test_files", {}) if isinstance(binding, dict) else {}
        for decision_id in sorted(listed):
            payload = found.get(decision_id)
            problem = None
            if payload is None:
                problem = next(
                    (p for p in problems if decision_id in p),
                    f"mutation result for {decision_id} is unusable",
                )
            results[decision_id] = Stored(
                decision_id,
                run_dir,
                str(record.get("run_id", run_dir.name)),
                str(record.get("source_root", ".")),
                payload,
                problem,
                test_files if isinstance(test_files, dict) else {},
            )
    return results, warnings, read


def staleness(
    stored: Stored, project: Path, source_hash: str, condition_ids: list[str]
) -> list[str]:
    """Why the stored result no longer describes the tree (empty list: fresh)."""
    reasons: list[str] = []
    payload = stored.payload or {}
    recorded = str(payload.get("source_hash", ""))
    if recorded != source_hash:
        reasons.append(
            f"the decision changed since the mutation run (source hash {recorded[:8]} -> "
            f"{source_hash[:8]})"
        )
    elif sorted(stored.conditions) != sorted(condition_ids):
        reasons.append("the stored conditions differ from the decision's current conditions")
    if not stored.test_files:
        reasons.append(
            f"run {stored.run_id} bound no test files, so freshness cannot be shown; "
            f"re-run `rr trace run` and `rr mutation run`"
        )
    for rel, digest in sorted(stored.test_files.items()):
        path = project / rel
        if not path.is_file():
            reasons.append(f"test input {rel} no longer exists")
        elif ev.sha256_file(path) != digest:
            reasons.append(f"test input {rel} changed since the mutation run")
    return reasons
