"""The run record's `settings`, `flake` and `targets` are bound by digests in its `binding`.

Real runs on the invented fixture project. Editing one of those parts of `run-record.json` after
the run (for example `require_req_tag = false` on a run that failed for a missing requirement link)
must no longer change the verdict; a record from before the digests existed is accepted with a
printed `legacy-record` note.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from riskrated.tracing import evidence as ev
from riskrated.tracing.cli import _emit, _print_verdict
from riskrated.tracing.context import load_context
from riskrated.tracing.gate import GateResult, evaluate

from .fixture_project import trace, write_project


@pytest.fixture(scope="module")
def red(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    """A run that fails: its decisions have no requirement link."""
    root = tmp_path_factory.mktemp("red")
    run_dir, gate = trace(root, write_project(root, reqs=False), flake_reruns=0)
    assert not gate.passed and any("requirement" in f for f in _all(gate))
    return root, run_dir


@pytest.fixture(scope="module")
def green(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    root = tmp_path_factory.mktemp("green")
    run_dir, gate = trace(root, write_project(root), flake_reruns=1)
    assert gate.passed
    return root, run_dir


def _all(gate: GateResult) -> list[str]:
    return gate.findings + [r for d in gate.decisions for r in d.reasons]


def _clone(run: tuple[Path, Path], tmp_path: Path) -> tuple[Path, Path]:
    root, run_dir = run
    new_root = tmp_path / "proj"
    shutil.copytree(root, new_root, symlinks=True)
    return new_root, new_root / run_dir.relative_to(root)


def _edit(run_dir: Path, change) -> None:  # type: ignore[no-untyped-def]
    path = run_dir / ev.RECORD_FILE
    record = json.loads(path.read_text(encoding="utf-8"))
    change(record)
    path.write_text(json.dumps(record, indent=1), encoding="utf-8")


def _evaluate(root: Path, run_dir: Path) -> GateResult:
    return evaluate(load_context(run_dir, root, check_tree=True, tool_version="test"))


def test_the_record_binds_its_settings_flake_and_targets(green: tuple[Path, Path]) -> None:
    record = ev.load_record(green[1])
    for part in ("settings", "flake", "targets"):
        assert record["binding"][f"{part}_sha256"] == ev.canonical_digest(record[part])
    assert record["flake"]["batches"]  # the digest covers the batches added after the first save


def test_turning_off_the_requirement_check_in_the_record_does_not_pass_a_failed_run(
    red: tuple[Path, Path], tmp_path: Path
) -> None:
    root, run_dir = _clone(red, tmp_path)
    _edit(run_dir, lambda r: r["settings"].update(require_req_tag=False))
    gate = _evaluate(root, run_dir)
    assert not gate.passed
    assert any("`settings` does not match its binding" in f for f in gate.findings)


def test_emptying_the_flake_data_or_the_targets_is_detected(
    green: tuple[Path, Path], tmp_path: Path
) -> None:
    root, run_dir = _clone(green, tmp_path)
    assert _evaluate(root, run_dir).passed  # an untouched copy passes
    _edit(run_dir, lambda r: r["flake"].update(batches=[]))
    gate = _evaluate(root, run_dir)
    assert not gate.passed and any("`flake` does not match" in f for f in gate.findings)

    root, run_dir = _clone(green, tmp_path / "two")
    _edit(run_dir, lambda r: r["targets"].update({next(iter(r["targets"])): {"problem": None}}))
    assert any("`targets` does not match" in f for f in _evaluate(root, run_dir).findings)


def test_a_record_without_the_digests_is_accepted_with_a_legacy_note(
    green: tuple[Path, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root, run_dir = _clone(green, tmp_path)

    def strip(record: dict) -> None:
        for part in ev.RECORD_BOUND:
            del record["binding"][f"{part}_sha256"]

    _edit(run_dir, strip)
    gate = _evaluate(root, run_dir)
    assert gate.passed  # not blocking
    assert len(gate.notes) == 1 and gate.notes[0].startswith("legacy-record:")
    assert "settings, flake, targets" in gate.notes[0]
    ctx = load_context(run_dir, root, check_tree=True, tool_version="test")
    _emit(run_dir, ctx, gate)
    assert _print_verdict(run_dir, gate) == 0
    assert "NOTE: legacy-record:" in capsys.readouterr().out
    doc = json.loads((run_dir / "trace-evidence.json").read_text(encoding="utf-8"))
    assert doc["notes"] == gate.notes
