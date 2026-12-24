"""Flake-control reruns when pytest's rootdir is below the project root (invented fixtures)."""

from __future__ import annotations

from pathlib import Path

from riskrated.tracing import evidence as ev
from riskrated.tracing.gate import GateResult

from .fixture_project import ALLOW_ID, trace, write_project
from .test_e2e_faults import disqualified


def _nested(tmp_path: Path) -> tuple[Path, Path]:
    """Project root `tmp_path`; the service (own pytest.ini, so its own rootdir) is `svc/`."""
    svc = tmp_path / "svc"
    lock = write_project(svc)
    (svc / "pytest.ini").write_text("[pytest]\ntestpaths = tests\n", encoding="utf-8")
    return tmp_path, lock


def _run(tmp_path: Path) -> tuple[Path, GateResult]:
    root, lock = _nested(tmp_path)
    return trace(root, lock, test_args=("svc/tests",), pythonpath=("svc/src",), flake_reruns=1)


def test_reruns_run_from_the_project_root_when_the_rootdir_is_below_it(tmp_path: Path) -> None:
    run_dir, gate = _run(tmp_path)
    record = ev.load_record(run_dir)
    assert record["runs"]["rerun-1"]["exit_code"] == 0
    assert not any("rerun" in f for f in gate.findings)
    assert not any("flaky" in r for d in gate.decisions for r in d.reasons)
    assert gate.passed, gate.findings


def test_the_mutation_check_runs_when_the_rootdir_is_below_the_project_root(
    tmp_path: Path,
) -> None:
    root, lock = _nested(tmp_path)
    _, gate = trace(
        root,
        lock,
        test_args=("svc/tests",),
        pythonpath=("svc/src",),
        flake_reruns=0,
        mutation="listed",
        mutation_decisions=(ALLOW_ID,),
    )
    result = next(d for d in gate.decisions if d.decision_id == ALLOW_ID)
    assert result.mutation is not None
    assert {v["status"] for v in result.mutation["conditions"].values()} == {"killed"}


def test_a_rerun_that_did_not_run_is_a_finding_not_flaky(tmp_path: Path) -> None:
    refuse = (
        "import pytest\n\n\n"
        "def pytest_configure(config):\n"
        '    if any("::" in arg for arg in config.args):\n'
        '        raise pytest.UsageError("node ids are refused here")\n'
    )
    lock = write_project(tmp_path, extra={"tests/conftest.py": refuse})
    run_dir, gate = trace(tmp_path, lock, flake_reruns=2)
    record = ev.load_record(run_dir)
    assert record["runs"]["rerun-1"]["exit_code"] == 4
    assert not gate.passed
    finding = next(f for f in gate.findings if "rerun-not-run" in f)
    assert "rerun-1" in finding
    assert "pytest exit 4: ERROR: node ids are refused here" in finding
    assert len([f for f in gate.findings if "rerun-not-run" in f]) == 2
    why = disqualified(gate, ALLOW_ID)
    assert "rerun-not-run" in why
    assert "flaky" not in why


GIT_TEST = (
    "import os\n\n\n"
    "def test_the_sandbox_has_git():\n"
    '    assert os.path.isdir(os.path.join(os.path.dirname(__file__), "..", ".git"))\n'
)


def _git_project(tmp_path: Path) -> tuple[Path, Path]:
    lock = write_project(tmp_path, extra={"tests/test_git.py": GIT_TEST})
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    return tmp_path, lock


def test_the_sandbox_copy_has_no_git_by_default(tmp_path: Path) -> None:
    root, lock = _git_project(tmp_path)
    _, gate = trace(root, lock, flake_reruns=0)
    finding = next(f for f in gate.findings if "does not pass uninstrumented" in f)
    assert "set `[tracing] copy_git = true`" in finding
    assert "failing tests: " in finding and "test_the_sandbox_has_git" in finding


def test_copy_git_puts_git_in_the_sandbox_copy_and_keeps_the_record_fresh(tmp_path: Path) -> None:
    root, lock = _git_project(tmp_path)
    run_dir, gate = trace(root, lock, flake_reruns=0, copy_git=True)
    assert not any("does not pass uninstrumented" in f for f in gate.findings)
    record = ev.load_record(run_dir)
    assert record["settings"]["copy_git"] is True
    assert ".git" in record["binding"]["tree"]["excluded"]
    assert not any(name.startswith(".git/") for name in record["binding"]["tree"]["files"])


def test_copy_git_is_a_strict_boolean_key(tmp_path: Path) -> None:
    import pytest

    from riskrated.errors import ConfigError
    from riskrated.tracing.config import load_settings

    cfg = tmp_path / "riskrated.toml"
    cfg.write_text("[tracing]\ncopy_git = true\n", encoding="utf-8")
    assert load_settings(cfg).copy_git is True
    assert "copy_git" not in load_settings(None).to_json()
    cfg.write_text('[tracing]\ncopy_git = "yes"\n', encoding="utf-8")
    with pytest.raises(ConfigError, match="copy_git"):
        load_settings(cfg)
