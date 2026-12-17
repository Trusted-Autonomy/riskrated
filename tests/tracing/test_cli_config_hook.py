"""CLI, configuration, hook pinning and trace-file merging."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import pytest

from riskrated import cli as top_cli
from riskrated.config import load_config
from riskrated.errors import ConfigError
from riskrated.tracing import evidence as ev
from riskrated.tracing import hookpin
from riskrated.tracing.config import TraceSettings, load_settings

from .fixture_project import TESTS_FULL, without, write_project

# --------------------------------------------------------------------------------------------
# Hook pin
# --------------------------------------------------------------------------------------------


def test_pinned_digest_matches_the_shipped_hook() -> None:
    actual = hookpin.hook_digest(hookpin.HOOK_SOURCE_DIR)
    assert actual == hookpin.PINNED_HOOK_DIGEST, (
        f"a hook file changed: set PINNED_HOOK_DIGEST in tracing/hookpin.py to {actual}"
    )


def test_the_runtime_without_the_negating_probe_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The negating probe `ovn` (merged booleans read as `not ok`) is part of the pinned runtime:
    the runtime as it was before it no longer matches the pin."""
    fake = tmp_path / "old-hook"
    shutil.copytree(hookpin.HOOK_SOURCE_DIR, fake, ignore=shutil.ignore_patterns("__pycache__"))
    runtime = fake / "riskrated_trace_runtime.py"
    text = runtime.read_text(encoding="utf-8")
    head, tail = text.split("\n\ndef ovn(", 1)
    assert "def ovn(" not in head and "\n\n\ndef " not in tail
    runtime.write_text(head + "\n", encoding="utf-8")
    monkeypatch.setattr(hookpin, "HOOK_SOURCE_DIR", fake)
    with pytest.raises(hookpin.HookPinError, match="pinned digest"):
        hookpin.install_hook(tmp_path / "dest")


def test_install_copies_exactly_the_pinned_files(tmp_path: Path) -> None:
    digest = hookpin.install_hook(tmp_path / "hook")
    assert digest == hookpin.PINNED_HOOK_DIGEST
    assert sorted(p.name for p in (tmp_path / "hook").iterdir()) == sorted(hookpin.HOOK_FILES)


def test_a_modified_hook_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = tmp_path / "fake-hook"
    shutil.copytree(hookpin.HOOK_SOURCE_DIR, fake, ignore=shutil.ignore_patterns("__pycache__"))
    runtime = fake / "riskrated_trace_runtime.py"
    runtime.write_text(runtime.read_text(encoding="utf-8") + "\n# tampered\n", encoding="utf-8")
    monkeypatch.setattr(hookpin, "HOOK_SOURCE_DIR", fake)
    with pytest.raises(hookpin.HookPinError, match="pinned digest"):
        hookpin.install_hook(tmp_path / "dest")


# --------------------------------------------------------------------------------------------
# Config
# --------------------------------------------------------------------------------------------


def test_core_config_tolerates_the_tracing_table(make_project) -> None:  # type: ignore[no-untyped-def]
    path = make_project(extra='\n[tracing]\nflake_reruns = 2\ntest_args = ["tests"]\n')
    load_config(path)  # must not raise "unknown top-level key"
    assert load_settings(path).flake_reruns == 2


def test_unknown_tracing_key_and_bad_values_are_rejected(tmp_path: Path) -> None:
    path = tmp_path / "riskrated.toml"
    path.write_text("[tracing]\nwaivers = true\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="waivers"):
        load_settings(path)
    path.write_text('[tracing]\nmutation = "sometimes"\n', encoding="utf-8")
    with pytest.raises(ConfigError, match="mutation"):
        load_settings(path)
    path.write_text("[tracing]\nflake_reruns = -1\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_settings(path)


def test_settings_round_trip_through_json() -> None:
    s = TraceSettings(test_args=("tests", "-q"), flake_reruns=2, require_req_tag=False)
    assert TraceSettings.from_json(s.to_json()) == s


# --------------------------------------------------------------------------------------------
# Trace file merging (several pytest processes, e.g. xdist workers)
# --------------------------------------------------------------------------------------------


def process_doc(trace: dict, *, phases: str = "passed") -> dict:
    return {
        "exitstatus": 0,
        "results": {"t::a": {"phases": {"call": phases}, "xfail": False}},
        "tests": {"t::a": {"req": ["R"]}},
        "trace": trace,
        "anomalies": {"x": 1},
        "loaded_files": ["a.py"],
        "instrumented_modified_after_load": [],
        "python": {"customize": {}},
    }


def test_merging_two_processes_adds_counts_and_keeps_tests_apart() -> None:
    run = ev.RunData("traced")
    ev._merge(run, process_doc({"t::a": {"0": {"0T>T": 1}}}))
    ev._merge(run, process_doc({"t::a": {"0": {"0T>T": 2, "0F>F": 1}}, "t::b": {"0": {"0F>F": 1}}}))
    assert run.processes == 2
    assert run.trace["t::a"][0] == {"0T>T": 3, "0F>F": 1}
    assert run.trace["t::b"][0] == {"0F>F": 1}
    assert run.anomalies == {"x": 2}
    assert not run.results["t::a"].conflict


def test_the_same_test_reported_differently_by_two_processes_is_a_conflict() -> None:
    run = ev.RunData("traced")
    ev._merge(run, process_doc({}))
    ev._merge(run, process_doc({}, phases="failed"))
    assert run.results["t::a"].conflict


# --------------------------------------------------------------------------------------------
# rr trace ... through the real entry point
# --------------------------------------------------------------------------------------------


def run_cli(*args: str) -> int:
    return top_cli.main(["trace", *args])


def common(root: Path) -> list[str]:
    return [
        "--project",
        str(root),
        "--lock",
        "src/riskrated.decisions.lock.json",
        "--python",
        sys.executable,
        "--pythonpath",
        "src",
        "--flake-reruns",
        "0",
    ]


def newest(root: Path) -> Path:
    return sorted((root / ".riskrated" / "evidence").iterdir())[-1]


def test_cli_run_check_report_and_staleness(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write_project(tmp_path)
    assert run_cli("run", *common(tmp_path), "--", "tests") == 0
    run_dir = newest(tmp_path)
    doc = json.loads((run_dir / "trace-evidence.json").read_text(encoding="utf-8"))
    assert doc["schema"] == "rr-trace-evidence" and doc["verdict"] == "PASS"
    assert doc["coverage_level"] == "source-level"
    report = (run_dir / "report.md").read_text(encoding="utf-8")
    assert "How this was traced" in report and "no claim of compliance" in report
    out = capsys.readouterr().out
    assert "PASS  app/rules.py::allow::1" in out

    assert run_cli("check", "--project", str(tmp_path)) == 0
    assert run_cli("report", "--project", str(tmp_path)) == 0

    test_file = tmp_path / "tests" / "test_rules.py"
    test_file.write_text(without(TESTS_FULL, "test_pick_none"), encoding="utf-8")
    assert run_cli("check", "--project", str(tmp_path)) == 1  # evidence is stale: fail closed
    assert "test file changed" in capsys.readouterr().out


def test_cli_run_exits_1_when_a_vector_is_missing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write_project(tmp_path, tests=without(TESTS_FULL, "test_pick_none"))
    assert run_cli("run", *common(tmp_path), "--", "tests") == 1
    out = capsys.readouterr().out
    assert "FAIL  app/rules.py::pick::1" in out
    assert "PASS  app/rules.py::allow::1" in out


def test_cli_errors_exit_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run_cli("check", "--project", str(tmp_path)) == 2
    assert "no run record" in capsys.readouterr().err
    assert run_cli("run", "--project", str(tmp_path / "missing")) == 2
    assert run_cli("nonsense") == 2


def test_cli_mutate_after_the_fact(tmp_path: Path) -> None:
    write_project(tmp_path)
    assert run_cli("run", *common(tmp_path), "--", "tests") == 0
    assert (
        run_cli("mutate", "--project", str(tmp_path), "--decision", "app/rules.py::allow::1") == 0
    )
    doc = json.loads((newest(tmp_path) / "trace-evidence.json").read_text(encoding="utf-8"))
    allow = next(d for d in doc["decisions"] if d["decision_id"] == "app/rules.py::allow::1")
    assert {v["status"] for v in allow["mutation"]["conditions"].values()} == {"killed"}
