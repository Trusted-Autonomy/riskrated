"""End-to-end through `main()`: gate verdicts, exit codes 0/1/2, and the run-record rule."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from riskrated.cli import EXIT_CONFIG_ERROR, EXIT_GATE_FAILURE, EXIT_OK, main

from .conftest import MakeProject, good_row


def run(config: Path, *argv: str) -> int:
    return main([*argv, "--config", str(config)])


def _record(config: Path) -> Path:
    return config.parent / ".riskrated" / "run-record.json"


def test_coverage_and_trace_pass_with_a_fresh_run(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_project()
    assert run(cfg, "run") == EXIT_OK
    assert _record(cfg).is_file()
    assert run(cfg, "check", "coverage") == EXIT_OK
    assert "V&V coverage gate: PASS" in capsys.readouterr().out
    assert run(cfg, "check", "trace") == EXIT_OK
    assert "No dead references" in capsys.readouterr().out


def test_missing_validation_is_a_gate_failure(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_project([good_row(covering_tests=["pytest:app/tests/test_x.py::test_alpha"])])
    assert run(cfg, "run") == EXIT_OK
    assert run(cfg, "check", "coverage") == EXIT_GATE_FAILURE
    assert "FIN-01 (score 25): missing validation (functional:) coverage" in capsys.readouterr().out


T = "pytest:app/tests/test_x.py::"


def test_renamed_test_is_a_dead_citation(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_project(
        [good_row(covering_tests=[T + "test_beta", "functional:scenario_a"])]
    )
    assert run(cfg, "run") == EXIT_OK
    assert run(cfg, "check", "trace") == EXIT_GATE_FAILURE
    assert f"dead pytest reference '{T}test_beta'" in capsys.readouterr().out


def test_parametrized_base_name_and_removed_scenario(make_project: MakeProject) -> None:
    cfg = make_project(
        [good_row(covering_tests=[T + "test_param", "functional:scenario_a"])]
    )
    assert run(cfg, "run") == EXIT_OK
    assert run(cfg, "check", "trace") == EXIT_OK
    cfg2 = make_project(
        [good_row(covering_tests=["pytest:app/tests/test_x.py::test_param", "functional:gone"])]
    )
    assert run(cfg2, "run") == EXIT_OK
    assert run(cfg2, "check", "trace") == EXIT_GATE_FAILURE


def test_resolver_never_imports_the_target(make_project: MakeProject, tmp_path: Path) -> None:
    """A manifest command runs in a child process; nothing from the target enters this one."""
    cfg = make_project()
    marker = tmp_path / "imported.txt"
    (tmp_path / "app" / "side_effect.py").write_text(f"open({str(marker)!r}, 'w').write('x')\n")
    assert run(cfg, "run") == EXIT_OK
    assert run(cfg, "check", "trace") == EXIT_OK
    assert not marker.exists()


def test_register_error_is_exit_2_with_line_number(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_project("- id: A-1\n  score: nope\n")
    assert run(cfg, "check", "coverage") == EXIT_CONFIG_ERROR
    err = capsys.readouterr().err
    assert "register.yaml:2:" in err and "rr: error:" in err


def test_unknown_config_key_is_exit_2_not_a_gate_failure(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_project(extra='\n[typo]\nx = 1\n')
    assert run(cfg, "check", "coverage") == EXIT_CONFIG_ERROR
    assert "typo" in capsys.readouterr().err


def test_missing_config_file_is_exit_2(tmp_path: Path) -> None:
    assert main(["check", "coverage", "--config", str(tmp_path / "nope.toml")]) == EXIT_CONFIG_ERROR


def test_usage_errors_exit_2() -> None:
    assert main(["nope"]) == EXIT_CONFIG_ERROR


def test_missing_run_record_fails_closed(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_project()
    assert run(cfg, "check", "coverage") == EXIT_GATE_FAILURE
    captured = capsys.readouterr()
    assert "no run record" in captured.err
    assert "run record check FAILED" in captured.out


def test_allow_missing_run_is_local_only_and_non_evidential(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = make_project()
    assert run(cfg, "check", "coverage", "--allow-missing-run") == EXIT_OK
    assert "NOT evidential" in capsys.readouterr().err
    assert run(cfg, "check", "coverage", "--allow-missing-run", "--ci") == EXIT_CONFIG_ERROR
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    assert run(cfg, "check", "coverage", "--allow-missing-run") == EXIT_CONFIG_ERROR
    assert "CI was detected" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("mutate", "fragment"),
    [
        (lambda r: r.update(config_sha256="f" * 64), "config"),
        (lambda r: r.update(register_sha256="e" * 64), "register"),
        (lambda r: r.update(schema_version=9), "schema"),
        (lambda r: r.update(layers=r["layers"][1:]), "verification"),
        (lambda r: r["layers"][0].update(status="failed", exit_code=1), "failed"),
        (lambda r: r["layers"][0].update(status="not-run", exit_code=None), "not run"),
        (lambda r: r.update(surprise=1), "surprise"),
    ],
)
def test_bad_run_records_fail_both_gates(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str], mutate: object, fragment: str
) -> None:
    cfg = make_project()
    assert run(cfg, "run") == EXIT_OK
    rec = json.loads(_record(cfg).read_text())
    mutate(rec)  # type: ignore[operator]
    _record(cfg).write_text(json.dumps(rec))
    capsys.readouterr()
    for gate in ("coverage", "trace"):
        assert run(cfg, "check", gate) == EXIT_GATE_FAILURE
        assert fragment in capsys.readouterr().err


def test_corrupt_run_record_fails(make_project: MakeProject) -> None:
    cfg = make_project()
    assert run(cfg, "run") == EXIT_OK
    _record(cfg).write_text("{not json")
    assert run(cfg, "check", "coverage") == EXIT_GATE_FAILURE
    # --allow-missing-run forgives only an absent file, never a corrupt one.
    assert run(cfg, "check", "coverage", "--allow-missing-run") == EXIT_GATE_FAILURE


def test_editing_the_register_after_the_run_invalidates_the_record(
    make_project: MakeProject,
) -> None:
    cfg = make_project()
    assert run(cfg, "run") == EXIT_OK
    reg = cfg.parent / "register.yaml"
    reg.write_text(reg.read_text() + "\n")
    assert run(cfg, "check", "coverage") == EXIT_GATE_FAILURE


def test_a_failing_suite_fails_the_run(make_project: MakeProject, tmp_path: Path) -> None:
    cfg = make_project()
    (tmp_path / "app" / "tests" / "test_x.py").write_text("def test_bad():\n    assert 0\n")
    assert run(cfg, "run") == EXIT_GATE_FAILURE
    assert run(cfg, "check", "coverage") == EXIT_GATE_FAILURE


def test_collection_errors_are_a_warning_not_a_crash(
    make_project: MakeProject, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_project()
    (tmp_path / "app" / "tests" / "test_broken.py").write_text("import not_a_real_module\n")
    assert run(cfg, "run") == EXIT_GATE_FAILURE  # the suite itself fails: the run says so
    capsys.readouterr()
    _record(cfg).unlink()
    assert run(cfg, "check", "trace", "--allow-missing-run") == EXIT_OK
    assert "collection exited 2" in capsys.readouterr().err


def test_register_render(make_project: MakeProject, capsys: pytest.CaptureFixture[str]) -> None:
    cfg = make_project()
    assert run(cfg, "register", "render") == EXIT_OK
    assert "FIN-01" in capsys.readouterr().out
