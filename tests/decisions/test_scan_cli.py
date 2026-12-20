"""`rr scan ...`: decisions listing, lock update/check drift, sampler, and registration."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from riskrated import cli as rr_cli
from riskrated.cli import main as rr_main
from riskrated.decisions import cli as scan_cli
from riskrated.decisions.lockfile import LOCK_FILENAME

GATE = (
    "def gate(account, tok):\n"
    "    if account is None or account.status != 'active':\n"
    "        raise ValueError\n"
    "    if tok and tok.expired:\n"
    "        raise ValueError\n"
)


@pytest.fixture
def project(tmp_path: Path) -> Path:
    (tmp_path / "auth").mkdir()
    (tmp_path / "auth" / "gate.py").write_text(GATE, encoding="utf-8")
    (tmp_path / "util.py").write_text("def u(a, b):\n    return a or b\n", encoding="utf-8")
    (tmp_path / ".venv").mkdir()
    (tmp_path / ".venv" / "ignored.py").write_text("if a and b:\n    pass\n", encoding="utf-8")
    return tmp_path


def run(*argv: str) -> int:
    return rr_main(["scan", *argv])


def test_exit_code_constants_match_the_rr_cli() -> None:
    assert (scan_cli.EXIT_OK, scan_cli.EXIT_GATE_FAILURE, scan_cli.EXIT_CONFIG_ERROR) == (
        rr_cli.EXIT_OK,
        rr_cli.EXIT_GATE_FAILURE,
        rr_cli.EXIT_CONFIG_ERROR,
    )


def test_rr_still_rejects_unknown_commands_and_prints_help() -> None:
    assert rr_main(["--help"]) == rr_cli.EXIT_OK
    assert rr_main(["nope"]) == rr_cli.EXIT_CONFIG_ERROR
    assert run("nope") == rr_cli.EXIT_CONFIG_ERROR
    assert run("--help") == rr_cli.EXIT_OK


def test_decisions_text_output_lists_vectors(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run("decisions", str(project), "--vectors") == 0
    out = capsys.readouterr().out
    assert "auth/gate.py::gate::1" in out and "auth/gate.py::gate::2" in out
    assert "util.py::u::1" in out
    assert "ignored.py" not in out
    assert "skipped by default: .venv" in out
    assert "3 compound decisions in 2 files" in out
    assert "pair A:" in out


def test_decisions_json_output_is_valid_and_carries_spans(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run("decisions", str(project), "--format", "json") == 0
    data = json.loads(capsys.readouterr().out)
    assert [d["id"] for d in data["decisions"]][0] == "auth/gate.py::gate::1"
    assert data["decisions"][0]["span"]["start_line"] == 2
    assert data["parse_failures"] == []


def test_summary_counts(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run("decisions", str(project), "--summary") == 0
    data = json.loads(capsys.readouterr().out)
    assert data["files_scanned"] == 2 and data["compound_decisions"] == 3
    assert data["by_form"] == {"if": 2, "return": 1}


def test_parse_failure_is_reported_and_fails_the_exit_code(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (project / "broken.py").write_text("def f(:\n", encoding="utf-8")
    assert run("decisions", str(project)) == 1
    assert "PARSE FAILURE" in capsys.readouterr().err


def test_missing_path_is_a_config_error(tmp_path: Path) -> None:
    assert run("decisions", str(tmp_path / "nope")) == 2


def test_update_is_deterministic_then_check_passes(project: Path) -> None:
    assert run("--update", str(project), "--include", "auth/*.py", "--reviewer", "R") == 0
    first = (project / LOCK_FILENAME).read_bytes()
    assert run("--update", str(project), "--reviewer", "R") == 0
    assert (project / LOCK_FILENAME).read_bytes() == first
    assert run("--check", str(project)) == 0


def test_check_without_a_lock_is_a_config_error(project: Path) -> None:
    assert run("--check", str(project)) == 2


def _updated(project: Path) -> None:
    assert run("--update", str(project), "--include", "auth/*.py", "--reviewer", "R") == 0


def test_check_reports_a_changed_expression_by_hash(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _updated(project)
    gate = project / "auth" / "gate.py"
    gate.write_text(GATE.replace("is None or", "is not None or"), encoding="utf-8")
    capsys.readouterr()
    assert run("--check", str(project)) == 1
    assert "[changed-hash] auth/gate.py::gate::1" in capsys.readouterr().out


def test_check_reports_new_and_removed_decisions_with_distinct_kinds(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _updated(project)
    gate = project / "auth" / "gate.py"
    gate.write_text(
        GATE + "    if tok and tok.revoked:\n        raise ValueError\n", encoding="utf-8"
    )
    capsys.readouterr()
    assert run("--check", str(project)) == 1
    assert "[new-decision] auth/gate.py::gate::3" in capsys.readouterr().out
    gate.write_text("def gate(a, b):\n    return a\n", encoding="utf-8")
    assert run("--check", str(project)) == 1
    out = capsys.readouterr().out
    assert "[removed-decision] auth/gate.py::gate::1" in out
    assert "[removed-decision] auth/gate.py::gate::2" in out


def test_check_reports_a_hand_edited_lock_as_stale(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _updated(project)
    lock_path = project / LOCK_FILENAME
    data = json.loads(lock_path.read_text(encoding="utf-8"))
    data["decisions"][0]["vectors"].pop()
    lock_path.write_text(json.dumps(data), encoding="utf-8")
    capsys.readouterr()
    assert run("--check", str(project)) == 1
    assert "[stale-lock] auth/gate.py::gate::1" in capsys.readouterr().out


def test_check_fails_closed_on_in_scope_unanalyzable_decision(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _updated(project)
    gate = project / "auth" / "gate.py"
    gate.write_text(
        GATE + "    ok = tok and tok.admin\n    ok = not ok\n    if ok:\n        pass\n",
        encoding="utf-8",
    )
    capsys.readouterr()
    assert run("--check", str(project)) == 1
    assert "[unanalyzable-in-scope]" in capsys.readouterr().out


def test_check_flags_a_changed_criterion_as_config_drift(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _updated(project)
    capsys.readouterr()
    assert run("--check", str(project), "--criterion", "unique-cause") == 1
    assert "[config-changed]" in capsys.readouterr().out


def test_update_warns_that_a_human_must_re_review_changes(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _updated(project)
    (project / "auth" / "gate.py").write_text(GATE.replace("'active'", "'trial'"), encoding="utf-8")
    capsys.readouterr()
    assert run("--update", str(project), "--reviewer", "R") == 0
    out = capsys.readouterr().out
    assert "A human must re-review" in out and "review record" in out


def test_scaffold_subcommand_prints_a_compilable_failing_scaffold(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert (
        run("scaffold", str(project), "--decision", "auth/gate.py::gate::1", "--req", "REQ-9") == 0
    )
    code = capsys.readouterr().out
    compile(code, "<scaffold>", "exec")
    assert 'pytest.mark.req("REQ-9")' in code
    assert run("scaffold", str(project), "--decision", "missing::f::1") == 2


def test_sample_draw_label_and_score_roundtrip(
    project: Path, tmp_path_factory: pytest.TempPathFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run("--sample", "10", "--seed", "3", str(project)) == 0
    sample = json.loads(capsys.readouterr().out)
    rows = [r for r in sample if "meta" not in r]
    assert sample[0]["meta"]["pool_size"] == 3
    assert len(rows) == 3
    assert all(r["analyzer_decisions"] for r in rows)
    out = tmp_path_factory.mktemp("s") / "sample.json"
    for r in rows:
        r["labeled_decisions"] = 1
    out.write_text(json.dumps(sample), encoding="utf-8")
    assert run("--sample-score", str(out)) == 0
    score = json.loads(capsys.readouterr().out)
    assert score["miss_rate"] == 0.0 and score["decisions_labeled_by_hand"] == 3
    rows[0]["labeled_decisions"] = 2
    out.write_text(json.dumps(sample), encoding="utf-8")
    assert run("--sample-score", str(out)) == 0
    assert json.loads(capsys.readouterr().out)["decisions_missed"] == 1


def test_sample_is_seeded_and_deterministic(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    run("--sample", "2", "--seed", "11", str(project))
    a = capsys.readouterr().out
    run("--sample", "2", "--seed", "11", str(project))
    assert capsys.readouterr().out == a


def test_unlabeled_sample_cannot_be_scored(
    project: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    run("--sample", "2", "--seed", "1", str(project))
    path = tmp_path / "s.json"
    path.write_text(capsys.readouterr().out, encoding="utf-8")
    assert run("--sample-score", str(path)) == 2


def test_census_cross_checks_token_stream_against_analyzer(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run("--census", str(project)) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["candidate_lines"] == 3 and data["analyzer_decisions"] == 3
    assert data["candidate_lines_without_a_decision"] == []
    assert data["decisions_outside_every_candidate_line"] == []


def test_repo_root_without_git_installed_is_the_project_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import argparse
    import subprocess

    from riskrated.decisions.cli_ext import repo_root_for

    def no_git(*_a: object, **_k: object) -> None:
        raise FileNotFoundError("git")

    monkeypatch.setattr(subprocess, "run", no_git)
    assert repo_root_for(argparse.Namespace(repo_root=None), tmp_path) == tmp_path
