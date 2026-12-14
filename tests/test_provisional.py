"""Provisional rows: the loader split, the notice, and that no gate counts them."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from riskrated.cli import EXIT_GATE_FAILURE, EXIT_OK, main
from riskrated.config import load_config
from riskrated.errors import RegisterError
from riskrated.gates import check_coverage
from riskrated.provisional import provisional_notice
from riskrated.register import Register, load_register

from .conftest import MakeProject, config_text
from .routes.test_routes import R, Repo, sec
from .scans.helpers import commit_all, git, init_git

PROV = "- id: SEC-90\n  status: provisional\n  description: drafted\n"
NORMAL = "- id: FIN-01\n  score: 25\n  covering_tests: []\n"


def _load(tmp_path: Path, text: str) -> Register:
    path = tmp_path / "register.yaml"
    path.write_text(text)
    return load_register(path, "legacy-v0")


def test_provisional_rows_are_split_from_rows_and_need_no_score(tmp_path: Path) -> None:
    text = NORMAL + PROV
    reg = _load(tmp_path, text)
    assert [r.id for r in reg.rows] == ["FIN-01"]
    assert [r.id for r in reg.provisional] == ["SEC-90"]
    assert reg.provisional[0].score == 0
    assert reg.sha256 == hashlib.sha256(text.encode()).hexdigest()


def test_a_provisional_score_if_present_must_still_be_a_non_negative_int(tmp_path: Path) -> None:
    with pytest.raises(RegisterError, match="non-negative integer"):
        _load(tmp_path, PROV + "  score: -1\n")
    with pytest.raises(RegisterError, match="non-negative integer"):
        _load(tmp_path, PROV + "  score: high\n")
    assert _load(tmp_path, PROV + "  score: 4\n").provisional[0].score == 4


def test_a_normal_row_still_needs_a_score(tmp_path: Path) -> None:
    with pytest.raises(RegisterError, match="missing `score`"):
        _load(tmp_path, "- id: A-1\n  status: open\n")


def test_an_all_provisional_register_loads_with_no_rows(tmp_path: Path) -> None:
    reg = _load(tmp_path, PROV)
    assert reg.rows == () and len(reg.provisional) == 1


def test_a_file_with_no_rows_still_errors(tmp_path: Path) -> None:
    with pytest.raises(RegisterError, match="no rows"):
        _load(tmp_path, "[]\n")


def test_duplicate_ids_across_provisional_and_normal_rows_are_an_error(tmp_path: Path) -> None:
    with pytest.raises(RegisterError, match="duplicate id 'FIN-01'"):
        _load(tmp_path, NORMAL + "- id: FIN-01\n  status: provisional\n")


def test_unknown_keys_on_a_provisional_row_are_tolerated(tmp_path: Path) -> None:
    reg = _load(tmp_path, PROV + "  provisional_source: run-1/DR-1\n  odd_key: [1, 2]\n")
    assert reg.provisional[0].provisional_source == "run-1/DR-1"


def test_notice_lists_ids_and_caps_at_ten(tmp_path: Path) -> None:
    rows = "".join(f"- id: P-{n:02d}\n  status: provisional\n" for n in range(13))
    reg = _load(tmp_path, rows)
    notice = provisional_notice(reg)
    assert notice is not None
    assert notice.startswith("rr: 13 provisional risk row(s) in ")
    assert "excluded from every gate until a person promotes them): P-00, P-01" in notice
    assert "P-09 and 3 more" in notice and "P-10" not in notice
    assert provisional_notice(_load(tmp_path, NORMAL)) is None


def _project(make_project: MakeProject, text: str) -> Path:
    cfg = make_project(text)
    return cfg


def test_a_provisional_row_does_not_satisfy_coverage_and_the_notice_shows(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    # The provisional row claims a score and cites nothing. If it were a gated row it would
    # fail the gate; it is not one, so the gate sees zero rows and must say that.
    cfg = _project(make_project, PROV + "  score: 25\n")
    assert main(["run", "--config", str(cfg)]) == EXIT_OK
    run_err = capsys.readouterr().err
    assert "rr: 1 provisional risk row(s)" in run_err and "SEC-90" in run_err
    assert main(["check", "coverage", "--config", str(cfg)]) == EXIT_OK
    captured = capsys.readouterr()
    assert "rr: 1 provisional risk row(s)" in captured.err
    assert "PASS" in captured.out
    assert "no reviewed rows, so this verdict checked nothing; 1 provisional row(s)" in captured.out


def test_promoting_the_row_makes_the_same_row_gated(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = _project(make_project, "- id: SEC-90\n  score: 25\n  description: drafted\n")
    assert main(["run", "--config", str(cfg)]) == EXIT_OK
    assert main(["check", "coverage", "--config", str(cfg)]) == EXIT_GATE_FAILURE
    assert "SEC-90 (score 25): missing" in capsys.readouterr().out


def test_coverage_helper_never_sees_provisional_rows(tmp_path: Path) -> None:
    reg = _load(tmp_path, NORMAL + PROV + "  score: 25\n")
    cfg_path = tmp_path / "riskrated.toml"
    cfg_path.write_text(config_text(register_path="register.yaml"))
    config = load_config(cfg_path)
    result = check_coverage(reg.rows, config.layers, config.min_score)
    assert all("SEC-90" not in p for p in result.problems)


def test_report_matrix_and_render_print_the_notice_and_never_change_the_exit_code(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    cfg = _project(make_project, NORMAL + PROV)
    capsys.readouterr()
    assert main(["register", "render", "--config", str(cfg)]) == EXIT_OK
    out = capsys.readouterr()
    assert "Provisional rows" in out.out and "SEC-90" in out.out
    assert "rr: 1 provisional risk row(s)" in out.err
    assert main(["matrix", "--report-version", "1", "--skip-tests", "--out", str(tmp_path / "m.md"),
                 "--config", str(cfg)]) == EXIT_OK
    assert "rr: 1 provisional risk row(s)" in capsys.readouterr().err
    assert main(["report", "--report-version", "1", "--skip-tests", "--out", str(tmp_path / "r.md"),
                 "--config", str(cfg)]) == EXIT_OK
    assert "rr: 1 provisional risk row(s)" in capsys.readouterr().err


def test_a_provisional_security_row_does_not_satisfy_the_routes_gate(tmp_path: Path) -> None:
    repo = Repo(tmp_path / "proj")
    init_git(repo.root)
    git(repo.root, "tag", "base")
    repo.route("payments.py")
    commit_all(repo.root, "add payments route")
    provisional = (
        "- id: SEC-01\n  domain: SEC\n  score: 20\n  covering_tests: []\n"
        f"  implementation: [{R}reports.py::handler]\n"
        "- id: SEC-02\n  status: provisional\n  domain: SEC\n  score: 20\n"
        f"  implementation: [{R}payments.py::handler]\n"
    )
    repo.register([], raw=provisional)
    assert repo.rr("check", "--base-ref", "base") == EXIT_GATE_FAILURE
    repo.register([sec("SEC-01", "reports.py"), sec("SEC-02", "payments.py")])
    assert repo.rr("check", "--base-ref", "base") == EXIT_OK


def test_other_commands_print_the_notice_too(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = Repo(tmp_path / "proj")
    repo.register([], raw=NORMAL + PROV)
    capsys.readouterr()
    assert repo.rr("map") == EXIT_OK
    assert "rr: 1 provisional risk row(s)" in capsys.readouterr().err
    assert repo.rr("check") in (EXIT_OK, EXIT_GATE_FAILURE)
    assert "rr: 1 provisional risk row(s)" in capsys.readouterr().err
