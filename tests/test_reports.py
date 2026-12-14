"""Templates, report/matrix generation, hashes, NON-EVIDENTIAL labelling, CI refusal."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import pytest

from riskrated.cli import EXIT_CONFIG_ERROR, EXIT_OK, main
from riskrated.errors import ConfigError
from riskrated.template import render_template

from .conftest import MakeProject


def test_template_substitutes_in_one_pass() -> None:
    out = render_template(
        "a {{ x }} b {{ y }}", {"x": "{{ y }}", "y": "2"}, required=frozenset({"x"}), origin="t"
    )
    assert out == "a {{ y }} b 2"  # substituted text is never re-expanded


def test_template_unknown_and_missing_placeholders_are_config_errors() -> None:
    with pytest.raises(ConfigError, match="unknown placeholder.*nope"):
        render_template("{{ nope }}", {"x": "1"}, required=frozenset(), origin="t")
    with pytest.raises(ConfigError, match="missing required placeholder.*x"):
        render_template("plain", {"x": "1"}, required=frozenset({"x"}), origin="t")


def test_report_records_hashes_and_is_evidential(
    make_project: MakeProject, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_project()
    out = tmp_path / "report.md"
    assert main(["report", "--report-version", "1.0.0", "--out", str(out),
                 "--config", str(cfg)]) == EXIT_OK
    text = out.read_text()
    assert hashlib.sha256(cfg.read_bytes()).hexdigest() in text
    assert hashlib.sha256((tmp_path / "register.yaml").read_bytes()).hexdigest() in text
    assert "Suites and gates re-run at generation time" in text
    assert "NON-EVIDENTIAL" not in text
    # `rr report` leaves a valid run record behind.
    rec = json.loads((tmp_path / ".riskrated" / "run-record.json").read_text())
    assert rec["config_sha256"] == hashlib.sha256(cfg.read_bytes()).hexdigest()


def test_skip_tests_report_is_labelled_non_evidential(
    make_project: MakeProject, tmp_path: Path
) -> None:
    cfg = make_project()
    out = tmp_path / "report.md"
    assert main(["report", "--report-version", "1", "--skip-tests", "--out", str(out),
                 "--config", str(cfg)]) == EXIT_OK
    assert "NON-EVIDENTIAL" in out.read_text()
    assert not (tmp_path / ".riskrated" / "run-record.json").exists()


def test_skip_tests_is_refused_in_ci(
    make_project: MakeProject, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_project()
    for command in ("report", "matrix"):
        code = main([command, "--report-version", "1", "--skip-tests", "--ci",
                     "--out", str(tmp_path / "x.md"), "--config", str(cfg)])
        assert code == EXIT_CONFIG_ERROR
    assert "refused" in capsys.readouterr().err


def test_matrix_has_a_column_per_layer_and_one_row_per_risk(
    make_project: MakeProject, tmp_path: Path
) -> None:
    cfg = make_project()
    out = tmp_path / "matrix.md"
    assert main(["matrix", "--report-version", "1", "--out", str(out),
                 "--config", str(cfg)]) == EXIT_OK
    text = out.read_text()
    assert "Verification (V)" in text and "Validation (V)" in text
    assert len(re.findall(r"^\| \*\*FIN-01\*\*", text, flags=re.M)) == 1


def test_report_scoped_to_domains(make_project: MakeProject, tmp_path: Path) -> None:
    cfg = make_project(extra='\n[domains]\nFIN = "Money"\nAUD = "Audit"\n')
    out = tmp_path / "r.md"
    assert main(["report", "--report-version", "1", "--domains", "FIN", "--out", str(out),
                 "--config", str(cfg)]) == EXIT_OK
    assert "FIN-01" in out.read_text()


def test_scenario_results_found_branch(make_project: MakeProject, tmp_path: Path) -> None:
    cfg = make_project(
        extra='\n'
    )
    text = cfg.read_text().replace(
        'source = "the demo manifest"',
        'source = "the demo manifest"\nresults_dir = "results"',
    )
    cfg.write_text(text)
    results = tmp_path / "app" / "results"
    results.mkdir()
    (results / "run1.json").write_text(
        json.dumps([{"passed": True}, {"passed": False, "expected_fail_task": "T-1"}])
    )
    out = tmp_path / "r.md"
    assert main(["report", "--report-version", "1", "--out", str(out),
                 "--config", str(cfg)]) == EXIT_OK
    assert "run1.json" in out.read_text()
