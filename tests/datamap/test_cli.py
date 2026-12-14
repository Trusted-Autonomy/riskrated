"""`rr check data-map` end to end through main(): exit codes, config strictness, register hook."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

from riskrated.cli import EXIT_CONFIG_ERROR, EXIT_GATE_FAILURE, EXIT_OK, main

from ..conftest import MakeProject, good_row
from .conftest import AS_OF_TEXT, base_map, vendor, write_source

DATA_TABLE = '\n[data]\nmap = "riskrated.data.yaml"\n'


def project(
    make_project: MakeProject, raw: dict[str, Any] | None = None, *, extra: str = DATA_TABLE,
    rows: list[dict[str, Any]] | None = None,
) -> Path:
    cfg = make_project(rows, extra=extra)
    (cfg.parent / "riskrated.data.yaml").write_text(
        yaml.safe_dump(raw if raw is not None else base_map(), sort_keys=False)
    )
    return cfg


def check(cfg: Path, *argv: str) -> int:
    return main(["check", "data-map", "--config", str(cfg), "--as-of", AS_OF_TEXT, *argv])


def test_clean_project_passes_and_prints_the_limits(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = project(make_project)
    write_source(cfg.parent, "src/support/bot.py", "import example_llm\n")
    assert check(cfg) == EXIT_OK
    out = capsys.readouterr().out
    assert "rr check data-map: PASS" in out
    assert "no completeness claim" in out and "Not a compliance determination" in out


def test_undeclared_egress_is_a_gate_failure(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = project(make_project)
    write_source(cfg.parent, "src/ledger/report.py", "import example_llm\n")
    assert check(cfg) == EXIT_GATE_FAILURE
    out = capsys.readouterr().out
    assert "FAIL: src/ledger/report.py:1" in out and "rr check data-map: FAIL" in out


def test_stale_vendor_approval_fails_by_the_supplied_date(make_project: MakeProject) -> None:
    cfg = project(make_project)
    assert check(cfg) == EXIT_OK
    assert check(cfg, "--as-of", "2027-12-01") == EXIT_GATE_FAILURE  # last flag wins


def test_register_row_below_the_floor_fails(make_project: MakeProject) -> None:
    cfg = project(
        make_project, rows=[good_row(score=6, likelihood=2, impact=3, data_systems=["ledger"])]
    )
    assert check(cfg) == EXIT_GATE_FAILURE
    cfg = project(
        make_project, rows=[good_row(score=25, data_systems=["ledger"])]
    )
    assert check(cfg) == EXIT_OK


def test_report_only_stage_prints_findings_but_exits_zero(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    raw = base_map()
    vendor(raw).pop("approval")
    cfg = project(make_project, raw, extra=DATA_TABLE + '\n[mode]\nstage = "report-only"\n')
    assert check(cfg) == EXIT_OK
    out = capsys.readouterr().out
    assert "no approval record" in out and "stage report-only" in out


def test_missing_data_table_is_a_config_error_not_a_pass(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = project(make_project, extra="")
    assert check(cfg) == EXIT_CONFIG_ERROR
    assert "no [data] table" in capsys.readouterr().err


@pytest.mark.parametrize(
    "bad",
    [
        '[data]\nmap = "riskrated.data.yaml"\ntypo = 1\n',
        '[data]\nmap = "../outside.yaml"\n',
        '[data]\nmap = "riskrated.data.yaml"\nvendor_review_max_days = 0\n',
        '[data]\nmap = "riskrated.data.yaml"\n[data.floors]\nrestricted = "high"\n',
        "[data]\n",
    ],
)
def test_bad_data_table_is_a_config_error(make_project: MakeProject, bad: str) -> None:
    assert check(project(make_project, extra="\n" + bad)) == EXIT_CONFIG_ERROR


def test_floor_naming_an_undefined_class_is_a_config_error(make_project: MakeProject) -> None:
    extra = DATA_TABLE + "[data.floors]\nsecret = 20\n"
    assert check(project(make_project, extra=extra)) == EXIT_CONFIG_ERROR


def test_malformed_map_and_bad_date_are_config_errors(make_project: MakeProject) -> None:
    raw = base_map()
    raw["surprise"] = True
    assert check(project(make_project, raw)) == EXIT_CONFIG_ERROR
    assert check(project(make_project), "--as-of", "yesterday") == EXIT_CONFIG_ERROR


def test_register_data_systems_must_be_a_list_of_strings(make_project: MakeProject) -> None:
    cfg = project(make_project, rows=[good_row(data_systems="ledger")])
    assert check(cfg) == EXIT_CONFIG_ERROR


def test_data_map_is_not_part_of_the_default_coverage_gate(make_project: MakeProject) -> None:
    """A register row naming data systems still passes `rr check coverage` unchanged."""
    cfg = project(make_project, rows=[good_row(data_systems=["ledger"])])
    assert main(["run", "--config", str(cfg)]) == EXIT_OK
    assert main(["check", "coverage", "--config", str(cfg)]) == EXIT_OK
