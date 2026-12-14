"""Scan evidence inside the existing gates and `rr report`; and backward compatibility."""

from __future__ import annotations

from pathlib import Path

import pytest

from riskrated.cli import EXIT_CONFIG_ERROR, EXIT_GATE_FAILURE, EXIT_OK, main

from ..conftest import good_row
from .helpers import bandit_report, sec_row, write_json
from .test_scans_cli import SCANS, Env


def rr(env: Env, *argv: str) -> int:
    return main([*argv, "--config", str(env.cfg)])


# ---------------------------------------------------------------- trace gate


def test_trace_gate_resolves_scan_citations(env_factory, capsys) -> None:  # type: ignore[no-untyped-def]
    env: Env = env_factory(SCANS, [sec_row("bandit")])
    assert env.record_bandit() == EXIT_OK
    assert rr(env, "run") == EXIT_OK
    capsys.readouterr()
    assert rr(env, "check", "trace") == EXIT_OK
    out = capsys.readouterr().out
    assert "1 scan records" in out and "No dead references" in out


def test_trace_gate_reports_a_scan_citation_with_no_record(env_factory, capsys) -> None:  # type: ignore[no-untyped-def]
    env: Env = env_factory(SCANS, [sec_row("bandit")])
    assert rr(env, "run") == EXIT_OK
    assert rr(env, "check", "trace") == EXIT_GATE_FAILURE
    out = capsys.readouterr().out
    assert "SEC-01: dead scan reference 'scan:bandit' -- no scan record at " \
           ".riskrated/scans/bandit.json" in out


def test_trace_gate_never_runs_a_scan(env_factory) -> None:  # type: ignore[no-untyped-def]
    env: Env = env_factory(SCANS, [sec_row("bandit")])
    env.record_bandit()
    record = env.record_file().read_bytes()
    assert rr(env, "run") == EXIT_OK
    assert env.record_file().read_bytes() == record


def test_without_scans_a_scan_citation_is_an_unknown_prefix(env_factory, capsys) -> None:  # type: ignore[no-untyped-def]
    env: Env = env_factory("", [sec_row("bandit")])
    assert rr(env, "run") == EXIT_OK
    assert rr(env, "check", "trace") == EXIT_GATE_FAILURE
    assert "doesn't start with 'pytest:' or 'functional:'" in capsys.readouterr().out


def test_a_corrupt_scan_record_fails_the_trace_gate_closed(env_factory, capsys) -> None:  # type: ignore[no-untyped-def]
    env: Env = env_factory(SCANS, [sec_row("bandit")])
    env.record_bandit()
    env.record_file().write_text("{broken")
    assert rr(env, "run") == EXIT_OK
    assert rr(env, "check", "trace") == EXIT_CONFIG_ERROR


# ---------------------------------------------------------------- coverage gate


def test_scan_citation_satisfies_the_named_layer(env_factory, capsys) -> None:  # type: ignore[no-untyped-def]
    row = good_row(covering_tests=["pytest:app/tests/test_x.py::test_alpha", "scan:bandit"])
    plain: Env = env_factory(SCANS, [row])
    assert rr(plain, "run") == EXIT_OK
    assert rr(plain, "check", "coverage") == EXIT_GATE_FAILURE  # no validation evidence
    assert "missing validation (functional:) coverage" in capsys.readouterr().out
    named: Env = env_factory(SCANS + 'satisfies_layer = "validation"\n', [row], sub="two")
    assert rr(named, "run") == EXIT_OK
    assert rr(named, "check", "coverage") == EXIT_OK


def test_satisfies_layer_must_name_a_configured_layer(env_factory, capsys) -> None:  # type: ignore[no-untyped-def]
    env: Env = env_factory(SCANS + 'satisfies_layer = "nope"\n', [sec_row()])
    assert rr(env, "check", "coverage") == EXIT_CONFIG_ERROR
    assert "satisfies_layer" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("extra", "message"),
    [
        ('bogus = 1\n', "unknown key(s) in [scans]: bogus"),
        ('stale_subject = "sometimes"\n', "stale_subject"),
        ('max_age_days = 0\n', "max_age_days"),
        ('fail_on_severity = "scary"\n', "fail_on_severity"),
        ('dir = "/abs"\n', "relative"),
        ('[scans]\n[[scans.scan]]\nname = "a"\nkind = "sast"\n'
         '[[scans.scan]]\nname = "a"\nkind = "sast"\n', "must be unique"),
        ('[scans]\n[[scans.scan]]\nname = "a"\nkind = "tarot"\n', "kind"),
    ],
)
def test_scans_table_is_strict(env_factory, capsys, extra: str, message: str) -> None:  # type: ignore[no-untyped-def]
    text = extra if extra.startswith("[scans]") else "\n[scans]\n" + extra
    env: Env = env_factory(text, [sec_row()])
    assert rr(env, "check", "coverage") == EXIT_CONFIG_ERROR
    assert message in capsys.readouterr().err


# ---------------------------------------------------------------- report


def test_report_shows_stale_and_expired_scans_only_when_configured(
    env_factory, tmp_path: Path
) -> None:  # type: ignore[no-untyped-def]
    env: Env = env_factory(SCANS, [sec_row("bandit")])
    old = write_json(env.reports / "old.json", bandit_report(generated_at="2020-01-02T00:00:00Z"))
    assert env.rr("record", "--name", "bandit", "--kind", "sast", "--tool", "bandit",
                  "--tool-version", "1.7.9", "--report", str(old)) == EXIT_OK
    out = tmp_path / "report.md"
    assert rr(env, "report", "--report-version", "1", "--out", str(out)) in (EXIT_OK,)
    text = out.read_text()
    assert "**Scan evidence**" in text
    assert "scan-expired: bandit: expired" in text
    assert "does not show the tool was configured well" in text

    plain: Env = env_factory("", [good_row()], sub="plain")
    out2 = tmp_path / "plain.md"
    assert rr(plain, "report", "--report-version", "1", "--out", str(out2)) == EXIT_OK
    assert "Scan evidence" not in out2.read_text()
    assert "scan" not in out2.read_text().lower().replace("scenario", "")


def test_report_lists_scan_citations_under_the_satisfied_layer(env_factory, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    row = good_row(covering_tests=["pytest:app/tests/test_x.py::test_alpha", "scan:bandit"])
    env: Env = env_factory(SCANS + 'satisfies_layer = "validation"\n', [row])
    out = tmp_path / "r.md"
    rr(env, "report", "--report-version", "1", "--out", str(out))
    assert "scan:bandit" in out.read_text()
