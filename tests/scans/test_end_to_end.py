"""One project shaped like a small service: SEC rows, a strict-xfail test marking an open
finding, a route file, bandit and pip-audit evidence; every gate run through the `rr` CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from riskrated.cli import EXIT_GATE_FAILURE, EXIT_OK, main

from ..conftest import config_text, good_row
from .helpers import (
    bandit_report,
    bandit_result,
    commit_all,
    init_git,
    pip_audit_report,
    write_json,
)

XFAIL_TESTS = '''\
import pytest


def test_issue_token_requires_a_paid_license():
    assert True


@pytest.mark.xfail(strict=True, reason="SEC-F03 open: tokens are not bound to a machine")
def test_token_is_bound_to_a_machine():
    assert False
'''
EXTRA = """
[scans]
max_age_days = 30
fail_on_severity = "high"

[[scans.scan]]
name = "bandit"
kind = "sast"
tool = "bandit"
paths = ["server/src/**"]

[[scans.scan]]
name = "deps"
kind = "dependency-audit"
tool = "pip-audit"

[routes]
globs = ["server/src/**/routes/*.py"]
security_domains = ["SEC"]
"""
T = "pytest:app/tests/test_security_gaps.py::"
ROUTE = "server/src/app/routes/"


def rr(cfg: Path, *argv: str) -> int:
    return main([*argv, "--config", str(cfg)])


def sec_rows(extra_route: bool = False) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = [
        good_row(
            id="SEC-11", domain="SEC", score=20, description="token issued without a licence",
            implementation=[f"{ROUTE}reports.py::issue_token"],
            covering_tests=[
                T + "test_issue_token_requires_a_paid_license",
                T + "test_token_is_bound_to_a_machine",  # strict xfail: known and open
                "functional:scenario_a", "scan:bandit", "scan:deps",
            ],
        ),
    ]
    if extra_route:
        rows.append(good_row(
            id="SEC-12", domain="SEC", score=16, description="admin list leaks tenants",
            implementation=[f"{ROUTE}admin.py::list_accounts"],
            covering_tests=[T + "test_issue_token_requires_a_paid_license",
                            "functional:scenario_a", "scan:bandit"],
        ))
    return rows


def test_service_shaped_project(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = tmp_path / "license"
    (root / "app" / "tests").mkdir(parents=True)
    (root / "app" / "tests" / "test_security_gaps.py").write_text(XFAIL_TESTS)
    (root / "server" / "src" / "app" / "routes").mkdir(parents=True)
    routes = root / "server" / "src" / "app" / "routes"
    (routes / "reports.py").write_text("X = 1\n")
    (root / "register.yaml").write_text(json.dumps(sec_rows()))
    cfg = root / "riskrated.toml"
    cfg.write_text(config_text(extra=EXTRA))
    init_git(root)
    reports = tmp_path / "reports"

    # tests pass (the strict xfail counts as the known-open finding), but scan evidence is missing
    assert rr(cfg, "run") == EXIT_OK
    assert rr(cfg, "check", "coverage") == EXIT_OK
    capsys.readouterr()
    assert rr(cfg, "check", "trace") == EXIT_GATE_FAILURE
    assert "dead scan reference 'scan:bandit'" in capsys.readouterr().out
    assert rr(cfg, "check", "scans", "--as-of", "2026-11-10") == EXIT_GATE_FAILURE
    assert "scan-missing: bandit" in capsys.readouterr().out

    # import the two scanner reports
    bandit = write_json(reports / "bandit.json", bandit_report(
        bandit_result("B101", severity="LOW"), bandit_result("B608", severity="MEDIUM")))
    audit = write_json(reports / "pip-audit.json", pip_audit_report())
    assert rr(cfg, "scans", "record", "--name", "bandit", "--tool-version", "1.7.9",
              "--report", str(bandit)) == EXIT_OK
    assert rr(cfg, "scans", "record", "--name", "deps", "--tool-version", "2.7.3",
              "--ran-at", "2026-11-02T08:00:00Z", "--report", str(audit)) == EXIT_OK
    capsys.readouterr()
    assert rr(cfg, "check", "trace") == EXIT_OK
    assert "2 scan records" in capsys.readouterr().out
    assert rr(cfg, "check", "scans", "--as-of", "2026-11-10") == EXIT_OK
    assert rr(cfg, "check", "routes") == EXIT_OK

    # a new route file: the route gate fails until a security row maps it
    (root / "server" / "src" / "app" / "routes" / "admin.py").write_text("X = 2\n")
    commit_all(root, "add the admin route")
    assert rr(cfg, "check", "routes") == EXIT_GATE_FAILURE
    assert "route-no-security-row: server/src/app/routes/admin.py" in \
        capsys.readouterr().out
    (root / "register.yaml").write_text(json.dumps(sec_rows(extra_route=True)))
    assert rr(cfg, "check", "routes") == EXIT_OK

    # the scan was taken before admin.py existed: scanned code changed since the record
    assert rr(cfg, "check", "scans", "--as-of", "2026-11-10") == EXIT_GATE_FAILURE
    assert "scan-stale-subject: bandit" in capsys.readouterr().out
    # and a month later both records are past their expiry
    assert rr(cfg, "check", "scans", "--as-of", "2026-12-20") == EXIT_GATE_FAILURE
    out = capsys.readouterr().out
    assert "scan-expired: bandit" in out and "scan-expired: deps" in out
