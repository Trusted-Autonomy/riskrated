"""End to end on a project shaped like a small service: SEC register rows, a route file with
an object-level authorization check, a strict-xfail test that marks an open finding, and a
review-style docstring ("R1. dotted.name:") that lists the vectors the tests realise."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from riskrated.cli import main

from .fixture import write_project

ROUTE_DEC = "routes/accounts.py::delete_account::1"

REVIEW_TESTS = '''\
"""Gap tests from a security review (F-nn). A test marked `xfail(strict=True)` names the finding
it demonstrates and fails until the code is fixed.

Decisions (MC/DC) these tests realise.

R1. routes.accounts.delete_account: allowed iff the session is active AND the account matches.
    Vectors (outcome, test):
      T,T  owner, active session          accept  test_delete_own_account
      T,F  other tenant's resource        refuse  test_delete_other_tenants_account
      F,U  inactive session               refuse  test_delete_inactive_session
"""
import pytest


def test_delete_own_account():
    assert True


def test_delete_other_tenants_account():
    assert True


def test_delete_inactive_session():
    assert True


@pytest.mark.xfail(strict=True, reason="F-07: the other tenant's resource answers 403, not 404")
def test_cross_tenant_delete_is_404():
    assert False
'''


def test_review_docstring_declares_vectors_and_xfail_test_is_just_a_test(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write_project(tmp_path, tests="", route_tests=REVIEW_TESTS)
    # the can_access function is not covered by this file: only the route decision is judged
    code = main(["check", "authz", "--project", str(tmp_path), "--json"])
    data = json.loads(capsys.readouterr().out)
    [route] = [d for d in data["decisions"] if d["id"] == ROUTE_DEC]
    assert route["status"] == "PASS"
    assert [m["missing"] for m in route["required"]] == [False, False, False]
    [other] = [d for d in data["decisions"] if d["id"] != ROUTE_DEC]
    assert other["status"] == "FAIL"
    assert code == 1


def test_a_vector_table_written_with_outcomes_only_is_unvalued(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    outcome_only = (
        REVIEW_TESTS.replace("T,T  owner", "T    owner")
        .replace("T,F  other", "F    other")
        .replace("F,U  inactive", "F    inactive")
    )
    write_project(tmp_path, tests="", route_tests=outcome_only)
    code = main(["check", "authz", "--project", str(tmp_path)])
    out = capsys.readouterr().out
    assert code == 1
    assert "declared-vector-unvalued" in out  # the two F lines cannot be told apart
    assert "write the condition values" in out


def test_register_link_of_a_waiver_is_checked_and_a_known_row_is_accepted(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write_project(tmp_path, tests="", route_tests=REVIEW_TESTS, extra='dispositions = "d.json"')
    rec = {
        "gap": "authz.py::can_access::1#authz:decision",
        "kind": "waived",
        "register_row": "SEC-01",
        "reviewer": "ana",
        "date": "2026-11-01",
        "independence": "did not write it",
        "justification": "internal helper, covered through the route tests",
        "expires": "2027-12-31",
    }
    (tmp_path / "d.json").write_text(json.dumps({"schema_version": 1, "dispositions": [rec]}))
    code = main(["check", "authz", "--project", str(tmp_path)])
    out = capsys.readouterr().out
    assert code == 0, out
    assert "DISPOSED no-declared-vectors" in out
    assert "waived (ana, 2026-11-01, row SEC-01, expires 2027-12-31)" in out
