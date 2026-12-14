"""`rr check authz` / `rr authz list` on a service-shaped fixture (CLI level)."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pytest

from riskrated.authz.cli import load_settings, run_check
from riskrated.cli import main

from .fixture import (
    ROUTE_TESTS,
    TESTS_FULL,
    TESTS_PARTIAL,
    write_project,
)

DEC = "authz.py::can_access::1"
ROUTE_DEC = "routes/accounts.py::delete_account::1"


def run(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str, str]:
    code = main(list(argv))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def check(capsys: pytest.CaptureFixture[str], root: Path, *extra: str) -> tuple[int, str, str]:
    return run(capsys, "check", "authz", "--project", str(root), *extra)


def test_required_vs_declared_diff_and_uncovered_condition(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write_project(tmp_path, tests=TESTS_PARTIAL, route_tests=ROUTE_TESTS)
    code, out, _ = check(capsys, tmp_path)
    assert code == 1
    assert "v2  A=T B=F C=T -> T  MISSING" in out  # the required vector nobody declared
    assert "v1  A=T B=T C=U -> T  declared by tests/test_authz.py::test_owner_allowed" in out
    assert "C  UNCOVERED" in out
    assert f"FINDING uncovered-condition: {DEC}: condition C (`admin`)" in out
    assert f"[disposition key `{DEC}#authz:C`]" in out
    assert "gate: FAIL (authz)" in out
    # the other decision (the marked route function) is fully declared and passes
    assert f"authz decision {ROUTE_DEC}  PASS" in out


def test_all_vectors_declared_passes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    write_project(tmp_path, tests=TESTS_FULL, route_tests=ROUTE_TESTS)
    code, out, _ = check(capsys, tmp_path)
    assert code == 0, out
    assert "MISSING" not in out
    assert "gate: PASS (authz)" in out


def test_missing_vector_alone_is_shown_but_does_not_fail_when_pairs_exist(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # v1 v2 v3 v4 minus nothing is TESTS_FULL; dropping v4 (A=F) leaves A uncovered, but
    # dropping a redundant vector keeps every condition paired: declare an extra order instead
    tests = TESTS_FULL.replace("#v4", "#v3")  # v4 now undeclared, v3 declared twice
    write_project(tmp_path, tests=tests)
    code, out, _ = check(capsys, tmp_path)
    assert code == 1  # condition A lost its pair
    assert "v4  A=F B=U C=U -> F  MISSING" in out
    assert "A  UNCOVERED" in out
    assert "B  covered" in out


def test_report_only_stage_prints_findings_and_exits_zero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write_project(tmp_path, extra='\n[mode]\nstage = "report-only"\n')
    code, out, _ = check(capsys, tmp_path)
    assert code == 0
    assert "FINDING uncovered-condition" in out
    assert "stage report-only: findings reported, build not failed" in out


def test_gate_is_off_without_the_table_exit_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write_project(tmp_path, config='schema_version = 1\n[project]\nname = "x"\n')
    code, out, err = check(capsys, tmp_path)
    assert code == 2
    assert "no [authz] table" in err and "riskrated.toml" in err
    assert out == ""


def test_missing_config_and_unknown_key_are_exit_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, _, err = check(capsys, tmp_path)
    assert code == 2 and "no riskrated.toml" in err
    write_project(tmp_path, extra="bogus = 1")
    code, _, err = check(capsys, tmp_path)
    assert code == 2 and "bogus" in err and "riskrated.toml" in err


def test_bad_criterion_and_unknown_subcommand_exit_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write_project(tmp_path, extra='criterion = "nonsense"')
    code, _, err = check(capsys, tmp_path)
    assert code == 2 and "criterion" in err
    code, _, err = run(capsys, "authz", "frobnicate")
    assert code == 2 and "unknown command" in err


def test_decision_glob_matching_nothing_is_a_finding(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write_project(tmp_path, tests=TESTS_FULL, extra='functions = ["authz.py::no_such_function"]')
    code, out, _ = check(capsys, tmp_path)
    assert code == 1
    assert "authz-decision-not-found" in out and "no_such_function" in out


def test_no_declared_vectors_is_one_finding_and_waivable(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write_project(tmp_path, tests="", extra='dispositions = "disp.json"')
    (tmp_path / "disp.json").write_text(json.dumps({"schema_version": 1, "dispositions": []}))
    code, out, _ = check(capsys, tmp_path)
    assert code == 1
    assert out.count(f"FINDING no-declared-vectors: {DEC}") == 1
    assert f"[disposition key `{DEC}#authz:decision`]" in out
    assert "uncovered-condition" not in out  # one finding per decision, not one per condition

    record = {
        "gap": f"{DEC}#authz:decision",
        "kind": "waived",
        "independence": "did not write the endpoint",
        "justification": "legacy endpoint, retired in Q1",
        "reviewer": "ana",
        "date": "2026-11-01",
        "expires": "2027-06-30",
        "register_row": "SEC-01",
    }
    (tmp_path / "disp.json").write_text(json.dumps({"schema_version": 1, "dispositions": [record]}))
    code, out, _ = check(capsys, tmp_path, "--json")
    # the route decision has no tests either: still failing, but the first is disposed
    data = json.loads(out)
    [dec] = [d for d in data["decisions"] if d["id"] == DEC]
    assert dec["status"] == "DISPOSED"
    assert dec["findings"][0]["status"] == "disposed"
    assert dec["findings"][0]["disposition"]["kind"] == "waived"
    assert code == 1  # the marked route function still has no declared vectors


def test_expired_orphaned_and_invalid_dispositions(tmp_path: Path) -> None:
    write_project(tmp_path, tests="", extra='dispositions = "disp.json"')
    base = {
        "kind": "waived",
        "independence": "did not write the code",
        "justification": "reviewed",
        "reviewer": "ana",
        "date": "2026-01-01",
        "expires": "2026-02-01",
        "register_row": "SEC-01",
    }
    records = [
        {**base, "gap": f"{DEC}#authz:decision"},  # expired on the injected date
        {**base, "gap": f"{DEC}#authz:Z", "expires": "2027-02-01"},  # no such gap
        {**base, "gap": f"{ROUTE_DEC}#authz:decision", "register_row": "SEC-99"},
    ]
    (tmp_path / "disp.json").write_text(json.dumps({"schema_version": 1, "dispositions": records}))
    settings, config_path, raw = load_settings(tmp_path, None)
    result = run_check(tmp_path, settings, config_path, raw, today=date(2026, 11, 12))
    codes = sorted(f.code for f in result.findings)
    assert "expired-waiver" in codes
    assert "orphaned-disposition" in codes
    assert "invalid-disposition" in codes  # register row SEC-99 does not exist
    assert not result.passed


def test_unanalyzable_decision_names_the_reason(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write_project(tmp_path, tests=TESTS_FULL, route_tests=ROUTE_TESTS)
    (tmp_path / "src/app/authz.py").write_text(
        "def can_access(" + ", ".join(f"a{i}" for i in range(14)) + "):\n"
        "    if " + " or ".join(f"a{i}" for i in range(14)) + ":\n        return 1\n    return 0\n"
    )
    code, out, _ = check(capsys, tmp_path)
    assert code == 1
    assert "authz-decision-unanalyzable" in out
    assert "condition" in out.split("not analyzable:")[1].splitlines()[0]
    assert f"{DEC}#decision" in out


def test_json_output_is_deterministic_and_has_the_diff(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write_project(tmp_path, route_tests=ROUTE_TESTS)
    _, first, _ = check(capsys, tmp_path, "--json")
    _, second, _ = check(capsys, tmp_path, "--json")
    assert first == second
    data = json.loads(first)
    assert data["schema"] == "rr-authz" and data["schema_status"] == "provisional"
    [dec] = [d for d in data["decisions"] if d["id"] == DEC]
    missing = [r["label"] for r in dec["required"] if r["missing"]]
    assert missing == ["v2"]
    assert [i["condition"] for i in dec["independence"] if not i["covered"]] == ["C"]
    assert data["passed"] is False


def test_list_is_a_listing_and_exits_zero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write_project(tmp_path, route_tests=ROUTE_TESTS)
    code, out, _ = run(capsys, "authz", "list", "--project", str(tmp_path))
    assert code == 0
    assert f"{DEC}  conditions=3 required=4 declared=3" in out
    assert "not a verdict" in out
    code, out, _ = run(capsys, "authz", "list", "--project", str(tmp_path), "--vectors")
    assert code == 0 and "required vs declared" in out


def test_tag_pinned_to_another_version_is_stale_and_does_not_count(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    tests = TESTS_FULL.replace("#v2", "#v2").replace(
        "dec:authz.py::can_access::1#v2", "dec:authz.py::can_access::1@00000000#v2"
    )
    write_project(tmp_path, tests=tests)
    code, out, _ = check(capsys, tmp_path)
    assert code == 1
    assert "declared-vector-stale" in out
    assert "v2  A=T B=F C=T -> T  MISSING" in out  # a stale claim does not count
    assert "C  UNCOVERED" in out


def test_claim_naming_a_test_that_does_not_exist(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    route_tests = ROUTE_TESTS.replace("test_delete_inactive\n", "test_not_written\n")
    write_project(tmp_path, tests=TESTS_FULL, route_tests=route_tests)
    code, out, _ = check(capsys, tmp_path)
    assert code == 1
    assert "declared-test-missing" in out
    assert "test_not_written" in out


def test_mcdc_markers_declare_required_vectors_too(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    tests = "import pytest\n\n\n" + "\n\n".join(
        f'@pytest.mark.mcdc("{DEC} v{n}")\ndef test_vector_{n}():\n    assert True\n'
        for n in (1, 2, 3, 4)
    )
    write_project(tmp_path, tests=tests)
    code, out, _ = check(capsys, tmp_path, "--json")
    [dec] = [d for d in json.loads(out)["decisions"] if d["id"] == DEC]
    assert dec["status"] == "PASS", dec["findings"]
    assert {c["source"] for c in dec["claims"]} == {"mcdc-tag"}
    assert code == 1  # the marked route function in the fixture has no vectors


def test_test_layer_uses_real_pytest_collection(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import sys

    layers = f"""
[[layers]]
name = "verification"
prefix = "pytest:"
kind = "pytest"
root = "."
command = [{json.dumps(sys.executable)}, "-m", "pytest", "-p", "no:cacheprovider"]
description = "unit tests"
"""
    cfg_extra = 'test_layer = "verification"\n'
    write_project(tmp_path, tests=TESTS_FULL, extra=cfg_extra)
    toml = tmp_path / "riskrated.toml"
    toml.write_text(toml.read_text() + layers)
    code, out, err = check(capsys, tmp_path, "--json")
    data = json.loads(out)
    assert data["test_inventory"].startswith("pytest"), data["test_inventory"]
    [dec] = [d for d in data["decisions"] if d["id"] == DEC]
    assert dec["status"] == "PASS", (dec["findings"], err)

    # a declared test that pytest does not collect is now caught (static AST would also miss it
    # here, but a test defined under a conditional would not be)
    (tmp_path / "tests/test_authz.py").write_text(
        TESTS_FULL.replace("def test_admin_allowed", "def helper_admin_allowed")
    )
    code, out, _ = check(capsys, tmp_path)
    assert code == 1 and "declared-test-missing" in out


def test_authz_check_subcommand_matches_the_gate_and_usage(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write_project(tmp_path, tests=TESTS_FULL, route_tests=ROUTE_TESTS)
    code, out, _ = run(capsys, "authz", "check", "--project", str(tmp_path))
    assert code == 0 and "gate: PASS (authz)" in out
    code, out, _ = run(capsys, "authz")
    assert code == 0 and "rr authz list" in out
