"""`rr mutation run|list` and `rr check mutation` against real traced runs (CLI level)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from riskrated.cli import main
from riskrated.decisions.scan import scan_path

from .fixture import ALLOW_ID, TESTS_FULL, toml_text, traced

KEY = f"{ALLOW_ID}#mutant:B"


def run(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str, str]:
    code = main(list(argv))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def check(capsys: pytest.CaptureFixture[str], root: Path, *extra: str) -> tuple[int, str, str]:
    return run(capsys, "check", "mutation", "--project", str(root), *extra)


def mutate(capsys: pytest.CaptureFixture[str], root: Path, *extra: str) -> tuple[int, str, str]:
    return run(capsys, "mutation", "run", "--project", str(root), *extra)


def decision_hash(root: Path) -> str:
    scan = scan_path(root / "src", root / "src")
    return next(d.source_hash for d in scan.decisions if d.id == ALLOW_ID)


def write_dispositions(root: Path, *records: dict[str, str]) -> None:
    (root / "d.json").write_text(
        json.dumps({"schema_version": 1, "dispositions": list(records)}), encoding="utf-8"
    )


def record(**over: str) -> dict[str, str]:
    base = {
        "gap": KEY,
        "kind": "waived",
        "register_row": "SEC-01",
        "reviewer": "ana",
        "date": "2026-11-01",
        "independence": "did not write it",
        "justification": "tracked in SEC-01",
        "expires": "2027-12-31",
    }
    base.update(over)
    return base


def test_no_stored_result_is_mutation_not_run(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    traced(tmp_path)
    code, out, _ = check(capsys, tmp_path)
    assert code == 1
    assert f"FINDING mutation-not-run: {ALLOW_ID}" in out
    assert "rr mutation run" in out


def test_run_then_check_reports_the_surviving_mutant(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    traced(tmp_path)
    code, out, err = mutate(capsys, tmp_path)
    assert code == 0, err
    assert f"{ALLOW_ID}: 1 killed, 1 survived" in out
    code, out, _ = check(capsys, tmp_path)
    assert code == 1
    assert "A  KILLED" in out and "B  SURVIVED" in out
    assert "kill ratio 0.50 (required 1.00)" in out
    assert f"[disposition key `{KEY}`]" in out
    assert "fresh" in out


def test_all_mutants_killed_passes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    traced(tmp_path, tests=TESTS_FULL)
    assert mutate(capsys, tmp_path)[0] == 0
    code, out, _ = check(capsys, tmp_path)
    assert code == 0, out
    assert "gate: PASS (mutation)" in out
    code, out, _ = run(capsys, "mutation", "list", "--project", str(tmp_path))
    assert code == 0 and "A  KILLED" in out and "not a verdict" in out


def test_editing_a_test_after_the_run_makes_the_result_stale(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    traced(tmp_path)
    mutate(capsys, tmp_path)
    (tmp_path / "tests/test_rules.py").write_text(TESTS_FULL, encoding="utf-8")
    code, out, _ = check(capsys, tmp_path)
    assert code == 1
    assert "FINDING mutation-stale" in out
    assert "test input tests/test_rules.py changed since the mutation run" in out
    assert "mutant-survived" not in out  # a stale result is not judged


def test_editing_the_decision_after_the_run_makes_the_result_stale(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    traced(tmp_path)
    mutate(capsys, tmp_path)
    rules = tmp_path / "src/app/rules.py"
    rules.write_text(rules.read_text().replace("active and admin", "admin and active"))
    code, out, _ = check(capsys, tmp_path)
    assert code == 1
    assert "FINDING mutation-stale" in out and "source hash" in out


def test_equivalent_mutant_disposition_needs_the_reviewed_hash(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    traced(tmp_path, toml=toml_text('dispositions = "d.json"\n'))
    mutate(capsys, tmp_path)
    good = record(
        kind="equivalent-mutant",
        equivalence_argument="`admin` is always true when `active` is: same role table",
        source_hash=decision_hash(tmp_path)[:12],
    )
    good.pop("expires")
    write_dispositions(tmp_path, good)
    code, out, _ = check(capsys, tmp_path)
    assert code == 0, out
    assert "DISPOSED mutant-survived" in out and "equivalent-mutant (ana" in out
    assert "equivalent 1" in out

    write_dispositions(tmp_path, {**good, "source_hash": "0" * 12})
    code, out, _ = check(capsys, tmp_path)
    assert code == 1
    assert "invalid-disposition" in out and "reviewed against another version" in out
    assert "FINDING mutant-survived" in out  # the survivor is not accepted


def test_waiver_expires(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    traced(tmp_path, toml=toml_text('dispositions = "d.json"\n'))
    mutate(capsys, tmp_path)
    write_dispositions(tmp_path, record())
    code, out, _ = check(capsys, tmp_path)
    assert code == 0 and "waived (ana, 2026-11-01, row SEC-01, expires 2027-12-31)" in out
    write_dispositions(tmp_path, record(expires="2026-01-01"))
    code, out, _ = check(capsys, tmp_path)
    assert code == 1 and "expired-waiver" in out


def test_disposition_for_a_mutant_that_no_longer_survives_is_an_orphan(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    traced(tmp_path, tests=TESTS_FULL, toml=toml_text('dispositions = "d.json"\n'))
    mutate(capsys, tmp_path)
    write_dispositions(tmp_path, record())
    code, out, _ = check(capsys, tmp_path)
    assert code == 1 and "orphaned-disposition" in out


def test_kill_ratio_tolerates_survivors_and_says_so(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    traced(tmp_path, toml=toml_text("kill_ratio = 0.5\n"))
    mutate(capsys, tmp_path)
    code, out, _ = check(capsys, tmp_path)
    assert code == 0, out
    assert "B  TOLERATED" in out and "kill ratio 0.50 (required 0.50)" in out
    ratios = toml_text(f'[mutation.ratios]\n"{ALLOW_ID}" = 0.9\n')
    (tmp_path / "riskrated.toml").write_text(ratios)
    code, out, _ = check(capsys, tmp_path)
    assert code == 1 and "0.50 < required 0.90" in out


def test_report_only_stage_exits_zero(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    toml = toml_text() + '\n[mode]\nstage = "report-only"\n'
    traced(tmp_path, toml=toml)
    mutate(capsys, tmp_path)
    code, out, _ = check(capsys, tmp_path)
    assert code == 0
    assert "FINDING mutant-survived" in out
    assert "stage report-only: findings reported, build not failed" in out


def test_unusable_result_file_is_a_tool_error_finding(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    run_dir = traced(tmp_path)
    mutate(capsys, tmp_path)
    [result] = (run_dir / "mutation").glob("*.json")
    result.write_text(result.read_text().replace("survived", "killed"), encoding="utf-8")
    code, out, _ = check(capsys, tmp_path)
    assert code == 1
    assert "FINDING mutation-tool-error" in out


def test_json_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    traced(tmp_path)
    mutate(capsys, tmp_path)
    code, out, _ = check(capsys, tmp_path, "--json")
    _, again, _ = check(capsys, tmp_path, "--json")
    assert out == again
    data = json.loads(out)
    assert code == 1 and data["passed"] is False and data["schema"] == "rr-mutation"
    [dec] = data["decisions"]
    assert dec["freshness"] == "fresh" and dec["kill_ratio"] == 0.5
    assert {m["condition"]: m["status"] for m in dec["mutants"]} == {
        "A": "killed",
        "B": "survived",
    }


def test_security_decisions_come_from_the_authz_table(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    toml = (
        toml_text().split("[mutation]")[0]
        + '[authz]\nsource_root = "src"\ntests = ["tests"]\n'
        + 'decision_globs = ["*/rules.py:allow"]\n\n[mutation]\nsource_root = "src"\n'
    )
    traced(tmp_path, toml=toml)
    assert mutate(capsys, tmp_path)[0] == 0
    code, out, _ = check(capsys, tmp_path)
    assert code == 1
    assert f"mutation decision {ALLOW_ID}  FAIL" in out
    assert "required by: [authz]: decision_globs: */rules.py:allow" in out
    assert "pick" not in out  # only the authorization decision is required


def test_gate_is_off_without_the_table_or_without_decisions(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    traced(tmp_path)
    config = tmp_path / "riskrated.toml"
    original = config.read_text()
    config.write_text(original.split("[mutation]")[0])
    code, _, err = check(capsys, tmp_path)
    assert code == 2 and "no [mutation] table" in err
    config.write_text(original.split("[mutation]")[0] + '[mutation]\nsource_root = "src"\n')
    code, _, err = check(capsys, tmp_path)
    assert code == 2 and "no decision is mutation-required" in err
    config.write_text(original + "bogus = 1\n")
    code, _, err = check(capsys, tmp_path)
    assert code == 2 and "bogus" in err
    config.write_text(original.replace("decisions = [", "kill_ratio = 2\ndecisions = ["))
    code, _, err = check(capsys, tmp_path)
    assert code == 2 and "between 0 and 1" in err


def test_unknown_decision_id_and_missing_evidence(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    traced(tmp_path)
    code, _, err = mutate(capsys, tmp_path, "--decision", "app/rules.py::nope::1")
    assert code == 2 and "no such decision" in err
    config = tmp_path / "riskrated.toml"
    config.write_text(toml_text().replace(ALLOW_ID, "app/rules.py::nope::1"))
    code, out, _ = check(capsys, tmp_path)
    assert code == 1 and "mutation-decision-not-found" in out


def test_run_refuses_a_tree_that_changed_since_the_trace_run(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    traced(tmp_path)
    (tmp_path / "tests/test_rules.py").write_text(TESTS_FULL, encoding="utf-8")
    code, _, err = mutate(capsys, tmp_path)
    assert code == 2
    assert "changed since the run" in err and "run `rr trace run` first" in err


def test_subcommand_forms_and_usage(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    traced(tmp_path, tests=TESTS_FULL)
    mutate(capsys, tmp_path)
    code, out, _ = run(capsys, "mutation", "check", "--project", str(tmp_path))
    assert code == 0 and "gate: PASS (mutation)" in out
    code, out, _ = run(capsys, "mutation")
    assert code == 0 and "rr mutation run" in out
    code, _, err = run(capsys, "mutation", "frobnicate")
    assert code == 2 and "unknown command" in err
