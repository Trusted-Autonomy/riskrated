"""Dynamic mapping, determinism, fail-closed behaviour and CLI wiring."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from riskrated.cli import main as rr_main
from riskrated.mapping.cli import JSON_NAME, MD_NAME, PATCH_NAME

from .conftest import MapRun, run_map
from .fixture_project import write_project

P = "tests/test_pricing.py::"
A = "tests/test_api.py::"
M = "tests/test_misc.py::"


@pytest.fixture(scope="module")
def dynamic_run(project: Path, tmp_path_factory: pytest.TempPathFactory) -> MapRun:
    pytest.importorskip("coverage")
    return run_map(project, tmp_path_factory.mktemp("out-dyn"), "--dynamic", "--suggest")


def dyn_rows(run: MapRun, nodeid: str) -> dict[str, tuple[int, int]]:
    dyn = run.test(nodeid)["dynamic"]
    return {r["row"]: (r["lines"], r["of"]) for r in dyn["rows"]}


def test_dynamic_run_records_per_test_executed_lines(dynamic_run: MapRun) -> None:
    assert dynamic_run.rc == 0, dynamic_run.doc["failures"]
    assert dyn_rows(dynamic_run, f"{P}test_total")["FIN-01"] == (2, 2)
    assert dyn_rows(dynamic_run, f"{P}test_cart_total")["FIN-04"] == (1, 1)
    assert dynamic_run.test(f"{P}test_total")["dynamic"]["state"] == "passed"
    assert dynamic_run.doc["summary"]["tests_dynamic_link"] >= 4


def test_patched_out_code_does_not_execute(dynamic_run: MapRun) -> None:
    assert dyn_rows(dynamic_run, f"{M}test_patched_total") == {}


def test_setup_phase_lines_are_not_credited_to_the_test_body(dynamic_run: MapRun) -> None:
    # compute_total runs inside a fixture here; only the call phase counts
    assert "FIN-01" not in dyn_rows(dynamic_run, f"{P}test_uses_total_fixture")


def test_stub_client_route_test_is_suspect_dynamically(dynamic_run: MapRun) -> None:
    """The static route-match is real, but the stub client never ran the handler."""
    cit = dynamic_run.row("FIN-02")["citations"]
    by = {c["entry"]: c["verdict"] for c in cit}
    assert by["pytest:tests/test_api.py::test_create_order_route"] == "suspect-dynamic"
    assert dynamic_run.row("FIN-02")["discovered"]["dynamic"] == []


def test_dynamic_confirms_a_cited_test(dynamic_run: MapRun) -> None:
    assert dynamic_run.row("FIN-01")["citations"][0]["verdict"] == "confirmed-dynamic"


def test_dynamic_decision_scope_is_labelled_line_level(dynamic_run: MapRun) -> None:
    assert "line-level" in dynamic_run.md
    assert "MC/DC" in dynamic_run.md


def test_dynamic_run_never_writes_to_the_project(dynamic_run: MapRun) -> None:
    assert not list(dynamic_run.root.rglob(".coverage*"))
    assert not list(dynamic_run.root.rglob("__pycache__"))


# ---------------------------------------------------------------- determinism


def test_two_runs_are_byte_identical(project: Path, tmp_path: Path) -> None:
    a = run_map(project, tmp_path / "a", "--suggest")
    b = run_map(project, tmp_path / "b", "--suggest")
    for name in (JSON_NAME, MD_NAME, PATCH_NAME):
        assert (tmp_path / "a" / name).read_bytes() == (tmp_path / "b" / name).read_bytes()
    assert a.rc == b.rc == 0


def test_two_dynamic_runs_are_byte_identical(project: Path, tmp_path: Path) -> None:
    pytest.importorskip("coverage")
    run_map(project, tmp_path / "a", "--dynamic", "--suggest")
    run_map(project, tmp_path / "b", "--dynamic", "--suggest")
    for name in (JSON_NAME, MD_NAME, PATCH_NAME):
        assert (tmp_path / "a" / name).read_bytes() == (tmp_path / "b" / name).read_bytes()


# ---------------------------------------------------------------- fail closed


def test_syntax_error_in_source_fails_closed(tmp_path: Path) -> None:
    root = tmp_path / "p"
    write_project(root, {"src/shop/broken.py": "def oops(:\n"})
    run = run_map(root, tmp_path / "out")
    assert run.rc == 1
    assert [f["file"] for f in run.doc["failures"]["parse"]] == ["src/shop/broken.py"]
    assert "src/shop/broken.py" in run.md


def test_syntax_error_in_a_test_file_fails_closed(tmp_path: Path) -> None:
    root = tmp_path / "p"
    write_project(root, {"tests/test_bad.py": "def test_x(:\n"})
    run = run_map(root, tmp_path / "out")
    assert run.rc == 1
    assert run.doc["failures"]["collection"] or run.doc["failures"]["parse"]
    assert any("test_bad" in str(v) for v in run.doc["failures"].values())


def test_unparsable_implementation_file_is_reported_per_row(tmp_path: Path) -> None:
    root = tmp_path / "p"
    write_project(root, {"src/shop/refund.py": "def refund(:\n"})
    run = run_map(root, tmp_path / "out")
    assert run.rc == 1
    impl = run.row("FIN-03")["implementation"][0]
    assert impl["status"] != "resolved"
    assert "no-mappable-implementation" in run.row("FIN-03")["flags"]


def test_failing_manifest_command_fails_closed(tmp_path: Path) -> None:
    root = tmp_path / "p"
    write_project(root)
    cfg = root / "riskrated.toml"
    cfg.write_text(
        cfg.read_text(encoding="utf-8").replace("print('checkout_flow')", "raise SystemExit(3)"),
        encoding="utf-8",
    )
    run = run_map(root, tmp_path / "out")
    assert run.rc == 1
    assert run.doc["failures"]["scenarios"]


def test_fail_on_suspect_turns_findings_into_exit_1(project: Path, tmp_path: Path) -> None:
    assert run_map(project, tmp_path / "a").rc == 0
    assert run_map(project, tmp_path / "b", "--fail-on-suspect").rc == 1


def test_bad_config_is_exit_2(tmp_path: Path) -> None:
    from riskrated.mapping.cli import main

    assert main(["--config", str(tmp_path / "missing.toml"), "--quiet"]) == 2


# ---------------------------------------------------------------- CLI wiring + suggestions


def test_rr_dispatches_to_map(capsys: pytest.CaptureFixture[str]) -> None:
    assert rr_main(["map", "--help"]) == 0
    out = capsys.readouterr().out
    assert "--dynamic" in out and "--suggest" in out


def test_patch_applies_cleanly_and_stays_a_valid_register(
    static_run: MapRun, tmp_path: Path
) -> None:
    patch = shutil.which("patch")
    if patch is None:
        pytest.skip("patch(1) not available")
    copy = tmp_path / "copy"
    (copy / "vv").mkdir(parents=True)
    src = static_run.root / "vv" / "risk_register.yaml"
    shutil.copy(src, copy / "vv" / "risk_register.yaml")
    (tmp_path / "x.patch").write_text(static_run.patch, encoding="utf-8")
    done = subprocess.run(
        [patch, "-p1", "-i", str(tmp_path / "x.patch")], cwd=copy, capture_output=True, text=True
    )
    assert done.returncode == 0, done.stdout + done.stderr
    from riskrated.register import load_register

    before = load_register(src, "legacy-v0")
    after = load_register(copy / "vv" / "risk_register.yaml", "legacy-v0")
    gained = {
        r.id: set(r.covering_tests)
        - set(next(b for b in before.rows if b.id == r.id).covering_tests)
        for r in after.rows
    }
    added = {(row, entry) for row, entries in gained.items() for entry in entries}
    proposed = {(p["row"], p["entry"]) for p in static_run.doc["proposals"]}
    assert added and added <= proposed
    assert ("FIN-04", "pytest:tests/test_pricing.py::test_cart_total") in added


def test_row_executed_by_most_tests_is_flagged_ubiquitous(
    project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pytest.importorskip("coverage")
    from riskrated.mapping import rowmap

    monkeypatch.setattr(rowmap, "UBIQUITY_MIN_TESTS", 3)
    monkeypatch.setattr(rowmap, "UBIQUITY_SHARE", 0.2)
    run = run_map(project, tmp_path / "u", "--dynamic")
    assert "dynamic-ubiquitous" in run.row("OPS-01")["flags"]
    assert "dynamic-ubiquitous" not in run.row("FIN-03")["flags"]
