"""T13: `rr scan --impact <ref>` on a real temporary git repository."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from riskrated.cli import main as rr_main
from riskrated.decisions.impact import STALE_MARKER_DEFAULT, remaining_stale

GATE = (
    "LIMIT = 3\n"
    "\n"
    "\n"
    "def gate(account, tok):\n"
    "    if account is None or account.status != 'active':\n"
    "        raise ValueError\n"
    "    return LIMIT\n"
    "\n"
    "\n"
    "def other(x):\n"
    "    return x\n"
)
BILLING = "def bill(x, y):\n    if x and y:\n        return 1\n    return 0\n"
REGISTER = """\
- id: SEC-1
  score: 20
  implementation: ["src/pkg/auth/gate.py::gate"]
  covering_tests: ["pytest:tests/test_gate.py::test_a", "functional:gate_flow"]
- id: FIN-1
  score: 12
  implementation: ["src/pkg/billing.py"]
  covering_tests: ["pytest:tests/test_bill.py::test_b"]
- id: OPS-1
  score: 8
  implementation: ["src/pkg/auth/gate.py::other"]
  covering_tests: ["pytest:tests/test_other.py::test_o"]
"""


def git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, check=True
    ).stdout


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    pkg = tmp_path / "src" / "pkg"
    (pkg / "auth").mkdir(parents=True)
    (pkg / "auth" / "gate.py").write_text(GATE, encoding="utf-8")
    (pkg / "billing.py").write_text(BILLING, encoding="utf-8")
    (pkg / "unlisted.py").write_text("def z(a, b):\n    return a or b\n", encoding="utf-8")
    (tmp_path / "tests").mkdir()
    for name in ("test_gate.py", "test_bill.py", "test_other.py"):
        (tmp_path / "tests" / name).write_text("def test_x():\n    pass\n", encoding="utf-8")
    (tmp_path / "register.yaml").write_text(REGISTER, encoding="utf-8")
    git(tmp_path, "init", "-q", "-b", "main")
    git(tmp_path, "config", "user.email", "t@example.invalid")
    git(tmp_path, "config", "user.name", "T")
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-q", "-m", "base")
    return tmp_path


def impact(repo: Path, ref: str = "HEAD", *extra: str, fmt: str = "json") -> tuple[int, str]:
    import contextlib
    import io

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = rr_main(
            [
                "scan",
                "--impact",
                ref,
                str(repo / "src" / "pkg"),
                "--register",
                str(repo / "register.yaml"),
                "--repo-root",
                str(repo),
                "--format",
                fmt,
                *extra,
            ]
        )
    return code, buf.getvalue()


def report(out: str) -> dict:  # type: ignore[type-arg]
    return json.loads(out[: out.rindex("}") + 1])


def rows_of(rep: dict) -> dict[str, dict]:  # type: ignore[type-arg]
    return {r["id"]: r for r in rep["rows"]}


def edit(repo: Path, rel: str, old: str, new: str) -> None:
    path = repo / rel
    path.write_text(path.read_text(encoding="utf-8").replace(old, new), encoding="utf-8")


def test_no_change_means_no_impact(repo: Path) -> None:
    code, out = impact(repo, "HEAD", "--no-marker")
    assert code == 0 and report(out)["rows"] == []


def test_non_decision_edit_inside_an_implementation_function_marks_the_row_stale(
    repo: Path,
) -> None:
    edit(repo, "src/pkg/auth/gate.py", "return LIMIT", "return LIMIT + 1")
    code, out = impact(repo)
    rep = report(out)
    row = rows_of(rep)["SEC-1"]
    assert code == 1 and row["stale"] and row["decision_changes"] == []
    assert "edit inside `gate` in src/pkg/auth/gate.py" in row["reasons"]
    assert any("non-decision edit" in r for r in row["reasons"])
    assert row["evidence_to_rerun"] == [
        "pytest:tests/test_gate.py::test_a",
        "functional:gate_flow",
    ]
    assert "pytest:tests/test_gate.py::test_a" in rep["stale_evidence"]
    marker = json.loads((repo / STALE_MARKER_DEFAULT).read_text(encoding="utf-8"))
    assert marker["rows"]["SEC-1"]["evidence"] == sorted(row["evidence_to_rerun"])
    assert "SEC-1" in marker["rows"]


def test_a_decision_edit_is_named_in_the_impact(repo: Path) -> None:
    edit(repo, "src/pkg/auth/gate.py", "is None or", "is not None or")
    _, out = impact(repo, "HEAD", "--no-marker")
    row = rows_of(report(out))["SEC-1"]
    assert row["decision_changes"] == ["changed auth/gate.py::gate::1"]
    assert not any("non-decision" in r for r in row["reasons"])


def test_a_scan_exclude_hides_the_decision_diff_but_the_cited_file_still_stales_the_row(
    repo: Path,
) -> None:
    (repo / "src" / "pkg" / "riskrated.toml").write_text(
        '[scan]\nexclude = ["auth/*.py"]\n', encoding="utf-8"
    )
    edit(repo, "src/pkg/auth/gate.py", "is None or", "is not None or")
    _, out = impact(repo, "HEAD", "--no-marker")
    row = rows_of(report(out))["SEC-1"]
    assert row["decision_changes"] == []  # `rr scan` does not read this file
    assert row["stale"]


def test_edit_elsewhere_in_the_file_is_stale_unless_narrow(repo: Path) -> None:
    edit(repo, "src/pkg/auth/gate.py", "return x", "return x + 1")
    code, out = impact(repo, "HEAD", "--no-marker")
    rows = rows_of(report(out))
    assert rows["OPS-1"]["stale"] and "edit inside `other`" in rows["OPS-1"]["reasons"][0]
    sec = rows["SEC-1"]
    assert sec["stale"] and "edit elsewhere" in sec["reasons"][0] and code == 1
    code, out = impact(repo, "HEAD", "--no-marker", "--narrow")
    rows = rows_of(report(out))
    assert rows["SEC-1"]["stale"] is False and rows["OPS-1"]["stale"] is True


def test_module_level_edit_stales_function_rows_of_that_file(repo: Path) -> None:
    edit(repo, "src/pkg/auth/gate.py", "LIMIT = 3", "LIMIT = 4")
    _, out = impact(repo, "HEAD", "--no-marker", "--narrow")
    rows = rows_of(report(out))
    assert rows["SEC-1"]["stale"] and "module-level edit" in rows["SEC-1"]["reasons"][0]
    assert rows["OPS-1"]["stale"]


def test_removed_function_is_reported(repo: Path) -> None:
    (repo / "src/pkg/auth/gate.py").write_text(
        "LIMIT = 3\n\n\ndef other(x):\n    return x\n", encoding="utf-8"
    )
    _, out = impact(repo, "HEAD", "--no-marker", "--narrow")
    sec = rows_of(report(out))["SEC-1"]
    assert sec["stale"] and any("removed or renamed" in r for r in sec["reasons"])
    assert sec["decision_changes"] == ["removed auth/gate.py::gate::1"]


def test_file_level_reference_and_covering_test_changes(repo: Path) -> None:
    edit(repo, "src/pkg/billing.py", "return 1", "return 2")
    (repo / "tests" / "test_other.py").write_text("def test_x():\n    assert 1\n", encoding="utf-8")
    _, out = impact(repo, "HEAD", "--no-marker")
    rows = rows_of(report(out))
    assert "implementation file changed: src/pkg/billing.py" in rows["FIN-1"]["reasons"]
    assert "covering test file changed: tests/test_other.py" in rows["OPS-1"]["reasons"]
    assert "SEC-1" not in rows


def test_changes_no_row_lists_are_listed_not_hidden(repo: Path) -> None:
    edit(repo, "src/pkg/unlisted.py", "a or b", "a and b")
    code, out = impact(repo, "HEAD", "--no-marker")
    rep = report(out)
    assert code == 0 and rep["rows"] == []
    assert rep["changed_files_no_row_lists"] == ["src/pkg/unlisted.py"]


def test_blank_line_only_changes_are_ignored(repo: Path) -> None:
    edit(repo, "src/pkg/auth/gate.py", "    return LIMIT\n", "    return LIMIT\n\n")
    code, out = impact(repo, "HEAD", "--no-marker")
    assert code == 0 and report(out)["rows"] == []


def test_committed_ranges_work_like_a_pull_request(repo: Path) -> None:
    git(repo, "checkout", "-q", "-b", "feature")
    edit(repo, "src/pkg/billing.py", "return 1", "return 2")
    git(repo, "commit", "-qam", "feature change")
    git(repo, "checkout", "-q", "main")
    edit(repo, "src/pkg/auth/gate.py", "return LIMIT", "return LIMIT + 1")
    git(repo, "commit", "-qam", "main moved on")
    _, out = impact(repo, "main...feature", "--no-marker")
    assert list(rows_of(report(out))) == ["FIN-1"]  # merge-base diff: only the feature's change
    _, out = impact(repo, "main..feature", "--no-marker")
    assert set(rows_of(report(out))) == {"FIN-1", "SEC-1", "OPS-1"}  # also sees main's own edit


def test_text_report_lists_reasons_and_evidence(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    edit(repo, "src/pkg/auth/gate.py", "return LIMIT", "return LIMIT + 1")
    code, out = impact(repo, "HEAD", "--no-marker", fmt="text")
    assert code == 1
    assert "row SEC-1 (score 20, CRITICAL): STALE" in out
    assert "evidence stale until re-run: pytest:tests/test_gate.py::test_a" in out


def test_impact_without_a_register_is_a_config_error(repo: Path) -> None:
    assert rr_main(["scan", "--impact", "HEAD", str(repo / "src" / "pkg")]) == 2


def test_bad_ref_is_a_config_error(repo: Path) -> None:
    code, _ = impact(repo, "no-such-ref")
    assert code == 2


def test_stale_marker_stays_until_a_newer_passing_run_record(repo: Path) -> None:
    edit(repo, "src/pkg/auth/gate.py", "return LIMIT", "return LIMIT + 1")
    assert impact(repo)[0] == 1
    marker = repo / STALE_MARKER_DEFAULT
    record = repo / ".riskrated" / "run-record.json"
    rows, why = remaining_stale(marker, record)
    assert "SEC-1" in rows and "no run record" in why

    def write(started: str, status: str) -> None:
        record.write_text(
            json.dumps({"started_at": started, "layers": [{"name": "unit", "status": status}]}),
            encoding="utf-8",
        )

    write("2000-01-01T00:00:00Z", "passed")
    rows, why = remaining_stale(marker, record)
    assert rows and "not newer" in why
    write("2999-01-01T00:00:00Z", "failed")
    rows, why = remaining_stale(marker, record)
    assert rows and "did not pass" in why
    write("2999-01-01T00:00:00Z", "passed")
    rows, why = remaining_stale(marker, record)
    assert rows == {} and "cleared" in why


def test_stale_status_command_exit_codes(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    edit(repo, "src/pkg/auth/gate.py", "return LIMIT", "return LIMIT + 1")
    assert impact(repo)[0] == 1
    marker = str(repo / STALE_MARKER_DEFAULT)
    record = repo / "rec.json"
    args = ["scan", "--stale-status", "--marker", marker, "--run-record", str(record)]
    capsys.readouterr()
    assert rr_main(args) == 1
    assert "STALE evidence remains for 2 row(s)" in capsys.readouterr().out
    record.write_text(
        json.dumps({"started_at": "2999-01-01T00:00:00Z", "layers": [{"status": "passed"}]}),
        encoding="utf-8",
    )
    assert rr_main(args) == 0


def test_marker_accumulates_across_runs(repo: Path) -> None:
    edit(repo, "src/pkg/auth/gate.py", "return LIMIT", "return LIMIT + 1")
    impact(repo)
    edit(repo, "src/pkg/billing.py", "return 1", "return 2")
    impact(repo)
    marker = json.loads((repo / STALE_MARKER_DEFAULT).read_text(encoding="utf-8"))
    assert {"SEC-1", "FIN-1"} <= set(marker["rows"])
