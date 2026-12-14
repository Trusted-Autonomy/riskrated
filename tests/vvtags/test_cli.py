"""`rr vv ...` and `rr check vv`: exit codes, formats, the harness parity mode."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from riskrated.cli import main as rr_main
from riskrated.decisions import analyzer_python as ap
from riskrated.decisions.engine import analyze_decision
from riskrated.decisions.lockfile import build_entry
from riskrated.vvtags.cli import main as vv_main
from tests.vvtags.conftest import Build

H = "# " + "vv:"
S = "// " + "vv:"
FIXTURES = Path(__file__).resolve().parent / "fixtures"
HARNESS = FIXTURES / "harness.json"


def test_check_exit_codes_and_text(project: Build, capsys: pytest.CaptureFixture[str]) -> None:
    cfg = project()
    assert vv_main(["check", "--config", str(cfg)]) == 0
    assert "0 error(s)" in capsys.readouterr().out
    bad = project(f"{H} row:NOPE\ndef test_a():\n    pass\n")
    assert vv_main(["check", "--config", str(bad)]) == 1
    out = capsys.readouterr().out
    assert "unresolved-id" in out and "tests/test_shop.py:1:7" in out


def test_rr_check_vv_and_rr_vv_are_wired_into_the_main_cli(
    project: Build, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = project()
    assert rr_main(["check", "vv", "--config", str(cfg)]) == 0
    assert "rr vv check:" in capsys.readouterr().out
    assert rr_main(["vv", "check", "--config", str(cfg), "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["schema"] == "rr-vv-check"


def test_json_and_markdown_output_are_deterministic(
    project: Build, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = project(f"{H} row:NOPE\ndef test_a():\n    pass\n")
    out1, out2 = tmp_path / "a.json", tmp_path / "b.json"
    assert vv_main(["check", "--config", str(cfg), "--format", "json", "--out", str(out1)]) == 1
    assert vv_main(["check", "--config", str(cfg), "--format", "json", "--out", str(out2)]) == 1
    assert out1.read_text() == out2.read_text()
    doc = json.loads(out1.read_text())
    assert doc["schema"] == "rr-vv-check"
    assert [f["code"] for f in doc["findings"]] == ["unresolved-id"]
    md = tmp_path / "r.md"
    vv_main(["check", "--config", str(cfg), "--format", "md", "--out", str(md)])
    text = md.read_text()
    assert "Nothing here is a compliance, certification or regulatory statement" in text
    capsys.readouterr()


def test_fail_on_warn_turns_a_suspect_into_a_failure(project: Build) -> None:
    tests = (
        "from shop.pricing import compute_total\n\n\n"
        f"{H} row:AUD-01\ndef test_a():\n    compute_total([1])\n"
    )
    cfg = project(tests)
    assert vv_main(["check", "--config", str(cfg)]) == 0
    assert vv_main(["check", "--config", str(cfg), "--fail-on", "warn"]) == 1
    assert vv_main(["check", "--config", str(cfg), "--no-reach", "--fail-on", "warn"]) == 0


def test_scan_lists_tags_and_fails_on_tag_errors(
    project: Build, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = project()
    assert vv_main(["scan", "--config", str(cfg)]) == 0
    out = capsys.readouterr().out
    assert "tests/test_shop.py:5:1  row:FIN-01  [test test_total]" in out
    cfg = project(f"{H} nonsense id\ndef test_a():\n    pass\n")
    assert vv_main(["scan", "--config", str(cfg), "--json"]) == 1
    doc = json.loads(capsys.readouterr().out)
    assert doc["problems"][0]["code"] == "malformed-id"


def test_tool_errors_exit_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert vv_main(["compare", str(tmp_path / "missing.json"), "--lock", "x.json"]) == 2
    assert vv_main(["bogus"]) == 2
    (tmp_path / "riskrated.toml").write_text("schema_version = 1\n[vv]\nbogus = 1\n")
    assert vv_main(["check", "--config", str(tmp_path / "riskrated.toml")]) == 2
    capsys.readouterr()


def _golden_lock(tmp_path: Path) -> Path:
    from riskrated.decisions.engine import Config as EngineConfig
    from riskrated.decisions.lockfile import build_lock, dumps
    from tests.decisions.test_golden import GATE_AND, GATE_OR, SCOPE3

    analyses = []
    for source, path in ((GATE_AND, "gate_and.py"), (GATE_OR, "gate_or.py"), (SCOPE3, "scope3.py")):
        (d,) = ap.extract(source, path)
        analyses.append(analyze_decision(d))
    assert build_entry(analyses[0])["id"] == "gate_and.py::f::1"
    lock = tmp_path / "lock.json"
    lock.write_text(dumps(build_lock(analyses, EngineConfig(), [])), encoding="utf-8")
    return lock


def test_compare_golden_decisions(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    lock = _golden_lock(tmp_path)
    assert vv_main(["compare", str(HARNESS), "--lock", str(lock), "--root", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "GATE-AND" in out and "GATE-OR" in out and "SCOPE-3" in out
    rc = vv_main(
        ["compare", str(HARNESS), "--lock", str(lock), "--root", str(tmp_path), "--format", "json"]
    )
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["format"] == "rr-vv-compare/1"
    assert doc["counts"]["disagree"] == 0 and doc["counts"]["unmatched"] == 0


def test_compare_bind_and_strict(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    lock = _golden_lock(tmp_path)
    harness = json.loads(HARNESS.read_text())
    harness["decisions"] = harness["decisions"][:1]
    # now an OR: matches gate_or, not the lock of GATE-AND
    harness["decisions"][0]["truth_table"] = "0111"
    hp = tmp_path / "h.json"
    hp.write_text(json.dumps(harness))
    args = ["compare", str(hp), "--lock", str(lock), "--root", str(tmp_path)]
    assert vv_main([*args, "--bind", "GATE-AND=gate_and.py::f::1"]) == 1  # different function
    capsys.readouterr()


def test_trace_parity_mode_matches_the_harness_output_lines(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    spec = tmp_path / "spec.md"
    spec.write_text("### Invariants\n- **P1, rule.** t\n- **P2, other.** t\n")
    scope = tmp_path / "scope.txt"
    scope.write_text("P1\nP2\nP9\n")
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.rs").write_text(f"{S} P1, P77\n#[test]\nfn a() {{}}\n{S} P2\nfn helper() {{}}\n")
    rc = vv_main(["trace", "--spec", str(spec), "--scope", str(scope), "--root", str(src)])
    out = capsys.readouterr().out.splitlines()
    assert rc == 1
    assert (
        out[0] == "vv-trace: 2 spec ids, 0 plan ids, 3 in scope, 2 tagged, 1 source files scanned"
    )
    assert out[1].startswith("UNCOVERED P2:")
    assert any(line.startswith("DEAD P77:") for line in out)
    assert any(line.startswith("UNKNOWN-SCOPE P9:") for line in out)
    assert any(line.startswith("DETACHED ") and "a.rs:4:" in line for line in out)


def _module_lock(tmp_path: Path) -> Path:
    """A lock over two small invented modules, one holding the AND and OR gates, one the scope."""
    from riskrated.decisions.engine import Config as EngineConfig
    from riskrated.decisions.lockfile import build_lock, dumps

    sources = {
        "access.py": (
            "def gate_and(owner, caller):\n"
            "    if owner is not None and owner != caller:\n"
            "        raise PermissionError('not found')\n\n\n"
            "def gate_or(user):\n"
            '    if user is None or user.state != "enabled":\n'
            '        raise PermissionError("user is disabled")\n'
        ),
        "rules.py": (
            "def scope_three(rule, req):\n"
            '    if rule.scope and rule.scope != "*" and rule.scope != req.scope:\n'
            "        pass\n"
        ),
    }
    analyses = [
        analyze_decision(d) for path, src in sources.items() for d in ap.extract(src, path)
    ]
    lock = tmp_path / "module-lock.json"
    lock.write_text(dumps(build_lock(analyses, EngineConfig(), [])), encoding="utf-8")
    return lock


def test_compare_module_lock_without_bindings(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    lock = _module_lock(tmp_path)
    assert vv_main(["compare", str(HARNESS), "--lock", str(lock), "--root", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "0 disagree, 0 unmatched" in out
    assert "GATE-AND <-> access.py::gate_and::1 (matched by table)" in out
    assert "SCOPE-3 <-> rules.py::scope_three::1 (matched by table)" in out


def test_compare_negative_control_disagrees(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    lock = _module_lock(tmp_path)
    control = FIXTURES / "harness-negative-control.json"
    args = ["compare", str(control), "--lock", str(lock), "--root", str(tmp_path)]
    binds = [
        "--bind", "GATE-OR-WRONG-OPERATOR=access.py::gate_or::1",
        "--bind", "GATE-AND-MISSING-ROW=access.py::gate_and::1",
    ]  # fmt: skip
    assert vv_main([*args, *binds]) == 1
    out = capsys.readouterr().out
    assert "different-function" in out
    assert "harness-condition-without-pair" in out


def test_trace_clean_prints_the_harness_clean_line(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    spec = tmp_path / "spec.md"
    spec.write_text("### Invariants\n- **P1, rule.** t\n")
    scope = tmp_path / "scope.txt"
    scope.write_text("P1\n")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.rs").write_text(f"{S} P1\n#[test]\nfn a() {{}}\n")
    args = ["trace", "--spec", str(spec), "--scope", str(scope), "--root", str(tmp_path / "src")]
    assert vv_main(args) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[-1] == "vv-trace: clean"
