"""Regression tests for the independent review of the tracing package (E3, E4, E5, E8, items 9, P3).

Each test fails on the code before the fix: probes callable from test code (E3), writes through
symlinks into the target tree (E4), lock paths that leave the source root (E5), evidence that stays
green after a helper module changed (E8), absolute local paths inside the evidence (item 9), and
`rr trace report` re-stating a PASS for a changed tree (P3).
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

import pytest

from riskrated import cli as top_cli
from riskrated.decisions.lockfile import LockError, check_entry_path, loads
from riskrated.tracing import evidence as ev
from riskrated.tracing import sandbox as sb
from riskrated.tracing.runner import RunnerError, resolve_targets

from .fixture_project import (
    ALLOW_ID,
    PICK_ID,
    TESTS_FULL,
    trace,
    without,
    write_project,
)
from .test_e2e_faults import clone, red_run, reevaluate, result_for, traced_file, why  # noqa: F401

# --------------------------------------------------------------------------------------------
# Blocker 1 / E3: test code must not be able to author evidence
# --------------------------------------------------------------------------------------------

FORGER = """\
import builtins

import pytest

_rt = getattr(builtins, "__rr_rt__", None)


def _forge(k, seq, out):
    if _rt is None:  # plain run: nothing to forge with, the test passes either way
        return
    for pos, val in seq:
        _rt.cb(k, pos, val)
    _rt.ob(k, out)


@pytest.mark.req("REQ-1")
def test_forged_allow_tt():
    _forge(0, [(0, True), (1, True)], True)


@pytest.mark.req("REQ-1")
def test_forged_allow_fu():
    _forge(0, [(0, False)], False)


@pytest.mark.req("REQ-1")
def test_forged_allow_tf():
    _forge(0, [(0, True), (1, False)], False)


@pytest.mark.req("REQ-1")
def test_forged_pick_a():
    _forge(1, [(0, True)], True)


@pytest.mark.req("REQ-1")
def test_forged_pick_btc():
    _forge(1, [(0, False), (1, True), (2, True)], True)


@pytest.mark.req("REQ-1")
def test_forged_pick_btf():
    _forge(1, [(0, False), (1, True), (2, False)], False)


@pytest.mark.req("REQ-1")
def test_forged_pick_ff():
    _forge(1, [(0, False), (1, False)], False)
"""


def test_e3_tests_that_only_call_the_runtime_fail_the_gate(tmp_path: Path) -> None:
    """Seven tagged tests import nothing from the target; they forge every needed vector."""
    lock = write_project(tmp_path, tests=FORGER)
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed
    assert any(
        "probe call(s) came from code that is not the instrumented decision" in f
        for f in gate.findings
    )
    for did in (ALLOW_ID, PICK_ID):
        res = result_for(gate, did)
        assert res.status == "FAIL"
        assert "never loaded from the sandbox copy" in why(gate, did)
        assert res.trace is not None and res.trace.evaluations == 0  # nothing was accepted


def test_e3_forged_vector_cannot_complete_a_pair_for_a_real_import(tmp_path: Path) -> None:
    """The real tests lack the B pair of `allow`; a forged TF vector must not supply it."""
    tests = (
        without(TESTS_FULL, "test_allow_not_admin") + "\n\n" + FORGER.split("import pytest\n", 1)[1]
    )
    tests = tests.replace("_rt = getattr", "import builtins\n_rt = getattr", 1)
    lock = write_project(tmp_path, tests=tests)
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed
    assert result_for(gate, ALLOW_ID).status == "FAIL"
    assert any("not the instrumented decision" in f for f in gate.findings)
    trace_res = result_for(gate, ALLOW_ID).trace
    assert trace_res is not None
    assert [c.condition for c in trace_res.conditions if c.status == "MISSING"] == ["B"]


def test_e3_importing_the_runtime_module_directly_is_impossible(tmp_path: Path) -> None:
    tests = (
        "import riskrated_trace_runtime\n\n\ndef test_x():\n    assert riskrated_trace_runtime\n"
    )
    lock = write_project(tmp_path, tests=tests)
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed
    assert result_for(gate, ALLOW_ID).status == "FAIL"


def test_e3_plain_run_has_no_runtime(tmp_path: Path) -> None:
    probe = (
        "import builtins\n\n\ndef test_runtime_absent_in_plain_run():\n"
        "    import os\n"
        "    assert os.environ['RR_TRACE_MODE'] in {'plain', 'trace'}\n"
        "    if os.environ['RR_TRACE_MODE'] == 'plain':\n"
        "        assert not hasattr(builtins, '__rr_rt__')\n"
    )
    lock = write_project(tmp_path, tests=TESTS_FULL, extra={"tests/test_probe.py": probe})
    run_dir, gate = trace(tmp_path, lock, flake_reruns=0)
    assert gate.passed, gate.findings
    plain = json.loads(
        next((run_dir / ev.TRACE_DIR).glob("process-plain-*.json")).read_text(encoding="utf-8")
    )
    result = plain["results"]["tests/test_probe.py::test_runtime_absent_in_plain_run"]
    assert result["phases"]["call"] == "passed"


def test_e3_evaluations_without_a_loaded_instrumented_file_are_not_trusted(
    red_run: tuple[Path, Path],  # noqa: F811
    tmp_path: Path,
) -> None:
    root, run_dir = clone(red_run, tmp_path)
    path = traced_file(run_dir)
    data = json.loads(path.read_text(encoding="utf-8"))
    assert "src/app/rules.py" in data["loaded_files"]
    data["loaded_files"] = []
    data["binding"] = ev.process_binding(data)
    path.write_text(json.dumps(data, indent=1), encoding="utf-8")
    record_path = run_dir / ev.RECORD_FILE
    record = json.loads(record_path.read_text(encoding="utf-8"))
    record["runs"]["traced"]["files"][path.name] = ev.sha256_file(path)
    record_path.write_text(json.dumps(record, indent=1), encoding="utf-8")
    gate = reevaluate(root, run_dir)
    assert not gate.passed
    text = why(gate, ALLOW_ID)
    assert "never loaded from the sandbox copy, yet" in text and "not trusted" in text


# --------------------------------------------------------------------------------------------
# Blocker 2 / E4: symlinks must never carry a write out of the sandbox
# --------------------------------------------------------------------------------------------


def test_e4_symlinked_source_is_not_written_through(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    lock = write_project(root)
    outside = tmp_path / "outside" / "rules.py"
    outside.parent.mkdir()
    link = root / "src" / "app" / "rules.py"
    shutil.move(link, outside)
    link.symlink_to(outside)  # absolute link out of the project
    before = outside.read_bytes()
    trace(root, lock, flake_reruns=0)
    assert outside.read_bytes() == before
    assert "__rr_rt__" not in outside.read_text(encoding="utf-8")


def test_e4_symlinked_directory_leaving_the_project_is_refused(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    lock = write_project(root)
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (outside / "x.py").write_text("X = 1\n", encoding="utf-8")
    (root / "src" / "app" / "ext").symlink_to(outside, target_is_directory=True)
    with pytest.raises(RunnerError, match="outside the project"):
        trace(root, lock, flake_reruns=0)
    assert (outside / "x.py").read_text(encoding="utf-8") == "X = 1\n"


def test_e4_sandbox_copy_contains_no_symlinks(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "real.txt").write_text("a", encoding="utf-8")
    (src / "link.txt").symlink_to(src / "real.txt")
    (src / "dangling").symlink_to(tmp_path / "nope")
    dst = tmp_path / "dst"
    sb.copy_project(src, dst, [])
    assert not any(p.is_symlink() for p in dst.rglob("*"))
    assert (dst / "link.txt").read_text(encoding="utf-8") == "a"
    assert not (dst / "dangling").exists()


def test_e4_write_text_refuses_symlinks_and_escapes(tmp_path: Path) -> None:
    box = tmp_path / "box"
    box.mkdir()
    victim = tmp_path / "victim.txt"
    victim.write_text("keep", encoding="utf-8")
    (box / "f.py").symlink_to(victim)
    with pytest.raises(sb.SandboxError, match="symlink"):
        sb.write_text(box, box / "f.py", "evil")
    (box / "d").symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(sb.SandboxError, match="outside the sandbox"):
        sb.write_text(box, box / "d" / "victim.txt", "evil")
    with pytest.raises(sb.SandboxError, match="outside the sandbox"):
        sb.write_text(box, box / ".." / "victim.txt", "evil")
    assert victim.read_text(encoding="utf-8") == "keep"
    sb.write_text(box, box / "ok.py", "fine")
    assert (box / "ok.py").read_text(encoding="utf-8") == "fine"


def test_e4_mapping_sandbox_copy_has_no_symlinks(tmp_path: Path) -> None:
    from riskrated.mapping.sandbox import copy_project

    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text("x = 1\n", encoding="utf-8")
    outside = tmp_path / "outside.py"
    outside.write_text("y = 2\n", encoding="utf-8")
    (src / "b.py").symlink_to(outside)
    dst = tmp_path / "dst"
    copy_project(src, dst)
    assert not (dst / "b.py").is_symlink()
    (dst / "b.py").write_text("changed\n", encoding="utf-8")
    assert outside.read_text(encoding="utf-8") == "y = 2\n"


# --------------------------------------------------------------------------------------------
# Item 3 / E5: lock paths are data; they must stay inside the source root
# --------------------------------------------------------------------------------------------

BAD_PATHS = [
    "/etc/passwd",
    "../outside.py",
    "a/../../b.py",
    "a//b.py",
    "./a.py",
    "a\\b.py",
    "C:/x.py",
    "",
    "a/\0b.py",
]


@pytest.mark.parametrize("bad", BAD_PATHS)
def test_e5_check_entry_path_rejects(bad: str) -> None:
    with pytest.raises(LockError):
        check_entry_path(bad)


def test_e5_check_entry_path_accepts_relative_posix() -> None:
    assert check_entry_path("app/rules.py") == "app/rules.py"


@pytest.mark.parametrize("bad", ["/abs/evil.py", "../evil.py"])
def test_e5_lock_with_escaping_path_is_rejected_and_target_untouched(
    tmp_path: Path, bad: str
) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    lock = write_project(root)
    victim = tmp_path / "evil.py"
    victim.write_text("def f(a, b):\n    return a and b\n", encoding="utf-8")
    data = json.loads(lock.read_text(encoding="utf-8"))
    data["decisions"][0]["path"] = str(victim) if bad.startswith("/") else bad
    lock.write_text(json.dumps(data), encoding="utf-8")
    before = victim.read_bytes()
    with pytest.raises(LockError):
        loads(lock.read_text(encoding="utf-8"))
    rc = top_cli.main(
        [
            "trace",
            "run",
            "--project",
            str(root),
            "--lock",
            "src/riskrated.decisions.lock.json",
            "--python",
            sys.executable,
            "--pythonpath",
            "src",
            "--flake-reruns",
            "0",
            "--",
            "tests",
        ]
    )
    assert rc == 2
    assert victim.read_bytes() == before


def test_e5_resolve_targets_refuses_a_path_resolving_outside(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    lock = write_project(root)
    outside = tmp_path / "out.py"
    outside.write_text("def allow(active, admin):\n    return active and admin\n", encoding="utf-8")
    rules = root / "src" / "app" / "rules.py"
    rules.unlink()
    rules.symlink_to(outside)
    resolved = resolve_targets(lock)
    assert any("outside the source root" in (t.problem or "") for t in resolved.targets)


# --------------------------------------------------------------------------------------------
# Item 4 / E8: every project file is bound, not only tests and instrumented sources
# --------------------------------------------------------------------------------------------

HELPER_TESTS = (
    "import pytest\n\nfrom app.rules import allow, pick\nfrom helper import ok\n\n\n"
    + TESTS_FULL.split("from app.rules import allow, pick\n", 1)[1].replace(
        'assert allow(True, True) == "yes"', 'assert allow(True, True) == ok("yes")'
    )
)


def _cli(*args: str) -> int:
    return top_cli.main(["trace", *args])


def _common(root: Path) -> list[str]:
    return [
        "--project",
        str(root),
        "--lock",
        "src/riskrated.decisions.lock.json",
        "--python",
        sys.executable,
        "--pythonpath",
        "src",
        "--flake-reruns",
        "0",
    ]


def test_e8_changed_helper_module_turns_check_red(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write_project(
        tmp_path,
        tests=HELPER_TESTS,
        extra={"tests/helper.py": "def ok(x):\n    return x\n", "tests/data.txt": "one\n"},
    )
    assert _cli("run", *_common(tmp_path), "--", "tests") == 0
    assert _cli("check", "--project", str(tmp_path)) == 0
    (tmp_path / "tests" / "helper.py").write_text(
        "def ok(x):\n    return 'rigged'\n", encoding="utf-8"
    )
    capsys.readouterr()
    assert _cli("check", "--project", str(tmp_path)) == 1
    assert "project file changed since the run: tests/helper.py" in capsys.readouterr().out


def test_e8_added_and_removed_files_turn_check_red(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write_project(tmp_path, extra={"tests/data.txt": "one\n"})
    assert _cli("run", *_common(tmp_path), "--", "tests") == 0
    (tmp_path / "tests" / "data.txt").unlink()
    (tmp_path / "src" / "app" / "extra.py").write_text("X = 1\n", encoding="utf-8")
    capsys.readouterr()
    assert _cli("check", "--project", str(tmp_path)) == 1
    out = capsys.readouterr().out
    assert "project file removed since the run: tests/data.txt" in out
    assert "project file added since the run: src/app/extra.py" in out


def test_e8_record_without_tree_binding_is_refused(
    red_run: tuple[Path, Path],  # noqa: F811
    tmp_path: Path,
) -> None:
    root, run_dir = clone(red_run, tmp_path)
    rec_path = run_dir / ev.RECORD_FILE
    record = json.loads(rec_path.read_text(encoding="utf-8"))
    del record["binding"]["tree"]
    rec_path.write_text(json.dumps(record, indent=1), encoding="utf-8")
    gate = reevaluate(root, run_dir)
    assert not gate.passed and any("no whole-tree hash" in f for f in gate.findings)


# --------------------------------------------------------------------------------------------
# P3: `rr trace report` must not restate a PASS for a changed tree
# --------------------------------------------------------------------------------------------


def test_p3_report_after_tree_change_is_red(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write_project(tmp_path)
    assert _cli("run", *_common(tmp_path), "--", "tests") == 0
    run_dir = sorted((tmp_path / ".riskrated" / "evidence").iterdir())[-1]
    rules = tmp_path / "src" / "app" / "rules.py"
    rules.write_text(rules.read_text(encoding="utf-8") + "\n# edited\n", encoding="utf-8")
    assert _cli("report", "--project", str(tmp_path)) == 1
    doc = json.loads((run_dir / "trace-evidence.json").read_text(encoding="utf-8"))
    assert doc["verdict"] != "PASS"


# --------------------------------------------------------------------------------------------
# Item 9: no machine-specific absolute paths inside the evidence
# --------------------------------------------------------------------------------------------


def test_item9_evidence_contains_no_absolute_local_paths(tmp_path: Path) -> None:
    root = tmp_path / "myproject-root"
    root.mkdir()
    lock = write_project(root)
    run_dir, gate = trace(root, lock, flake_reruns=0)
    assert gate.passed, gate.findings
    needles = {
        str(root),
        os.path.realpath(root),
        str(tmp_path),
        os.path.realpath(tmp_path),
        str(Path(sys.executable).parent),
    }
    offenders = []
    for name in (ev.RECORD_FILE, ev.PLAN_FILE):
        text = (run_dir / name).read_text(encoding="utf-8")
        offenders += [(name, n) for n in needles if n in text]
    for path in (run_dir / ev.TRACE_DIR).glob("process-*.json"):
        text = path.read_text(encoding="utf-8")
        offenders += [(path.name, n) for n in needles if n in text]
    assert offenders == []
    record = json.loads((run_dir / ev.RECORD_FILE).read_text(encoding="utf-8"))
    assert record["project_root"] == "<project>"
    for run in record["runs"].values():
        assert run["command"][0] == Path(sys.executable).name
        assert any(t.startswith("--junitxml=<run>/") for t in run["command"])


# --------------------------------------------------------------------------------------------
# N1: relative links inside the project are copied as regular files, whatever the cwd
# --------------------------------------------------------------------------------------------


def _relative_link_tree(root: Path) -> None:
    root.mkdir()
    (root / "real.txt").write_text("real", encoding="utf-8")
    (root / "d").mkdir()
    (root / "d" / "inner.txt").write_text("inner", encoding="utf-8")
    (root / "rel.txt").symlink_to("real.txt")
    (root / "d" / "up.txt").symlink_to("../real.txt")
    (root / "reldir").symlink_to("d", target_is_directory=True)
    (root / "dangling_rel").symlink_to("nope.txt")


def _assert_relative_links_copied(dst: Path) -> None:
    assert not any(p.is_symlink() for p in dst.rglob("*"))
    assert (dst / "rel.txt").read_text(encoding="utf-8") == "real"
    assert (dst / "d" / "up.txt").read_text(encoding="utf-8") == "real"
    assert (dst / "reldir" / "inner.txt").read_text(encoding="utf-8") == "inner"
    assert not (dst / "dangling_rel").exists()


@pytest.mark.parametrize("cwd", [None, "/"])
def test_n1_tracing_sandbox_copies_relative_links_independent_of_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cwd: str | None
) -> None:
    src = tmp_path / "src"
    _relative_link_tree(src)
    monkeypatch.chdir(cwd or src)
    sb.copy_project(src, tmp_path / "dst", [])
    _assert_relative_links_copied(tmp_path / "dst")


@pytest.mark.parametrize("cwd", [None, "/"])
def test_n1_mapping_sandbox_copies_relative_links_independent_of_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cwd: str | None
) -> None:
    from riskrated.mapping.sandbox import copy_project

    src = tmp_path / "src"
    _relative_link_tree(src)
    monkeypatch.chdir(cwd or src)
    copy_project(src, tmp_path / "dst")
    _assert_relative_links_copied(tmp_path / "dst")


def test_n1_relative_link_as_instrumented_source_is_traced_from_a_copy(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    lock = write_project(root)
    rules = root / "src" / "app" / "rules.py"
    real = root / "src" / "app" / "rules_real.py"
    rules.rename(real)
    rules.symlink_to("rules_real.py")
    before = real.read_bytes()
    run_dir, gate = trace(root, lock, flake_reruns=0)
    assert real.read_bytes() == before
    assert gate.passed, gate.findings
