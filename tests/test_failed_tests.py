"""The names of failed tests in the run record, read from runner output that is known and never
guessed. The runner outputs below come from tiny invented projects."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from riskrated.cli import EXIT_GATE_FAILURE, EXIT_OK, main
from riskrated.config import load_config
from riskrated.failed_tests import (
    MAX_NAME_LENGTH,
    MAX_NAMES,
    NAMES_NOT_PARSEABLE,
    NOT_RUN,
    FailedTests,
    cargo_summary,
    parse_failed_tests,
    run_lines,
    runner_of,
)
from riskrated.pipeline.model import Finding
from riskrated.pipeline.runner import parse_gates, parse_run
from riskrated.runrecord import check_record

from .conftest import MakeProject

PYTEST = ("python", "-m", "pytest", "-q")

PYTEST_FAILING = """\
.FFF.E                                                                   [100%]
=================================== FAILURES ===================================
___________________________________ test_bad ___________________________________
E   assert 1 == 2
=========================== short test summary info ============================
FAILED test_a.py::test_bad - assert 1 == 2
FAILED test_a.py::test_param[a - b] - AssertionError: assert 'a - b' == 'c'
  
  - c
  + a - b
FAILED test_a.py::test_printer - assert False
ERROR test_a.py::test_err - RuntimeError: x
3 failed, 2 passed, 1 error in 0.12s
"""

PYTEST_COLLECTION_ERROR = """\
=========================== short test summary info ============================
ERROR test_b.py
!!!!!!!!!!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!!
1 error in 0.25s
"""

CARGO = """\
running 3 tests
test tests::ok ... ok
test tests::inner::worse ... FAILED
test tests::bad ... FAILED

failures:

---- tests::inner::worse stdout ----
no

failures:
    tests::bad
    tests::inner::worse

test result: FAILED. 1 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
"""

CARGO_QUIET = CARGO.replace("test tests::inner::worse ... FAILED\n", "").replace(
    "test tests::bad ... FAILED\n", ""
)

GO = """\
--- FAIL: TestBad (0.00s)
    a_test.go:4: x
--- FAIL: TestSub (0.00s)
    --- FAIL: TestSub/inner (0.00s)
        a_test.go:5: y
FAIL
FAIL\tdemo\t0.481s
FAIL
"""


def parse(command: tuple[str, ...], output: str, code: int) -> FailedTests:
    return parse_failed_tests(command, output, "passed" if code == 0 else "failed", code)


def test_pytest_failed_and_errored_tests_are_named_without_their_messages() -> None:
    got = parse(PYTEST, PYTEST_FAILING, 1)
    assert got.names == (
        "test_a.py::test_bad", "test_a.py::test_param[a - b]",
        "test_a.py::test_printer", "test_a.py::test_err",
    )
    assert got.truncated == 0 and got.reason is None
    assert parse(PYTEST, PYTEST_COLLECTION_ERROR, 2).names == ("test_b.py",)


def test_captured_output_that_imitates_a_summary_is_not_read_as_one() -> None:
    nested = (
        "----- Captured stdout call -----\n"
        "=========== short test summary info ===========\nFAILED fake::name - x\n"
        "1 failed in 0.01s\n" + PYTEST_FAILING
    )
    assert parse(PYTEST, nested, 1).names is not None
    assert "fake::name" not in (parse(PYTEST, nested, 1).names or ())


def test_a_passing_run_and_a_run_with_no_tests_have_no_failed_tests() -> None:
    passing = "...\n3 passed in 0.02s\n"
    assert parse(PYTEST, passing, 0).names == ()
    assert parse(PYTEST, "\nno tests ran in 0.01s\n", 5).names == ()  # exit 5: none collected
    assert parse(("cargo", "test"), "test result: ok. 3 passed; 0 failed;", 0).names == ()
    assert parse(("make", "test"), "whatever", 0).names == ()  # exit 0 is none failed, any runner


def test_a_list_longer_than_the_cap_is_cut_and_the_rest_counted() -> None:
    count = MAX_NAMES + 55
    lines = "".join(f"FAILED t.py::test_{i} - boom\n" for i in range(count))
    out = f"=== short test summary info ===\n{lines}{count} failed in 1.0s\n"
    got = parse(PYTEST, out, 1)
    assert got.names is not None and len(got.names) == MAX_NAMES and got.truncated == 55
    assert got.names[0] == "t.py::test_0" and got.total == count
    long = "x" * (MAX_NAME_LENGTH + 50)
    out = f"=== short test summary info ===\nFAILED t.py::{long} - m\n1 failed in 1.0s\n"
    (name,) = parse(PYTEST, out, 1).names or ()
    assert len(name) == MAX_NAME_LENGTH and name.endswith("…")


@pytest.mark.parametrize(
    ("command", "output", "code"),
    [
        (("make", "test"), PYTEST_FAILING, 1),  # a wrapper: the runner is not named
        (PYTEST, "3 failed, 2 passed in 0.12s\n", 1),  # no short summary (e.g. `-rN`)
        (PYTEST, PYTEST_FAILING.replace("3 failed", "4 failed"), 1),  # names do not add up
        (PYTEST, "usage: pytest [options]\nerror: unrecognized arguments\n", 4),
        (("cargo", "test"), "error[E0432]: unresolved import\n", 101),  # build error
        (("go", "test"), "FAIL\tdemo [build failed]\n", 1),
    ],
)
def test_output_that_cannot_be_read_with_certainty_is_unknown_not_empty(
    command: tuple[str, ...], output: str, code: int
) -> None:
    got = parse(command, output, code)
    assert got.names is None and got.reason == NAMES_NOT_PARSEABLE


def test_a_layer_that_was_not_run_says_so() -> None:
    got = parse_failed_tests(("echo",), "", "not-run", None)
    assert got.names is None and got.reason == NOT_RUN


def test_cargo_test_is_read_from_the_lines_and_from_the_failures_list() -> None:
    expected = ("tests::inner::worse", "tests::bad")
    assert parse(("cargo", "test"), CARGO, 101).names == expected
    assert set(parse(("cargo", "test", "-q"), CARGO_QUIET, 101).names or ()) == set(expected)


def test_the_cargo_summary_adds_up_every_test_binary_and_doc_tests() -> None:
    two_binaries = CARGO + CARGO.replace("1 passed; 2 failed", "7 passed; 0 failed").replace(
        "FAILED.", "ok."
    )
    assert cargo_summary(two_binaries) == "8 passed, 2 failed, 0 ignored"
    assert cargo_summary("error[E0432]: unresolved import\n") is None
    from riskrated.resolvers.pytest_resolver import layer_summary

    assert layer_summary(("cargo", "test", "-q"), CARGO) == "1 passed, 2 failed, 0 ignored"
    assert layer_summary(("cargo", "test"), "error: build failed\n").startswith("(summary line")
    assert layer_summary(PYTEST, "3 failed, 2 passed in 0.12s\n") == "3 failed, 2 passed in 0.12s"


def test_go_test_names_carry_their_package_and_subtests() -> None:
    assert parse(("go", "test", "./..."), GO, 1).names == (
        "demo::TestBad", "demo::TestSub", "demo::TestSub/inner",
    )


def test_the_runner_is_read_from_the_command_never_from_the_output() -> None:
    assert runner_of(("python", "-m", "pytest")) == "pytest"
    assert runner_of(("uv", "run", "pytest", "-x")) == "pytest"
    assert runner_of(("/venv/bin/py.test",)) == "pytest"
    assert runner_of(("cargo", "test", "--lib")) == "cargo"
    assert runner_of(("go", "test", "./...")) == "go"
    assert runner_of(("npx", "jest")) is None and runner_of(("make", "test")) is None
    assert runner_of(("cargo", "build")) is None


def test_run_lines_show_twenty_names_then_the_rest_as_a_count() -> None:
    names = tuple(f"t.py::test_{i}" for i in range(25))
    lines = run_lines(FailedTests(names, 3))
    assert lines[0] == "  failed test: t.py::test_0" and len(lines) == 21
    assert lines[-1] == "  and 8 more failed tests"
    assert run_lines(FailedTests(("a::b",))) == ["  failed test: a::b"]
    assert run_lines(FailedTests((), 0)) == []
    assert "names_not_parseable" in run_lines(FailedTests(None, 0, NAMES_NOT_PARSEABLE))[0]


# ----------------------------------------------------------------------------- run record


FAILING_TESTS_PY = """\
import pytest


def test_alpha():
    assert True


def test_beta():
    assert 1 == 2


@pytest.mark.parametrize("n", [1, 2])
def test_param(n):
    assert n == 1
"""


def _record(cfg: Path) -> dict[str, object]:
    found = json.loads((cfg.parent / ".riskrated" / "run-record.json").read_text())
    assert isinstance(found, dict)
    return found


def test_rr_run_stores_prints_and_gates_cite_the_names_of_failed_tests(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_project()
    (cfg.parent / "app" / "tests" / "test_x.py").write_text(FAILING_TESTS_PY)
    assert main(["run", "--config", str(cfg)]) == EXIT_GATE_FAILURE
    out = capsys.readouterr().out
    assert "verification: failed -- 2 failed" in out
    assert "  failed test: tests/test_x.py::test_beta" in out
    assert "  failed test: tests/test_x.py::test_param[2]" in out
    record = _record(cfg)
    assert record["schema_version"] == 2
    layers: list[dict[str, object]] = record["layers"]  # type: ignore[assignment]
    verification, validation = layers
    assert verification["failed_tests"] == [
        "tests/test_x.py::test_beta", "tests/test_x.py::test_param[2]"
    ]
    assert verification["failed_tests_truncated"] == 0
    assert verification["failed_tests_reason"] is None
    assert validation["status"] == "not-run" and validation["failed_tests"] is None
    assert validation["failed_tests_reason"] == NOT_RUN

    assert main(["check", "coverage", "--config", str(cfg)]) == EXIT_GATE_FAILURE
    err = capsys.readouterr().err
    assert "layer 'verification' failed (exit code 1); failing tests: " in err
    assert "tests/test_x.py::test_beta, tests/test_x.py::test_param[2]" in err


def test_a_passing_run_stores_an_empty_list_and_prints_no_names(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_project()
    assert main(["run", "--config", str(cfg)]) == EXIT_OK
    assert "failed test" not in capsys.readouterr().out
    layer = _record(cfg)["layers"][0]  # type: ignore[index]
    assert layer["failed_tests"] == [] and layer["failed_tests_reason"] is None


def test_an_unparseable_runner_is_stored_as_unknown_and_the_gate_says_so(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_project()
    script = cfg.parent / "fail.py"
    script.write_text("import sys\nprint('3 failed, 5 passed')\nsys.exit(1)\n")
    # a layer whose command is a wrapper script, not a runner `rr` knows
    python = json.dumps(sys.executable)
    cfg.write_text(cfg.read_text().replace(
        f'command = [{python}, "-m", "pytest", "-p", "no:cacheprovider"]',
        f'command = [{python}, {json.dumps(str(script))}]', 1,
    ))
    assert main(["run", "--config", str(cfg)]) == EXIT_GATE_FAILURE
    out = capsys.readouterr().out
    assert "failing test names are not recorded (names_not_parseable)" in out
    layer = _record(cfg)["layers"][0]  # type: ignore[index]
    assert layer["failed_tests"] is None and layer["failed_tests_reason"] == NAMES_NOT_PARSEABLE
    assert main(["check", "coverage", "--config", str(cfg)]) == EXIT_GATE_FAILURE
    assert "failing test names are not recorded" in capsys.readouterr().err


def test_an_old_record_without_names_is_still_read_and_says_it_predates_them(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_project()
    assert main(["run", "--config", str(cfg)]) == EXIT_OK
    path = cfg.parent / ".riskrated" / "run-record.json"
    record = json.loads(path.read_text())
    record["schema_version"] = 1
    for layer in record["layers"]:
        for key in ("failed_tests", "failed_tests_truncated", "failed_tests_reason"):
            del layer[key]
    path.write_text(json.dumps(record))
    capsys.readouterr()
    assert main(["check", "coverage", "--config", str(cfg)]) == EXIT_OK  # the gates keep working
    record["layers"][0]["status"] = "failed"
    record["layers"][0]["exit_code"] = 1
    path.write_text(json.dumps(record))
    assert main(["check", "coverage", "--config", str(cfg)]) == EXIT_GATE_FAILURE
    assert "predates failed-test names, re-run `rr run`" in capsys.readouterr().err


def test_a_version_two_record_must_carry_consistent_names(
    make_project: MakeProject,
) -> None:
    cfg = make_project()
    assert main(["run", "--config", str(cfg)]) == EXIT_OK
    path = cfg.parent / ".riskrated" / "run-record.json"
    config = load_config(cfg, None)
    good = json.loads(path.read_text())
    register_sha = good["register_sha256"]

    def problems(edit: object) -> tuple[str, ...]:
        record = json.loads(json.dumps(good))
        assert callable(edit)
        edit(record["layers"][0])
        path.write_text(json.dumps(record))
        return check_record(path, config, register_sha, "", allow_missing=False).problems

    def drop(layer: dict[str, object]) -> None:
        del layer["failed_tests"]

    def null_without_reason(layer: dict[str, object]) -> None:
        layer["failed_tests"] = None

    def bad_names(layer: dict[str, object]) -> None:
        layer["failed_tests"] = [1]

    def bad_reason(layer: dict[str, object]) -> None:
        layer["failed_tests"], layer["failed_tests_reason"] = None, "because"

    assert any("lacks field(s): failed_tests" in p for p in problems(drop))
    assert any("null without a reason" in p for p in problems(null_without_reason))
    assert any("neither null nor a list of strings" in p for p in problems(bad_names))
    assert any("expected one of" in p for p in problems(bad_reason))


# ------------------------------------------------------------------------------------ ci


def test_ci_findings_carry_the_names_as_detail_and_keep_their_fingerprint() -> None:
    stdout = (
        "verification: failed -- 2 failed, 9 passed\n"
        "  failed test: tests/test_x.py::test_beta\n"
        "  failed test: tests/test_x.py::test_param[2]\n"
        "  and 4 more failed tests\n"
        "validation: failed -- 1 failed\n"
        "  failing test names are not recorded (names_not_parseable)\n"
        "Wrote /tmp/x/run-record.json\n"
    )
    findings, _ = parse_run("run", stdout, 1)
    assert [f.message for f in findings] == [
        "verification: failed -- 2 failed, 9 passed", "validation: failed -- 1 failed",
    ]
    assert findings[0].detail == [
        "tests/test_x.py::test_beta", "tests/test_x.py::test_param[2]", "and 4 more failed tests",
    ]
    assert findings[1].detail == ["failing test names are not recorded (names_not_parseable)"]

    def gate(names: str) -> Finding:
        text = (
            "rr check coverage: FAIL\n"
            f"  - run record: layer 'verification' failed (exit code 1); failing tests: {names}\n"
        )
        return parse_gates("check", text)[0][0]

    one, two = gate("a::x, and 3 more"), gate("a::y, a::z")
    assert one.message == "run record: layer 'verification' failed (exit code 1)"
    assert one.fingerprint == two.fingerprint  # the same failed layer, whichever tests failed
    assert one.detail == ["a::x", "and 3 more"] and two.detail == ["a::y", "a::z"]
