"""Seeded faults, both directions, with real pytest subprocesses.

*Missing direction*: remove or disqualify evidence the gate needs and it must go red and say why.
*False-present direction*: forged, duplicated, stale or cross-attributed evidence must never create
a pair that was not really observed (plan risks LIB-31, LIB-32, LIB-34).
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from riskrated.tracing import evidence as ev
from riskrated.tracing.context import load_context
from riskrated.tracing.gate import DecisionResult, GateResult, evaluate

from .fixture_project import (
    ALL_TESTS,
    ALLOW_ID,
    PICK_ID,
    TESTS_FULL,
    trace,
    without,
    write_project,
)


def result_for(gate: GateResult, did: str) -> DecisionResult:
    return next(d for d in gate.decisions if d.decision_id == did)


def why(gate: GateResult, did: str) -> str:
    return " | ".join(result_for(gate, did).reasons) + " | " + " | ".join(gate.findings)


def missing(gate: GateResult, did: str) -> list[str]:
    t = result_for(gate, did).trace
    assert t is not None
    return [c.condition for c in t.conditions if c.status == "MISSING"]


# --------------------------------------------------------------------------------------------
# Missing direction
# --------------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", ALL_TESTS)
def test_deleting_any_single_test_turns_the_gate_red(name: str, tmp_path: Path) -> None:
    lock = write_project(tmp_path, tests=without(TESTS_FULL, name))
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed
    did = ALLOW_ID if "allow" in name else PICK_ID
    other = PICK_ID if did == ALLOW_ID else ALLOW_ID
    assert result_for(gate, did).status == "FAIL"
    assert result_for(gate, other).status == "PASS"
    assert missing(gate, did)  # a named condition has no pair
    assert "no independence pair" in why(gate, did)


def test_a_failing_test_never_supplies_a_vector(tmp_path: Path) -> None:
    tests = TESTS_FULL.replace(
        'assert allow(True, False) == "no"', 'assert allow(True, False) == "yes"'
    )
    lock = write_project(tmp_path, tests=tests)
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed
    assert missing(gate, ALLOW_ID) == ["B"]


def test_scaffold_marker_stub_never_satisfies(tmp_path: Path) -> None:
    tests = TESTS_FULL.replace(
        '@pytest.mark.req("REQ-1")\ndef test_allow_not_admin',
        '@pytest.mark.req("REQ-1")\n@pytest.mark.riskrated_scaffold\ndef test_allow_not_admin',
    )
    lock = write_project(tmp_path, tests=tests)
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed and missing(gate, ALLOW_ID) == ["B"]
    assert "scaffold" in disqualified(gate, ALLOW_ID)


def test_scaffold_sentinel_stub_never_satisfies(tmp_path: Path) -> None:
    tests = TESTS_FULL.replace(
        "def test_allow_not_admin():\n",
        "def test_allow_not_admin():\n    # RISKRATED-SCAFFOLD-NOT-SATISFYING\n",
    )
    lock = write_project(tmp_path, tests=tests)
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed and missing(gate, ALLOW_ID) == ["B"]


def test_citation_in_a_comment_does_not_count(tmp_path: Path) -> None:
    tests = without(TESTS_FULL, "test_allow_not_admin") + (
        "\n\n# covers app/rules.py::allow::1 vector A=T B=F -> F (mcdc: allow B)\n"
    )
    lock = write_project(tmp_path, tests=tests)
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed and missing(gate, ALLOW_ID) == ["B"]


def test_requirement_tag_must_match_the_lock(tmp_path: Path) -> None:
    tests = TESTS_FULL.replace(
        '@pytest.mark.req("REQ-1")\ndef test_allow_not_admin',
        '@pytest.mark.req("REQ-9")\ndef test_allow_not_admin',
    )
    lock = write_project(tmp_path, tests=tests)
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed and missing(gate, ALLOW_ID) == ["B"]
    assert "no req tag" in disqualified(gate, ALLOW_ID)


def test_decision_without_requirement_link_fails_unless_explicitly_loosened(tmp_path: Path) -> None:
    lock = write_project(tmp_path, reqs=False)
    _, strict = trace(tmp_path, lock, flake_reruns=0)
    assert not strict.passed
    assert "requirement" in why(strict, ALLOW_ID)
    run_dir, loose = trace(tmp_path, lock, flake_reruns=0, require_req_tag=False)
    assert loose.passed
    report = (
        (run_dir / "report.md").read_text(encoding="utf-8")
        if (run_dir / "report.md").exists()
        else ""
    )
    assert report == "" or "require_req_tag" in report


def test_flaky_test_never_supplies_a_pair(tmp_path: Path) -> None:
    counter = tmp_path / "counter.txt"
    flaky = (
        '@pytest.mark.req("REQ-1")\n'
        "def test_allow_not_admin():\n"
        "    import os\n"
        f"    path = {str(counter)!r}\n"
        "    n = int(open(path).read()) if os.path.exists(path) else 0\n"
        "    open(path, 'w').write(str(n + 1))\n"
        "    if n >= 2:\n"
        '        assert allow(True, True) == "yes"\n'
        "    else:\n"
        '        assert allow(True, False) == "no"\n'
    )
    tests = without(TESTS_FULL, "test_allow_not_admin").rstrip("\n") + "\n\n\n" + flaky
    lock = write_project(tmp_path, tests=tests)
    _, gate = trace(tmp_path, lock, flake_reruns=1)
    assert not gate.passed
    assert missing(gate, ALLOW_ID) == ["B"]
    assert "not reproduced in every rerun" in disqualified(gate, ALLOW_ID)


def test_fixture_time_evaluations_are_not_attributed_to_the_test(tmp_path: Path) -> None:
    tests = (
        without(TESTS_FULL, "test_allow_not_admin")
        .replace(
            "def test_allow_both():",
            "def test_allow_both(setup_noise):",
        )
        .replace(
            "import pytest\n",
            "import pytest\n\n\n@pytest.fixture\ndef setup_noise():\n"
            "    from app.rules import allow\n    allow(True, False)\n",
            1,
        )
    )
    lock = write_project(tmp_path, tests=tests)
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed and missing(gate, ALLOW_ID) == ["B"]
    t = result_for(gate, ALLOW_ID).trace
    assert t is not None and t.fixture_time_evaluations == 1


def test_a_test_that_behaves_differently_instrumented_is_caught(tmp_path: Path) -> None:
    probe = (
        "def test_environment_probe():\n"
        "    import builtins\n"
        "    assert not hasattr(builtins, '__rr_rt__')\n"
    )
    lock = write_project(tmp_path, tests=TESTS_FULL.rstrip("\n") + "\n\n\n" + probe)
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed
    assert any("test_environment_probe" in f for f in gate.findings)


def test_failing_uninstrumented_suite_fails_the_gate(tmp_path: Path) -> None:
    broken = "def test_always_fails():\n    assert False\n"
    lock = write_project(tmp_path, tests=TESTS_FULL.rstrip("\n") + "\n\n\n" + broken)
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed
    assert any("exit" in f or "fail" in f for f in gate.findings)


def test_subprocess_test_without_the_hook_fails_closed(tmp_path: Path) -> None:
    child = (
        "def test_in_subprocess():\n"
        "    import subprocess, sys\n"
        "    out = subprocess.run([sys.executable, '-c',\n"
        "        'from app.rules import allow; print(allow(True, True))'],\n"
        "        capture_output=True, text=True)\n"
        "    assert out.returncode == 0, out.stderr\n"
    )
    lock = write_project(tmp_path, tests=TESTS_FULL.rstrip("\n") + "\n\n\n" + child)
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed
    assert any("test_in_subprocess" in f for f in gate.findings)


def test_untraceable_decision_fails_closed(tmp_path: Path) -> None:
    rules = "def chained(a, b, c, d):\n    return [x for x in (a < b < c and d, 1)]\n"
    tests = (
        "import pytest\n\nfrom app.rules import chained\n\n\n"
        '@pytest.mark.req("REQ-1")\ndef test_chain():\n'
        "    assert chained(1, 2, 3, True) == [True, 1]\n"
    )
    lock = write_project(tmp_path, rules=rules, tests=tests)
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed
    assert "chained comparison" in why(gate, "app/rules.py::chained::1")


def test_a_decision_with_a_folded_literal_operand_traces_over_the_remaining_conditions(
    tmp_path: Path,
) -> None:
    """`(a or b) and True` is modelled as `a or b`; the probes also see the literal, and the gate
    drops it again (checking it is `True`) before matching vectors."""
    rules = "def flag(a, b):\n    return (a or b) and True\n"
    tests = (
        "import pytest\n\nfrom app.rules import flag\n\n\n"
        '@pytest.mark.req("REQ-1")\ndef test_flag():\n'
        "    assert flag(True, False) and flag(False, True) and not flag(False, False)\n"
    )
    lock = write_project(tmp_path, rules=rules, tests=tests)
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    assert gate.passed, gate.findings + result_for(gate, "app/rules.py::flag::1").reasons


# --------------------------------------------------------------------------------------------
# Mutation: executed is not asserted
# --------------------------------------------------------------------------------------------


def test_mutation_kills_when_tests_assert_and_survives_when_they_do_not(tmp_path: Path) -> None:
    lock = write_project(tmp_path / "asserted")
    _, ok = trace(
        tmp_path / "asserted",
        lock,
        flake_reruns=0,
        mutation="listed",
        mutation_decisions=(ALLOW_ID,),
    )
    assert ok.passed, ok.findings
    m = result_for(ok, ALLOW_ID).mutation
    assert m is not None and {v["status"] for v in m["conditions"].values()} == {"killed"}

    unchecked = TESTS_FULL.replace("    assert ", "    ")
    lock2 = write_project(tmp_path / "unchecked", tests=unchecked)
    _, bad = trace(
        tmp_path / "unchecked",
        lock2,
        flake_reruns=0,
        mutation="listed",
        mutation_decisions=(ALLOW_ID,),
    )
    assert not bad.passed
    assert "executed but not asserted" in why(bad, ALLOW_ID)
    assert result_for(bad, PICK_ID).status == "PASS"  # not listed, so not mandatory


# --------------------------------------------------------------------------------------------
# False-present direction: forged and stale evidence
# --------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def red_run(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    """A real run in which the B pair of `allow` is missing (test deleted)."""
    root = tmp_path_factory.mktemp("red")
    lock = write_project(root, tests=without(TESTS_FULL, "test_allow_not_admin"))
    run_dir, gate = trace(root, lock, flake_reruns=0)
    assert missing(gate, ALLOW_ID) == ["B"]
    return root, run_dir


def reevaluate(root: Path, run_dir: Path, *, check_tree: bool = True) -> GateResult:
    ctx = load_context(run_dir, root, check_tree=check_tree, tool_version="test")
    return evaluate(ctx)


def clone(red_run: tuple[Path, Path], tmp_path: Path) -> tuple[Path, Path]:
    root, run_dir = red_run
    new_root = tmp_path / "proj"
    shutil.copytree(root, new_root, symlinks=True)
    return new_root, new_root / run_dir.relative_to(root)


def traced_file(run_dir: Path) -> Path:
    return next((run_dir / ev.TRACE_DIR).glob("process-traced-*.json"))


def rewrite(run_dir: Path, path: Path, data: dict, *, resign: bool, relist: bool = True) -> None:
    if resign:
        data["binding"] = ev.process_binding(data)
    path.write_text(json.dumps(data, indent=1), encoding="utf-8")
    if relist:
        rec_path = run_dir / ev.RECORD_FILE
        record = json.loads(rec_path.read_text(encoding="utf-8"))
        role = data["role"]
        record["runs"][role]["files"][path.name] = ev.sha256_file(path)
        rec_path.write_text(json.dumps(record, indent=1), encoding="utf-8")


def test_untouched_clone_reproduces_the_red_verdict(
    red_run: tuple[Path, Path], tmp_path: Path
) -> None:
    root, run_dir = clone(red_run, tmp_path)
    gate = reevaluate(root, run_dir)
    assert missing(gate, ALLOW_ID) == ["B"] and not gate.passed


def test_inventing_a_pair_by_editing_the_trace_file_is_detected(
    red_run: tuple[Path, Path], tmp_path: Path
) -> None:
    root, run_dir = clone(red_run, tmp_path)
    path = traced_file(run_dir)
    data = json.loads(path.read_text(encoding="utf-8"))
    data["trace"]["tests/test_rules.py::test_allow_inactive"]["0"]["0T,1F>F"] = 1
    path.write_text(json.dumps(data, indent=1), encoding="utf-8")  # no re-sign, no re-list
    gate = reevaluate(root, run_dir)
    assert not gate.passed
    assert any("does not match the hash" in f for f in gate.findings)
    t = result_for(gate, ALLOW_ID).trace
    assert t is not None and t.evaluations == 0  # the edited file contributed nothing
    assert missing(gate, ALLOW_ID) == ["A", "B"]


def test_edited_and_relisted_but_not_re_bound_file_is_detected(
    red_run: tuple[Path, Path], tmp_path: Path
) -> None:
    root, run_dir = clone(red_run, tmp_path)
    path = traced_file(run_dir)
    data = json.loads(path.read_text(encoding="utf-8"))
    data["trace"]["tests/test_rules.py::test_allow_inactive"]["0"]["0T,1F>F"] = 1
    rewrite(run_dir, path, data, resign=False)
    gate = reevaluate(root, run_dir)
    assert not gate.passed
    assert any("binding digest" in f for f in gate.findings)


@pytest.mark.parametrize(
    "field, value", [("run_id", "other-run"), ("hook_version", "0" * 64), ("plan_hash", "f" * 64)]
)
def test_trace_bound_to_another_run_hook_or_plan_is_rejected(
    red_run: tuple[Path, Path], tmp_path: Path, field: str, value: str
) -> None:
    root, run_dir = clone(red_run, tmp_path)
    path = traced_file(run_dir)
    data = json.loads(path.read_text(encoding="utf-8"))
    data[field] = value
    data["trace"]["tests/test_rules.py::test_allow_inactive"]["0"]["0T,1F>F"] = 1
    rewrite(run_dir, path, data, resign=True)
    gate = reevaluate(root, run_dir)
    assert not gate.passed
    assert any("foreign or stale trace" in f for f in gate.findings)


def test_impossible_observation_even_if_perfectly_signed_never_makes_a_pair(
    red_run: tuple[Path, Path], tmp_path: Path
) -> None:
    root, run_dir = clone(red_run, tmp_path)
    path = traced_file(run_dir)
    data = json.loads(path.read_text(encoding="utf-8"))
    per_test = data["trace"]["tests/test_rules.py::test_allow_inactive"]["0"]
    per_test["0T>F"] = 1  # B never recorded although A was true: not a real evaluation
    per_test["0T,1F>T"] = 1  # outcome contradicts the expression
    rewrite(run_dir, path, data, resign=True)
    gate = reevaluate(root, run_dir)
    assert not gate.passed
    assert missing(gate, ALLOW_ID) == ["B"]
    t = result_for(gate, ALLOW_ID).trace
    assert t is not None and sum(t.rejected.values()) == 2


def test_duplicating_a_listed_trace_file_adds_no_vector(
    red_run: tuple[Path, Path], tmp_path: Path
) -> None:
    root, run_dir = clone(red_run, tmp_path)
    path = traced_file(run_dir)
    data = json.loads(path.read_text(encoding="utf-8"))
    dup = path.with_name("process-traced-main-1.json")
    rewrite(run_dir, dup, data, resign=False)
    gate = reevaluate(root, run_dir)
    assert missing(gate, ALLOW_ID) == ["B"] and not gate.passed


def test_unlisted_trace_file_is_ignored_and_reported(
    red_run: tuple[Path, Path], tmp_path: Path
) -> None:
    root, run_dir = clone(red_run, tmp_path)
    path = traced_file(run_dir)
    data = json.loads(path.read_text(encoding="utf-8"))
    data["trace"]["tests/test_rules.py::test_allow_inactive"]["0"]["0T,1F>F"] = 1
    rewrite(run_dir, path.with_name("process-traced-main-2.json"), data, resign=True, relist=False)
    gate = reevaluate(root, run_dir)
    assert not gate.passed
    assert any("not listed in the run record" in f for f in gate.findings)


def test_deleted_trace_file_fails_closed(red_run: tuple[Path, Path], tmp_path: Path) -> None:
    root, run_dir = clone(red_run, tmp_path)
    traced_file(run_dir).unlink()
    gate = reevaluate(root, run_dir)
    assert not gate.passed and any("missing" in f for f in gate.findings)


def test_edited_lock_copy_is_refused(red_run: tuple[Path, Path], tmp_path: Path) -> None:
    root, run_dir = clone(red_run, tmp_path)
    lock = run_dir / ev.LOCK_COPY
    lock.write_text(lock.read_text(encoding="utf-8") + " ", encoding="utf-8")
    with pytest.raises(ev.EvidenceError):
        reevaluate(root, run_dir)


def test_stale_evidence_after_source_or_test_change(
    red_run: tuple[Path, Path], tmp_path: Path
) -> None:
    root, run_dir = clone(red_run, tmp_path)
    src = root / "src" / "app" / "rules.py"
    src.write_text(src.read_text(encoding="utf-8") + "\n# changed\n", encoding="utf-8")
    test = root / "tests" / "test_rules.py"
    test.write_text(test.read_text(encoding="utf-8") + "\n# changed\n", encoding="utf-8")
    gate = reevaluate(root, run_dir)
    assert not gate.passed
    text = " ".join(gate.findings)
    assert "source changed" in text and "test file changed" in text


def test_edited_instrumented_copy_is_detected(red_run: tuple[Path, Path], tmp_path: Path) -> None:
    root, run_dir = clone(red_run, tmp_path)
    inst = run_dir / ev.INSTRUMENTED_DIR / "src" / "app" / "rules.py"
    assert inst.is_file()
    inst.write_text(inst.read_text(encoding="utf-8") + "\n# edited\n", encoding="utf-8")
    gate = reevaluate(root, run_dir)
    assert not gate.passed
    assert any("instrumented copy" in f for f in gate.findings)


def disqualified(gate: GateResult, did: str) -> str:
    """Why tests that produced vectors were not allowed to supply them."""
    t = result_for(gate, did).trace
    assert t is not None
    return " | ".join(r for o in t.observed for _, rs in o.disqualified for r in rs)
