"""Decisions with literal operands the scan folded out (`a ?? ''`, `x or {}`, `cond && 'text'`).

The probes observe every source operand, literals included; the lock models the decision over the
conditions that are left. The gate projects each observation onto the remaining conditions, checks a
recorded literal still has its folded value, and matches vectors there.

* Python and TypeScript run end to end (real pytest / `node --test`).
* Every language with a tracer is checked at the rewrite + gap level on invented sources: the
  rewrite binds the literal to no condition, and observations simulated from the plan's own tree
  are matched against the lock's required vectors (complete, incomplete, contradicting, stale).
"""

from __future__ import annotations

import hashlib
import importlib
import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from riskrated.decisions import analyzer_python as ap
from riskrated.decisions.engine import Config, analyze_decision
from riskrated.decisions.ir import Decision
from riskrated.decisions.solver import Vector
from riskrated.tracing import evidence as ev
from riskrated.tracing import tracers
from riskrated.tracing.context import load_context
from riskrated.tracing.gap import (
    DecisionTrace,
    FoldFault,
    event_to_vector,
    parse_event,
    vector_text,
)
from riskrated.tracing.gap import analyze_decision as trace_decision
from riskrated.tracing.gate import GateResult, evaluate
from riskrated.tracing.plan import DecisionPlan, PosTree

from . import fixture_project as py_fx
from . import ts_fixture as ts_fx

# --------------------------------------------------------------------------------------------
# Simulating observations from a plan (every language shares the same tree + event format)
# --------------------------------------------------------------------------------------------


def simulate(plan: DecisionPlan, values: dict[str, bool], *, flip_const: bool = False) -> str:
    """The raw observation the probes would write for one evaluation: `values` per remaining
    condition (unlisted = false), literals at their folded value (or the opposite, if flipped)."""
    leaf_of = {leaf.pos: leaf for leaf in plan.leaves}
    events: list[str] = []

    def run(node: PosTree) -> bool:
        kind = node[0]
        if kind == "c":
            leaf = leaf_of[node[1]]
            if leaf.const is not None:
                v = (not leaf.const) if flip_const else leaf.const
            else:
                v = values.get(leaf.cond, False)
            events.append(f"{leaf.pos}{'T' if v else 'F'}")
            return v
        if kind == "not":
            return not run(node[1])
        results = []
        for child in node[1]:
            r = run(child)
            results.append(r)
            if kind == "and" and not r:
                return False
            if kind == "or" and r:
                return True
        return kind == "and"

    outcome = run(plan.tree)
    return ",".join(events) + ">" + ("T" if outcome else "F")


def trace_of(
    decision: Decision, plan: DecisionPlan, drop: frozenset[int] = frozenset(), **sim: bool
) -> tuple[DecisionTrace, list[str]]:
    """Gap-level result when a test shows each required vector of the lock (except those in
    `drop`, by 0-based index)."""
    analysis = analyze_decision(decision, Config())
    assert analysis.result is not None, analysis.skipped_reason
    ids = list(analysis.result.condition_ids)
    vectors = analysis.result.selected_vectors()
    observed: dict[str, dict[str, int]] = {}
    for i, v in enumerate(vectors):
        if i in drop:
            continue
        values = {c: cell == "T" for c, cell in zip(ids, v.values, strict=True)}
        observed[f"t::case{i}"] = {simulate(plan, values, **sim): 1}
    trace = trace_decision(
        plan=plan,
        expr=decision.expression,
        condition_ids=ids,
        criterion="masking",
        observed=observed,
        qualify=lambda _label, _vec: [],
        required_vectors=[(f"v{i + 1}", v, "feasible") for i, v in enumerate(vectors)],
    )
    return trace, ids


# --------------------------------------------------------------------------------------------
# Rewrite + gap, every language with a tracer
# --------------------------------------------------------------------------------------------

# (language, analyzer module, grammar module, file name, source, source whose literal drifted)
SHAPES = {
    "rust": (
        "analyzer_rust",
        "tree_sitter_rust",
        "src/lib.rs",
        "fn f(a: bool, b: bool) -> bool { (a || b) && true }",
        "fn f(a: bool, b: bool) -> bool { (a || b) && false }",
    ),
    "go": (
        "analyzer_go",
        "tree_sitter_go",
        "a.go",
        "package x\nfunc f(a, b bool) bool { return (a || b) && true }\n",
        "package x\nfunc f(a, b bool) bool { return (a && b) && true }\n",
    ),
    "java": (
        "analyzer_java",
        "tree_sitter_java",
        "src/main/java/demo/T.java",
        "class T { boolean f(boolean a, boolean b) { return (a || b) && true; } }",
        "class T { boolean f(boolean a, boolean b) { return (a && b) && true; } }",
    ),
    "kotlin": (
        "analyzer_kotlin",
        "tree_sitter_kotlin",
        "src/main/kotlin/demo/T.kt",
        "fun f(a: Boolean, b: Boolean): Boolean { return (a || b) && true }",
        "fun f(a: Boolean, b: Boolean): Boolean { return (a && b) && true }",
    ),
    "c": (
        "analyzer_c",
        "tree_sitter_c",
        "t.c",
        "int f(int a, int b) { return (a || b) && 1; }",
        "int f(int a, int b) { return (a && b) && 1; }",
    ),
    "typescript": (
        "analyzer_typescript",
        "tree_sitter_typescript",
        "t.ts",
        "export function f(a: string | null, b: string | null): string { return a ?? b ?? ''; }",
        "export function f(a: string | null, b: string | null): string { return a ?? b ?? 'x'; }",
    ),
    "python": (
        "analyzer_python",
        "",
        "t.py",
        "def f(a, b):\n    return a or b or 'none'\n",
        "def f(a, b):\n    return a or b or 'other'\n",
    ),
}


def decisions_of(language: str, source: str) -> list[Decision]:
    module, grammar, name, *_ = SHAPES[language]
    if grammar:
        pytest.importorskip(grammar)
    mod = importlib.import_module(f"riskrated.decisions.{module}")
    return list(mod.extract(source, name))


def rewritten(language: str, source: str, decisions: list[Decision]) -> tuple[DecisionPlan, Any]:
    tracer = tracers.get(language)
    assert tracer is not None
    k_of = {d.id: i for i, d in enumerate(sorted(decisions, key=lambda d: d.id))}
    result = tracer.rewrite(source, decisions, k_of)
    assert result.untraceable == {}, result.untraceable
    (plan,) = result.plans
    return plan, result


@pytest.fixture(params=sorted(SHAPES))
def shape(request: pytest.FixtureRequest) -> tuple[str, Decision, DecisionPlan]:
    language = request.param
    source = SHAPES[language][3]
    (decision,) = decisions_of(language, source)
    assert decision.folded, "the invented source must fold a literal"
    plan, _ = rewritten(language, source, [decision])
    return language, decision, plan


def test_the_literal_is_a_leaf_without_a_condition(
    shape: tuple[str, Decision, DecisionPlan],
) -> None:
    _, decision, plan = shape
    consts = [leaf for leaf in plan.leaves if leaf.const is not None]
    real = [leaf for leaf in plan.leaves if leaf.const is None]
    assert len(consts) == len(decision.folded)
    assert all(leaf.cond == "" for leaf in consts)
    assert sorted(leaf.cond for leaf in real) == sorted(c.id for c in decision.conditions)


def test_complete_tests_cover_every_required_vector(
    shape: tuple[str, Decision, DecisionPlan],
) -> None:
    _, decision, plan = shape
    trace, _ = trace_of(decision, plan)
    assert trace.faults == [] and trace.rejected == {}
    assert all(r.covered for r in trace.required), [r.label for r in trace.required]
    assert all(c.status == "PAIR" for c in trace.conditions)


def test_incomplete_tests_name_the_missing_vector_over_the_remaining_conditions(
    shape: tuple[str, Decision, DecisionPlan],
) -> None:
    _, decision, plan = shape
    analysis = analyze_decision(decision, Config())
    assert analysis.result is not None
    vectors = analysis.result.selected_vectors()
    for drop in range(len(vectors)):
        trace, ids = trace_of(decision, plan, frozenset({drop}))
        assert trace.faults == []
        gone = [vector_text(r.vector, ids) for r in trace.required if not r.covered]
        assert vector_text(vectors[drop], ids) in gone
        assert any(c.status == "MISSING" for c in trace.conditions)


def test_a_contradicting_observation_is_a_fault_not_a_rejection(
    shape: tuple[str, Decision, DecisionPlan],
) -> None:
    _, decision, plan = shape
    trace, _ = trace_of(decision, plan, flip_const=True)
    assert trace.faults, "the literal was recorded with the other value"
    assert "folded to" in trace.faults[0]
    assert trace.rejected == {}
    assert not all(r.covered for r in trace.required)  # nothing was used as evidence


def test_a_source_that_no_longer_matches_the_lock_is_drift_not_projected(
    shape: tuple[str, Decision, DecisionPlan],
) -> None:
    language, decision, _ = shape
    drifted = SHAPES[language][4]
    tracer = tracers.get(language)
    assert tracer is not None
    result = tracer.rewrite(drifted, [decision], {decision.id: 0})
    assert result.plans == []
    assert decision.id in result.untraceable


def test_a_lock_without_the_folded_record_cannot_be_traced(
    shape: tuple[str, Decision, DecisionPlan],
) -> None:
    """A stale lock (folded record dropped, hash kept) never reproduces: refused, not guessed."""
    import dataclasses

    language, decision, _ = shape
    stale = dataclasses.replace(decision, folded=())
    tracer = tracers.get(language)
    assert tracer is not None
    result = tracer.rewrite(SHAPES[language][3], [stale], {stale.id: 0})
    assert result.plans == []
    assert stale.id in result.untraceable


def test_an_edited_folded_value_in_the_lock_is_refused(
    shape: tuple[str, Decision, DecisionPlan],
) -> None:
    import dataclasses

    language, decision, _ = shape
    flipped = tuple(
        d.replace("= true", "= FLIP").replace("= false", "= true").replace("= FLIP", "= false")
        for d in decision.folded
    )
    edited = dataclasses.replace(decision, folded=flipped)
    tracer = tracers.get(language)
    assert tracer is not None
    result = tracer.rewrite(SHAPES[language][3], [edited], {edited.id: 0})
    assert result.plans == []
    assert edited.id in result.untraceable


def test_plan_json_of_an_unfolded_decision_is_unchanged() -> None:
    (decision,) = ap.extract("def f(a, b):\n    return a or b\n", "t.py")
    plan, _ = rewritten("python", "def f(a, b):\n    return a or b\n", [decision])
    doc = plan.to_json()
    assert all(set(leaf) == {"pos", "cond", "text"} for leaf in doc["leaves"])
    assert DecisionPlan.from_json(doc) == plan


def test_plan_json_round_trips_literal_leaves(shape: tuple[str, Decision, DecisionPlan]) -> None:
    _, _, plan = shape
    assert DecisionPlan.from_json(json.loads(json.dumps(plan.to_json()))) == plan


def test_a_literal_default_is_marked_on_its_leaf() -> None:
    (decision,) = decisions_of("typescript", SHAPES["typescript"][3])
    plan, _ = rewritten("typescript", SHAPES["typescript"][3], [decision])
    defaults = [leaf for leaf in plan.leaves if leaf.default]
    assert len(defaults) == 1 and defaults[0].const is True and defaults[0].text == "''"
    # the source outcome is always true; the gate's outcome is "a real operand was selected"
    trace, ids = trace_of(decision, plan)
    assert vector_text(Vector(("F", "F"), False), ids) in [
        vector_text(r.vector, ids) for r in trace.required if r.covered
    ]


# --------------------------------------------------------------------------------------------
# Python, end to end
# --------------------------------------------------------------------------------------------

PY_RULES = """\
def options(opts):
    return opts or {}


def label(show):
    return show and "text"


def pick(a, b):
    return a or b or "none"
"""

PY_TESTS = """\
import pytest

from app.rules import label, options, pick


@pytest.mark.req("REQ-1")
def test_options():
    assert options({"a": 1}) == {"a": 1}
    assert options(None) == {}


@pytest.mark.req("REQ-1")
def test_label():
    assert label(True) == "text"
    assert label(False) is False


@pytest.mark.req("REQ-1")
def test_pick():
    assert pick("x", 0) == "x"
    assert pick(0, "y") == "y"
    assert pick(0, 0) == "none"
"""

PY_IDS = ("app/rules.py::label::1", "app/rules.py::options::1", "app/rules.py::pick::1")


def decision_result(gate: GateResult, did: str) -> Any:
    return next(d for d in gate.decisions if d.decision_id == did)


def missing_vectors(gate: GateResult, did: str) -> list[str]:
    t = decision_result(gate, did).trace
    ids = list(t.condition_ids)
    return [vector_text(r.vector, ids) for r in t.required if not r.covered]


def test_python_folded_decisions_pass_with_complete_tests(tmp_path: Path) -> None:
    lock = py_fx.write_project(tmp_path, rules=PY_RULES, tests=PY_TESTS)
    _, gate = py_fx.trace(tmp_path, lock, flake_reruns=0)
    assert gate.passed, gate.findings + [r for d in gate.decisions for r in d.reasons]
    assert {d.decision_id for d in gate.decisions} == set(PY_IDS)
    assert all(d.status == "PASS" and d.trace.faults == [] for d in gate.decisions)


@pytest.mark.parametrize(
    "gone, did, vector",
    [
        ("    assert pick(0, 0) == \"none\"\n", "app/rules.py::pick::1", "A=F B=F -> F"),
        ("    assert label(False) is False\n", "app/rules.py::label::1", "A=F -> F"),
        ("    assert options(None) == {}\n", "app/rules.py::options::1", "A=F -> F"),
    ],
)
def test_python_incomplete_tests_fail_naming_the_missing_vector(
    tmp_path: Path, gone: str, did: str, vector: str
) -> None:
    assert gone in PY_TESTS
    lock = py_fx.write_project(tmp_path, rules=PY_RULES, tests=PY_TESTS.replace(gone, ""))
    _, gate = py_fx.trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed
    assert missing_vectors(gate, did) == [vector]
    assert decision_result(gate, did).status == "FAIL"


@pytest.fixture(scope="module")
def py_green(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    root = tmp_path_factory.mktemp("py_green")
    lock = py_fx.write_project(root, rules=PY_RULES, tests=PY_TESTS)
    run_dir, gate = py_fx.trace(root, lock, flake_reruns=0)
    assert gate.passed
    return root, run_dir


def _clone(green: tuple[Path, Path], tmp_path: Path) -> tuple[Path, Path]:
    root, run_dir = green
    new_root = tmp_path / "proj"
    shutil.copytree(root, new_root, symlinks=True)
    return new_root, new_root / run_dir.relative_to(root)


def _edit_trace(
    run_dir: Path, test: str, k: str, old: str, new: str, *, glob: str = "process-traced-*.json"
) -> None:
    path = next((run_dir / ev.TRACE_DIR).glob(glob))
    data = json.loads(path.read_text(encoding="utf-8"))
    per = data["trace"][test][k]
    per[new] = per.pop(old)
    data["binding"] = ev.process_binding(data)
    path.write_text(json.dumps(data, indent=1), encoding="utf-8")
    rec_path = run_dir / ev.RECORD_FILE
    record = json.loads(rec_path.read_text(encoding="utf-8"))
    record["runs"][data["role"]]["files"][path.name] = ev.sha256_file(path)
    rec_path.write_text(json.dumps(record, indent=1), encoding="utf-8")


@pytest.mark.parametrize(
    "test, k, old, new, did",
    [
        # `show and "text"`: the literal (position 1) is recorded false although it is folded true
        ("tests/test_rules.py::test_label", "0", "0T,1T>T", "0T,1F>F", PY_IDS[0]),
        # `a or b or "none"`: the default (position 2) recorded false
        ("tests/test_rules.py::test_pick", "2", "0F,1F,2T>T", "0F,1F,2F>F", PY_IDS[2]),
    ],
)
def test_python_a_contradicting_observation_fails_loudly(
    py_green: tuple[Path, Path], tmp_path: Path, test: str, k: str, old: str, new: str, did: str
) -> None:
    root, run_dir = _clone(py_green, tmp_path)
    _edit_trace(run_dir, test, k, old, new)
    ctx = load_context(run_dir, root, check_tree=True, tool_version="test")
    gate = evaluate(ctx)
    assert not gate.passed
    assert any(f.startswith(f"INTERNAL FAULT in {did}") for f in gate.findings), gate.findings
    result = decision_result(gate, did)
    assert result.status == "FAIL"
    assert any("INTERNAL FAULT" in r for r in result.reasons)
    assert result.trace.rejected == {}


def test_python_a_stale_lock_is_drift_even_with_a_folded_record(tmp_path: Path) -> None:
    lock = py_fx.write_project(tmp_path, rules=PY_RULES, tests=PY_TESTS)
    # the code now folds a different literal; the lock still says `"none"`
    rules = PY_RULES.replace('a or b or "none"', 'a or b or "other"')
    (tmp_path / "src" / "app" / "rules.py").write_text(rules, encoding="utf-8")
    _, gate = py_fx.trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed
    assert any(
        "changed since the lock" in r or "drift" in r or "source" in r
        for r in decision_result(gate, PY_IDS[2]).reasons
    )


# --------------------------------------------------------------------------------------------
# TypeScript, end to end (node --test)
# --------------------------------------------------------------------------------------------

TS_RULES = """\
export function name(n: string | null): string {
  return n ?? '';
}

export function banner(show: boolean): string | false {
  return show && 'text';
}

export function either(a: string | null, b: string | null): string {
  return a ?? b ?? '';
}
"""

TS_CASES = {
    "name": {
        "set": "assert.equal(name('x'), 'x');",
        "null": "assert.equal(name(null), '');",
    },
    "banner": {
        "shown": "assert.equal(banner(true), 'text');",
        "hidden": "assert.equal(banner(false), false);",
    },
    "either": {
        "a": "assert.equal(either('x', null), 'x');",
        "b": "assert.equal(either(null, 'y'), 'y');",
        "none": "assert.equal(either(null, null), '');",
    },
}
TS_IDS = {
    "name": "rules.ts::name::1",
    "banner": "rules.ts::banner::1",
    "either": "rules.ts::either::1",
}


def ts_tests(drop: tuple[tuple[str, str], ...] = ()) -> str:
    groups = [
        (g, [ts_fx.case(n, b) for n, b in cases.items() if (g, n) not in drop])
        for g, cases in TS_CASES.items()
    ]
    return ts_fx.suite("import { name, banner, either } from '../src/rules.ts';", *groups)


def _need_ts() -> None:
    pytest.importorskip("tree_sitter_typescript")
    if (reason := ts_fx.node_skip_reason()) is not None:
        pytest.skip(reason)


def test_typescript_folded_decisions_pass_with_complete_tests(tmp_path: Path) -> None:
    _need_ts()
    lock = ts_fx.write_project(tmp_path, rules=TS_RULES, tests=ts_tests())
    _, gate = ts_fx.trace(tmp_path, lock)
    assert gate.passed, gate.findings + [r for d in gate.decisions for r in d.reasons]
    assert {d.decision_id for d in gate.decisions} == set(TS_IDS.values())
    assert all(d.status == "PASS" and d.trace.faults == [] for d in gate.decisions)


@pytest.mark.parametrize(
    "gone, vector",
    [
        (("name", "null"), "A=F -> F"),
        (("banner", "hidden"), "A=F -> F"),
        (("either", "none"), "A=F B=F -> F"),
    ],
)
def test_typescript_incomplete_tests_fail_naming_the_missing_vector(
    tmp_path: Path, gone: tuple[str, str], vector: str
) -> None:
    _need_ts()
    lock = ts_fx.write_project(tmp_path, rules=TS_RULES, tests=ts_tests((gone,)))
    _, gate = ts_fx.trace(tmp_path, lock)
    assert not gate.passed
    did = TS_IDS[gone[0]]
    assert missing_vectors(gate, did) == [vector]
    assert decision_result(gate, did).status == "FAIL"


@pytest.fixture(scope="module")
def ts_green(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    _need_ts()
    root = tmp_path_factory.mktemp("ts_green")
    lock = ts_fx.write_project(root, rules=TS_RULES, tests=ts_tests())
    run_dir, gate = ts_fx.trace(root, lock)
    assert gate.passed
    return root, run_dir


def test_typescript_a_contradicting_observation_fails_loudly(
    ts_green: tuple[Path, Path], tmp_path: Path
) -> None:
    root, run_dir = _clone(ts_green, tmp_path)
    did = TS_IDS["banner"]
    # `show && 'text'`, test "shown": the literal (position 1) recorded false, outcome consistent
    assert _forge_jsonl(run_dir, b'"token":"0T,1T>T"', b'"token":"0T,1F>F"') >= 1
    gate = evaluate(load_context(run_dir, root, check_tree=True, tool_version="test"))
    assert not gate.passed
    assert any(f.startswith(f"INTERNAL FAULT in {did}") for f in gate.findings), gate.findings
    result = decision_result(gate, did)
    assert result.status == "FAIL" and result.trace.rejected == {}
    assert any("INTERNAL FAULT" in r for r in result.reasons)


def _forge_jsonl(run_dir: Path, old: bytes, new: bytes) -> int:
    """Edit the traced run's observation lines, re-seal each file and re-list it: only the gate's
    own projection can catch this. Returns how many files were edited."""
    record = ev.load_record(run_dir)
    edited = 0
    for name in list(record["runs"]["traced"]["files"]):
        path = run_dir / ev.TRACE_DIR / name
        body = path.read_bytes().splitlines(keepends=True)[:-1]
        forged = [line.replace(old, new) for line in body]
        if forged == body:
            continue
        sealed = b"".join(forged)
        end = {
            "t": "end",
            "exit_status": 0,
            "lines": len(forged),
            "digest": hashlib.sha256(sealed).hexdigest(),
        }
        path.write_bytes(sealed + (json.dumps(end, sort_keys=True) + "\n").encode())
        record["runs"]["traced"]["files"][name] = ev.sha256_file(path)
        edited += 1
    (run_dir / ev.RECORD_FILE).write_text(ev.dumps(record), encoding="utf-8")
    return edited


def test_untraceable_text_for_a_swallowed_operand_says_so() -> None:
    """`a && (b || true)`: `b` is in no condition of the lock, so it is not traced."""
    (decision,) = ap.extract("def f(a, b, c):\n    return a and (b or True) and c\n", "t.py")
    result = tracers.get("python").rewrite(  # type: ignore[union-attr]
        "def f(a, b, c):\n    return a and (b or True) and c\n", [decision], {decision.id: 0}
    )
    assert result.plans == []
    assert "not one of the lock's conditions" in result.untraceable[decision.id]
    assert "folded away" in result.untraceable[decision.id]


def test_a_missing_expression_for_a_plan_with_literals_is_a_fault() -> None:
    (decision,) = ap.extract("def f(a):\n    return a and True\n", "t.py")
    plan, _ = rewritten("python", "def f(a):\n    return a and True\n", [decision])
    with pytest.raises(FoldFault):
        event_to_vector(plan, ["A"], parse_event("0T,1T>T"))


# --------------------------------------------------------------------------------------------
# Go, Rust and C, end to end (skipped without the toolchain)
# --------------------------------------------------------------------------------------------

GO_FX = """\
package fx

func Open(a, b bool) bool {
	return (a || b) && true
}
"""

GO_TESTS = """\
package fx

import "testing"

// vv: req:REQ-1
func TestOpenA(t *testing.T) {
	if !Open(true, false) {
		t.Fatal("a")
	}
}

// vv: req:REQ-1
func TestOpenB(t *testing.T) {
	if !Open(false, true) {
		t.Fatal("b")
	}
}

// vv: req:REQ-1
func TestOpenNone(t *testing.T) {
	if Open(false, false) {
		t.Fatal("none")
	}
}
"""


def test_go_folded_decision_passes_and_an_incomplete_suite_fails(tmp_path: Path) -> None:
    pytest.importorskip("tree_sitter_go")
    from . import go_fixture as gf

    if (reason := gf.go_skip_reason()) is not None:
        pytest.skip(reason)
    did = "fx.go::Open::1"
    full = tmp_path / "full"
    lock = gf.write_module(full, fx=GO_FX, tests=GO_TESTS)
    _, gate = gf.go_trace(full, lock)
    assert gate.passed, gate.findings + [r for d in gate.decisions for r in d.reasons]
    short = tmp_path / "short"
    cut = GO_TESTS.split("// vv: req:REQ-1\nfunc TestOpenNone")[0]
    lock = gf.write_module(short, fx=GO_FX, tests=cut)
    _, gate = gf.go_trace(short, lock)
    assert not gate.passed
    assert missing_vectors(gate, did) == ["A=F B=F -> F"]


RUST_LIB = """\
pub fn open(a: bool, b: bool) -> bool {
    (a || b) && true
}

#[cfg(test)]
mod tests {
    use super::*;

    // vv: req:REQ-1
    #[test]
    fn open_a() {
        assert!(open(true, false));
    }

    // vv: req:REQ-1
    #[test]
    fn open_b() {
        assert!(open(false, true));
    }

    // vv: req:REQ-1
    #[test]
    fn open_none() {
        assert!(!open(false, false));
    }
}
"""


def test_rust_folded_decision_passes_and_an_incomplete_suite_fails(tmp_path: Path) -> None:
    pytest.importorskip("tree_sitter_rust")
    from . import test_rust_tracer as rt

    if rt.NO_CARGO is not None:
        pytest.skip(rt.NO_CARGO)
    did = "src/lib.rs::open::1"
    full = tmp_path / "full"
    lock = rt.write_crate(full, lib=RUST_LIB, other="", it=None)
    _, gate = rt.rust_trace(full, lock)
    assert gate.passed, gate.findings + [r for d in gate.decisions for r in d.reasons]
    short = tmp_path / "short"
    tagged = "    // vv: req:REQ-1\n    #[test]\n    fn open_none"
    cut = RUST_LIB.replace(tagged, "    #[test]\n    fn open_none")
    assert cut != RUST_LIB
    lock = rt.write_crate(short, lib=cut, other="", it=None)
    _, gate = rt.rust_trace(short, lock)
    assert not gate.passed
    assert missing_vectors(gate, did) == ["A=F B=F -> F"]


C_FOLD_RULES = """\
#include "rules.h"

int open_gate(int a, int b) {
    if ((a || b) && 1) {
        return 1;
    }
    return 0;
}
"""
C_FOLD_HEADER = "#ifndef RULES_H\n#define RULES_H\nint open_gate(int a, int b);\n#endif\n"
C_FOLD_BODY = """\
    CHECK("open_a", open_gate(1, 0) == 1);
    CHECK("open_b", open_gate(0, 1) == 1);
    CHECK("open_none", open_gate(0, 0) == 0);
"""


def test_c_folded_decision_passes_and_an_incomplete_suite_fails(tmp_path: Path) -> None:
    from . import c_fixture as cf

    cf.need_toolchain()
    did = "rules.c::open_gate::1"
    full = tmp_path / "full"
    cf.c_project(full, rules=C_FOLD_RULES, body=C_FOLD_BODY, header=C_FOLD_HEADER)
    _, gate = cf.trace(full, "c", cf.C_OPTIONS)
    assert gate.passed, gate.findings + [r for d in gate.decisions for r in d.reasons]
    short = tmp_path / "short"
    cut = C_FOLD_BODY.replace('    CHECK("open_none", open_gate(0, 0) == 0);\n', "")
    cf.c_project(short, rules=C_FOLD_RULES, body=cut, header=C_FOLD_HEADER)
    _, gate = cf.trace(short, "c", cf.C_OPTIONS)
    assert not gate.passed
    assert missing_vectors(gate, did) == ["A=F B=F -> F"]
