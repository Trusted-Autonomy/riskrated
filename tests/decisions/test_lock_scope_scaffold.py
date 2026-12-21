"""T8 lockfile, scope selection, and T11 scaffold generator."""

from __future__ import annotations

import json
from typing import Any

import pytest

from riskrated.decisions import analyzer_python as ap
from riskrated.decisions.engine import Config, DecisionAnalysis, analyze_decision
from riskrated.decisions.lockfile import (
    LockError,
    build_lock,
    dumps,
    loads,
)
from riskrated.decisions.scaffold import (
    SCAFFOLD_MARKER,
    SENTINEL,
    ScaffoldError,
    find_unfilled_stubs,
    generate_pytest_scaffold,
)
from riskrated.decisions.scope import glob_match, select_scope

SRC = (
    "def gate(account, tok):\n"
    "    if account is None or account.status != 'active':\n"
    "        raise ValueError\n"
    "    if tok and tok.expired:\n"
    "        raise ValueError\n"
)
REFORMATTED = (
    "# reformatted\n\n\ndef gate(account,\n         tok):\n"
    '    if (account is None or account.status != "active"):\n        raise ValueError\n\n'
    "    if (tok\n            and tok.expired):\n        raise ValueError\n"
)


def analyses(source: str, config: Config | None = None) -> list[DecisionAnalysis]:
    cfg = config or Config()
    return [analyze_decision(d, cfg) for d in ap.extract(source, "auth/gate.py")]


def lock_text(source: str = SRC, scope: Any = None) -> str:
    scope = scope or [{"path": "auth/*.py", "requirement_ids": ["REQ-1"]}]
    ds = ap.extract(source, "auth/gate.py")
    sel = select_scope(ds, scope)
    cfg = Config()
    lock = build_lock(
        [analyze_decision(d, cfg) for d in sel.in_scope], cfg, scope, sel.requirement_ids
    )
    return dumps(lock)


# ---- lockfile -------------------------------------------------------------------------------


def test_lock_is_byte_identical_on_repeat_runs() -> None:
    assert lock_text() == lock_text()


def test_reformatting_the_source_leaves_the_lock_byte_identical() -> None:
    assert lock_text(SRC) == lock_text(REFORMATTED)


def test_lock_has_no_timestamps_or_source_positions() -> None:
    text = lock_text()
    for forbidden in ("start_line", "end_line", "timestamp", "generated_at", "span"):
        assert forbidden not in text
    assert text.endswith("\n") and text.isascii()


def test_changed_expression_changes_the_lock() -> None:
    assert lock_text(SRC) != lock_text(SRC.replace("is None or", "is not None or"))


def test_lock_records_schema_status_requirements_hash_and_vectors() -> None:
    data = json.loads(lock_text())
    assert data["schema_version"] == 2 and data["schema_status"] == "provisional"
    first = data["decisions"][0]
    assert first["id"] == "auth/gate.py::gate::1"
    assert first["requirement_ids"] == ["REQ-1"]
    assert len(first["source_hash"]) == 64
    assert first["criterion_applied"] == "masking"
    assert [v["id"] for v in first["vectors"]] == ["v1", "v2", "v3"]
    assert {p["condition"] for p in first["required_pairs"]} == {"A", "B"}
    assert data["config"]["hash_scheme"] == "rr-expr-v1"


def test_lock_roundtrips_through_the_reader() -> None:
    text = lock_text()
    assert dumps(loads(text)) == text


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.update(schema_version=3),
        lambda d: d.pop("decisions"),
        lambda d: d["decisions"][0].pop("source_hash"),
        lambda d: d["decisions"].append(d["decisions"][0]),
    ],
)
def test_reader_fails_closed_on_unknown_or_malformed_locks(mutate: Any) -> None:
    data = json.loads(lock_text())
    mutate(data)
    with pytest.raises(LockError):
        loads(json.dumps(data))
    with pytest.raises(LockError):
        loads("{not json")


def test_unanalyzable_decisions_are_recorded_with_their_reason_not_dropped() -> None:
    src = "def f(a, b):\n    ok = a and b\n    ok = not ok\n    if ok:\n        pass\n"
    ds = ap.extract(src, "auth/x.py")
    cfg = Config()
    lock = build_lock([analyze_decision(d, cfg) for d in ds], cfg, [{"path": "auth/*.py"}])
    (entry,) = lock.decisions
    assert entry["analyzable"] is False and "bound 2 times" in entry["unanalyzable_reason"]


# ---- scope ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("pattern", "path", "expected"),
    [
        ("auth/*.py", "auth/gate.py", True),
        ("auth/*.py", "auth/sub/gate.py", False),
        ("auth/**", "auth/sub/gate.py", True),
        ("**/gate.py", "gate.py", True),
        ("**/gate.py", "a/b/gate.py", True),
        ("src/?.py", "src/a.py", True),
        ("src/?.py", "src/ab.py", False),
    ],
)
def test_glob_match(pattern: str, path: str, expected: bool) -> None:
    assert glob_match(pattern, path) is expected


def test_scope_selection_logs_every_exclusion_with_a_reason() -> None:
    ds = ap.extract(SRC, "auth/gate.py") + ap.extract(SRC, "other/util.py")
    sel = select_scope(ds, [{"path": "auth/*.py", "function": "gate", "requirement_ids": ["R1"]}])
    assert {d.path for d in sel.in_scope} == {"auth/gate.py"}
    assert len(sel.exclusions) == 2
    assert all(e.path == "other/util.py" and e.reason for e in sel.exclusions)
    assert sel.requirement_ids["auth/gate.py::gate::1"] == ("R1",)


def test_scope_by_exact_decision_id_and_empty_entries_match_nothing() -> None:
    ds = ap.extract(SRC, "auth/gate.py")
    sel = select_scope(ds, [{"decision": "auth/gate.py::gate::2"}, {}])
    assert [d.id for d in sel.in_scope] == ["auth/gate.py::gate::2"]


def test_unanalyzable_in_scope_is_surfaced_for_fail_closed_gates() -> None:
    src = "def f(a, b):\n    ok = a and b\n    ok = not ok\n    if ok:\n        pass\n"
    sel = select_scope(ap.extract(src, "auth/x.py"), [{"path": "auth/*.py"}])
    assert len(sel.unanalyzable_in_scope) == 1


# ---- scaffold -------------------------------------------------------------------------------


def _first() -> DecisionAnalysis:
    return analyses(SRC)[0]


def test_scaffold_compiles_and_has_one_stub_per_vector() -> None:
    code = generate_pytest_scaffold(_first(), ["REQ-1"])
    compile(code, "<scaffold>", "exec")
    assert code.count("def test_mcdc_") == 3
    assert code.count('@pytest.mark.mcdc("auth/gate.py::gate::1 v') == 3
    assert code.count('@pytest.mark.req("REQ-1")') == 3
    assert code.count(f"@pytest.mark.{SCAFFOLD_MARKER}") == 3


@pytest.mark.filterwarnings("ignore::pytest.PytestUnknownMarkWarning")
def test_every_generated_stub_fails_when_run() -> None:
    code = generate_pytest_scaffold(_first(), ["REQ-1"])
    ns: dict[str, Any] = {}
    exec(compile(code, "<scaffold>", "exec"), ns)  # noqa: S102 (generated test file under test)
    tests = [v for k, v in ns.items() if k.startswith("test_mcdc_")]
    assert len(tests) == 3
    for fn in tests:
        with pytest.raises(pytest.fail.Exception, match=SENTINEL):
            fn()


def test_stub_detector_flags_unfilled_and_accepts_filled_tests() -> None:
    code = generate_pytest_scaffold(_first(), ["REQ-1"])
    assert find_unfilled_stubs(code) == [
        "test_mcdc_auth_gate_py_gate_1_v1",
        "test_mcdc_auth_gate_py_gate_1_v2",
        "test_mcdc_auth_gate_py_gate_1_v3",
    ]
    filled = (
        "import pytest\n\n"
        '@pytest.mark.mcdc("auth/gate.py::gate::1 v1")\n'
        "def test_real():\n    assert gate(None, None) is None\n"
    )
    assert find_unfilled_stubs(filled) == []
    still_stubbed_without_marker = filled + f'\ndef test_x():\n    pytest.fail("{SENTINEL}")\n'
    assert find_unfilled_stubs(still_stubbed_without_marker) == ["test_x"]


def test_scaffold_without_requirement_says_unassigned_and_never_invents_one() -> None:
    code = generate_pytest_scaffold(_first())
    assert "req: UNASSIGNED" in code
    assert "pytest.mark.req" not in code


def test_scaffold_lists_uncovered_conditions_as_gaps_not_stubs() -> None:
    a = analyses("def f(x):\n    if x > 5 and x > 3:\n        pass\n")[0]
    code = generate_pytest_scaffold(a, ["R"])
    assert code.count("def test_mcdc_") == 2
    assert "has NO required pair" in code


def test_scaffold_refuses_unanalyzable_decisions() -> None:
    src = "def f(a, b):\n    ok = a and b\n    ok = not ok\n    if ok:\n        pass\n"
    with pytest.raises(ScaffoldError):
        generate_pytest_scaffold(analyses(src)[0])
