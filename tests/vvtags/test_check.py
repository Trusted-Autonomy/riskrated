"""`rr vv check` end to end on a tmp project: resolution, vectors, reach, orphans, zero tags."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from riskrated.decisions.lockfile import LOCK_FILENAME
from riskrated.errors import ConfigError
from riskrated.vvtags import grammar as gm
from riskrated.vvtags.check import failed, load_inputs, run_check
from riskrated.vvtags.model import ERROR, WARN
from tests.vvtags.conftest import BASE_TESTS, RULES, Build, check, codes, write_lock

DEC = "src/shop/rules.py::can_ship::1"
H = "# " + "vv:"


def test_clean_project_has_no_findings_and_strong_reach(project: Build) -> None:
    res = check(project())
    assert res.findings == []
    assert res.tags == 2 and res.refs == 2
    assert res.summary["claims_by_status"] == {"resolved": 2}
    assert res.summary["reach_verdicts"] == {"strong": 2}
    assert not failed(res, "error")


# ---- (a) resolution -------------------------------------------------------------------------


def test_unknown_row_requirement_and_decision_ids_are_errors_with_positions(
    project: Build,
) -> None:
    tests = (
        "from shop.pricing import compute_total\n\n\n"
        f"{H} row:NOPE, req:NOPE, dec:src/shop/rules.py::gone::1\n"
        "def test_a():\n    compute_total([1])\n"
    )
    res = check(project(tests))
    assert sorted(codes(res, ERROR)) == ["orphan-decision", "unresolved-id", "unresolved-id"]
    by_col = {f.col: f for f in res.findings}
    assert set(by_col) == {7, 17, 27}
    assert all(f.path == "tests/test_shop.py" and f.line == 4 for f in res.findings)
    assert failed(res, "error")


def test_known_row_and_requirement_resolve(project: Build) -> None:
    tests = (
        "from shop.pricing import compute_total\n\n\n"
        f"{H} row:FIN-01, req:REQ-SHIP-1\ndef test_a():\n    compute_total([1])\n"
    )
    res = check(project(tests))
    assert codes(res, ERROR) == []
    assert res.summary["claims_by_status"] == {"resolved": 2}


def test_native_ids_without_their_source_configured_cannot_resolve(project: Build) -> None:
    cfg = project(f"{H} dec:{DEC}\ndef test_a():\n    pass\n", lock=False)
    res = check(cfg)
    assert codes(res, ERROR) == ["orphan-decision"]
    assert "no decisions lock" in res.findings[0].message


def test_syntax_and_grammar_errors_fail_closed(project: Build) -> None:
    tests = (
        f"{H} row:FIN-01,\n#vv: row:FIN-01\n{H} what is this\ndef test_a():\n    pass\n"
        f"{H} row:FIN-01\ndef helper():\n    pass\n"
    )
    res = check(project(tests), reach=False)
    assert sorted(codes(res, ERROR)) == sorted(
        [gm.EMPTY_ITEM, gm.NEAR_MISS, gm.MALFORMED_ID, gm.DETACHED]
    )
    assert failed(res, "error")


def test_python_that_does_not_parse_is_an_error_not_silence(project: Build) -> None:
    res = check(project(f"{H} row:FIN-01\ndef test_a(:\n"), reach=False)
    assert gm.UNPARSEABLE in codes(res, ERROR)


# ---- harness-form ids and the spec catalogue ------------------------------------------------

SPEC = "### Invariants\n- **P1, a rule.** text\n\n### MC/DC requirements\n**D8, decision** = a.\n"


def test_harness_ids_are_checked_against_the_spec_dead_and_unbound(project: Build) -> None:
    tests = f"{H} P1, D8, P77\ndef test_a():\n    pass\n"
    cfg = project(tests, toml_extra='spec = "spec.md"\n', files={"spec.md": SPEC})
    res = check(cfg, reach=False)
    assert codes(res, ERROR) == ["dead-id"]
    assert [f.severity for f in res.findings if f.code == "unbound-id"] == [WARN, WARN]
    assert res.summary["claims_by_status"] == {"dead": 1, "unbound": 2}


def test_binding_a_harness_id_to_a_decision_and_a_vector(project: Build) -> None:
    tests = (
        "from shop.rules import can_ship\n\n\n"
        f"{H} D8\ndef test_a():\n    can_ship(None, None)\n\n\n"
        f"{H} D8.S1\ndef test_b():\n    can_ship(None, None)\n"
    )
    toml = f'spec = "spec.md"\n[vv.bind]\n"D8" = "dec:{DEC}"\n"D8.S1" = "dec:{DEC}#v1"\n'
    cfg = project(tests, toml_extra=toml, files={"spec.md": SPEC + "| S1 | T |\n"})
    res = check(cfg)
    assert codes(res, ERROR) == [], res.findings
    kinds = {c.ref.raw: [t.kind for t in c.targets] for c in res.claims}
    assert kinds == {"D8": ["dec"], "D8.S1": ["vec"]}


def test_a_child_id_falls_back_to_its_parents_binding_as_a_decision_level_claim(
    project: Build,
) -> None:
    tests = f"{H} D8.S9\ndef test_a():\n    pass\n"
    toml = f'spec = "spec.md"\nplan_ids = "plan.txt"\n[vv.bind]\n"D8" = "dec:{DEC}#v1"\n'
    cfg = project(tests, toml_extra=toml, files={"spec.md": SPEC, "plan.txt": "D8.S9\n"})
    res = check(cfg, reach=False)
    (claim,) = res.claims
    assert [t.kind for t in claim.targets] == ["dec"]  # never a vector claim by inheritance
    assert claim.via.startswith("ancestor")


def test_uncovered_scope_ids_and_unknown_scope_entries(project: Build) -> None:
    tests = f"{H} P1\ndef test_a():\n    pass\n"
    toml = 'spec = "spec.md"\nscope = "scope.txt"\n'
    cfg = project(
        tests, toml_extra=toml, files={"spec.md": SPEC, "scope.txt": "P1\nD8\nD99 # typo\n"}
    )
    res = check(cfg, reach=False)
    assert sorted(f.subject for f in res.findings if f.code == "uncovered-id") == ["D8", "D99"]
    assert [f.subject for f in res.findings if f.code == "unknown-scope-id"] == ["D99"]


# ---- (b) vectors, (d) stale / pins ----------------------------------------------------------


def lock_vectors(root: Path) -> list[dict[str, object]]:
    lock = json.loads((root / LOCK_FILENAME).read_text(encoding="utf-8"))
    (entry,) = [e for e in lock["decisions"] if e["id"] == DEC]
    return list(entry["vectors"])


def test_vector_claims_check_existence_and_report_the_independence_pair(project: Build) -> None:
    root = project().parent
    vectors = lock_vectors(root)
    assert len(vectors) == 3  # (A and B): TT, FU, TF
    tests = (
        "from shop.rules import can_ship\n\n\n"
        f"{H} dec:{DEC}#v1\ndef test_a():\n    can_ship(None, None)\n\n\n"
        f"{H} dec:{DEC}#v2\ndef test_b():\n    can_ship(None, None)\n\n\n"
        f"{H} dec:{DEC}#v9\ndef test_c():\n    can_ship(None, None)\n"
    )
    (root / "tests/test_shop.py").write_text(tests, encoding="utf-8")
    res = check(root / "riskrated.toml")
    assert codes(res, ERROR) == ["unknown-vector"]
    bad = res.findings[0]
    assert bad.line == 14 and "v9" in bad.message and "v1, v2, v3" in bad.message
    notes = {c.ref.vector: c.note for c in res.claims if c.ref.vector in ("v1", "v2")}
    assert "true side of A" in notes["v1"] or "false side of" in notes["v1"]
    assert all("->" in n for n in notes.values())
    # v1 and v2 are claimed, v3 is not; the pair (v1, v3) is half claimed -> a warning
    assert "pair-half-claimed" in codes(res, WARN)
    assert "unclaimed-vector" in codes(res)


def test_pin_must_match_the_lock_source_hash(project: Build) -> None:
    root = project().parent
    lock = json.loads((root / LOCK_FILENAME).read_text(encoding="utf-8"))
    (entry,) = [e for e in lock["decisions"] if e["id"] == DEC]
    good = entry["source_hash"].split(":")[-1][:12]
    tests = (
        "from shop.rules import can_ship\n\n\n"
        f"{H} dec:{DEC}@{good}\ndef test_a():\n    can_ship(None, None)\n\n\n"
        f"{H} dec:{DEC}@deadbeef\ndef test_b():\n    can_ship(None, None)\n"
    )
    (root / "tests/test_shop.py").write_text(tests, encoding="utf-8")
    res = check(root / "riskrated.toml")
    assert codes(res, ERROR) == ["pin-mismatch"]
    assert res.findings[0].line == 9


def test_stale_decision_makes_every_claim_on_it_an_error(project: Build) -> None:
    cfg = project()
    root = cfg.parent
    (root / "src/shop/rules.py").write_text(RULES.replace("user.active", "user.enabled"), "utf-8")
    res = check(cfg)
    assert "stale-decision" in codes(res, ERROR)
    # regenerate the lock: clean again
    write_lock(root, "src/shop/rules.py")
    assert codes(check(cfg), ERROR) == []


def test_lock_decision_removed_from_source_is_stale_not_silently_dropped(project: Build) -> None:
    cfg = project()
    root = cfg.parent
    (root / "src/shop/rules.py").write_text(
        "def can_ship(order, user):\n    return True\n", "utf-8"
    )
    assert "stale-decision" in codes(check(cfg), ERROR)


# ---- (c) static reach -----------------------------------------------------------------------


def test_a_tag_whose_test_does_not_reach_the_row_is_suspect(project: Build) -> None:
    tests = (
        "from shop.pricing import compute_total\n\n\n"
        f"{H} row:AUD-01\ndef test_unrelated():\n    assert compute_total([1])\n"
    )
    cfg = project(tests)
    res = check(cfg)
    (f,) = [f for f in res.findings if f.code == "suspect-tag"]
    assert f.severity == WARN and f.line == 4 and "AUD-01" in f.message
    assert not failed(res, "error") and failed(res, "warn")
    assert [
        f.severity for f in check(cfg, suspect="error").findings if f.code == "suspect-tag"
    ] == [ERROR]
    assert not [f for f in check(cfg, suspect="off").findings if f.code == "suspect-tag"]
    assert check(cfg, reach=False).reaches == []


def test_import_only_reach_is_weak(project: Build) -> None:
    tests = (
        "from shop.pricing import compute_total\n\n\n"
        f"{H} row:FIN-01\ndef test_a():\n    f = compute_total\n    assert f\n"
    )
    res = check(project(tests))
    assert [f.code for f in res.findings] == ["weak-reach"]


def test_reach_follows_a_helper_call_chain(project: Build) -> None:
    tests = (
        "from shop.pricing import compute_total\n\n\n"
        "def _helper():\n    return compute_total([1])\n\n\n"
        f"{H} row:FIN-01\ndef test_a():\n    assert _helper() == 1\n"
    )
    res = check(project(tests))
    assert res.findings == []


# ---- (d) zero tags, duplicates --------------------------------------------------------------


def test_require_rows_flags_rows_above_the_gate_floor_without_a_tag(project: Build) -> None:
    res = check(project(), require=("rows",))
    missing = sorted(f.subject for f in res.findings if f.code == "untagged-row")
    assert missing == ["AUD-01", "FIN-03"]  # FIN-01 is tagged; OPS-01 (5) is below the floor 12
    res = check(project(), require=("rows",), require_min_score=19)
    assert [f.subject for f in res.findings if f.code == "untagged-row"] == []


def test_require_decisions_and_requirements(project: Build) -> None:
    cfg = project(f"{H} row:FIN-01\ndef test_total():\n    pass\n")
    res = check(cfg, reach=False, require=("decisions", "requirements"))
    assert [f.code for f in res.findings if f.severity == ERROR] == [
        "untagged-decision",
        "untagged-requirement",
    ]


def test_without_require_nothing_untagged_is_an_error(project: Build) -> None:
    res = check(project(f"{H} row:FIN-01\ndef test_total():\n    pass\n"), reach=False)
    assert codes(res, ERROR) == []


def test_duplicate_claims_in_one_test(project: Build) -> None:
    tests = (
        "from shop.pricing import compute_total\n\n\n"
        f"{H} row:FIN-01\n{H} row:FIN-01\ndef test_a():\n    compute_total([1])\n"
    )
    res = check(project(tests))
    assert "duplicate-claim" in codes(res)


def test_unclaimed_vectors_are_informational_unless_required(project: Build) -> None:
    cfg = project()
    root = cfg.parent
    (root / "tests/test_shop.py").write_text(
        f"from shop.rules import can_ship\n\n\n{H} dec:{DEC}#v1\ndef test_a():\n"
        "    can_ship(None, None)\n",
        "utf-8",
    )
    res = check(cfg)
    infos = [f for f in res.findings if f.code == "unclaimed-vector"]
    assert [f.severity for f in infos] == ["info"]
    res = check(cfg, require=("vectors",))
    assert any(f.code == "unclaimed-vector" and f.severity == ERROR for f in res.findings)


# ---- configuration --------------------------------------------------------------------------


def test_a_missing_lock_named_in_config_is_a_tool_error(project: Build) -> None:
    cfg = project(toml_extra='lock = "nope.json"\n')
    with pytest.raises(ConfigError):
        load_inputs(cfg, None)


def test_unknown_vv_keys_and_values_are_config_errors(project: Build) -> None:
    for extra in (
        "bogus = 1\n",
        'suspect = "loud"\n',
        'require = ["everything"]\n',
        'languages = ["cobol"]\n',
        'roots = ["../x"]\n',
    ):
        cfg = project(toml_extra=extra)
        with pytest.raises(ConfigError):
            load_inputs(cfg, None)


def test_standalone_mode_without_a_config_checks_shapes_only(tmp_path: Path) -> None:
    (tmp_path / "a.rs").write_text(
        f"// {'vv:'} D1\n#[test]\nfn t() {{}}\n// {'vv:'} row:X\n", encoding="utf-8"
    )
    inputs = load_inputs(None, tmp_path, {"roots": (".",)}, reach=False)
    res = run_check(inputs)
    # D1: no catalogue, nothing to bind to: info per id plus one warning that nothing was checked.
    # The second tag is detached (no test follows).
    assert sorted((f.code, f.severity) for f in res.findings) == [
        ("detached-tag", "error"),
        ("harness-ids-unchecked", "warn"),
        ("unbound-id", "info"),
    ]


def test_rust_and_typescript_tags_are_checked_for_row_ids(project: Build) -> None:
    cfg = project(
        files={
            "tests/it.test.ts": "// vv: row:FIN-01, row:NOPE\nit('works', () => {});\n",
            "tests/t.rs": "// vv: row:FIN-01\n#[test]\nfn t() {}\n",
        },
        toml_extra="",
    )
    res = check(cfg, reach=False)
    assert [(f.code, f.path) for f in res.findings] == [("unresolved-id", "tests/it.test.ts")]
    assert res.summary["claims_by_status"] == {"resolved": 4, "unresolved": 1}
    assert BASE_TESTS  # (the python tests are still scanned)


def test_a_vector_claimed_by_two_tests_is_noted(project: Build) -> None:
    tests = (
        "from shop.rules import can_ship\n\n\n"
        f"{H} dec:{DEC}#v1\ndef test_a():\n    can_ship(None, None)\n\n\n"
        f"{H} dec:{DEC}#v1\ndef test_b():\n    can_ship(None, None)\n"
    )
    res = check(project(tests))
    dups = [f for f in res.findings if f.code == "duplicate-vector-claim"]
    assert [f.severity for f in dups] == ["info"]
    assert "test_a" in dups[0].message and "test_b" in dups[0].message
