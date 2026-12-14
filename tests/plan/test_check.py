"""`rr plan check`: the edit loop fails closed on a silent drop, an unexplained rejection or
tampered evidence, and records the edited plan's hash."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from riskrated.plan.check import check_plan, record_verdict
from riskrated.plan.cli import check_main
from riskrated.standards.yamlio import load_strict_yaml

from .conftest import Data, Env, action_of, clause, edit_plan, sha256_file

FIX = ("PW.8.2", "fix_citations")


def _fails(plan: Path, text: str) -> None:
    v = check_plan(plan)
    assert not v.passed
    assert any(text in p for p in v.problems), v.problems


def test_a_fresh_plan_passes(plan_path: Path) -> None:
    v = check_plan(plan_path)
    assert v.passed, v.problems
    assert v.plan_sha256 == sha256_file(plan_path)
    assert v.counts["clauses"] == 42


def test_status_notes_owner_and_constraints_are_free_to_edit(plan_path: Path) -> None:
    def edit(d: Data) -> None:
        clause(d, "PW.8.2")["status"] = "accepted"
        clause(d, "PW.8.2")["owner"] = "qa lead"
        clause(d, "PW.8.2")["notes"] = "agreed in review"
        action_of(d, *FIX)["status"] = "accepted"
        d["constraints"]["exclude_paths"] = ["src/shop/legacy/*"]
        d["constraints"]["max_effort"] = "M"

    before = sha256_file(plan_path)
    edit_plan(plan_path, edit)
    v = check_plan(plan_path)
    assert v.passed, v.problems
    assert v.plan_sha256 != before  # the edited plan has its own hash


def test_dropped_clause_fails(plan_path: Path) -> None:
    edit_plan(plan_path, lambda d: d["clauses"].remove(clause(d, "RV.3.2")))
    _fails(plan_path, "clause RV.3.2: DROPPED from the plan")


def test_duplicated_and_invented_clauses_fail(plan_path: Path) -> None:
    def dup(d: Data) -> None:
        d["clauses"].append(json.loads(json.dumps(clause(d, "PW.4.1"))))

    edit_plan(plan_path, dup)
    _fails(plan_path, "clause PW.4.1: appears more than once")

    def invent(d: Data) -> None:
        extra = json.loads(json.dumps(clause(d, "PW.4.2")))
        extra["id"] = "PW.4.9"
        d["clauses"].append(extra)

    edit_plan(plan_path, invent)
    _fails(plan_path, "clause PW.4.9: not in the pack")


def test_changed_disposition_fails(plan_path: Path) -> None:
    def flip(d: Data) -> None:
        clause(d, "PW.4.1")["disposition"] = "out_of_scope"

    edit_plan(plan_path, flip)
    _fails(plan_path, "clause PW.4.1: disposition 'out_of_scope' differs from the pack's")


def test_rejection_needs_a_reason(plan_path: Path) -> None:
    def reject(d: Data) -> None:
        action_of(d, *FIX)["status"] = "rejected"

    edit_plan(plan_path, reject)
    _fails(plan_path, "status rejected needs a `reason`")

    def reason(d: Data) -> None:
        action_of(d, *FIX)["reason"] = "the dead citation is tracked in TICKET-1"

    edit_plan(plan_path, reason)
    v = check_plan(plan_path)
    assert v.passed and v.counts["rejected_actions"] == 1


def test_excluding_a_clause_needs_a_reason(plan_path: Path) -> None:
    def exclude(d: Data) -> None:
        clause(d, "PW.8.2")["status"] = "excluded"

    edit_plan(plan_path, exclude)
    _fails(plan_path, "needs an `exclude_reason`")
    edit_plan(plan_path, lambda d: clause(d, "PW.8.2").update(exclude_reason="out of this audit"))
    v = check_plan(plan_path)
    assert v.passed and v.counts["excluded_clauses"] == 1


def test_deleting_a_recommended_action_fails(plan_path: Path) -> None:
    def delete(d: Data) -> None:
        c = clause(d, "PW.8.2")
        c["actions"] = [a for a in c["actions"] if a["kind"] != "fix_citations"]

    edit_plan(plan_path, delete)
    _fails(plan_path, "was deleted; keep it and set `status: rejected`")


def test_editing_a_tool_owned_action_field_needs_modified_and_a_reason(plan_path: Path) -> None:
    def shrink(d: Data) -> None:
        a = action_of(d, "PW.8.2", "scaffold_row_tests", "P2")
        a["targets"] = a["targets"][:1]

    edit_plan(plan_path, shrink)
    _fails(plan_path, "a tool-owned field")

    def modified(d: Data) -> None:
        a = action_of(d, "PW.8.2", "scaffold_row_tests", "P2")
        a["status"] = "modified"

    edit_plan(plan_path, modified)
    _fails(plan_path, "status modified needs a `reason`")

    edit_plan(
        plan_path,
        lambda d: action_of(d, "PW.8.2", "scaffold_row_tests", "P2").update(reason="one row only"),
    )
    assert check_plan(plan_path).passed


def test_modified_without_a_change_is_an_error(plan_path: Path) -> None:
    def mod(d: Data) -> None:
        a = action_of(d, *FIX)
        a["status"] = "modified"
        a["reason"] = "nothing changed"

    edit_plan(plan_path, mod)
    _fails(plan_path, "no tool-owned field differs")


def test_tampered_evidence_is_detected(plan_path: Path) -> None:
    def tamper(d: Data) -> None:
        c = clause(d, "PW.8.2")
        c["evidence"][0]["status"] = "ok"
        c["evidence_state"] = "evidence-found"

    edit_plan(plan_path, tamper)
    v = check_plan(plan_path)
    assert not v.passed
    assert any("evidence_hash mismatch" in p for p in v.problems)


def test_fixing_only_the_evidence_hash_is_caught_by_the_generation_hash(plan_path: Path) -> None:
    """A partial recompute (evidence_hash alone) fails: the generation hash covers it. A full
    recompute is not caught here; see test_forgery.py."""
    from riskrated.plan.planfile import read_plan

    plan, _ = read_plan(plan_path)
    assert plan is not None
    target = plan.clause("PW.8.2")
    assert target is not None

    def tamper(d: Data) -> None:
        c = clause(d, "PW.8.2")
        c["gap"] = "none"
        target.gap = "none"
        c["evidence_hash"] = target.compute_evidence_hash()

    edit_plan(plan_path, tamper)
    v = check_plan(plan_path)
    assert not v.passed
    assert any("generation_hash" in p for p in v.problems)


def test_pack_hash_mismatch_fails(plan_path: Path) -> None:
    def other(d: Data) -> None:
        d["generated"]["standard"]["pack_sha256"] = "0" * 64

    edit_plan(plan_path, other)
    _fails(plan_path, "the pack changed since the plan was made")


def test_unknown_keys_enums_and_schema_version_fail_closed(plan_path: Path) -> None:
    edit_plan(plan_path, lambda d: clause(d, "PW.4.1").update(surprise=1))
    _fails(plan_path, "unknown key 'surprise'")
    edit_plan(plan_path, lambda d: d["constraints"].update(max_effort="XL"))
    _fails(plan_path, "max_effort must be one of")
    edit_plan(plan_path, lambda d: d.update(schema_version=2))
    _fails(plan_path, "unsupported schema_version 2")


def test_duplicate_yaml_keys_are_an_error(plan_path: Path) -> None:
    text = plan_path.read_text(encoding="utf-8")
    plan_path.write_text(text + "schema: rr-standards-plan\n", encoding="utf-8")
    _fails(plan_path, "duplicate")


def test_user_added_actions(plan_path: Path) -> None:
    def add(d: Data) -> None:
        clause(d, "PW.8.2")["actions"].append(
            {
                "id": "U-fuzz", "kind": "custom", "title": "Add a fuzz target for the importer",
                "rationale": "Found in review.", "targets": [], "targets_total": 0,
                "priority": "P2", "priority_basis": "owner's call", "effort": "M",
                "status": "added",
            }
        )  # fmt: skip

    edit_plan(plan_path, add)
    v = check_plan(plan_path)
    assert v.passed, v.problems
    assert v.counts["added_actions"] == 1

    edit_plan(plan_path, lambda d: action_of(d, "PW.8.2", "custom").update(id="mine"))
    _fails(plan_path, "a hand-added action needs an id starting 'U-'")

    edit_plan(plan_path, lambda d: action_of(d, "PW.8.2", "custom").update(id="U-x", priority="P9"))
    _fails(plan_path, "priority must be one of")


def test_stale_config_or_register_is_a_warning_and_strict_is_an_error(
    env: Env, plan_path: Path
) -> None:
    env.register.write_text(env.register.read_text(encoding="utf-8") + "\n# touched\n")
    v = check_plan(plan_path, config_path=env.config, root=env.root)
    assert v.passed and any("register changed" in w for w in v.warnings)
    strict = check_plan(plan_path, config_path=env.config, root=env.root, strict=True)
    assert not strict.passed and any("register changed" in p for p in strict.problems)


def test_the_record_names_the_edited_plan_hash(plan_path: Path, tmp_path: Path) -> None:
    edit_plan(plan_path, lambda d: clause(d, "PW.8.2").update(notes="reviewed"))
    v = check_plan(plan_path)
    rec = tmp_path / "rec" / "plan-check.json"
    record_verdict(v, rec)
    data = json.loads(rec.read_text(encoding="utf-8"))
    assert data["verdict"] == "pass"
    assert data["plan_sha256"] == sha256_file(plan_path)
    assert data["generation_hash"] == load_strict_yaml(plan_path)["generated"]["generation_hash"]
    assert data["pack_sha256"] == v.pack.sha256 if v.pack else False
    assert rec.read_text(encoding="utf-8") == json.dumps(data, indent=2, sort_keys=True) + "\n"


def test_cli_exit_codes(
    plan_path: Path, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    rec = tmp_path / "r.json"
    assert check_main([str(plan_path), "--record", str(rec)]) == 0
    assert "PASS" in capsys.readouterr().out
    edit_plan(plan_path, lambda d: d["clauses"].pop())
    assert check_main([str(plan_path), "--record", str(rec)]) == 1
    out = capsys.readouterr().out
    assert "FAIL" in out and "DROPPED" in out
    assert json.loads(rec.read_text(encoding="utf-8"))["verdict"] == "fail"
    assert check_main([str(tmp_path / "missing.yaml"), "--record", str(rec)]) == 2
