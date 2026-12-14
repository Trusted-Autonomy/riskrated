"""`rr plan recommend`: it scans, finds evidence and gaps, prioritises by the project's own tiers,
and is deterministic."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from riskrated.plan import collectors
from riskrated.plan.facts import TIER_PRIORITY, load_facts
from riskrated.plan.planfile import read_plan
from riskrated.standards.collector_specs import COLLECTOR_SPECS
from riskrated.standards.loader import load_pack
from riskrated.standards.registry import resolve_pack_dir
from riskrated.standards.yamlio import load_strict_yaml

from .conftest import Env, action_of, all_actions, clause, recommend


def test_collector_specs_and_collectors_agree() -> None:
    assert set(COLLECTOR_SPECS) == set(collectors.COLLECTORS)


def test_every_pack_mapping_uses_a_known_collector() -> None:
    pack = load_pack(resolve_pack_dir("nist-ssdf"))
    names = {m.collector for c in pack.clauses for m in (*c.mappings, *c.context)}
    assert names <= set(collectors.COLLECTORS)


def test_two_runs_are_byte_identical(env: Env, tmp_path: Path) -> None:
    a, b = tmp_path / "a.yaml", tmp_path / "b.yaml"
    assert recommend(env, a) == 0
    assert recommend(env, b) == 0
    assert a.read_bytes() == b.read_bytes()


def test_plan_has_no_timestamps_or_absolute_paths(env: Env, plan_path: Path) -> None:
    text = plan_path.read_text(encoding="utf-8")
    assert str(env.root) not in text
    assert str(plan_path.parent) not in text
    assert "/Users/" not in text and "/tmp/" not in text
    assert "T00:" not in text and "generated_at" not in text


def test_every_clause_is_present_once_with_the_pack_disposition(plan_path: Path) -> None:
    plan, problems = read_plan(plan_path)
    assert plan is not None and not problems
    pack = load_pack(resolve_pack_dir("nist-ssdf"))
    assert [c.id for c in plan.clauses] == [c.id for c in pack.clauses]
    assert {c.id: c.disposition for c in plan.clauses} == {
        c.id: c.disposition for c in pack.clauses
    }
    assert all(c.status == "recommended" for c in plan.clauses)
    assert all(a.status == "recommended" for c in plan.clauses for a in c.actions)
    assert plan.standard["pack_sha256"] == pack.sha256
    assert plan.constraints.exclude_paths == [] and plan.constraints.max_effort == "L"


def test_evidence_state_by_disposition(plan_path: Path) -> None:
    data = load_strict_yaml(plan_path)
    for c in data["clauses"]:
        if c["disposition"] == "judgment":
            assert c["evidence_state"] == "needs-human-judgment"
            assert [a["kind"] for a in c["actions"]] == ["judgment_question"]
        elif c["disposition"] == "out_of_scope":
            assert c["evidence_state"] == "out-of-scope" and c["actions"] == []
        else:
            assert c["evidence_state"] in ("evidence-found", "gap", "input-missing")
            assert c["evidence"], c["id"]


def test_testing_clause_finds_gaps_and_links_them_to_rows_and_tests(plan_path: Path) -> None:
    data = load_strict_yaml(plan_path)
    pw82 = clause(data, "PW.8.2")
    assert pw82["evidence_state"] == "gap"
    assert pw82["gap"]
    by_collector = {e["collector"]: e for e in pw82["evidence"]}
    # the fixture's dead citation and a citation that never reaches its row are both found
    cites = by_collector["citations_resolve"]
    assert cites["status"] == "gap"
    ids = {link["id"] for link in cites["links"]}
    assert "AUD-01" in ids
    fix = [a for a in pw82["actions"] if a["kind"] == "fix_citations"]
    targets = {t for a in fix for t in a["targets"]}
    assert "AUD-01 <- pytest:tests/test_gone.py::test_missing" in targets
    assert "AUD-01 <- pytest:tests/test_misc.py::test_unrelated" in targets
    # rows with no tests at all
    rows = by_collector["rows_have_tests"]
    assert any(link["id"] in ("FIN-03", "AUTH-01") for link in rows["links"])
    for e in pw82["evidence"]:
        assert e["verification"] == "unverified"
        assert e["strength"] in ("strong", "partial", "none")


def test_action_kinds_cover_tests_rows_citations_and_links(plan_path: Path) -> None:
    data = load_strict_yaml(plan_path)
    kinds = {a["kind"] for c in data["clauses"] for a in c["actions"]}
    assert {
        "scaffold_decision_tests", "scaffold_row_tests", "promote_tests", "fix_citations",
        "propose_rows", "judgment_question",
    } <= kinds  # fmt: skip


def test_priority_comes_from_the_row_tier_not_from_the_standard(env: Env, plan_path: Path) -> None:
    facts = load_facts(env.config, root=env.root, map_path=env.map_path, decisions_root="src")
    data = load_strict_yaml(plan_path)
    seen_priorities = set()
    for kind in ("scaffold_row_tests", "promote_tests"):
        for a in all_actions(data, kind):
            tiers = {facts.tier(r) for r in a["targets"]}
            assert len(tiers) == 1, a
            assert a["priority"] == TIER_PRIORITY[tiers.pop()]
            assert "rated" in a["priority_basis"]
            seen_priorities.add(a["priority"])
    assert len(seen_priorities) >= 2, "the fixture has rows of different tiers"
    # guards in no row are unrated: treated as HIGH, and the basis says so
    unrated = action_of(data, "PW.7.2", "propose_rows")
    assert unrated["priority"] == "P2" and "no rating" in unrated["priority_basis"]
    assert any("require_key" in t for t in unrated["targets"])


def test_decision_scaffolds_cover_guards_in_and_outside_rows(plan_path: Path) -> None:
    data = load_strict_yaml(plan_path)
    by_target = {t: a for a in all_actions(data, "scaffold_decision_tests") for t in a["targets"]}
    inside = by_target["shop/auth.py::grant_access::1"]
    outside = by_target["shop/auth.py::require_key::1"]
    assert "rated" in inside["priority_basis"] and "no rating" not in inside["priority_basis"]
    assert outside["priority"] == "P2" and "no rating" in outside["priority_basis"]


def test_without_a_map_the_plan_says_what_to_run(env: Env, tmp_path: Path) -> None:
    out = tmp_path / "nomap.yaml"
    assert recommend(env, out, with_map=False) == 0
    data = load_strict_yaml(out)
    pw82 = clause(data, "PW.8.2")
    assert pw82["evidence_state"] == "input-missing"
    asks = [a for a in pw82["actions"] if a["kind"] == "provide_input"]
    assert asks and any("rr map" in a["title"] for a in asks)
    assert data["generated"]["inputs"]["map_sha256"] is None
    assert data["generated"]["inputs"]["map_usable"] is False


def test_a_map_from_a_different_register_is_not_used(env: Env, tmp_path: Path) -> None:
    env.register.write_text(
        env.register.read_text(encoding="utf-8") + "\n# edited after the map\n", encoding="utf-8"
    )
    out = tmp_path / "stale.yaml"
    assert recommend(env, out) == 0
    data = load_strict_yaml(out)
    assert data["generated"]["inputs"]["map_usable"] is False
    assert clause(data, "PW.8.2")["evidence_state"] == "input-missing"


def test_target_cap_keeps_the_full_count(env: Env, tmp_path: Path) -> None:
    out = tmp_path / "capped.yaml"
    assert recommend(env, out, "--max-targets", "1") == 0
    data = load_strict_yaml(out)
    assert data["generated"]["limits"]["max_targets_per_action"] == 1
    capped = [a for c in data["clauses"] for a in c["actions"] if a["targets_total"] > 1]
    assert capped and all(len(a["targets"]) == 1 for a in capped)
    assert all(
        a["targets_total"] >= len(a["targets"]) for c in data["clauses"] for a in c["actions"]
    )


def test_recommend_will_not_overwrite_an_edited_plan(
    env: Env, plan_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    before = plan_path.read_bytes()
    assert recommend(env, plan_path) == 2
    assert "already exists" in capsys.readouterr().err
    assert plan_path.read_bytes() == before
    assert recommend(env, plan_path, "--force") == 0


def test_unknown_standard_and_bad_inputs_are_tool_errors(env: Env, tmp_path: Path) -> None:
    from riskrated.plan.cli import main

    out = tmp_path / "x.yaml"
    assert main(["recommend", "--standard", "no-such", "--out", str(out)]) == 2
    assert recommend(env, out, "--max-targets", "0") == 2
    assert not out.exists()


def test_the_map_may_be_gzipped(env: Env, tmp_path: Path) -> None:
    import gzip

    gz = tmp_path / "map.json.gz"
    gz.write_bytes(gzip.compress(env.map_path.read_bytes()))
    env.map_path = gz
    out = tmp_path / "gz.yaml"
    assert recommend(env, out) == 0
    assert json.loads(json.dumps(load_strict_yaml(out)))["generated"]["inputs"]["map_usable"]
