"""The OWASP API Top 10 pack through the plan loop, and the `pattern_applied` collector.

The shop fixture has two guard decisions and no tests for them, so API5 (the one compiled clause)
is a gap, and API1 (a judgment clause) offers the cross-tenant pattern as a suggested action.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from riskrated.cli import main as rr_main
from riskrated.plan.cli import main as plan_main
from riskrated.standards.yamlio import load_strict_yaml

from .conftest import Data, Env, action_of, all_actions, clause, edit_plan, recommend

PACK = "owasp-api-top10"
PATTERN = "cross-tenant-object-auth"
TESTS_FILE = "test_rr_pattern_cross_tenant_object_auth.py"


def owasp(env: Env, out: Path, *extra: str) -> int:
    return plan_main(
        ["recommend", "--standard", PACK, *env.project_args(), "--out", str(out), *extra]
    )


@pytest.fixture
def plan(env: Env) -> Path:
    path = env.out.parent / "owasp.plan.yaml"
    assert owasp(env, path) == 0
    return path


def load(path: Path) -> Data:
    return dict(load_strict_yaml(path))


def test_recommend_states_each_clause_by_its_disposition(plan: Path) -> None:
    data = load(plan)
    assert data["generated"]["standard"]["id"] == PACK
    assert data["generated"]["standard"]["pack_status"] == "unreviewed-draft"
    assert [c["id"] for c in data["clauses"]] == [f"API{n}:2023" for n in range(1, 11)]
    states = {c["id"]: c["evidence_state"] for c in data["clauses"]}
    assert states["API5:2023"] == "gap"  # guards found, untested
    assert {v for k, v in states.items() if k != "API5:2023"} == {"needs-human-judgment"}


def test_recommend_is_deterministic(env: Env, plan: Path) -> None:
    again = env.out.parent / "again.yaml"
    assert owasp(env, again) == 0
    assert again.read_bytes() == plan.read_bytes()


def test_api1_suggests_the_cross_tenant_pattern_as_an_unaccepted_action(plan: Path) -> None:
    data = load(plan)
    action = action_of(data, "API1:2023", "scaffold_pattern")
    assert action["targets"] == [PATTERN]
    assert action["status"] == "recommended"
    assert f"rr pattern apply {PATTERN}" in action["title"]
    # a judgment clause still carries its human question; the pattern does not replace it
    assert action_of(data, "API1:2023", "judgment_question")
    context = {c["mapping"]: c for c in clause(data, "API1:2023")["context"]}
    assert context["API1:2023.c1"]["collector"] == "pattern_applied"
    assert context["API1:2023.c1"]["status"] == "gap"
    assert context["API1:2023.c1"]["strength"] == "none"


def test_other_judgment_clauses_do_not_get_a_pattern_action(plan: Path) -> None:
    data = load(plan)
    assert [a["id"].split(":")[0] for a in all_actions(data, "scaffold_pattern")] == ["API1"]


def test_the_nist_plan_is_unaffected_by_the_pattern_support(env: Env) -> None:
    path = env.out.parent / "nist.plan.yaml"
    assert recommend(env, path) == 0
    data = load(path)
    assert all_actions(data, "scaffold_pattern") == []
    text = path.read_text(encoding="utf-8")
    assert "pattern_applied" not in text and "scaffold_pattern" not in text


def test_plan_check_and_apply_write_the_starter_spec_as_a_non_evidence_file(
    env: Env, plan: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert plan_main(["check", str(plan), *env.project_args()]) == 0
    assert plan_main(["apply", str(plan), *env.project_args(), "--out-dir", str(env.out)]) == 0
    out = capsys.readouterr().out
    assert "pattern starter specs: 1" in out
    starter = env.out / "scaffolds" / "patterns" / f"{PATTERN}.spec.yaml"
    text = starter.read_text(encoding="utf-8")
    assert text.startswith("# STARTER spec written by `rr plan apply` for clause API1:2023")
    entries = {e["path"]: e for e in load_strict_yaml(env.out / "apply-manifest.yaml")["files"]}
    entry = entries[f"scaffolds/patterns/{PATTERN}.spec.yaml"]
    assert entry["satisfies_gate"] is False and entry["evidence_status"] == "not-evidence"
    assert entry["clause_ids"] == ["API1:2023"]
    # the scaffold count counts only generated test stubs (.py), not this starter spec
    stubs = len(list((env.out / "scaffolds").rglob("*.py")))
    assert f"scaffold stubs: {stubs} " in out
    # the starter is a valid spec: `rr pattern apply` accepts it as it stands
    tests = env.root / "tests_cross_tenant"
    code = rr_main(["pattern", "apply", PATTERN, "--spec", str(starter), "--out", str(tests)])
    assert code == 0 and (tests / TESTS_FILE).is_file()


def test_a_rejected_pattern_action_is_skipped_with_its_reason(env: Env, plan: Path) -> None:
    def reject(d: Data) -> None:
        a = action_of(d, "API1:2023", "scaffold_pattern")
        a["status"] = "rejected"
        a["reason"] = "the team writes these by hand"

    edit_plan(plan, reject)
    assert plan_main(["apply", str(plan), *env.project_args(), "--out-dir", str(env.out)]) == 0
    assert not (env.out / "scaffolds" / "patterns").exists()
    skipped = load_strict_yaml(env.out / "apply-manifest.yaml")["skipped"]
    assert any(
        s["kind"] == "scaffold_pattern" and "the team writes these by hand" in s["reason"]
        for s in skipped
    )


def test_an_edited_pattern_target_that_names_no_pack_is_skipped_with_a_reason(
    env: Env, plan: Path
) -> None:
    def retarget(d: Data) -> None:
        a = action_of(d, "API1:2023", "scaffold_pattern")
        a["targets"] = ["no-such-pack"]
        a["status"] = "modified"
        a["reason"] = "we use an in-house pack"

    edit_plan(plan, retarget)
    code = plan_main(["apply", str(plan), *env.project_args(), "--out-dir", str(env.out)])
    assert code == 0
    assert not (env.out / "scaffolds" / "patterns").exists()
    skipped = load_strict_yaml(env.out / "apply-manifest.yaml")["skipped"]
    assert any("no-such-pack" in str(s) for s in skipped), skipped


# --- the pattern_applied collector -------------------------------------------------------------


def _apply_pattern(env: Env, capsys: pytest.CaptureFixture[str]) -> Path:
    assert rr_main(["pattern", "show", PATTERN, "--example"]) == 0
    spec = env.root / "pattern-spec.yaml"
    spec.write_text(capsys.readouterr().out, encoding="utf-8")
    out = env.root / "tests" / "cross_tenant"
    assert rr_main(["pattern", "apply", PATTERN, "--spec", str(spec), "--out", str(out)]) == 0
    capsys.readouterr()
    return out


def _api1(env: Env, tmp: Path) -> tuple[Data, Data]:
    path = tmp / "p.yaml"
    assert owasp(env, path) == 0
    data = load(path)
    c1 = next(c for c in clause(data, "API1:2023")["context"] if c["mapping"] == "API1:2023.c1")
    return data, c1


def test_an_unwired_generated_file_is_a_gap_and_asks_for_wiring(
    env: Env, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    _apply_pattern(env, capsys)
    data, c1 = _api1(env, tmp_path)
    assert c1["status"] == "gap" and c1["strength"] == "partial"
    assert "fixtures still stubs" in c1["summary"]
    assert c1["links"][0]["id"].endswith(TESTS_FILE)
    kinds = {a["kind"] for a in clause(data, "API1:2023")["actions"]}
    assert "scaffold_pattern" not in kinds  # it was applied; the next step is wiring
    wiring = [a for a in clause(data, "API1:2023")["actions"] if a["kind"] == "provide_input"]
    assert wiring and "Wire the pattern's fixture stub" in wiring[0]["title"]


def test_a_wired_untouched_file_is_ok_but_never_strong(
    env: Env, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    out = _apply_pattern(env, capsys)
    stub = out / "conftest.py"
    stub.write_text(stub.read_text().split("\n", 1)[1], encoding="utf-8")
    data, c1 = _api1(env, tmp_path)
    assert c1["status"] == "ok" and c1["strength"] == "partial"
    assert "the tests were not run here" in c1["summary"]
    assert {a["kind"] for a in clause(data, "API1:2023")["actions"]} == {"judgment_question"}


def test_a_hand_edited_generated_file_is_a_gap(
    env: Env, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    out = _apply_pattern(env, capsys)
    stub = out / "conftest.py"
    stub.write_text(stub.read_text().split("\n", 1)[1], encoding="utf-8")
    generated = out / TESTS_FILE
    generated.write_text(generated.read_text() + "\n# tweak\n", encoding="utf-8")
    _, c1 = _api1(env, tmp_path)
    assert c1["status"] == "gap" and "edited by hand" in c1["summary"]


def test_a_file_from_another_pack_or_without_a_header_is_not_counted(
    env: Env, tmp_path: Path
) -> None:
    (env.root / "tests").mkdir(exist_ok=True)
    (env.root / "tests" / "test_rr_pattern_x.py").write_text("def test_a(): ...\n")
    (env.root / "tests" / "test_rr_pattern_y.py").write_text(
        "# rr-pattern: other-pack 1.0.0\n"
        f"# rr-spec-sha256: {'0' * 64}\n# rr-body-sha256: {'0' * 64}\n"
        "# GENERATED by `rr pattern apply`; x\n"
    )
    data, c1 = _api1(env, tmp_path)
    assert c1["status"] == "gap" and c1["strength"] == "none"
    assert {a["kind"] for a in clause(data, "API1:2023")["actions"]} >= {"scaffold_pattern"}
