"""The shipped gdpr pack: an honest, fully disposed clause ledger that is an unreviewed draft.

Covers the pack on its own (ids, dispositions, the mechanisms each compiled clause points at, the
draft status that `--require-approved` must refuse) and through the plan loop on the shop fixture
(`rr plan recommend` and `rr report --standard gdpr`).
"""

# ruff: noqa: F811
from __future__ import annotations

import re
import shutil
from collections.abc import Callable
from pathlib import Path

import pytest

from riskrated.plan.cli import main as plan_main
from riskrated.plan.cli import report_main
from riskrated.standards.check import check_standard
from riskrated.standards.collector_specs import COLLECTOR_SPECS
from riskrated.standards.loader import CONSTITUTION_FILE, PACK_FILE, load_pack
from riskrated.standards.registry import resolve_pack_dir, shipped_pack_ids
from riskrated.standards.yamlio import dump_yaml, load_strict_yaml
from tests.plan.conftest import (  # noqa: F401  (fixtures reused for the plan tests)
    Env,
    action_of,
    built,
    clause,
    env,
)

from .conftest import Data, clause_of

DSR = "data-subject-rights"
PC = "privacy-controls"

# Every clause the ledger covers, in ledger order. A removed or renamed id must fail this test.
IDS = (
    "Art.5(1)(a) Art.5(1)(b) Art.5(1)(c) Art.5(1)(d) Art.5(1)(e) Art.5(1)(f) Art.5(2) "
    "Art.6(1) Art.6(4) Art.7(1) Art.7(2) Art.7(3) Art.7(4) Art.9(1) Art.9(2) "
    "Art.12(1) Art.12(2) Art.12(3) Art.13(1) Art.13(2) Art.14(1) Art.14(2) Art.15(1) Art.15(3) "
    "Art.16 Art.17(1) Art.17(2) Art.18(1) Art.19 Art.20(1) Art.21(1) Art.21(2) Art.21(3) "
    "Art.22(1) Art.22(3) Art.24(1) Art.25(1) Art.25(2) Art.28(1) Art.28(3) Art.30(1) "
    "Art.32(1) Art.33(1) Art.33(3) Art.33(5) Art.34(1) Art.35(1) Art.35(3) Art.35(7) "
    "Art.37(1) Art.37(5) Art.37(7) Art.44 Art.46(1)"
).split()

# Clause -> the pattern pack its required mapping points at. These are the only compiled clauses:
# each is a right or a control that a generated test in that pack exercises.
COMPILED = {
    "Art.5(1)(b)": PC,  # purpose limitation
    "Art.5(1)(e)": PC,  # storage limitation (retention)
    "Art.7(3)": PC,  # consent withdrawal
    "Art.15(3)": DSR,  # copy / export
    "Art.16": DSR,  # rectification
    "Art.17(1)": DSR,  # erasure
    "Art.18(1)": DSR,  # restriction
    "Art.20(1)": DSR,  # portability
    "Art.21(1)": DSR,  # objection
}


def _pack() -> object:
    return load_pack(resolve_pack_dir("gdpr"))


def _copy(
    tmp_path: Path,
    edit_pack: Callable[[Data], None] | None = None,
    edit_cons: Callable[[Data], None] | None = None,
) -> Path:
    dest = tmp_path / "gdpr"
    shutil.copytree(resolve_pack_dir("gdpr"), dest)
    for name, edit in ((PACK_FILE, edit_pack), (CONSTITUTION_FILE, edit_cons)):
        if edit is not None:
            data = load_strict_yaml(dest / name)
            edit(data)
            (dest / name).write_text(dump_yaml(data), encoding="utf-8")
    return dest


def _fails_with(directory: Path, text: str) -> None:
    verdict = check_standard(directory)
    assert not verdict.passed
    assert any(text in p for p in verdict.problems), verdict.problems


# --------------------------------------------------------------------------- the pack itself


def test_gdpr_is_shipped_and_passes_the_ledger_check() -> None:
    assert "gdpr" in shipped_pack_ids()
    verdict = check_standard(resolve_pack_dir("gdpr"))
    assert verdict.passed, verdict.problems


def test_exact_clause_set_and_disposition_counts() -> None:
    pack = load_pack(resolve_pack_dir("gdpr"))
    assert [c.id for c in pack.clauses] == IDS
    assert pack.counts() == {"compiled": 9, "judgment": 42, "out_of_scope": 3, "undisposed": 0}
    assert (pack.coverage()["encoded"], pack.coverage()["could_be_encoded"]) == (9, 6)
    assert sorted(pack.inventory_ids) == sorted(IDS)


def test_the_brief_articles_are_all_present() -> None:
    covered = {i.split("(")[0] for i in IDS}
    needed = {f"Art.{n}" for n in (5, 6, 7, 9, 24, 25, 28, 30, 32, 33, 34, 35, 37, 44, 46)}
    needed |= {f"Art.{n}" for n in range(12, 23)}
    assert needed <= covered
    for sub in "abcdef":
        assert f"Art.5(1)({sub})" in IDS
    assert "Art.5(2)" in IDS


def test_compiled_clauses_are_exactly_the_ones_a_generated_test_exercises() -> None:
    pack = load_pack(resolve_pack_dir("gdpr"))
    compiled = {c.id: c for c in pack.clauses if c.disposition == "compiled"}
    assert set(compiled) == set(COMPILED)
    for cid, clause_ in compiled.items():
        required = [m for m in clause_.mappings if m.role == "required"]
        assert len(required) == 1, cid
        assert required[0].collector == "pattern_applied"
        assert required[0].params["pack"] == COMPILED[cid], cid
        assert required[0].suggest is True
        assert clause_.automated_scope and clause_.human_review
        # a compiled clause states that the tests were not run and what a person must still judge
        assert "not run" in clause_.automated_scope


def test_clauses_that_need_a_person_are_not_compiled() -> None:
    pack = load_pack(resolve_pack_dir("gdpr"))
    by_id = {c.id: c for c in pack.clauses}
    # adequacy, fairness, lawfulness, security and DPO duties are judgment or out of scope
    for cid in ("Art.5(1)(a)", "Art.5(1)(f)", "Art.6(1)", "Art.9(2)", "Art.28(3)", "Art.32(1)",
                "Art.35(1)", "Art.37(1)", "Art.44", "Art.46(1)"):  # fmt: skip
        assert by_id[cid].disposition == "judgment", cid
    assert {c.id for c in pack.clauses if c.disposition == "out_of_scope"} == {
        "Art.33(3)", "Art.37(5)", "Art.37(7)",
    }  # fmt: skip
    # a judgment clause names who assesses it
    for c in pack.clauses:
        if c.disposition == "judgment":
            assert c.rubric is not None
            assert re.search(r"data protection officer|counsel|security architect",
                             c.rubric.reviewer_role), c.id  # fmt: skip


def test_data_map_checks_are_not_overclaimed_as_compiled() -> None:
    pack = load_pack(resolve_pack_dir("gdpr"))
    used = {m.collector for c in pack.clauses for m in (*c.mappings, *c.context)}
    assert used <= set(COLLECTOR_SPECS)
    assert used == {"pattern_applied", "files_present"}
    # clauses that rest on the data-map `privacy:` checks have no collector for them yet, so
    # they must be judgment (a file-present fact only), never compiled
    by_id = {c.id: c for c in pack.clauses}
    for cid in ("Art.6(1)", "Art.28(3)", "Art.35(1)", "Art.44"):
        assert by_id[cid].disposition == "judgment"
        assert {m.collector for m in by_id[cid].context} == {"files_present"}


def test_review_status_is_an_unreviewed_draft_and_says_so() -> None:
    pack = load_pack(resolve_pack_dir("gdpr"))
    assert pack.status == "unreviewed-draft"
    total = sum(len(c.mappings) + len(c.context) for c in pack.clauses)
    assert len(pack.unverified_mappings()) == total == 43
    assert all(c.approver == "PENDING" for c in pack.clauses if c.disposition == "out_of_scope")
    raw = load_strict_yaml(resolve_pack_dir("gdpr") / PACK_FILE)
    review = raw["review"]
    assert review["independent"] is False
    assert review["practitioner_review"] == "none"
    note = review["note"].lower()
    assert "not an independent review" in note
    assert "data protection officer or counsel has not reviewed" in note
    claims = " ".join(raw["non_claims"]).lower()
    assert "not legal advice" in claims
    assert "never means the project meets the gdpr" in claims
    assert "evidence against" in claims


def test_clause_ids_are_recorded_as_verified_against_a_secondary_source_only() -> None:
    raw = load_strict_yaml(resolve_pack_dir("gdpr") / PACK_FILE)
    idv = raw["id_verification"]
    assert "gdpr-info.eu" in idv["method"]
    assert "NOT compared with EUR-Lex" in idv["method"]
    assert "not a practitioner" in idv["verified_by"]
    assert raw["source"]["url"].startswith("https://gdpr-info.eu/")
    assert "eur-lex.europa.eu" in raw["source"]["licence_note"]


def test_require_approved_fails_for_the_draft_with_every_reason() -> None:
    verdict = check_standard(resolve_pack_dir("gdpr"), require_approved=True)
    assert not verdict.passed
    text = "\n".join(verdict.problems)
    assert "pack status is unreviewed-draft" in text
    assert "PENDING approver on Art.33(3), Art.37(5), Art.37(7)" in text
    assert "43 mapping(s) not practitioner-reviewed" in text
    # without the flag the same pack passes
    assert check_standard(resolve_pack_dir("gdpr")).passed


def test_source_fingerprints_are_distinct_and_the_paraphrases_fit_the_cap() -> None:
    pack = load_pack(resolve_pack_dir("gdpr"))
    shas = [c.source_sha256 for c in pack.clauses]
    assert len(set(shas)) == len(shas)
    assert max(len(c.paraphrase) for c in pack.clauses) <= 420


def test_dropping_a_clause_or_inventing_one_or_removing_its_disposition_fails(
    tmp_path: Path,
) -> None:
    def drop(c: Data) -> None:
        c["clauses"] = [x for x in c["clauses"] if x["id"] != "Art.17(1)"]

    _fails_with(
        _copy(tmp_path, edit_cons=drop), "clause Art.17(1): in source_inventory but missing"
    )

    def invent(c: Data) -> None:
        clause_of(c, "Art.17(2)")["id"] = "Art.17(9)"

    _fails_with(_copy(tmp_path / "b", edit_cons=invent), "clause Art.17(9): in the ledger but not")

    def undispose(c: Data) -> None:
        del clause_of(c, "Art.18(1)")["disposition"]

    _fails_with(_copy(tmp_path / "c", edit_cons=undispose), "clause Art.18(1): has NO disposition")


def test_a_compiled_clause_without_a_required_mapping_and_a_bad_id_shape_fail(
    tmp_path: Path,
) -> None:
    def demote(c: Data) -> None:
        for m in clause_of(c, "Art.16")["mappings"]:
            m["role"] = "supporting"

    _fails_with(_copy(tmp_path, edit_cons=demote), "needs at least one required mapping")

    def badid(c: Data) -> None:
        clause_of(c, "Art.19")["id"] = "Article 19"

    _fails_with(
        _copy(tmp_path / "b", edit_cons=badid), "does not match the pack's clause_id_pattern"
    )


def test_pack_hash_changes_with_content_and_not_with_layout(tmp_path: Path) -> None:
    base = load_pack(resolve_pack_dir("gdpr")).sha256

    def tweak(c: Data) -> None:
        clause_of(c, "Art.17(1)")["automated_scope"] += " Changed."

    assert load_pack(_copy(tmp_path, edit_cons=tweak)).sha256 != base
    same = _copy(tmp_path / "b", edit_cons=lambda c: None)
    assert load_pack(same).sha256 == base


# --------------------------------------------------------------------------- the plan loop


def _recommend(env: Env, out: Path) -> int:
    return plan_main(["recommend", "--standard", "gdpr", *env.project_args(), "--out", str(out)])


@pytest.fixture
def gdpr_plan(env: Env) -> Path:
    path = env.out.parent / "gdpr.plan.yaml"
    assert _recommend(env, path) == 0
    return path


def test_recommend_states_each_clause_by_its_disposition(gdpr_plan: Path) -> None:
    data = dict(load_strict_yaml(gdpr_plan))
    assert data["generated"]["standard"]["id"] == "gdpr"
    assert data["generated"]["standard"]["pack_status"] == "unreviewed-draft"
    assert [c["id"] for c in data["clauses"]] == IDS
    states = {c["id"]: c["evidence_state"] for c in data["clauses"]}
    # a compiled clause on a project that never applied the pattern is a gap, not a pass
    assert {states[i] for i in COMPILED} == {"gap"}
    assert states["Art.6(1)"] == "needs-human-judgment"
    assert states["Art.33(3)"] != "gap" and states["Art.33(3)"] != "ok"


def test_recommend_suggests_both_pattern_packs_for_the_compiled_clauses(gdpr_plan: Path) -> None:
    data = dict(load_strict_yaml(gdpr_plan))
    targets: dict[str, set[str]] = {
        c["id"]: {t for a in c["actions"] if a["kind"] == "scaffold_pattern" for t in a["targets"]}
        for c in data["clauses"]
    }
    for cid, pack in COMPILED.items():
        assert targets[cid] == {pack}, cid
        assert action_of(data, cid, "scaffold_pattern")["status"] == "recommended"
        assert f"rr pattern apply {pack}" in action_of(data, cid, "scaffold_pattern")["title"]
    # a judgment clause keeps its question, and its context pattern is not a required action
    assert action_of(data, "Art.6(1)", "judgment_question")
    assert clause(data, "Art.5(1)(d)")["context"][0]["collector"] == "pattern_applied"


def test_recommend_is_deterministic(env: Env, gdpr_plan: Path) -> None:
    again = env.out.parent / "again.yaml"
    assert _recommend(env, again) == 0
    assert again.read_bytes() == gdpr_plan.read_bytes()


def test_plan_check_accepts_the_generated_plan(env: Env, gdpr_plan: Path) -> None:
    assert plan_main(["check", str(gdpr_plan), *env.project_args()]) == 0


def test_report_gives_evidence_against_never_a_compliance_claim(
    env: Env, gdpr_plan: Path, tmp_path: Path
) -> None:
    out = tmp_path / "r.md"
    code = report_main(
        ["--standard", "gdpr", "--plan", str(gdpr_plan), "--out", str(out), *env.project_args()]
    )
    assert code == 0
    text = out.read_text(encoding="utf-8")
    assert text.startswith("# Evidence against GDPR")
    lowered = text.lower()
    assert "compliant" not in lowered and "passes the standard" not in lowered
    assert "NOT YET APPROVED" in text and "UNVERIFIED" in text
    assert len(re.findall(r"^#### Art\.\d+", text, re.M)) == len(IDS)
    assert text.count("**Judgment item (human review; riskrated gives no verdict):**") == 42
    assert text.count("**Not assessed by riskrated.**") == 3
