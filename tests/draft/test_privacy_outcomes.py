"""The personal-data outcomes: in the catalogue, in the prompt, in the domain hint table. A draft
that uses them validates, applies as a provisional row and is explained."""

from __future__ import annotations

import json

import pytest

from riskrated.draft import signals
from riskrated.draft.context import load_profile, shipped_profiles
from riskrated.draft.facts import build_facts
from riskrated.draft.prompts import build_identify
from riskrated.draft.runplan import identify_requests, plan_run, resolve_limits
from riskrated.draft_limits import DraftLimits
from riskrated.llm.egress import path_allowed
from riskrated.register import load_register

from ..conftest import MakeProject
from .test_apply import REGISTER, _apply, _draft, _explained, _reg, _setup
from .test_domains import _doc, _project

NEW = ("personal-data-exposure", "data-subject-rights-failure")
REGISTER_WITH_COMP = REGISTER + "\n- id: COMP-01\n  domain: COMP\n  score: 4\n"


@pytest.mark.parametrize("profile", ["generic-software", "web-service"])
def test_both_shipped_profiles_carry_the_new_outcomes(profile: str) -> None:
    _, status, outcomes = load_profile(profile)
    by_id = {o.id: o for o in outcomes}
    assert status == "unaudited-estimate"
    for outcome in NEW:
        assert outcome in by_id, outcome
        o = by_id[outcome]
        assert o.label and o.description.endswith(".") and o.typical_impact_class in (
            "I1", "I2", "I3", "I4")
    assert "personal" in by_id["personal-data-exposure"].description.lower()
    assert "erase" in by_id["data-subject-rights-failure"].description


def test_the_profiles_still_nest_and_ids_are_unique() -> None:
    generic = {o.id for o in load_profile("generic-software")[2]}
    web = [o.id for o in load_profile("web-service")[2]]
    assert generic < set(web) and len(web) == len(set(web))
    assert shipped_profiles() == ["generic-software", "web-service"]


def test_the_prompt_and_the_response_schema_offer_the_new_outcomes(
    make_project: MakeProject,
) -> None:
    root = _project(make_project)
    facts = build_facts(root)
    limits = resolve_limits(DraftLimits(), max_input_chars=60000, take_all=True)
    plan = plan_run(
        facts, root, components=["app"], clause_keys=(),
        allowed=lambda rel: path_allowed(rel, ("app/**",)), limits=limits,
    )
    [request] = identify_requests(plan, "app", ())
    built = build_identify(facts, request, plan.segmented)
    user = built.messages[1].content
    catalogue = user.split("## Outcome catalogue (use these ids)\n", 1)[1].split("\n\n## ", 1)[0]
    for outcome in NEW:
        assert any(ln.startswith(f"- {outcome}: ") for ln in catalogue.splitlines()), outcome
        assert f'"{outcome}"' in json.dumps(built.schema)


def test_rights_failure_hints_the_compliance_domain_and_exposure_is_a_tie() -> None:
    vocab = ["SEC", "COMP", "FIN"]
    assert signals.hint_domain("data-subject-rights-failure", vocab) == "COMP"
    assert signals.hint_domain("data-subject-rights-failure", ["SEC", "FIN"]) is None
    assert signals.hint_domain("personal-data-exposure", vocab) is None
    assert signals.OUTCOME_DOMAIN_HINTS["personal-data-exposure"] == ("SEC", "COMP")
    assert signals.OUTCOME_DOMAIN_HINTS["data-subject-rights-failure"] == ("COMP",)
    assert signals.no_hint_note("data-subject-rights-failure") is None
    note = signals.no_hint_note("personal-data-exposure")
    assert note is not None
    assert note.startswith("No domain hint: this outcome sits between SEC and COMP, ")
    assert signals.TIE_REASONS["personal-data-exposure"] in note
    assert "privacy rule" in note and note.endswith("A person should check the domain.")


RIGHTS = _draft(
    "Erasure request leaves the order history in place", "balance -= amount",
    outcome="data-subject-rights-failure", domain="COMP",
    domain_reason="a person's erasure request is not honoured",
)
EXPOSURE = _draft(
    "Receipt shows another customer's contact details", 'raise ValueError("insufficient funds")',
    outcome="personal-data-exposure", domain="SEC",
    domain_reason="the receipt shows personal data to the wrong person",
)
MISMATCH = _draft(
    "Access request returns only part of the stored data", 'raise ValueError("insufficient funds")',
    outcome="data-subject-rights-failure", domain="SEC",
    domain_reason="the export is guarded like an access check",
)


def test_drafts_with_the_new_outcomes_validate_apply_and_are_explained(
    make_project: MakeProject,
) -> None:
    root = _setup(make_project, register=REGISTER_WITH_COMP,
                  drafts=[RIGHTS, EXPOSURE])
    doc = _doc(root)
    assert doc["rejected"] == []
    got = {p["outcome"]: p for p in doc["proposals"]}
    assert set(got) == set(NEW)
    assert got["data-subject-rights-failure"]["domain_status"] == "agreed"
    assert got["data-subject-rights-failure"]["domain_signals"]["hint"]["domain"] == "COMP"
    assert got["personal-data-exposure"]["domain_status"] == "model-only"
    assert got["personal-data-exposure"]["domain_signals"]["hint"] is None

    assert _apply(root) == 0
    rows = load_register(_reg(root), "legacy-v0").provisional
    assert sorted(r.id for r in rows) == sorted(p["suggested_id"] for p in doc["proposals"])
    assert {r.domain for r in rows} == {"COMP", "SEC"}
    assert all(r.provisional_source for r in rows)

    sections = {s.split("\n", 1)[0].split(": ", 1)[1]: s
                for s in _explained(root).split("\n## ")[1:]}
    rights_s = sections[RIGHTS["title"]]
    exposure_s = sections[EXPOSURE["title"]]
    assert "**Outcome:** data-subject-rights-failure" in rights_s
    assert "No domain hint" not in rights_s
    assert "**Outcome:** personal-data-exposure" in exposure_s
    assert "No domain hint: this outcome sits between SEC and COMP, " in exposure_s
    assert signals.TIE_REASONS["personal-data-exposure"] in exposure_s


def test_a_rights_failure_filed_outside_the_compliance_domain_goes_to_a_person(
    make_project: MakeProject,
) -> None:
    root = _setup(make_project, register=REGISTER_WITH_COMP, drafts=[MISMATCH])
    [p] = _doc(root)["proposals"]
    assert p["domain"] == "SEC" and p["domain_status"] == "needs-human"
    assert "hint COMP" in p["domain_signals"]["reason"]


def test_an_unknown_privacy_outcome_is_still_rejected(make_project: MakeProject) -> None:
    bad = _draft("Typo outcome", "balance -= amount", outcome="personal-data-leak")
    root = _setup(make_project, drafts=[bad, MISMATCH])
    doc = _doc(root)
    assert [p["outcome"] for p in doc["proposals"]] == ["data-subject-rights-failure"]
    assert "personal-data-leak" in " ".join(doc["rejected"][0]["reasons"])
