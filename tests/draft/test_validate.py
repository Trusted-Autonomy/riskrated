"""The bad-draft corpus: every way a model draft can lie, and the one good draft."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from riskrated.draft.model import (
    ClauseFact,
    CodeRef,
    Component,
    DraftBatch,
    EnrichRequest,
    ExistingRow,
    Facts,
    FileFact,
    LanguageFact,
    OutcomeClass,
    RiskDraft,
    SourceQuote,
    SuggestedRating,
)
from riskrated.draft.validate import assign_id, normalize_text, validate_batch

GUARD = '''"""Dose guard."""


def check_dose(dose, limit):
    if dose is None:
        raise ValueError("no dose")
    if dose > limit and not override_active():
        raise ValueError("dose above limit")
    return dose


def override_active():
    return False
'''
OTHER = "def unrelated_helper():\n    return 'only in the other file'\n"
TEST = "def test_check_dose_rejects_none():\n    pass\n"


@pytest.fixture
def project(tmp_path: Path) -> tuple[Path, Facts]:
    (tmp_path / "src").mkdir()
    (tmp_path / "tests").mkdir()
    (tmp_path / "src/guard.py").write_text(GUARD)
    (tmp_path / "src/other.py").write_text(OTHER)
    (tmp_path / "src/unlisted.py").write_text(GUARD)
    (tmp_path / "tests/test_guard.py").write_text(TEST)

    def ff(path: str, text: str, test: bool = False) -> FileFact:
        return FileFact(path=path, language="python", sha256="0" * 64,
                        lines=len(text.splitlines()), size=len(text), is_test=test)

    facts = Facts(
        root=str(tmp_path), tool_version="0",
        languages=(LanguageFact(name="python", files=3, lines=10, support="decisions"),),
        files=(ff("src/guard.py", GUARD), ff("src/other.py", OTHER),
               ff("tests/test_guard.py", TEST, True)),
        components=(Component(name="core", files=("src/guard.py", "src/other.py")),),
        tests=("tests/test_guard.py",),
        clauses=(ClauseFact(standard="std", id="c1", title="t", summary="s"),),
        outcomes=(OutcomeClass(id="overdose", label="Overdose", description="d"),),
    )
    return tmp_path, facts


def good(**over: object) -> RiskDraft:
    draft = RiskDraft(
        title="Dose limit can be bypassed",
        outcome="overdose",
        domain="SEC",
        domain_reason="The override flag is an authorization bypass.",
        mechanism="An override flag skips the limit check.",
        damage="A patient receives too much.",
        implementation=(CodeRef("src/guard.py", "check_dose"),),
        quotes=(SourceQuote("src/guard.py", "if dose > limit and not override_active():"),),
        suggested=SuggestedRating("I3", 2, "Needs an override first."),
        clause_keys=("std:c1",),
        covering_tests=("pytest:tests/test_guard.py::test_check_dose_rejects_none",),
        confidence="medium",
    )
    return replace(draft, **over)  # type: ignore[arg-type]


def run(project: tuple[Path, Facts], *drafts: RiskDraft, **kw: object):
    root, facts = project
    return validate_batch(DraftBatch(drafts=tuple(drafts)), facts, root, **kw)  # type: ignore[arg-type]


def rejected_reasons(project: tuple[Path, Facts], draft: RiskDraft, **kw: object) -> str:
    result = run(project, draft, **kw)
    assert not result.accepted, "draft should have been rejected"
    assert len(result.rejected) == 1
    return " || ".join(result.rejected[0].reasons)


def test_qualified_symbol_is_real_when_every_part_is_in_the_file(project):
    # Rust and other languages write `Type::method`; the joined text is never in the file
    for sym in ("Dose::check_dose", "guard.check_dose"):
        assert run(project, good(implementation=(CodeRef("src/guard.py", sym),))).accepted


def test_qualified_symbol_with_an_invented_part_is_rejected(project):
    reasons = rejected_reasons(
        project, good(implementation=(CodeRef("src/guard.py", "check_dose::no_such_method"),)))
    assert "symbol not found as a whole word" in reasons


def test_good_draft_accepted_with_located_line(project):
    result = run(project, good())
    assert not result.rejected
    (acc,) = result.accepted
    assert acc.id == assign_id(good())
    assert acc.id.startswith("DR-") and len(acc.id) == 13
    assert acc.quotes[0].line == 7
    assert acc.warnings == ()


def test_multiline_quote_located_at_first_line(project):
    quote = SourceQuote("src/guard.py", 'if dose is None:\n        raise ValueError("no dose")')
    (acc,) = run(project, good(quotes=(quote,))).accepted
    assert acc.quotes[0].line == 5


@pytest.mark.parametrize(
    ("draft", "needle"),
    [
        (good(implementation=(CodeRef("src/ghost.py"),)), "implementation[0].path"),
        (good(implementation=(CodeRef("src/../src/guard.py"),)), "'..'"),
        (good(implementation=(CodeRef("/etc/passwd"),)), "absolute"),
        (good(implementation=(CodeRef("src\\guard.py"),)), "backslash"),
        (good(implementation=(CodeRef("src/unlisted.py"),)), "facts file list"),
        (good(quotes=(SourceQuote("src/guard.py", "if dose > limit and not skip_check():"),)),
         "quotes[0].text"),
        (good(quotes=(SourceQuote("src/guard.py", "return 'only in the other file'"),)),
         "quotes[0].text"),
        (good(quotes=(SourceQuote("src/guard.py", "return"),)), "shorter"),
        (good(outcome="meltdown"), "outcome"),
        (good(clause_keys=("std:nope",)), "clause_keys[0]"),
        (good(suggested=SuggestedRating("I9", 2, "x")), "impact_class"),
        (good(suggested=SuggestedRating("I3", 6, "x")), "likelihood"),
        (good(suggested=SuggestedRating("I3", True, "x")), "likelihood"),  # type: ignore[arg-type]
        (good(covering_tests=("tests/test_ghost.py::test_x",)), "covering_tests[0]"),
        (good(covering_tests=("pytest:tests/test_guard.py::test_invented",)), "covering_tests[0]"),
        (good(covering_tests=("src/guard.py::check_dose",)), "covering_tests[0]"),
        (good(implementation=(CodeRef("src/guard.py", "no_such_fn"),)),
         "symbol not found as a whole word"),
        (good(implementation=(CodeRef("src/guard.py", "check"),)),
         "symbol not found as a whole word"),
        (good(title="x" * 161), "title"),
        (good(title="bad\x07title"), "control character"),
        (good(mechanism="   "), "mechanism"),
        (good(quotes=()), "quotes"),
    ],
)
def test_bad_drafts_are_rejected_with_the_field(project, draft, needle):
    assert needle in rejected_reasons(project, draft)


def test_quote_only_in_a_different_file_is_rejected(project):
    quote = SourceQuote("src/other.py", "def unrelated_helper():")
    # it exists in other.py, so it is fine there; cited against guard.py it must fail
    bad = SourceQuote("src/guard.py", quote.text)
    assert "not found" in rejected_reasons(project, good(quotes=(bad,)))


def test_denied_by_allowed_is_rejected_for_both_path_kinds(project):
    deny = lambda p: p != "src/guard.py"  # noqa: E731
    reasons = rejected_reasons(project, good(), allowed=deny)
    assert "implementation[0].path" in reasons and "quotes[0].path" in reasons
    assert "denied" in reasons


def test_symlink_leaving_root_is_rejected(project):
    root, facts = project
    outside = root.parent / "outside_secret.py"
    outside.write_text(GUARD)
    (root / "src/link.py").symlink_to(outside)
    facts = replace(facts, files=facts.files + (
        FileFact("src/link.py", "python", "0" * 64, 1, 1),))
    draft = good(implementation=(CodeRef("src/link.py"),))
    result = validate_batch(DraftBatch((draft,)), facts, root)
    assert result.rejected and "does not exist" in " ".join(result.rejected[0].reasons)


def test_quote_in_other_implementation_file_warns_not_rejects(project):
    draft = good(quotes=(SourceQuote("src/other.py", "def unrelated_helper():"),))
    (acc,) = run(project, draft).accepted
    assert any("not an implementation path" in w for w in acc.warnings)


def test_oversize_quote_rejected(project):
    quote = SourceQuote("src/guard.py", "x" * 601)
    assert "quotes[0].text" in rejected_reasons(project, good(quotes=(quote,)))


@pytest.mark.parametrize(
    "phrase",
    ["The code complies with the standard", "It is compliant with the rule",
     "Parts are compliant with it", "fully compliant", "meets the requirements of the rule",
     "This module is certified", "Modules are certified", "Certified by an auditor",
     "this guarantees compliance"],
)
def test_compliance_claims_rejected(project, phrase):
    for field in ("mechanism", "damage", "title"):
        reasons = rejected_reasons(project, good(**{field: phrase}))
        assert "compliance claim: riskrated drafts are proposals, never claims" in reasons
        assert field in reasons
    assert "assumptions[0]" in rejected_reasons(project, good(assumptions=(phrase,)))
    assert "open_questions[0]" in rejected_reasons(project, good(open_questions=(phrase,)))


def test_non_compliance_wording_is_not_rejected(project):
    draft = good(mechanism="A non-compliance risk: the limit can be skipped.",
                 damage="Compliance risk for the operator.")
    assert run(project, draft).accepted


def test_duplicate_id_in_batch_second_rejected(project):
    result = run(project, good(), good())
    assert len(result.accepted) == 1
    (rej,) = result.rejected
    assert rej.index == 1 and "duplicates" in rej.reasons[0]


def test_id_equal_to_existing_id_rejected(project):
    existing = assign_id(good())
    assert "existing id" in rejected_reasons(project, good(), existing_ids={existing})


def test_id_is_stable_and_case_and_space_insensitive():
    a = good()
    b = good(title="  DOSE   limit can be BYPASSED ")
    assert assign_id(a) == assign_id(b)
    assert assign_id(a) != assign_id(good(outcome="other"))


def test_twenty_one_drafts_extra_rejected(project):
    drafts = [good(title=f"Distinct risk number {n}") for n in range(21)]
    result = run(project, *drafts)
    assert len(result.accepted) == 20
    (rej,) = result.rejected
    assert rej.index == 20 and "more than 20" in " ".join(rej.reasons)


def test_whitespace_differences_in_quote_still_match(project):
    quote = SourceQuote("src/guard.py", "   if   dose\t> limit and\n   not override_active():  ")
    (acc,) = run(project, good(quotes=(quote,))).accepted
    assert acc.quotes[0].line == 7


def test_quote_with_different_words_does_not_match(project):
    quote = SourceQuote("src/guard.py", "if dose >= limit and not override_active():")
    assert "quotes[0].text" in rejected_reasons(project, good(quotes=(quote,)))


def test_possible_duplicate_of_existing_row_warns(project):
    root, facts = project
    facts = replace(facts, existing_rows=(
        ExistingRow(id="R-7", description="d", implementation=("src/guard.py::check_dose",)),))
    result = validate_batch(DraftBatch((good(),)), facts, root)
    (acc,) = result.accepted
    assert "possible duplicate of row R-7" in acc.warnings


def test_enrich_must_address_requested_proposal(project):
    enrich = EnrichRequest("P-1", ("src/guard.py::check_dose",))
    assert run(project, good(), enrich=enrich).accepted
    other = good(implementation=(CodeRef("src/other.py", "unrelated_helper"),),
                 quotes=(SourceQuote("src/other.py", "def unrelated_helper():"),))
    assert "does not address the requested proposal" in rejected_reasons(
        project, other, enrich=enrich)
    wrong_symbol = good(implementation=(CodeRef("src/guard.py", "override_active"),))
    assert "does not address" in rejected_reasons(project, wrong_symbol, enrich=enrich)


def test_enrich_accepts_at_most_one(project):
    enrich = EnrichRequest("P-1", ("src/guard.py::check_dose",))
    result = run(project, good(), good(title="A second, different title"), enrich=enrich)
    assert len(result.accepted) == 1
    assert "at most one" in " ".join(result.rejected[0].reasons)


def test_all_reasons_are_listed(project):
    reasons = rejected_reasons(project, good(outcome="nope", clause_keys=("a:b",),
                                             suggested=SuggestedRating("I9", 9, "x")))
    for needle in ("outcome", "clause_keys[0]", "impact_class", "likelihood"):
        assert needle in reasons


def test_deterministic(project):
    drafts = (good(), good(outcome="nope"), good(title="Another distinct risk"))
    assert run(project, *drafts) == run(project, *drafts)


def test_normalize_text():
    assert normalize_text("  a  b \n\n\t c\t\n") == "a b c"
