"""Privacy rules: each fails when it should and passes when it should, naming the object."""

from __future__ import annotations

import copy
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml

from riskrated.register import Row

from .core_support import good_map, good_rows, make_row, privacy_of, row_id, run

Mutate = Callable[[dict[str, Any]], None]


def problems(tmp_path: Path, raw: dict[str, Any], rows: list[Row] | None = None) -> list[str]:
    return list(run(tmp_path, raw, rows).problems)


def test_clean_declaration_has_no_problems(tmp_path: Path) -> None:
    result = run(tmp_path, good_map())
    assert result.problems == ()
    assert result.privacy_summary is not None
    assert "2 system(s) hold personal data, 1 do not, 0 unknown" in result.privacy_summary
    assert "not a compliance determination" in result.privacy_summary


def _drop_label(raw: dict[str, Any]) -> None:
    raw["privacy"]["systems"] = [s for s in raw["privacy"]["systems"] if s["system"] != "site"]


def _no_with_purposes(raw: dict[str, Any]) -> None:
    raw["privacy"]["systems"][2]["purposes"] = ["marketing"]


def _no_with_special(raw: dict[str, Any]) -> None:
    raw["privacy"]["systems"][2]["special_categories"] = ["health"]


CASES: list[tuple[str, Mutate, str]] = [
    ("label missing", _drop_label, "system site: no privacy label"),
    ("unknown is a gap",
     lambda r: privacy_of(r, "ledger").update(personal_data="unknown"),
     "system ledger: personal_data is unknown"),
    ("no with purposes", _no_with_purposes, "system site: personal_data is no but purposes"),
    ("no with special", _no_with_special,
     "system site: personal_data is no but special_categories"),
    ("yes without purposes", lambda r: privacy_of(r, "ledger").pop("purposes"),
     "system ledger: personal data but no purposes declared"),
    ("yes without region", lambda r: privacy_of(r, "ledger").pop("region"),
     "system ledger: personal data but no region declared"),
    ("yes without basis", lambda r: privacy_of(r, "ledger").pop("legal_basis_ref"),
     "system ledger: personal data but no legal_basis_ref"),
    ("yes without retention", lambda r: privacy_of(r, "ledger").pop("retention_days"),
     "system ledger: personal data but no retention_days"),
    ("category outside the regime",
     lambda r: privacy_of(r, "ledger").update(
         special_categories=["favourite-colour"], assessment_ref="DPIA-1"),
     "special category 'favourite-colour' is not in the regime's list"),
    ("special without assessment",
     lambda r: privacy_of(r, "ledger").update(special_categories=["health"]),
     "system ledger: special categories set but no assessment_ref"),
    ("flow without agreement",
     lambda r: r["privacy"].update(vendors=[]),
     "flow support -> example-llm: carries personal data but vendor example-llm has no "
     "processor_agreement_ref"),
    ("flow purpose not declared",
     lambda r: r["flows"][0].update(purpose="train a model"),
     "flow support -> example-llm: purpose 'train a model' is not one of the purposes"),
    ("vendor region outside",
     lambda r: r["vendors"][0]["terms"].update(region="us"),
     "flow support -> example-llm: vendor region 'us' is not in allowed_regions"),
    ("no allowed_regions list",
     lambda r: r["privacy"].pop("allowed_regions"),
     "privacy.allowed_regions is not declared"),
    ("system region outside",
     lambda r: privacy_of(r, "ledger").update(region="us"),
     "system ledger: region 'us' is not in allowed_regions"),
    ("right missing", lambda r: privacy_of(r, "support")["rights"].pop("erasure"),
     "system support: right erasure: not declared"),
    ("row not in register",
     lambda r: privacy_of(r, "support")["rights"].update(erasure="RR-NOPE"),
     "system support: right erasure: row RR-NOPE is not in the register"),
]


@pytest.mark.parametrize(("mutate", "fragment"), [c[1:] for c in CASES], ids=[c[0] for c in CASES])
def test_each_rule_fails_alone_and_names_the_object(
    tmp_path: Path, mutate: Mutate, fragment: str
) -> None:
    raw = good_map()
    mutate(raw)
    found = problems(tmp_path, raw)
    assert [p for p in found if fragment in p], found
    # the rest of the declaration is untouched, so no unrelated rule fires
    assert len(found) == 1, found


def test_transfer_ref_allows_a_flow_outside_allowed_regions(tmp_path: Path) -> None:
    raw = good_map()
    raw["vendors"][0]["terms"]["region"] = "us"
    assert len(problems(tmp_path, raw)) == 1
    privacy_of(raw, "support")["transfer_ref"] = "TIA-2026-01"
    assert problems(tmp_path, raw) == []


def test_assessment_ref_satisfies_special_categories(tmp_path: Path) -> None:
    raw = good_map()
    privacy_of(raw, "ledger").update(special_categories=["health"], assessment_ref="DPIA-7")
    assert problems(tmp_path, raw) == []


def test_not_applicable_ref_satisfies_a_right(tmp_path: Path) -> None:
    raw = good_map()
    privacy_of(raw, "support")["rights"]["portability"] = {"not_applicable": "DPO-2026-09"}
    assert problems(tmp_path, raw) == []


def test_right_row_must_name_the_system_and_have_tests(tmp_path: Path) -> None:
    rows = [r for r in good_rows() if r.id != row_id("support", "erasure")]
    wrong_system = make_row(row_id("support", "erasure"), ("ledger",))
    found = problems(tmp_path, good_map(), [*rows, wrong_system])
    assert any("row RR-SUPPORT-ERASURE does not name support in data_systems" in p for p in found)
    no_tests = make_row(row_id("support", "erasure"), ("support",), tests=(),
                        locations=("support/db",))
    found = problems(tmp_path, good_map(), [*rows, no_tests])
    assert found == [
        "system support location db: row RR-SUPPORT-ERASURE has no covering test [regime: gdpr]",
        "system support: right erasure: row RR-SUPPORT-ERASURE has no covering test [regime: gdpr]",
    ]


def test_flow_from_a_no_system_is_not_a_personal_data_flow(tmp_path: Path) -> None:
    raw = good_map()
    raw["flows"].append({"system": "site", "vendor": "example-llm", "purpose": "anything"})
    assert problems(tmp_path, raw) == []


def test_unlabelled_flow_source_is_reported_once_as_a_missing_label(tmp_path: Path) -> None:
    raw = good_map()
    _drop_label(raw)
    raw["flows"].append({"system": "site", "vendor": "example-llm", "purpose": "anything"})
    assert problems(tmp_path, raw) == [
        "system site: no privacy label (add it to `privacy.systems` with personal_data yes, "
        "no or unknown)"
    ]


def test_problems_name_the_regime_and_notes_map_to_clauses(tmp_path: Path) -> None:
    raw = good_map()
    privacy_of(raw, "ledger").pop("legal_basis_ref")
    result = run(tmp_path, raw)
    assert result.problems[0].endswith("[regime: gdpr]")
    assert "failing rule legal_basis relates to clause(s) gdpr: Art. 6, Art. 6(1)" in result.notes
    assert not any("failing rule purpose_limitation" in n for n in result.notes)


def test_judgment_concepts_are_notes_not_failures(tmp_path: Path) -> None:
    result = run(tmp_path, good_map())
    assert result.problems == ()
    notes = "\n".join(result.notes)
    for concept in ("consent_withdrawal", "breach_notification", "security_measures"):
        assert f"judgment, not machine-checked: gdpr {concept}" in notes
    assert "breach_notification (72 hours)" in notes
    assert "unreviewed-draft" in notes


def test_data_map_problems_and_privacy_problems_are_both_reported(tmp_path: Path) -> None:
    raw = good_map()
    raw["systems"][1]["external_processing"] = {"permitted": False}  # existing rule
    privacy_of(raw, "support").pop("retention_days")               # privacy rule
    found = problems(tmp_path, raw)
    assert any("no recorded determination" in p for p in found)
    assert any("no retention_days" in p for p in found)


def test_two_regimes_are_a_union_and_an_identical_problem_prints_once(tmp_path: Path) -> None:
    other = {
        "schema": "rr-privacy-regime", "schema_version": 1, "id": "second", "title": "Second",
        "jurisdiction": "nowhere", "status": "unreviewed-draft", "non_claims": ["draft"],
        "concepts": {
            "legal_basis": {"refs": ["S-1"], "paraphrase": "a basis is recorded"},
            "rights": {"refs": ["S-2"], "paraphrase": "rights", "rights": ["access", "opt-out"]},
        },
    }
    (tmp_path / "second.yaml").write_text(yaml.safe_dump(other))
    raw = copy.deepcopy(good_map())
    raw["privacy"]["regimes"] = ["gdpr", "second"]
    raw["privacy"]["regime_files"] = ["second.yaml"]
    privacy_of(raw, "ledger").pop("legal_basis_ref")
    found = problems(tmp_path, raw, good_rows())
    basis = [p for p in found if "no legal_basis_ref" in p]
    assert basis == ["system ledger: personal data but no legal_basis_ref "
                     "[regime: gdpr, second]"]
    # the second regime also wants opt-out, which only it lists
    assert any("right opt-out: not declared" in p and p.endswith("[regime: second]")
               for p in found)


def _write_site(tmp_path: Path, text: str) -> None:
    site = tmp_path / "src" / "site"
    site.mkdir(parents=True, exist_ok=True)
    (site / "form.py").write_text(text)


def test_a_no_system_with_personal_looking_names_in_its_paths_is_a_problem(
    tmp_path: Path,
) -> None:
    _write_site(
        tmp_path, "def save(form):\n    email_address = form['email']\n    return email_address\n"
    )
    found = problems(tmp_path, good_map())
    assert len(found) == 1, found
    assert "system site: personal_data is no but the candidate finder lists" in found[0]
    assert "src/site/form.py:2 email" in found[0]


def test_a_no_system_without_candidates_in_its_paths_passes(tmp_path: Path) -> None:
    _write_site(tmp_path, "def render(page):\n    return page.title\n")
    assert problems(tmp_path, good_map()) == []


def test_candidates_in_a_yes_system_are_not_a_problem(tmp_path: Path) -> None:
    ledger = tmp_path / "src" / "ledger"
    ledger.mkdir(parents=True)
    (ledger / "m.py").write_text("email_address = None\n")
    assert problems(tmp_path, good_map()) == []


def _loc(raw: dict[str, Any], sid: str, lid: str) -> dict[str, Any]:
    return next(loc for loc in privacy_of(raw, sid)["locations"] if loc["id"] == lid)


def test_system_without_locations_does_not_record_where_data_goes(tmp_path: Path) -> None:
    raw = good_map()
    privacy_of(raw, "ledger").pop("locations")
    rows = [make_row(r.id, r.data_systems) if r.data_systems == ("ledger",) else r
            for r in good_rows()]
    assert problems(tmp_path, raw, rows) == [
        "system ledger: personal data but no locations recorded (where it is stored or "
        "written: a table, a log, a cache, a backup; add `locations`) [regime: gdpr]"
    ]


LOCATION_CASES: list[tuple[str, Mutate, str]] = [
    ("log without its own retention", lambda r: _loc(r, "ledger", "app-log").pop("retention_days"),
     "system ledger location app-log: a log keeps data on its own schedule"),
    ("location outlives the system", lambda r: _loc(r, "ledger", "app-log").update(
        retention_days=1000),
     "location app-log: retention_days 1000 is longer than the system's 730"),
    ("location region outside", lambda r: _loc(r, "ledger", "db").update(region="us"),
     "location db: region 'us' is not in allowed_regions"),
    ("location without erasure", lambda r: _loc(r, "support", "db").pop("erasure"),
     "system support location db: erasure not declared"),
    ("erasure row not in register", lambda r: _loc(r, "support", "db").update(erasure="RR-NOPE"),
     "system support location db: erasure row RR-NOPE is not in the register"),
    ("no system with locations", lambda r: privacy_of(r, "site").update(
        locations=[{"id": "x", "kind": "file", "ref": "r", "fields": ["email"]}]),
     "system site: personal_data is no but locations are set"),
]


@pytest.mark.parametrize(
    ("mutate", "fragment"), [c[1:] for c in LOCATION_CASES], ids=[c[0] for c in LOCATION_CASES]
)
def test_each_location_rule_fails_alone(tmp_path: Path, mutate: Mutate, fragment: str) -> None:
    raw = good_map()
    mutate(raw)
    found = problems(tmp_path, raw)
    assert [p for p in found if fragment in p], found
    assert len(found) == 1, found


def test_erasure_row_must_name_the_location(tmp_path: Path) -> None:
    rows = [r for r in good_rows() if r.id != row_id("ledger", "erasure")]
    rows.append(make_row(row_id("ledger", "erasure"), ("ledger",)))
    assert problems(tmp_path, good_map(), rows) == [
        "system ledger location db: row RR-LEDGER-ERASURE does not name ledger/db in "
        "data_locations [regime: gdpr]"
    ]


def test_row_naming_an_undeclared_location_is_a_problem(tmp_path: Path) -> None:
    rows = [r for r in good_rows() if r.id != row_id("ledger", "access")]
    rows.append(make_row(row_id("ledger", "access"), ("ledger",), locations=("ledger/nope",)))
    found = problems(tmp_path, good_map(), rows)
    assert len(found) == 1 and "data_locations entry 'ledger/nope' is not a declared" in found[0]


def test_location_paths_must_exist_when_a_root_is_known(tmp_path: Path) -> None:
    raw = good_map()
    _loc(raw, "ledger", "db")["paths"] = ["src/ledger/models.py"]
    found = problems(tmp_path, raw)
    assert found == ["system ledger location db: path 'src/ledger/models.py' does not exist"]
    (tmp_path / "src" / "ledger").mkdir(parents=True)
    (tmp_path / "src" / "ledger" / "models.py").write_text("x = 1\n")
    assert problems(tmp_path, raw) == []


def test_system_not_applicable_erasure_frees_locations_from_naming_a_row(tmp_path: Path) -> None:
    raw = good_map()
    privacy_of(raw, "ledger")["rights"]["erasure"] = {"not_applicable": "DPO-2026-11"}
    _loc(raw, "ledger", "db").pop("erasure")
    assert problems(tmp_path, raw) == []


def test_records_of_processing_is_checked_not_a_judgment_note(tmp_path: Path) -> None:
    notes = "\n".join(run(tmp_path, good_map()).notes)
    assert "judgment, not machine-checked: gdpr records_of_processing" not in notes
