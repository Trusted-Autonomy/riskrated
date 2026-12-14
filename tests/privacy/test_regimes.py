"""Regime profiles: strict loading, the shipped GDPR profile, and that a new law is only data."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import pytest
import yaml

from riskrated.privacy.check import check_privacy
from riskrated.privacy.concepts import CONCEPTS
from riskrated.privacy.regimes import (
    MAX_PARAPHRASE,
    RegimeError,
    builtin_regimes,
    load_regime_file,
    resolve_regimes,
)

from .core_support import good_map, good_rows, privacy_of, write

MADE_UP: dict[str, Any] = {
    "schema": "rr-privacy-regime", "schema_version": 1, "id": "example-law",
    "title": "Made-up law for tests", "jurisdiction": "Nowhere", "status": "unreviewed-draft",
    "non_claims": ["invented for a test; not a real law"],
    "concepts": {
        "legal_basis": {"refs": ["X-1"], "paraphrase": "a basis is recorded"},
        "rights": {"refs": ["X-2"], "paraphrase": "two rights", "rights": ["access", "opt-out"]},
    },
}


def write_regime(tmp_path: Path, raw: dict[str, Any] | str, name: str = "r.yaml") -> Path:
    path = tmp_path / name
    path.write_text(raw if isinstance(raw, str) else yaml.safe_dump(raw, sort_keys=False))
    return path


def test_gdpr_profile_loads_with_the_requested_concepts_and_params() -> None:
    gdpr = builtin_regimes()["gdpr"]
    assert gdpr.status == "unreviewed-draft" and gdpr.non_claims
    assert {c.id for c in gdpr.concepts} == set(CONCEPTS)
    rights = gdpr.concept("rights")
    assert rights is not None
    assert set(rights.rights) == {
        "access", "erasure", "portability", "rectification", "objection", "restriction"
    }
    special = gdpr.concept("special_categories")
    assert special is not None and "health" in special.categories
    assert "criminal-offences" in special.categories
    impact = gdpr.concept("impact_assessment")
    assert impact is not None and impact.required_for == ("special_categories",)
    breach = gdpr.concept("breach_notification")
    assert breach is not None and breach.hours == 72


def test_every_shipped_paraphrase_is_short_and_has_refs() -> None:
    for regime in builtin_regimes().values():
        for concept in regime.concepts:
            assert concept.refs, (regime.id, concept.id)
            assert 0 < len(concept.paraphrase) <= MAX_PARAPHRASE, (regime.id, concept.id)


@pytest.mark.parametrize(
    ("mutate", "fragment"),
    [
        (lambda r: r.update(extra=1), r"unknown key\(s\): extra"),
        (lambda r: r.update(schema="other"), "`schema` must be"),
        (lambda r: r.update(schema_version=2), "`schema_version` must be 1"),
        (lambda r: r.update(id="Bad Id"), "lowercase slug"),
        (lambda r: r.pop("status"), "`status` must be a non-empty string"),
        (lambda r: r.update(non_claims=[]), "non-empty list"),
        (lambda r: r.update(standard_pack="Bad Pack"), "standards pack id"),
        (lambda r: r["concepts"].update(telepathy={"refs": ["x"], "paraphrase": "p"}),
         r"unknown key\(s\): telepathy"),
        (lambda r: r["concepts"]["legal_basis"].pop("refs"), "`refs` is required"),
        (lambda r: r["concepts"]["legal_basis"].update(refs=[]), "non-empty list"),
        (lambda r: r["concepts"]["legal_basis"].update(paraphrase="x" * 301), "limit is 300"),
        (lambda r: r["concepts"]["legal_basis"].update(hours=3), r"unknown key\(s\): hours"),
        (lambda r: r["concepts"]["rights"].pop("rights"), "`rights` must be a non-empty list"),
        (lambda r: r["concepts"]["rights"].update(rights=["Access"]), "lowercase slug"),
        (lambda r: r["concepts"]["rights"].update(rights=["access", "access"]), "duplicate"),
        (lambda r: r["concepts"].update(
            breach_notification={"refs": ["x"], "paraphrase": "p", "hours": 0}),
         "positive integer"),
        (lambda r: r["concepts"].update(
            impact_assessment={"refs": ["x"], "paraphrase": "p", "required_for": ["profiling"]}),
         "not supported"),
        (lambda r: r.update(concepts={}), "at least one concept"),
    ],
)
def test_malformed_profiles_are_errors(tmp_path: Path, mutate: Any, fragment: str) -> None:
    raw = copy.deepcopy(MADE_UP)
    mutate(raw)
    with pytest.raises(RegimeError, match=fragment):
        load_regime_file(write_regime(tmp_path, raw))


def test_duplicate_keys_and_missing_files_are_errors(tmp_path: Path) -> None:
    text = yaml.safe_dump(MADE_UP) + "id: again\n"
    with pytest.raises(RegimeError, match="duplicate key"):
        load_regime_file(write_regime(tmp_path, text))
    with pytest.raises(RegimeError, match="not found"):
        load_regime_file(tmp_path / "nope.yaml")


def test_selection_errors(tmp_path: Path) -> None:
    with pytest.raises(RegimeError, match="unknown regime"):
        resolve_regimes(["nope"], [], tmp_path)
    write_regime(tmp_path, {**MADE_UP, "id": "gdpr"})
    with pytest.raises(RegimeError, match="built-in regime id"):
        resolve_regimes(["gdpr"], ["r.yaml"], tmp_path)
    outside = tmp_path / "project"
    outside.mkdir()
    (outside / "link.yaml").symlink_to(write_regime(tmp_path, MADE_UP, "elsewhere.yaml"))
    with pytest.raises(RegimeError, match="outside the project"):
        resolve_regimes(["example-law"], ["link.yaml"], outside)


def test_a_made_up_regime_changes_the_rules_without_changing_the_code(tmp_path: Path) -> None:
    """Same data map, same check function: only the profile differs, and so does the verdict."""
    raw = good_map()
    privacy_of(raw, "ledger").pop("retention_days")       # gdpr wants it, the made-up law does not
    privacy_of(raw, "ledger")["rights"].pop("erasure")   # gdpr lists it, the made-up law does not
    data_map = write(tmp_path, raw)
    assert data_map.privacy is not None
    gdpr = resolve_regimes(["gdpr"], [], tmp_path)
    made_up = resolve_regimes(["example-law"], ["r.yaml"], write_regime(tmp_path, MADE_UP).parent)

    under_gdpr = check_privacy(data_map, data_map.privacy, gdpr, tuple(good_rows())).problems
    assert any("no retention_days" in p for p in under_gdpr)
    assert any("right erasure: not declared" in p for p in under_gdpr)

    under_made_up = check_privacy(data_map, data_map.privacy, made_up, tuple(good_rows()))
    joined = "\n".join(under_made_up.problems)
    assert "retention_days" not in joined      # concept absent: rule skipped
    assert "right erasure" not in joined       # right not in this regime's list
    assert "right opt-out: not declared" in joined   # its own right is required instead
    assert "processor_agreement_ref" not in joined   # concept absent here as well
    assert "regime: example-law" in joined and "gdpr" not in joined
