"""The shipped owasp-api-top10 pack: ten ids, honest dispositions, everything UNVERIFIED."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from riskrated.cli import main as rr_main
from riskrated.standards.check import check_standard
from riskrated.standards.collector_specs import COLLECTOR_SPECS
from riskrated.standards.loader import CONSTITUTION_FILE, load_pack
from riskrated.standards.registry import installed_packs, resolve_pack_dir, shipped_pack_ids

IDS = [f"API{n}:2023" for n in range(1, 11)]


def test_the_pack_comes_from_the_separate_riskrated_owasp_package_and_passes() -> None:
    # CC BY-SA content must not be inside riskrated's Apache-2.0 wheel
    assert "owasp-api-top10" not in shipped_pack_ids()
    assert "riskrated_owasp" in str(installed_packs()["owasp-api-top10"])
    verdict = check_standard(resolve_pack_dir("owasp-api-top10"))
    assert verdict.passed, verdict.problems


def test_exactly_the_ten_ids_and_only_api5_is_compiled() -> None:
    pack = load_pack(resolve_pack_dir("owasp-api-top10"))
    assert [c.id for c in pack.clauses] == IDS
    assert pack.counts() == {"compiled": 1, "judgment": 9, "out_of_scope": 0, "undisposed": 0}
    assert (pack.coverage()["encoded"], pack.coverage()["could_be_encoded"]) == (1, 5)
    assert [c.id for c in pack.clauses if c.disposition == "compiled"] == ["API5:2023"]


def test_open_redirect_and_error_leakage_are_not_invented_as_ids() -> None:
    pack = load_pack(resolve_pack_dir("owasp-api-top10"))
    titles = " ".join(c.title.lower() for c in pack.clauses)
    assert "redirect" not in titles and "leak" not in titles
    # they live in the rubric of the risks they belong to
    rubric = {c.id: str(c.rubric).lower() for c in pack.clauses if c.rubric}
    assert "open redirect" in rubric["API7:2023"]
    assert "error leakage" in rubric["API8:2023"]


def test_the_pack_is_an_unreviewed_draft_with_every_mapping_unverified() -> None:
    pack = load_pack(resolve_pack_dir("owasp-api-top10"))
    assert pack.status == "unreviewed-draft"
    total = sum(len(c.mappings) + len(c.context) for c in pack.clauses)
    assert len(pack.unverified_mappings()) == total == 15
    assert pack.non_claims


def test_every_mapping_uses_a_known_collector() -> None:
    pack = load_pack(resolve_pack_dir("owasp-api-top10"))
    used = {m.collector for c in pack.clauses for m in (*c.mappings, *c.context)}
    assert used <= set(COLLECTOR_SPECS)
    assert "pattern_applied" in used


def test_the_pattern_pack_is_suggested_only_for_api1() -> None:
    pack = load_pack(resolve_pack_dir("owasp-api-top10"))
    suggesting = {
        c.id: [m.collector for m in (*c.mappings, *c.context) if m.suggest] for c in pack.clauses
    }
    assert suggesting["API1:2023"] == ["pattern_applied"]
    assert all(v for k, v in suggesting.items() if k == "API5:2023")
    assert not [k for k, v in suggesting.items() if v and k not in ("API1:2023", "API5:2023")]


def test_an_unknown_key_in_the_ledger_is_rejected(tmp_path: Path) -> None:
    copy = tmp_path / "owasp-api-top10"
    shutil.copytree(resolve_pack_dir("owasp-api-top10"), copy)
    ledger = copy / CONSTITUTION_FILE
    text = ledger.read_text(encoding="utf-8")
    assert "API7:2023" in text
    ledger.write_text(text.replace('id: "API7:2023"', 'id: "API7:2023"\n    extra_key: 1'), "utf-8")
    verdict = check_standard(copy)
    assert not verdict.passed


@pytest.mark.parametrize("sub", [["check", "standard", "owasp-api-top10"]])
def test_check_standard_cli_passes(sub: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    assert rr_main(sub) == 0
    out = capsys.readouterr().out
    assert "clauses: 10 (compiled 1, judgment 9, out_of_scope 0, undisposed 0)" in out
    assert "15 UNVERIFIED of 15" in out
