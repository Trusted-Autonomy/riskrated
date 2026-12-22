"""The `soc2-tsc` pack (AICPA Trust Services Criteria): shape and honesty, no source text.

The criteria are copyrighted (AICPA, all rights reserved), so the source is not in this repository
and nothing here compares against it; scripts/build_soc2_pack.py does that when given the PDF."""

from __future__ import annotations

import re
from collections import Counter

import yaml

from riskrated.standards.check import check_standard
from riskrated.standards.loader import load_pack
from riskrated.standards.registry import resolve_pack_dir, shipped_pack_ids

# criteria per series in the 2017 TSC (2022 points of focus): 33 common, then 4 optional categories
SERIES = {
    "CC1": 5, "CC2": 3, "CC3": 4, "CC4": 2, "CC5": 3, "CC6": 8, "CC7": 5, "CC8": 1, "CC9": 2,
    "A1": 3, "C1": 2, "PI1": 5,
    "P1": 1, "P2": 1, "P3": 2, "P4": 3, "P5": 2, "P6": 7, "P7": 1, "P8": 1,
}


def pack():  # type: ignore[no-untyped-def]
    return load_pack(resolve_pack_dir("soc2-tsc"))


def test_the_pack_ships_with_riskrated_and_passes_the_ledger_check() -> None:
    assert "soc2-tsc" in shipped_pack_ids()
    verdict = check_standard(resolve_pack_dir("soc2-tsc"))
    assert verdict.passed, verdict.problems


def test_every_criterion_has_exactly_one_clause() -> None:
    p = pack()
    assert len(p.clauses) == sum(SERIES.values()) == 61
    assert p.inventory_count == 61 and len({c.id for c in p.clauses}) == 61
    assert dict(Counter(c.practice for c in p.clauses)) == SERIES
    assert all(re.fullmatch(r"(CC[1-9]|A1|C1|PI1|P[1-8])\.\d+", c.id) for c in p.clauses)
    # CC1 to CC9 are the security category every SOC 2 report includes
    assert sum(1 for c in p.clauses if c.id.startswith("CC")) == 33


def test_dispositions_are_conservative() -> None:
    p = pack()
    assert p.counts() == {"compiled": 3, "judgment": 46, "out_of_scope": 12, "undisposed": 0}
    assert (p.coverage()["encoded"], p.coverage()["could_be_encoded"]) == (3, 3)
    assert {c.id for c in p.clauses if c.disposition == "compiled"} == {"CC3.2", "CC4.1", "CC8.1"}
    for c in p.clauses:
        assert len(c.paraphrase) <= 400
        if c.disposition == "judgment":
            assert c.rubric is not None and len(c.rubric.look_for) >= 2 and c.rubric.gap_signs
            assert all(not m.suggest and m.role == "supporting" for m in c.context)
        if c.disposition == "compiled":
            assert any(m.role == "required" for m in c.mappings)
    # the organisational criteria (CC1 control environment) are never claimed
    assert all(c.disposition == "out_of_scope" for c in p.clauses if c.practice == "CC1")


def test_the_pack_is_an_unreviewed_draft_and_claims_neither_certification_nor_a_period() -> None:
    p = pack()
    assert p.status == "unreviewed-draft"
    assert len(p.unverified_mappings()) > 0
    claims = " ".join(p.non_claims).lower()
    assert "does not certify" in claims and "soc 2 report" in claims
    assert "type 2" in claims and "period" in claims


def test_the_licence_note_states_the_copyright_and_that_no_text_is_stored() -> None:
    raw = yaml.safe_load((resolve_pack_dir("soc2-tsc") / "pack.yaml").read_text(encoding="utf-8"))
    note = raw["source"]["licence_note"]
    assert "all rights reserved" in note and "stores no AICPA text" in note
    assert "not affiliated" in note
