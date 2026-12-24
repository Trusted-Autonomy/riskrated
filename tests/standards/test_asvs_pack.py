"""The `owasp-asvs` pack (package riskrated-owasp, CC BY-SA 4.0): shape and honesty, no source text.

The ASVS text itself is not in this repository, so nothing here compares against it; the build
tool does that when it is run with the source JSON (packages/riskrated-owasp/tools)."""

from __future__ import annotations

import re
from collections import Counter

from riskrated.standards.check import check_standard
from riskrated.standards.loader import load_pack
from riskrated.standards.monitors import index
from riskrated.standards.registry import installed_packs, resolve_pack_dir, shipped_pack_ids

# requirements per chapter in ASVS 5.0.0 and per level (70 + 183 + 92)
CHAPTERS = {
    "V1": 30, "V2": 13, "V3": 31, "V4": 16, "V5": 13, "V6": 47, "V7": 19, "V8": 13, "V9": 7,
    "V10": 36, "V11": 24, "V12": 12, "V13": 21, "V14": 13, "V15": 21, "V16": 17, "V17": 12,
}
LEVELS = {"L1": 70, "L2": 183, "L3": 92}


def pack():  # type: ignore[no-untyped-def]
    return load_pack(resolve_pack_dir("owasp-asvs"))


def test_the_pack_comes_from_the_separate_package_and_passes_the_ledger_check() -> None:
    assert "owasp-asvs" not in shipped_pack_ids()
    assert "riskrated_owasp" in str(installed_packs()["owasp-asvs"])
    verdict = check_standard(resolve_pack_dir("owasp-asvs"))
    assert verdict.passed, verdict.problems


def test_every_asvs_requirement_has_exactly_one_clause() -> None:
    p = pack()
    assert len(p.clauses) == sum(CHAPTERS.values()) == 345
    assert p.inventory_count == 345 and len({c.id for c in p.clauses}) == 345
    by_chapter = Counter(c.practice for c in p.clauses)
    assert dict(by_chapter) == CHAPTERS
    assert all(re.fullmatch(r"V\d+\.\d+\.\d+", c.id) for c in p.clauses)
    levels = Counter(re.search(r"\((L[123])\)$", c.title).group(1) for c in p.clauses)  # type: ignore[union-attr]
    assert dict(levels) == LEVELS


def test_every_clause_is_exactly_one_of_compiled_judgment_or_out_of_scope() -> None:
    p = pack()
    counts = p.counts()
    assert counts["undisposed"] == 0
    assert sum(counts.values()) == len(p.clauses) == 345
    rules = index()
    for c in p.clauses:
        assert c.disposition in ("compiled", "judgment", "out_of_scope")
        assert len(c.paraphrase) <= 400
        if c.disposition == "judgment":
            assert c.rubric is not None and len(c.rubric.look_for) >= 2 and c.rubric.gap_signs
            assert c.nature
            assert not c.mappings
        elif c.disposition == "compiled":
            assert c.rubric is None and not c.nature
            required = [m for m in c.mappings if m.role == "required"]
            assert required, c.id
            assert any(m.params.get("rule") in rules for m in required), c.id
        else:
            assert c.nature and c.reason


def test_the_pack_is_an_unreviewed_draft_and_says_it_certifies_nothing() -> None:
    p = pack()
    assert p.status == "unreviewed-draft"
    mapped = sum(len(c.mappings) + len(c.context) for c in p.clauses)
    assert len(p.unverified_mappings()) == mapped > 0
    assert any("does not certify" in n for n in p.non_claims)
    assert any("means compliance" in n and "unreviewed" in n for n in p.non_claims)
    assert not any("Every clause is a judgment clause" in n for n in p.non_claims)


def test_context_mappings_never_suggest_and_only_name_known_collectors() -> None:
    p = pack()
    for c in p.clauses:
        for m in c.context:
            assert not m.suggest and m.role == "supporting"
            assert m.verification == "unverified"
