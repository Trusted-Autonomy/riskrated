"""The pack format, the clause ledger and `rr check standard`: fail closed on any ledger gap."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from riskrated.errors import RiskratedError
from riskrated.standards.check import check_standard
from riskrated.standards.cli import check_main
from riskrated.standards.loader import (
    CONSTITUTION_FILE,
    load_pack,
    parse_pack_dir,
    passage_fingerprint,
)
from riskrated.standards.registry import resolve_pack_dir, shipped_pack_ids
from riskrated.standards.yamlio import YamlError, dump_yaml, load_strict_yaml, parse_strict_yaml

from .conftest import Data, clause_of

SSDF_IDS = (
    "PO.1.1 PO.1.2 PO.1.3 PO.2.1 PO.2.2 PO.2.3 PO.3.1 PO.3.2 PO.3.3 PO.4.1 PO.4.2 PO.5.1 PO.5.2 "
    "PS.1.1 PS.2.1 PS.3.1 PS.3.2 PW.1.1 PW.1.2 PW.1.3 PW.2.1 PW.4.1 PW.4.2 PW.4.4 PW.5.1 PW.6.1 "
    "PW.6.2 PW.7.1 PW.7.2 PW.8.1 PW.8.2 PW.9.1 PW.9.2 RV.1.1 RV.1.2 RV.1.3 RV.2.1 RV.2.2 RV.3.1 "
    "RV.3.2 RV.3.3 RV.3.4"
).split()

PackCopy = Callable[..., Path]


def _fails_with(directory: Path, text: str) -> None:
    verdict = check_standard(directory)
    assert not verdict.passed
    assert any(text in p for p in verdict.problems), verdict.problems


def test_shipped_pack_is_listed_and_passes() -> None:
    assert "nist-ssdf" in shipped_pack_ids()
    verdict = check_standard(resolve_pack_dir("nist-ssdf"))
    assert verdict.passed, verdict.problems


def test_shipped_pack_clause_set_and_disposition_counts() -> None:
    pack = load_pack(resolve_pack_dir("nist-ssdf"))
    assert [c.id for c in pack.clauses] == SSDF_IDS
    assert pack.counts() == {"compiled": 20, "judgment": 17, "out_of_scope": 5, "undisposed": 0}
    assert (pack.coverage()["encoded"], pack.coverage()["could_be_encoded"]) == (20, 0)
    assert all(c.disposition in ("compiled", "judgment", "out_of_scope") for c in pack.clauses)


def test_shipped_pack_is_honest_about_review_status() -> None:
    pack = load_pack(resolve_pack_dir("nist-ssdf"))
    assert pack.status == "unreviewed-draft"
    # Every mapping and every judgment context mapping is UNVERIFIED; none is reviewed.
    total = sum(len(c.mappings) + len(c.context) for c in pack.clauses)
    assert len(pack.unverified_mappings()) == total > 0
    assert all(c.approver == "PENDING" for c in pack.clauses if c.disposition == "out_of_scope")
    assert all(c.rubric is not None for c in pack.clauses if c.disposition == "judgment")
    for c in pack.clauses:
        if c.disposition == "compiled":
            assert c.automated_scope and c.human_review
            assert any(m.role == "required" for m in c.mappings)


def test_require_approved_fails_on_the_draft_pack() -> None:
    verdict = check_standard(resolve_pack_dir("nist-ssdf"), require_approved=True)
    assert not verdict.passed
    assert any("--require-approved" in p for p in verdict.problems)


def test_pack_hash_is_stable_and_sensitive_to_content(pack_copy: PackCopy) -> None:
    a = load_pack(pack_copy())
    b = load_pack(pack_copy())
    assert a.sha256 == b.sha256 == load_pack(resolve_pack_dir("nist-ssdf")).sha256

    def tweak(cons: Data) -> None:
        clause_of(cons, "PW.8.2")["human_review"] += " Also check the tests."

    assert load_pack(pack_copy(edit_cons=tweak)).sha256 != a.sha256


def test_pack_hash_ignores_yaml_layout(pack_copy: PackCopy) -> None:
    base = load_pack(pack_copy()).sha256
    d = pack_copy()
    path = d / CONSTITUTION_FILE
    path.write_text("# a comment\n" + path.read_text(encoding="utf-8"), encoding="utf-8")
    assert load_pack(d).sha256 == base


def test_clause_without_disposition_fails(pack_copy: PackCopy) -> None:
    def drop(cons: Data) -> None:
        del clause_of(cons, "PW.4.1")["disposition"]

    _fails_with(pack_copy(edit_cons=drop), "clause PW.4.1: has NO disposition")


def test_cli_exit_codes(pack_copy: PackCopy, capsys: pytest.CaptureFixture[str]) -> None:
    assert check_main(["nist-ssdf"]) == 0
    assert "compiled 20, judgment 17, out_of_scope 5, undisposed 0" in capsys.readouterr().out

    def drop(cons: Data) -> None:
        clause_of(cons, "RV.2.1")["disposition"] = ""

    assert check_main([str(pack_copy(edit_cons=drop))]) == 1
    assert "NO disposition" in capsys.readouterr().out
    assert check_main(["no-such-standard"]) == 2


def test_unknown_disposition_fails(pack_copy: PackCopy) -> None:
    def bad(cons: Data) -> None:
        clause_of(cons, "PW.4.1")["disposition"] = "maybe"

    _fails_with(pack_copy(edit_cons=bad), "not one of compiled, judgment, out_of_scope")


def test_a_clause_cannot_carry_two_dispositions_worth_of_fields(pack_copy: PackCopy) -> None:
    def both(cons: Data) -> None:
        clause_of(cons, "PW.4.2")["mappings"] = [{"id": "x"}]

    _fails_with(pack_copy(edit_cons=both), "unknown key 'mappings'")


def test_dropped_clause_is_caught_against_the_source_inventory(pack_copy: PackCopy) -> None:
    def drop(cons: Data) -> None:
        cons["clauses"] = [c for c in cons["clauses"] if c["id"] != "RV.3.4"]

    _fails_with(pack_copy(edit_cons=drop), "clause RV.3.4: in source_inventory but missing")


def test_invented_clause_is_caught(pack_copy: PackCopy) -> None:
    def invent(cons: Data) -> None:
        extra = dict(clause_of(cons, "PW.4.1"))
        extra["id"] = "PW.4.9"
        cons["clauses"].append(extra)

    _fails_with(pack_copy(edit_cons=invent), "clause PW.4.9: in the ledger but not in")


def test_duplicate_clause_is_caught(pack_copy: PackCopy) -> None:
    def dup(cons: Data) -> None:
        cons["clauses"].append(dict(clause_of(cons, "PW.4.1")))

    _fails_with(pack_copy(edit_cons=dup), "listed more than once")


def test_unknown_collector_and_params_fail(pack_copy: PackCopy) -> None:
    def bad(cons: Data) -> None:
        clause_of(cons, "PW.8.2")["mappings"][0]["collector"] = "made_up_collector"

    _fails_with(pack_copy(edit_cons=bad), "unknown collector 'made_up_collector'")

    def missing_param(cons: Data) -> None:
        mapping = clause_of(cons, "PW.1.1")["context"][0]
        assert mapping["collector"] == "files_present"
        mapping["params"] = {}

    _fails_with(pack_copy(edit_cons=missing_param), "needs param")

    def extra_param(cons: Data) -> None:
        clause_of(cons, "PW.8.2")["mappings"][0]["params"] = {"bogus": 1}

    _fails_with(pack_copy(edit_cons=extra_param), "takes no param 'bogus'")


def test_compiled_clause_needs_a_required_mapping(pack_copy: PackCopy) -> None:
    def supporting_only(cons: Data) -> None:
        for m in clause_of(cons, "PW.8.2")["mappings"]:
            m["role"] = "supporting"

    _fails_with(pack_copy(edit_cons=supporting_only), "needs at least one required mapping")


def test_an_alternative_group_needs_two_required_members_and_a_plain_name(
    pack_copy: PackCopy,
) -> None:
    def single(cons: Data) -> None:
        clause_of(cons, "PO.3.1")["mappings"][0]["any_of_group"] = "lonely"

    _fails_with(pack_copy(edit_cons=single), "any_of_group 'lonely' has one mapping")

    def supporting(cons: Data) -> None:
        mappings = clause_of(cons, "PO.3.1")["mappings"]
        supporting_one = next(m for m in mappings if m["role"] == "supporting")
        supporting_one["any_of_group"] = "sast"

    _fails_with(pack_copy(edit_cons=supporting), "only on a required mapping")

    def shouting(cons: Data) -> None:
        clause_of(cons, "PO.3.1")["mappings"][0]["any_of_group"] = "SAST route"

    _fails_with(pack_copy(edit_cons=shouting), "any_of_group must be a lower-case name")


@pytest.mark.parametrize(
    ("params", "message"),
    [
        ({}, "needs param 'kinds'"),
        ({"kinds": []}, "param 'kinds' must be a list of distinct scan kinds"),
        ({"kinds": ["sast", "sast"]}, "param 'kinds' must be a list of distinct scan kinds"),
        ({"kinds": ["tarot"]}, "param 'kinds' must be a list of distinct scan kinds"),
        ({"kinds": ["sast"], "match": "most"}, "param 'match' must be one of"),
        ({"kinds": ["sast"], "label": " "}, "param 'label' must be non-empty text"),
    ],
)
def test_scan_evidence_params_are_checked(
    pack_copy: PackCopy, params: dict[str, Any], message: str
) -> None:
    def edit(cons: Data) -> None:
        mapping = next(
            m for m in clause_of(cons, "PO.3.1")["mappings"] if m["collector"] == "scan_evidence"
        )
        mapping["params"] = params

    _fails_with(pack_copy(edit_cons=edit), message)


def test_judgment_clause_needs_a_rubric(pack_copy: PackCopy) -> None:
    def drop(cons: Data) -> None:
        judged = next(c for c in cons["clauses"] if c["disposition"] == "judgment")
        del judged["rubric"]

    _fails_with(pack_copy(edit_cons=drop), "needs a rubric")


def test_out_of_scope_needs_a_reason_and_an_approver(pack_copy: PackCopy) -> None:
    def no_reason(cons: Data) -> None:
        del clause_of(cons, "PO.2.1")["reason"]

    _fails_with(pack_copy(edit_cons=no_reason), "clause PO.2.1: 'reason' is required")

    def no_approver(cons: Data) -> None:
        del clause_of(cons, "PO.2.1")["approver"]

    _fails_with(pack_copy(edit_cons=no_approver), "clause PO.2.1: 'approver' is required")


def test_pending_approver_is_refused_outside_a_draft_pack(pack_copy: PackCopy) -> None:
    def reviewed(pack: Data) -> None:
        pack["status"] = "practitioner-reviewed"

    _fails_with(pack_copy(edit_pack=reviewed), "approver is PENDING but the pack status")


def test_paraphrase_cap(pack_copy: PackCopy) -> None:
    def long(cons: Data) -> None:
        clause_of(cons, "PW.4.1")["paraphrase"] = "word " * 200

    _fails_with(pack_copy(edit_cons=long), "paraphrase is")


def test_unsupported_schema_version_fails_closed(pack_copy: PackCopy) -> None:
    def bump(cons: Data) -> None:
        cons["schema_version"] = 99

    _fails_with(pack_copy(edit_cons=bump), "unsupported schema_version 99")
    with pytest.raises(RiskratedError):
        load_pack(pack_copy(edit_cons=bump))


def test_unknown_keys_are_rejected(pack_copy: PackCopy) -> None:
    def extra(cons: Data) -> None:
        clause_of(cons, "PW.4.1")["surprise"] = True

    _fails_with(pack_copy(edit_cons=extra), "unknown key 'surprise'")


def test_duplicate_yaml_keys_are_rejected() -> None:
    with pytest.raises(YamlError):
        parse_strict_yaml(Path("dup.yaml"), b"a: 1\na: 2\n")


def test_dump_yaml_is_deterministic_and_round_trips(tmp_path: Path) -> None:
    data: dict[str, Any] = {"b": [1, "x: y", None], "a": {"z": "multi\nline", "k": True}}
    text = dump_yaml(data)
    assert dump_yaml(data) == text
    p = tmp_path / "x.yaml"
    p.write_text(text, encoding="utf-8")
    assert load_strict_yaml(p) == data


def test_passages_fingerprint_check(pack_copy: PackCopy, tmp_path: Path) -> None:
    d = pack_copy()
    pack, problems = parse_pack_dir(d)
    assert not problems
    passages = {c.id: f"Source text for {c.id} that is not the paraphrase." for c in pack.clauses}

    def fingerprints(cons: Data) -> None:
        for c in cons["clauses"]:
            c["source_sha256"] = passage_fingerprint(passages[c["id"]])

    d = pack_copy(edit_cons=fingerprints)
    assert check_standard(d, passages=passages).passed
    # a changed passage no longer matches the ledger
    changed = {**passages, "PW.8.2": passages["PW.8.2"] + " and more"}
    verdict = check_standard(d, passages=changed)
    assert not verdict.passed
    assert any("clause PW.8.2: source_sha256 does not match" in p for p in verdict.problems)
    # a missing passage and an unknown one are both findings
    partial = {k: v for k, v in passages.items() if k != "RV.1.1"}
    partial["XX.1.1"] = "x"
    verdict = check_standard(d, passages=partial)
    assert any("no passage supplied" in p for p in verdict.problems)
    assert any("XX.1.1" in p for p in verdict.problems)


def test_a_paraphrase_that_reproduces_the_source_is_flagged(pack_copy: PackCopy) -> None:
    def copy(cons: Data) -> None:
        c = clause_of(cons, "PW.4.1")
        c["source_sha256"] = passage_fingerprint(c["paraphrase"])

    d = pack_copy(edit_cons=copy)
    cons = load_strict_yaml(d / CONSTITUTION_FILE)
    passages = {c["id"]: c["title"] for c in cons["clauses"]}
    passages["PW.4.1"] = clause_of(cons, "PW.4.1")["paraphrase"]
    verdict = check_standard(d, passages=passages)
    assert any(
        "clause PW.4.1: paraphrase reproduces the passage verbatim" in p for p in verdict.problems
    )
