"""`nature` on judgment and out_of_scope clauses, and the code-verifiable counts built from it."""

from __future__ import annotations

import importlib.util
import json
import shutil
from collections.abc import Callable
from pathlib import Path
from types import ModuleType

import pytest

from riskrated.standards.check import check_standard
from riskrated.standards.cli import check_main, standard_main
from riskrated.standards.loader import CONSTITUTION_FILE, load_pack, parse_pack, parse_pack_dir
from riskrated.standards.model import NATURES
from riskrated.standards.registry import resolve_pack_dir
from riskrated.standards.yamlio import load_strict_yaml

from .conftest import Data, clause_of

PackCopy = Callable[..., Path]
NOTE = "A person decides this from records and conversations that no repository file can hold."
SHIPPED = ("nist-ssdf", "soc2-tsc", "gdpr", "owasp-api-top10", "owasp-asvs")
REPO = Path(__file__).resolve().parents[2]


def _problems(directory: Path) -> list[str]:
    return list(check_standard(directory).problems)


def _has(directory: Path, text: str) -> None:
    assert any(text in p for p in _problems(directory)), _problems(directory)


def test_a_judgment_clause_without_nature_fails(pack_copy: PackCopy) -> None:
    def edit(cons: Data) -> None:
        del clause_of(cons, "PW.1.1")["nature"]

    _has(pack_copy(edit_cons=edit), "clause PW.1.1: has NO nature")


def test_an_out_of_scope_clause_without_nature_or_note_fails(pack_copy: PackCopy) -> None:
    def edit(cons: Data) -> None:
        clause = clause_of(cons, "PO.1.3")
        assert clause["disposition"] == "out_of_scope"
        del clause["nature"]
        del clause["nature_note"]

    directory = pack_copy(edit_cons=edit)
    _has(directory, "clause PO.1.3: has NO nature")
    _has(directory, "clause PO.1.3: 'nature_note' is required")


def test_nature_on_a_compiled_clause_fails(pack_copy: PackCopy) -> None:
    def edit(cons: Data) -> None:
        clause_of(cons, "PW.8.2").update(nature="code-checkable", nature_note=NOTE)

    directory = pack_copy(edit_cons=edit)
    _has(directory, "clause PW.8.2: a compiled clause must not carry 'nature'")
    _has(directory, "clause PW.8.2: a compiled clause must not carry 'nature_note'")


def test_an_unknown_nature_fails(pack_copy: PackCopy) -> None:
    def edit(cons: Data) -> None:
        clause_of(cons, "PW.1.1")["nature"] = "vibes"

    _has(pack_copy(edit_cons=edit), "nature 'vibes' is not one of")


@pytest.mark.parametrize(("words", "ok"), [(9, False), (10, True), (30, True), (31, False)])
def test_the_note_must_be_ten_to_thirty_words(pack_copy: PackCopy, words: int, ok: bool) -> None:
    def edit(cons: Data) -> None:
        clause_of(cons, "PW.1.1")["nature_note"] = " ".join(["word"] * words)

    problems = [p for p in _problems(pack_copy(edit_cons=edit)) if "nature_note" in p]
    assert (not problems) is ok, problems
    if not ok:
        assert f"is {words} words" in problems[0]


def test_candidate_monitor_is_only_for_code_checkable(pack_copy: PackCopy) -> None:
    def edit(cons: Data) -> None:
        clause_of(cons, "PO.1.3")["candidate_monitor"] = "Check a supplier file exists."

    _has(pack_copy(edit_cons=edit), "clause PO.1.3: candidate_monitor is only for a code-checkable")

    def blank(cons: Data) -> None:
        clause = clause_of(cons, "PW.1.1")
        clause.update(nature="code-checkable", candidate_monitor="  ")

    _has(pack_copy(edit_cons=blank), "clause PW.1.1: 'candidate_monitor' is required")


def test_a_valid_nature_with_or_without_a_candidate_monitor_passes(pack_copy: PackCopy) -> None:
    def edit(cons: Data) -> None:
        a = clause_of(cons, "PW.1.1")
        a.update(nature="code-checkable", candidate_monitor="Check a policy file is present.")
        b = clause_of(cons, "PO.1.3")
        b["nature"] = "not-a-requirement"
        a["nature_note"] = NOTE

    assert _problems(pack_copy(edit_cons=edit)) == []


def test_counts_line_and_json_keys(pack_copy: PackCopy, capsys: pytest.CaptureFixture[str]) -> None:
    kinds = {
        "PW.1.1": "code-checkable",
        "PO.1.3": "process",
        "PO.2.1": "people",
        "PO.2.2": "people",
        "PO.2.3": "system-behaviour",
        "PO.5.2": "not-a-requirement",
    }

    def edit(cons: Data) -> None:
        for clause in cons["clauses"]:
            if clause["disposition"] == "compiled":
                continue
            clause["nature"] = kinds.get(clause["id"], "process")
            if clause["nature"] != "code-checkable":
                clause.pop("candidate_monitor", None)

    directory = pack_copy(edit_cons=edit)
    pack, problems = parse_pack_dir(directory)
    assert problems == []
    # 22 non-compiled clauses: 1 code-checkable, 2 people, 1 system, 1 not-a-requirement, 17 process
    assert pack.coverage_line() == (
        "20 of 21 code-verifiable clauses have an encoded monitor (1 more could be encoded); "
        "not code-verifiable: 2 people, 17 process, 1 system behaviour, 1 not a requirement "
        "(total 42)"
    )
    assert check_main([str(directory), "--json"]) == 0
    got = json.loads(capsys.readouterr().out)
    assert got["passed"] is True and got["problems"] == []
    assert got["coverage"] == {
        "total": 42,
        "code_verifiable": 21,
        "encoded": 20,
        "could_be_encoded": 1,
        "not_code_verifiable": {
            "people": 2,
            "process": 17,
            "system_behaviour": 1,
            "not_a_requirement": 1,
        },
        "unclassified": 0,
    }
    assert got["dispositions"]["compiled"] == 20
    assert check_main([str(directory)]) == 0
    assert pack.coverage_line() in capsys.readouterr().out


def test_json_output_of_standard_show_and_list(capsys: pytest.CaptureFixture[str]) -> None:
    assert standard_main(["show", "nist-ssdf", "--json"]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["id"] == "nist-ssdf" and shown["coverage"]["total"] == 42
    by_id = {c["id"]: c for c in shown["clauses"]}
    assert by_id["PW.8.2"]["nature"] is None and by_id["PW.8.2"]["disposition"] == "compiled"
    assert by_id["PO.1.3"]["nature"] == "process"
    assert standard_main(["list", "--json"]) == 0
    listed = {p["id"]: p for p in json.loads(capsys.readouterr().out)["packs"]}
    assert set(SHIPPED) <= set(listed)
    assert listed["nist-ssdf"]["coverage"] == shown["coverage"]
    assert standard_main(["show", "gdpr"]) == 0
    assert "code-verifiable clauses have an encoded monitor" in capsys.readouterr().out


def test_unclassified_clauses_are_counted_not_hidden() -> None:
    directory = resolve_pack_dir("nist-ssdf")
    pack_raw = load_strict_yaml(directory / "pack.yaml")
    cons_raw = load_strict_yaml(directory / CONSTITUTION_FILE)
    del clause_of(cons_raw, "PW.1.1")["nature"]
    pack, problems = parse_pack(directory, pack_raw, cons_raw)
    assert problems and pack.coverage()["unclassified"] == 1
    assert "1 without a valid nature" in pack.coverage_line()


@pytest.mark.parametrize("pack_id", SHIPPED)
def test_every_shipped_pack_is_classified_and_counts_add_up(pack_id: str) -> None:
    pack = load_pack(resolve_pack_dir(pack_id))
    c = pack.coverage()
    assert c["unclassified"] == 0
    assert c["encoded"] == pack.counts()["compiled"]
    assert c["code_verifiable"] == c["encoded"] + c["could_be_encoded"]
    assert (
        c["total"]
        == c["code_verifiable"] + sum(c["not_code_verifiable"].values())
        == len(pack.clauses)
    )
    for clause in pack.clauses:
        if clause.disposition == "compiled":
            assert not clause.nature and not clause.nature_note
        else:
            assert clause.nature in NATURES
            assert 10 <= len(clause.nature_note.split()) <= 30
            assert bool(clause.candidate_monitor) <= (clause.nature == "code-checkable")


def _load_script(path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(path.stem, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_soc2_generator_keeps_the_natures_and_builds_a_valid_pack(tmp_path: Path) -> None:
    script = REPO / "scripts" / "build_soc2_pack.py"
    if not script.exists():
        pytest.skip("generator not in this checkout")
    gen = _load_script(script)
    pack_dir = tmp_path / "soc2-tsc"
    shutil.copytree(resolve_pack_dir("soc2-tsc"), pack_dir)
    gen.PACK_DIR = pack_dir
    fake_pdf = tmp_path / "tsc.pdf"
    fake_pdf.write_bytes(b"not a pdf")
    passages = {
        cid: f"zqx{i} qqq{i} www{i} eee{i} rrr{i} ttt{i} yyy{i}"
        for i, cid in enumerate(gen.EXPECTED_IDS)
    }
    pack_raw, cons_raw = gen.build(passages, fake_pdf)
    built, problems = parse_pack(pack_dir, pack_raw, cons_raw)
    assert problems == []
    shipped = load_pack(resolve_pack_dir("soc2-tsc"))
    for a, b in zip(built.clauses, shipped.clauses, strict=True):
        assert (a.id, a.nature, a.nature_note, a.candidate_monitor) == (
            b.id,
            b.nature,
            b.nature_note,
            b.candidate_monitor,
        )
    assert built.coverage() == shipped.coverage()


def test_the_asvs_generator_keeps_compiled_clauses_and_builds_a_valid_pack(tmp_path: Path) -> None:
    script = REPO / "packages" / "riskrated-owasp" / "tools" / "build_asvs_pack.py"
    if not script.exists():
        pytest.skip("generator not in this checkout")
    gen = _load_script(script)
    shipped = load_pack(resolve_pack_dir("owasp-asvs"))
    pack_dir = tmp_path / "owasp-asvs"
    shutil.copytree(shipped.path, pack_dir)
    gen.PACK_DIR = pack_dir
    texts = {
        c.id: f"zqx{i} qqq{i} www{i} eee{i} rrr{i} ttt{i} yyy{i}"
        for i, c in enumerate(shipped.clauses)
    }
    # the stand-in source texts are not the ASVS, so give each its shipped fingerprint
    by_text = {texts[c.id]: c.source_sha256 for c in shipped.clauses}
    gen.fingerprint = by_text.__getitem__
    reqs = [
        {
            "id": c.id,
            "chapter": c.practice,
            "chapter_name": c.practice,
            "section": "s",
            "level": int(c.title.rsplit("(L", 1)[1][0]),
            "text": texts[c.id],
        }
        for c in shipped.clauses
    ]
    source = tmp_path / "asvs.json"
    source.write_text("{}", encoding="utf-8")
    pack_raw, cons_raw = gen.build({}, reqs, source)
    built, problems = parse_pack(pack_dir, pack_raw, cons_raw)
    assert problems == []
    assert built.counts() == shipped.counts()
    shipped_raw = {c["id"]: c for c in load_strict_yaml(pack_dir / CONSTITUTION_FILE)["clauses"]}
    for a, b in zip(built.clauses, shipped.clauses, strict=True):
        assert a.id == b.id
        if b.disposition == "compiled":
            # a compiled clause is kept whole: mappings, scope, human review, supporting mappings
            assert next(c for c in cons_raw["clauses"] if c["id"] == b.id) == shipped_raw[b.id]
        else:
            assert a.disposition == "judgment"
            assert (a.nature, a.nature_note, a.candidate_monitor) == (
                b.nature,
                b.nature_note,
                b.candidate_monitor,
            )
    # the written file keeps every kept clause's text, and the shared anchors stay valid
    old_text = (pack_dir / CONSTITUTION_FILE).read_text(encoding="utf-8")
    out = tmp_path / "out.yaml"
    gen.dump_constitution(out, "", cons_raw, old_text)
    new_text = out.read_text(encoding="utf-8")
    assert load_strict_yaml(out) == load_strict_yaml(pack_dir / CONSTITUTION_FILE)
    old_blocks, new_blocks = gen.clause_blocks(old_text), gen.clause_blocks(new_text)
    for c in shipped.clauses:
        if c.disposition == "compiled":
            assert new_blocks[c.id] == old_blocks[c.id]


def test_the_asvs_generator_follows_renamed_anchors_in_kept_clauses(tmp_path: Path) -> None:
    script = REPO / "packages" / "riskrated-owasp" / "tools" / "build_asvs_pack.py"
    if not script.exists():
        pytest.skip("generator not in this checkout")
    gen = _load_script(script)
    hint = gen.HINTS["validation_tests"]
    kept = {
        "id": "V1.1.1",
        "disposition": "compiled",
        "context": [{"id": "V1.1.1.c1", "params": hint["params"]}],
    }
    other = {
        "id": "V1.1.2",
        "disposition": "judgment",
        "context": [{"id": "V1.1.2.c1", "params": hint["params"]}],
    }
    data = {"clauses": [kept, other]}
    # an old file that spelled the anchor differently and wrapped the kept clause its own way
    old_text = (
        "- id: V1.1.1\n  disposition: compiled\n  context:\n  - id: V1.1.1.c1\n    params: &id007\n"
        f"      label: {hint['params']['label']}\n      any_of:\n"
        + "".join(f"      - '{g}'\n" for g in hint["params"]["any_of"])
        + "- id: V1.1.2\n  disposition: judgment\n"
    )
    out = tmp_path / "c.yaml"
    gen.dump_constitution(out, "", data, old_text)
    text = out.read_text(encoding="utf-8")
    blocks = gen.clause_blocks(text)
    assert "&id001" in blocks["V1.1.1"] and "id007" not in text
    assert "*id001" in blocks["V1.1.2"]
