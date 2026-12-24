"""The monitor framework around the rules: registry checks, pack validation of rule mappings, and
the three collectors (`source_rule`, `config_rule`, `test_rule`) end to end on a small project."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

from riskrated.plan.collectors import COLLECTORS, run_collector
from riskrated.plan.facts import ProjectFacts, load_facts
from riskrated.standards import monitors
from riskrated.standards.check import check_standard
from riskrated.standards.collector_specs import COLLECTOR_SPECS, RULE_COLLECTORS
from riskrated.standards.loader import load_pack
from riskrated.standards.monitorkit import Finding, Rule, Scan
from riskrated.standards.monitorkit.model import KIND_CONFIG, KIND_SOURCE
from riskrated.standards.monitorkit.run import FINDINGS_CAP, scan_rule
from riskrated.standards.registry import resolve_pack_dir

from ..conftest import MakeProject
from .conftest import Data, clause_of

PackCopy = Callable[..., Path]
SHA1_PY = "H = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]\n"


def _problems(directory: Path) -> list[str]:
    return list(check_standard(directory).problems)


def _rule_mapping(cons: Data, clause: str, index: int = 0) -> Data:
    mappings = clause_of(cons, clause)["mappings"]
    return [m for m in mappings if m["role"] == "required"][index]


# ------------------------------------------------------------------ registry


def test_collectors_and_their_specs_are_the_same_set() -> None:
    assert set(COLLECTOR_SPECS) == set(COLLECTORS)
    assert set(RULE_COLLECTORS) <= set(COLLECTORS)


def test_every_rule_id_starts_with_its_module_and_names_what_it_cannot_see() -> None:
    for rule_id, rule in monitors.rules().items():
        assert rule.id == rule_id
        assert len(rule.blind_spots.split()) >= 8
        assert rule.kind in RULE_COLLECTORS.values()


def test_the_registry_refuses_a_rule_in_the_wrong_module_or_without_blind_spots() -> None:
    def detect(scan: Scan) -> list[Finding]:
        return []

    good = Rule(
        id="demo.thing",
        title="Demo",
        kind=KIND_CONFIG,
        languages=("yaml",),
        detect=detect,
        blind_spots="Reads YAML only and cannot see what a script generates at build time.",
    )
    assert monitors._problems("demo", good) == []
    assert any("module name" in p for p in monitors._problems("other", good))
    assert any(
        "blind_spots" in p for p in monitors._problems("demo", replace(good, blind_spots="none"))
    )
    assert any(
        "cannot be read" in p
        for p in monitors._problems("demo", replace(good, languages=("cobol",)))
    )
    bad_id = replace(good, id="demo.Thing_1")
    assert any("the id must look like" in p for p in monitors._problems("demo", bad_id))
    # a config rule may not claim to read source languages, and a source rule may not claim configs
    assert monitors._problems("demo", replace(good, kind=KIND_SOURCE))


# ------------------------------------------------------------------ pack validation


def test_the_shipped_pack_maps_each_encoded_clause_to_registered_rules() -> None:
    pack = load_pack(resolve_pack_dir("nist-ssdf"))
    encoded = {
        "PO.1.1": "files_present",
        "PO.3.1": "config_rule",
        "PO.3.3": "config_rule",
        "PS.2.1": "config_rule",
        "PS.3.2": "config_rule",
        "PW.1.3": "source_rule",
        "PW.4.1": "config_rule",
        "PW.4.4": "config_rule",
        "PW.5.1": "config_rule",
        "PW.6.1": "config_rule",
        "PW.6.2": "config_rule",
        "PW.9.2": "config_rule",
        "RV.1.3": "config_rule",
    }
    by_id = {c.id: c for c in pack.clauses}
    for clause_id, collector in encoded.items():
        clause = by_id[clause_id]
        assert clause.disposition == "compiled"
        required = [m for m in clause.mappings if m.role == "required"]
        # a recorded scan may be an alternative route (`any_of_group`) to the CI-config check
        alternatives = {m.collector for m in required if m.group} - {collector}
        assert required and {m.collector for m in required} - alternatives == {collector}
        assert alternatives <= {"scan_evidence"}
        for group in {m.group for m in required if m.group}:
            members = [m for m in required if m.group == group]
            assert len(members) >= 2 and any(m.collector == collector for m in members)
        assert clause.automated_scope and clause.human_review
        for m in clause.mappings:
            if m.collector in RULE_COLLECTORS:
                assert monitors.get(m.params["rule"]) is not None


def test_a_mapping_to_an_unknown_rule_fails_the_pack_check(pack_copy: PackCopy) -> None:
    def edit(cons: Data) -> None:
        _rule_mapping(cons, "PW.1.3")["params"]["rule"] = "crypto.no-such-thing"

    assert any(
        "unknown monitor rule 'crypto.no-such-thing'" in p
        for p in _problems(pack_copy(edit_cons=edit))
    )


def test_a_rule_run_by_the_wrong_collector_fails_the_pack_check(pack_copy: PackCopy) -> None:
    def edit(cons: Data) -> None:
        _rule_mapping(cons, "PW.1.3")["collector"] = "config_rule"

    problems = _problems(pack_copy(edit_cons=edit))
    assert any(
        "is a source rule, but collector config_rule runs config rules" in p for p in problems
    )


def test_bad_rule_arguments_fail_the_pack_check(pack_copy: PackCopy) -> None:
    def unknown_choice(cons: Data) -> None:
        _rule_mapping(cons, "PO.3.1")["params"]["args"]["categories"] = ["sast", "magic"]

    def missing_required(cons: Data) -> None:
        del _rule_mapping(cons, "PO.3.1")["params"]["args"]["categories"]

    def unknown_name(cons: Data) -> None:
        _rule_mapping(cons, "PO.3.1")["params"]["args"]["verbose"] = True

    def not_a_mapping(cons: Data) -> None:
        _rule_mapping(cons, "PO.3.1")["params"]["args"] = ["sast"]

    for edit in (unknown_choice, missing_required, unknown_name, not_a_mapping):
        problems = _problems(pack_copy(edit_cons=edit))
        assert any("PO.3.1" in p and "m1" in p for p in problems), (edit.__name__, problems)


# ------------------------------------------------------------------ collectors, end to end


def _facts(make_project: MakeProject, files: dict[str, str], extra: str = "") -> ProjectFacts:
    config = make_project(extra=extra)
    for rel, text in files.items():
        path = config.parent / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return load_facts(config)


def test_a_violating_file_is_a_gap_with_file_and_line_links(make_project: MakeProject) -> None:
    facts = _facts(make_project, {"src/sha1.py": SHA1_PY})
    res = run_collector("source_rule", facts, {"rule": "crypto.no-reimplemented-primitives"})
    assert res.status == "gap" and res.strength == "partial"
    assert [link.id for link in res.links] == ["src/sha1.py:1"]
    assert res.facts["result"] == "finding" and res.facts["findings_total"] == 1
    assert res.facts["languages_read"] == {"python": 1}
    assert "blind spots" in res.summary
    assert res.suggestions


def test_a_clean_file_is_evidence_that_names_what_was_read(make_project: MakeProject) -> None:
    facts = _facts(make_project, {"src/ok.py": "import hashlib\n"})
    res = run_collector("source_rule", facts, {"rule": "crypto.no-reimplemented-primitives"})
    assert res.status == "ok" and res.strength == "partial"
    assert res.facts["files_sample"] == ["src/ok.py"]
    assert res.facts["blind_spots"]
    assert not res.suggestions


def test_no_file_of_a_supported_language_is_unavailable(make_project: MakeProject) -> None:
    facts = _facts(make_project, {"lib/hash.go": "package main\n"})
    res = run_collector("source_rule", facts, {"rule": "crypto.no-reimplemented-primitives"})
    assert res.status == "unavailable" and res.strength == "none"
    assert res.facts["languages_present_but_not_read"] == {"go": 1}
    assert "no non-test source file" in res.summary


def test_scan_exclude_and_skipped_folders_are_not_read(make_project: MakeProject) -> None:
    files = {
        "vendor/sha1.py": SHA1_PY,
        "node_modules/pkg/sha1.js": "x = [0x67452301, 0xEFCDAB89];\n",
        "src/ok.py": "x = 1\n",
    }
    facts = _facts(make_project, files, extra='[scan]\nexclude = ["vendor"]\n')
    res = run_collector("source_rule", facts, {"rule": "crypto.no-reimplemented-primitives"})
    assert res.status == "ok"
    assert res.facts["files_sample"] == ["src/ok.py"]


def test_a_rule_collector_reports_unavailable_for_an_unknown_rule(
    make_project: MakeProject,
) -> None:
    facts = _facts(make_project, {})
    res = run_collector("config_rule", facts, {"rule": "nope.nothing"})
    assert res.status == "unavailable"


def test_findings_are_capped_and_counted(make_project: MakeProject) -> None:
    many = {f"src/h{i:03d}.py": SHA1_PY for i in range(FINDINGS_CAP + 10)}
    facts = _facts(make_project, many)
    res = run_collector("source_rule", facts, {"rule": "crypto.no-reimplemented-primitives"})
    assert res.facts["findings_total"] == FINDINGS_CAP + 10
    assert len(res.facts["findings"]) == FINDINGS_CAP
    assert len(res.links) <= FINDINGS_CAP


def test_a_test_rule_reads_test_files_only(make_project: MakeProject) -> None:
    files = {
        "src/render.py": "def render(x):\n    return x\n",
        "tests/test_render.py": (
            "import pytest\n\n\ndef test_x():\n    with pytest.raises(ValueError):\n"
            '        render("../etc")\n'
        ),
    }
    facts = _facts(make_project, files)
    params: dict[str, Any] = {
        "rule": "refusal.hostile-input-refused",
        "args": {"target": "render", "input": "../"},
    }
    res = run_collector("test_rule", facts, params)
    assert res.status == "ok"
    # the project's own fixture test file is read too; the source file is not
    assert res.facts["files_sample"] == ["app/tests/test_x.py", "tests/test_render.py"]


# ------------------------------------------------------------------ the runner's limits


def test_files_the_rule_cannot_read_are_listed_not_skipped_silently(tmp_path: Path) -> None:
    rule = monitors.rules()["crypto.no-reimplemented-primitives"]
    (tmp_path / "a.py").write_text("def broken(:\n", encoding="utf-8")
    (tmp_path / "b.py").write_bytes(b"\xff\xfe not utf-8")
    out = scan_rule(rule, {}, tmp_path, ["a.py", "b.py"])
    assert out.result == "unavailable"
    assert {p for p, _ in out.not_read} == {"a.py", "b.py"}
    assert "failed to read" in out.reason


def test_a_symlink_and_an_oversize_file_are_not_read(tmp_path: Path) -> None:
    rule = monitors.rules()["crypto.no-reimplemented-primitives"]
    (tmp_path / "real.py").write_text(SHA1_PY, encoding="utf-8")
    (tmp_path / "link.py").symlink_to(tmp_path / "real.py")
    (tmp_path / "big.py").write_text("x = 1\n" * 300_000, encoding="utf-8")
    out = scan_rule(rule, {}, tmp_path, ["link.py", "big.py", "real.py"])
    reasons = dict(out.not_read)
    assert reasons["link.py"] == "symlink" and "larger than" in reasons["big.py"]
    assert out.files_read == ("real.py",)
    assert out.result == "finding"


def test_one_unreadable_file_does_not_turn_a_clean_scan_into_evidence_for_it(
    tmp_path: Path,
) -> None:
    rule = monitors.rules()["crypto.no-reimplemented-primitives"]
    (tmp_path / "ok.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "bad.py").write_text("def broken(:\n", encoding="utf-8")
    out = scan_rule(rule, {}, tmp_path, ["ok.py", "bad.py"])
    assert out.result == "evidence"
    assert out.files_read == ("ok.py",)
    assert [p for p, _ in out.not_read] == ["bad.py"]
