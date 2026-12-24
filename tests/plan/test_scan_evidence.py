"""Recorded scans (`rr scans record`) as plan evidence: the `scan_evidence` collector, how it
combines with the CI-config monitor inside a clause (`any_of_group`), and the plan staying honest
when the records change. All projects and reports are invented."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path
from typing import Any

import pytest

from riskrated.cli import main as rr_main
from riskrated.plan.check import check_plan
from riskrated.plan.cli import main as plan_main
from riskrated.plan.collectors import run_collector
from riskrated.plan.facts import load_facts
from riskrated.plan.recommend import clause_state
from riskrated.scans.settings import KINDS
from riskrated.standards.collector_specs import SCAN_KINDS
from riskrated.standards.loader import load_pack
from riskrated.standards.model import MappingSpec
from riskrated.standards.registry import resolve_pack_dir
from riskrated.standards.yamlio import load_strict_yaml
from tests.scans.helpers import (
    bandit_report,
    bandit_result,
    commit_all,
    pip_audit_report,
    project,
    sec_row,
    write_json,
)

SCANS = """
[scans]
max_age_days = 30
fail_on_severity = "high"

[[scans.scan]]
name = "bandit"
kind = "sast"
tool = "bandit"
paths = ["server/src/**"]
"""
NOW = date(2026, 11, 10)  # the invented reports below ran on 2026-11-01
SAST = {"kinds": ["sast"]}


class Proj:
    def __init__(self, root: Path, scans: str = SCANS) -> None:
        self.root = root
        self.cfg = project(root, scans=scans, rows=[sec_row("bandit")])
        self.reports = root.parent / "reports"

    def record(
        self, name: str, kind: str, tool: str, report: Any, version: str | None = "1.7.9"
    ) -> None:
        path = write_json(self.reports / f"{name}.json", report)
        argv = ["scans", "record", "--name", name, "--kind", kind, "--tool", tool,
                "--report", str(path), "--config", str(self.cfg)]  # fmt: skip
        if version:
            argv += ["--tool-version", version]
        assert rr_main(argv) == 0

    def sast(self, *results: dict[str, Any], version: str | None = "1.7.9") -> None:
        self.record("bandit", "sast", "bandit", bandit_report(*results), version)

    def audit(self, *vulns: tuple[str, str, str]) -> None:
        self.record("deps", "dependency-audit", "pip-audit", pip_audit_report(*vulns), "2.7.3")

    def collect(self, params: dict[str, Any], as_of: date = NOW) -> Any:
        return run_collector("scan_evidence", load_facts(self.cfg, as_of=as_of), params)

    def plan(self, out: Path, *extra: str) -> dict[str, Any]:
        args = [
            "recommend", "--standard", "nist-ssdf", "--config", str(self.cfg),
            "--root", str(self.root), "--as-of", NOW.isoformat(), "--out", str(out), *extra,
        ]  # fmt: skip
        assert plan_main(args) == 0
        data = load_strict_yaml(out)
        assert isinstance(data, dict)
        return data


@pytest.fixture
def proj(tmp_path: Path) -> Proj:
    return Proj(tmp_path / "proj")


def states(plan: dict[str, Any]) -> dict[str, str]:
    return {c["id"]: c["evidence_state"] for c in plan["clauses"]}


def test_a_clean_current_record_is_evidence_with_the_caveat(proj: Proj) -> None:
    proj.sast()
    got = proj.collect(SAST)
    assert (got.status, got.strength) == ("ok", "partial")
    assert "a scan was recorded; this is not a verdict on the code" in got.summary
    assert [(link.kind, link.id) for link in got.links] == [("scan", "bandit")]
    assert "secure" not in got.summary.replace("not a verdict", "")


def test_no_record_for_the_kind_is_a_gap_that_says_how_to_record_one(proj: Proj) -> None:
    got = proj.collect(SAST)
    assert got.status == "gap" and "sast: no record in .riskrated/scans" in got.summary
    assert "rr scans record" in got.suggestions[0].rationale
    proj.audit()  # a record of another kind does not help
    assert proj.collect(SAST).status == "gap"


@pytest.mark.parametrize(
    ("what", "reason"),
    [("expired", "expired"), ("stale", "stale-subject"), ("high", "findings-above-baseline")],
)
def test_a_record_that_would_fail_rr_check_scans_is_a_finding_with_its_reason(
    proj: Proj, what: str, reason: str
) -> None:
    as_of = date(2026, 12, 5) if what == "expired" else NOW
    proj.sast(*([bandit_result(severity="HIGH")] if what == "high" else []))
    if what == "stale":
        (proj.root / "server/src/app/db.py").write_text("X = 2\n")
        commit_all(proj.root)
    got = proj.collect(SAST, as_of)
    assert got.status == "gap" and got.strength == "partial"
    assert f"bandit {reason}" in got.summary
    # and `rr check scans` itself says the same
    assert rr_main(["check", "scans", "--config", str(proj.cfg), "--as-of", as_of.isoformat()]) == 1


def test_a_record_without_a_tool_version_does_not_count(proj: Proj) -> None:
    proj.sast(version=None)
    got = proj.collect(SAST)
    assert got.status == "gap" and "unversioned" in got.summary


def test_every_record_of_a_kind_must_count(proj: Proj) -> None:
    proj.sast()
    proj.record("bandit-extra", "sast", "bandit", bandit_report(bandit_result(severity="HIGH")))
    got = proj.collect(SAST)
    assert got.status == "gap" and "bandit-extra findings-above-baseline" in got.summary
    assert "bandit expired" not in got.summary and "bandit findings" not in got.summary


def test_a_declared_kind_wins_over_the_record_kind(proj: Proj) -> None:
    proj.sast()
    path = proj.root / ".riskrated" / "scans" / "bandit.json"
    doc = json.loads(path.read_text())
    doc["kind"] = "dependency-audit"
    path.write_text(json.dumps(doc))
    got = proj.collect(SAST)  # bandit is declared sast, so it is judged as sast
    assert got.status == "gap" and "kind-mismatch" in got.summary


def test_all_kinds_are_needed_unless_match_any(proj: Proj) -> None:
    proj.sast()
    both = {"kinds": ["sast", "dependency-audit"]}
    got = proj.collect(both)
    assert got.status == "gap" and "dependency-audit: no record" in got.summary
    assert proj.collect({**both, "match": "any"}).status == "ok"
    proj.audit()
    assert proj.collect(both).status == "ok"


def test_without_a_scans_table_it_is_a_gap_and_a_broken_record_is_unavailable(
    tmp_path: Path,
) -> None:
    bare = Proj(tmp_path / "bare", scans="")
    got = bare.collect(SAST)
    assert got.status == "gap" and "no [scans] table" in got.summary
    withtable = Proj(tmp_path / "with", scans=SCANS)
    (withtable.root / ".riskrated" / "scans").mkdir(parents=True)
    (withtable.root / ".riskrated" / "scans" / "bad.json").write_text("{not json")
    got = withtable.collect(SAST)
    assert got.status == "unavailable" and "could not be read" in got.summary


def test_scan_kinds_are_the_kinds_rr_scans_knows() -> None:
    assert set(SCAN_KINDS) == set(KINDS)


def _spec(role: str, group: str, mapping_id: str) -> MappingSpec:
    return MappingSpec(mapping_id, "x", role, False, "x", "x", group=group)


def test_a_group_is_one_obligation_met_by_any_member() -> None:
    ci, scan = _spec("required", "g", "m1"), _spec("required", "g", "m2")
    other = _spec("required", "", "m3")
    assert clause_state([(ci, "ok"), (scan, "gap"), (other, "ok")]) == "evidence-found"
    assert clause_state([(ci, "gap"), (scan, "ok"), (other, "ok")]) == "evidence-found"
    assert clause_state([(ci, "gap"), (scan, "gap"), (other, "ok")]) == "gap"
    assert clause_state([(ci, "ok"), (scan, "ok"), (other, "gap")]) == "gap"  # not a group's job
    assert clause_state([(ci, "unavailable"), (scan, "gap"), (other, "ok")]) == "input-missing"
    assert clause_state([(ci, "unavailable"), (scan, "ok"), (other, "ok")]) == "evidence-found"
    assert clause_state([(ci, "gap"), (scan, "gap"), (other, "unavailable")]) == "input-missing"


def test_recording_a_scan_moves_the_clauses_it_is_mapped_to_and_no_others(
    proj: Proj, tmp_path: Path
) -> None:
    before = proj.plan(tmp_path / "before.yaml")
    proj.sast()
    proj.audit()
    after = proj.plan(tmp_path / "after.yaml")
    b, a = states(before), states(after)
    moved = {cid for cid in a if a[cid] != b[cid]}
    assert moved <= {"PO.3.1", "PO.3.3", "PW.4.4", "PW.5.1"}
    assert "PO.3.1" in moved
    assert {a[c] for c in moved} == {"evidence-found"}
    po31 = next(c for c in after["clauses"] if c["id"] == "PO.3.1")
    scans = [e for e in po31["evidence"] if e["collector"] == "scan_evidence"]
    assert scans and all(e["status"] == "ok" for e in scans)
    assert after["generated"]["inputs"]["scan_records_sha256"] != (
        before["generated"]["inputs"]["scan_records_sha256"]
    )


def test_a_failing_record_leaves_the_clause_a_gap_and_says_why(proj: Proj, tmp_path: Path) -> None:
    proj.sast(bandit_result(severity="HIGH"))
    plan = proj.plan(tmp_path / "plan.yaml")
    po31 = next(c for c in plan["clauses"] if c["id"] == "PO.3.1")
    assert po31["evidence_state"] == "gap"
    assert "findings-above-baseline" in json.dumps(po31)


def test_changing_the_records_after_the_plan_makes_it_stale_not_forged(
    proj: Proj, tmp_path: Path
) -> None:
    out = tmp_path / "plan.yaml"
    proj.plan(out)
    proj.sast()

    def facts_for(_plan: Any) -> Any:
        return load_facts(proj.cfg, root=proj.root, as_of=NOW)

    verdict = check_plan(out, config_path=proj.cfg, root=proj.root, facts_for=facts_for)
    assert verdict.passed, verdict.problems
    assert any("the scan records and evidence" in w for w in verdict.warnings), verdict.warnings
    strict = check_plan(
        out, config_path=proj.cfg, root=proj.root, facts_for=facts_for, strict=True
    )
    assert not strict.passed and any("scan records" in p for p in strict.problems)


def test_the_plan_is_deterministic_with_records(proj: Proj, tmp_path: Path) -> None:
    proj.sast()
    proj.plan(tmp_path / "a.yaml")
    proj.plan(tmp_path / "b.yaml")
    assert (tmp_path / "a.yaml").read_bytes() == (tmp_path / "b.yaml").read_bytes()


def test_the_packs_wire_scan_evidence_only_beside_the_ci_collector() -> None:
    for standard in ("nist-ssdf", "owasp-asvs"):
        pack = load_pack(resolve_pack_dir(standard))
        wired = [
            (c.id, m) for c in pack.clauses for m in c.mappings if m.collector == "scan_evidence"
        ]
        assert wired, standard
        for cid, m in wired:
            if m.role == "required":
                siblings = [
                    x for x in next(c for c in pack.clauses if c.id == cid).mappings
                    if x.group == m.group
                ]
                assert m.group and len(siblings) >= 2, (cid, m.id)
                assert any(x.collector != "scan_evidence" for x in siblings), (cid, m.id)
