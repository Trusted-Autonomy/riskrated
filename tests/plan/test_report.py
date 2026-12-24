"""`rr report --standard`: "evidence against" wording, plan baseline hash, per-clause sections."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from riskrated.cli import main as rr_main
from riskrated.plan.cli import report_main

from .conftest import Env, action_of, clause, edit_plan, sha256_file


def report(env: Env, plan: Path | None, out: Path, *extra: str) -> int:
    args = ["--standard", "nist-ssdf", "--out", str(out), *extra]
    if plan is not None:
        args += ["--plan", str(plan)]
    args += env.project_args()
    return report_main(args)


def test_report_from_a_plan_names_the_plan_baseline_hash(
    env: Env, plan_path: Path, tmp_path: Path
) -> None:
    edit_plan(plan_path, lambda d: clause(d, "PW.8.2").update(notes="reviewed by QA"))
    out = tmp_path / "r.md"
    assert report(env, plan_path, out) == 0
    text = out.read_text(encoding="utf-8")
    assert f"`{sha256_file(plan_path)}`" in text
    assert "Notes: reviewed by QA" in text
    pack_hash = re.search(r"sha256 `([0-9a-f]{64})`", text)
    assert pack_hash


def test_report_never_says_compliant_and_says_evidence_against(
    env: Env, plan_path: Path, tmp_path: Path
) -> None:
    out = tmp_path / "r.md"
    assert report(env, plan_path, out) == 0
    text = out.read_text(encoding="utf-8")
    assert text.startswith("# Evidence against NIST SP 800-218")
    lowered = text.lower()
    # "compliance" appears once, inside NIST's own title for practice PW.2; "complies" only in a
    # non-claim. The claim word never appears.
    for banned in ("compliant", "passes the standard"):
        assert banned not in lowered, banned
    assert lowered.count("compliance") == 1
    assert "does not state" in lowered and "is certified against" in lowered
    plan_text = plan_path.read_text(encoding="utf-8").lower()
    assert "compliant" not in plan_text


def test_report_has_a_section_per_clause_with_evidence_gaps_and_judgment_items(
    env: Env, plan_path: Path, tmp_path: Path
) -> None:
    out = tmp_path / "r.md"
    assert report(env, plan_path, out) == 0
    text = out.read_text(encoding="utf-8")
    assert len(re.findall(r"^#### (PO|PS|PW|RV)\.\d+\.\d+ ", text, re.M)) == 42
    assert text.count("**Evidence found (automated):**") == 20
    assert text.count("**Gaps:**") == 20
    assert text.count("**Needs human review:**") == 20
    assert text.count("**Judgment item (human review; riskrated gives no verdict):**") == 17
    assert text.count("**Not assessed by riskrated.**") == 5
    assert "NOT YET APPROVED" in text
    assert "UNVERIFIED" in text
    assert "Nothing the plan generates" in text
    assert "Automated evidence" in text and "Needs human review" in text
    # concrete evidence appears, linked to rows
    assert "AUD-01" in text and "FIN-03" in text


def test_report_shows_rejections_and_exclusions(env: Env, plan_path: Path, tmp_path: Path) -> None:
    def edit(d: dict[str, object]) -> None:
        a = action_of(d, "PW.8.2", "fix_citations")
        a["status"] = "rejected"
        a["reason"] = "tracked in T-9"
        clause(d, "RV.1.1").update(status="excluded", exclude_reason="handled by the SOC")

    edit_plan(plan_path, edit)
    out = tmp_path / "r.md"
    assert report(env, plan_path, out) == 0
    text = out.read_text(encoding="utf-8")
    assert "REJECTED: tracked in T-9" in text
    assert "EXCLUDED by the plan owner: handled by the SOC" in text


def test_report_without_a_plan_says_so(env: Env, tmp_path: Path) -> None:
    out = tmp_path / "r.md"
    assert report(env, None, out) == 0
    text = out.read_text(encoding="utf-8")
    assert "none: no edited plan supplied; a fresh recommendation" in text
    assert "Evidence against" in text


def test_report_is_deterministic(env: Env, plan_path: Path, tmp_path: Path) -> None:
    a, b = tmp_path / "a.md", tmp_path / "b.md"
    assert report(env, plan_path, a) == 0
    assert report(env, plan_path, b) == 0
    assert a.read_bytes() == b.read_bytes()
    assert str(env.root) not in a.read_text(encoding="utf-8")


def test_report_refuses_a_plan_that_fails_check(
    env: Env, plan_path: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    edit_plan(plan_path, lambda d: d["clauses"].pop())
    out = tmp_path / "r.md"
    assert report(env, plan_path, out) == 1
    assert not out.exists()
    assert "refusing to report" in capsys.readouterr().out


def test_report_standard_must_match_the_plan(
    env: Env, plan_path: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert report_main(["--standard", "no-such", "--plan", str(plan_path)]) == 2


def test_top_level_dispatch_routes_the_standards_commands(
    env: Env, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert rr_main(["check", "standard", "nist-ssdf"]) == 0
    assert rr_main(["standard", "list"]) == 0
    assert "nist-ssdf" in capsys.readouterr().out
    plan = tmp_path / "p.yaml"
    assert (
        rr_main(["plan", "recommend", "--standard", "nist-ssdf", *env.project_args(),
                 "--out", str(plan)])
        == 0
    )  # fmt: skip
    assert rr_main(["plan", "check", str(plan), "--record", str(tmp_path / "rec.json")]) == 0
    out = tmp_path / "r.md"
    assert (
        rr_main(["report", "--standard=nist-ssdf", "--plan", str(plan), "--out", str(out),
                 *env.project_args()])
        == 0
    )  # fmt: skip
    assert out.read_text(encoding="utf-8").startswith("# Evidence against")
