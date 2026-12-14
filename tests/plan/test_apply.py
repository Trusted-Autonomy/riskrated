"""`rr plan apply`: generated scaffolds/proposals reflect the edited plan, never satisfy a gate,
never touch the register."""

from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path

import pytest

from riskrated.decisions.scaffold import SCAFFOLD_MARKER, SENTINEL, find_unfilled_stubs
from riskrated.plan.cli import main as plan_main
from riskrated.standards.yamlio import load_strict_yaml

from .conftest import Env, action_of, all_actions, clause, edit_plan, tree_digest


def apply(env: Env, plan: Path, *extra: str, out: Path | None = None) -> int:
    return plan_main(
        ["apply", str(plan), *env.project_args(), "--out-dir", str(out or env.out), *extra]
    )


def scaffold_files(out: Path) -> list[str]:
    return sorted(p.relative_to(out).as_posix() for p in (out / "scaffolds").rglob("*.py"))


def proposals(out: Path) -> list[dict[str, object]]:
    doc = load_strict_yaml(out / "proposals" / "register-proposals.yaml")
    return list(doc["proposals"])  # type: ignore[no-any-return]


def manifest(out: Path) -> dict[str, object]:
    return dict(load_strict_yaml(out / "apply-manifest.yaml"))


def test_apply_writes_scaffolds_proposals_manifest_and_report(env: Env, plan_path: Path) -> None:
    assert apply(env, plan_path) == 0
    files = scaffold_files(env.out)
    assert any(f.startswith("scaffolds/decisions/") for f in files)
    assert any(f.startswith("scaffolds/rows/") for f in files)
    assert (env.out / "standards-report.md").is_file()
    assert (env.out / "plan-check.json").is_file()
    kinds = {p["kind"] for p in proposals(env.out)}
    assert {"add_row", "review_citation"} <= kinds


def test_every_scaffold_is_a_failing_stub_that_cannot_satisfy_a_gate(
    env: Env, plan_path: Path
) -> None:
    assert apply(env, plan_path) == 0
    files = scaffold_files(env.out)
    assert files
    for rel in files:
        source = (env.out / rel).read_text(encoding="utf-8")
        ast.parse(source)
        assert SCAFFOLD_MARKER in source and SENTINEL in source, rel
        unfilled = find_unfilled_stubs(source)
        assert unfilled, f"{rel}: the gate must see every test as an unfilled stub"
        tests = [
            n.name for n in ast.walk(ast.parse(source))
            if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")
        ]  # fmt: skip
        assert set(tests) <= set(unfilled), (rel, set(tests) - set(unfilled))


def test_a_row_stub_actually_fails_when_run(env: Env, plan_path: Path, tmp_path: Path) -> None:
    assert apply(env, plan_path) == 0
    stub = next(p for p in (env.out / "scaffolds" / "rows").glob("*.py"))
    run = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", str(stub)],
        capture_output=True, text=True, cwd=tmp_path, check=False,
    )  # fmt: skip
    assert run.returncode != 0
    assert SENTINEL in run.stdout


def test_proposals_are_proposed_only_and_not_evidence(env: Env, plan_path: Path) -> None:
    assert apply(env, plan_path) == 0
    doc = load_strict_yaml(env.out / "proposals" / "register-proposals.yaml")
    assert doc["notice"].startswith("PROPOSED ONLY. Nothing in this file is evidence")
    assert doc["proposals"]
    for p in doc["proposals"]:
        assert p["status"] == "proposed" and p["evidence_status"] == "not-evidence"
        assert p["clause_ids"] and p["action_ids"]
    for entry in manifest(env.out)["files"]:  # type: ignore[attr-defined]
        assert entry["satisfies_gate"] is False and entry["evidence_status"] == "not-evidence"


def test_the_register_config_and_project_are_never_written(env: Env, plan_path: Path) -> None:
    before = tree_digest(env.root)
    assert apply(env, plan_path) == 0
    assert tree_digest(env.root) == before
    assert not env.out.is_relative_to(env.root)


def test_apply_output_is_deterministic(env: Env, plan_path: Path, tmp_path: Path) -> None:
    a, b = tmp_path / "a", tmp_path / "b"
    assert apply(env, plan_path, out=a) == 0
    assert apply(env, plan_path, out=b) == 0
    assert tree_digest(a) == tree_digest(b)


def test_a_rejected_action_generates_nothing_and_is_listed_with_its_reason(
    env: Env, plan_path: Path, tmp_path: Path
) -> None:
    base = tmp_path / "base"
    assert apply(env, plan_path, out=base) == 0
    assert any(p["kind"] == "review_citation" for p in proposals(base))

    def reject(d: dict[str, object]) -> None:
        for a in all_actions(d, "fix_citations"):
            a["status"] = "rejected"
            a["reason"] = "citations are being rewritten in ticket T-1"

    edit_plan(plan_path, reject)
    assert apply(env, plan_path) == 0
    assert not any(p["kind"] == "review_citation" for p in proposals(env.out))
    skipped = manifest(env.out)["skipped"]
    ours = [s for s in skipped if s["kind"] == "fix_citations"]  # type: ignore[attr-defined]
    assert ours and all("citations are being rewritten in ticket T-1" in s["reason"] for s in ours)
    report = (env.out / "standards-report.md").read_text(encoding="utf-8")
    assert "REJECTED: citations are being rewritten in ticket T-1" in report
    # the rest of the output is unchanged by the rejection
    assert scaffold_files(env.out) == scaffold_files(base)


def test_an_excluded_clause_generates_nothing(env: Env, plan_path: Path) -> None:
    def exclude(d: dict[str, object]) -> None:
        clause(d, "PW.8.2").update(status="excluded", exclude_reason="testing is audited elsewhere")

    edit_plan(plan_path, exclude)
    assert apply(env, plan_path) == 0
    assert not scaffold_files(env.out) or all(
        "PW.8.2" not in e["clause_ids"]
        for e in manifest(env.out)["files"]  # type: ignore[attr-defined]
    )
    assert not any("PW.8.2" in p["clause_ids"] for p in proposals(env.out))  # type: ignore[operator]
    report = (env.out / "standards-report.md").read_text(encoding="utf-8")
    assert "EXCLUDED by the plan owner: testing is audited elsewhere" in report


def test_constraint_exclude_rows(env: Env, plan_path: Path, tmp_path: Path) -> None:
    base = tmp_path / "base"
    assert apply(env, plan_path, out=base) == 0
    assert "scaffolds/rows/test_rr_scaffold_row_fin_03.py" in scaffold_files(base)
    edit_plan(plan_path, lambda d: d["constraints"].update(exclude_rows=["FIN-03"]))
    assert apply(env, plan_path) == 0
    assert "scaffolds/rows/test_rr_scaffold_row_fin_03.py" not in scaffold_files(env.out)
    assert any(
        s["target"] == "FIN-03" and "exclude_rows" in s["reason"]
        for s in manifest(env.out)["skipped"]  # type: ignore[attr-defined]
    )


def test_constraint_exclude_paths_applies_to_decisions_and_rows(env: Env, plan_path: Path) -> None:
    edit_plan(plan_path, lambda d: d["constraints"].update(exclude_paths=["src/shop/auth.py"]))
    assert apply(env, plan_path) == 0
    assert not any("auth" in f for f in scaffold_files(env.out)), scaffold_files(env.out)
    assert not any("auth.py" in str(p.get("draft_row", "")) for p in proposals(env.out))
    assert any("exclude_paths" in s["reason"] for s in manifest(env.out)["skipped"])  # type: ignore[attr-defined]


def test_constraints_on_priority_and_effort(env: Env, plan_path: Path, tmp_path: Path) -> None:
    base = tmp_path / "base"
    assert apply(env, plan_path, out=base) == 0
    edit_plan(plan_path, lambda d: d["constraints"].update(min_priority="P1"))
    assert apply(env, plan_path) == 0
    skipped = [s["reason"] for s in manifest(env.out)["skipped"]]  # type: ignore[attr-defined]
    assert any("min_priority=P1" in r for r in skipped)
    assert len(scaffold_files(env.out)) <= len(scaffold_files(base))
    edit_plan(plan_path, lambda d: d["constraints"].update(min_priority="P4", max_effort="S"))
    assert apply(env, plan_path) == 0
    assert any(
        "max_effort=S" in s["reason"]
        for s in manifest(env.out)["skipped"]  # type: ignore[attr-defined]
    ) or len(scaffold_files(env.out)) == len(scaffold_files(base))


def test_an_edited_action_is_generated_from_the_edited_targets(
    env: Env, plan_path: Path, tmp_path: Path
) -> None:
    base = tmp_path / "base"
    assert apply(env, plan_path, out=base) == 0
    before = load_strict_yaml(plan_path)
    p2 = action_of(before, "PW.8.2", "scaffold_row_tests", "P2")
    assert len(p2["targets"]) > 1
    kept = p2["targets"][0]

    def trim(d: dict[str, object]) -> None:
        a = action_of(d, "PW.8.2", "scaffold_row_tests", "P2")
        a["targets"] = [kept]
        a["status"] = "modified"
        a["reason"] = "only the first row this quarter"

    edit_plan(plan_path, trim)
    assert apply(env, plan_path) == 0

    def from_action(out: Path) -> list[str]:
        return sorted(
            e["path"]
            for e in manifest(out)["files"]  # type: ignore[attr-defined]
            if p2["id"] in e["action_ids"]
        )

    assert len(from_action(base)) == len(p2["targets"])
    edited = from_action(env.out)
    assert len(edited) == 1 and kept.lower().replace("-", "_") in edited[0]


def test_a_user_added_action_with_targets_generates(env: Env, plan_path: Path) -> None:
    def add(d: dict[str, object]) -> None:
        clause(d, "PW.8.2")["actions"].append(
            {
                "id": "U-sec-row", "kind": "scaffold_row_tests", "title": "Stub the SEC-02 row",
                "rationale": "Owner asked for it.", "targets": ["SEC-02"], "targets_total": 1,
                "priority": "P3", "priority_basis": "owner's call", "effort": "S",
                "status": "added",
            }
        )  # fmt: skip

    edit_plan(plan_path, add)
    assert apply(env, plan_path) == 0
    assert "scaffolds/rows/test_rr_scaffold_row_sec_02.py" in scaffold_files(env.out)


def test_only_accepted_skips_untouched_actions(env: Env, plan_path: Path) -> None:
    assert apply(env, plan_path, "--only-accepted") == 0
    assert not scaffold_files(env.out)
    assert any("--only-accepted" in s["reason"] for s in manifest(env.out)["skipped"])  # type: ignore[attr-defined]

    def accept(d: dict[str, object]) -> None:
        action_of(d, "PW.8.2", "scaffold_row_tests")["status"] = "accepted"

    edit_plan(plan_path, accept)
    assert apply(env, plan_path, "--only-accepted") == 0
    assert scaffold_files(env.out)


def test_a_plan_that_fails_check_generates_nothing(
    env: Env, plan_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    edit_plan(plan_path, lambda d: d["clauses"].pop())
    assert apply(env, plan_path) == 1
    assert "DROPPED" in capsys.readouterr().out
    assert not env.out.exists()


def test_a_changed_register_stops_apply(env: Env, plan_path: Path) -> None:
    env.register.write_text(env.register.read_text(encoding="utf-8") + "\n# touched\n")
    assert apply(env, plan_path) == 1
    assert not env.out.exists()
