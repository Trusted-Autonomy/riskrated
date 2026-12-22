"""A plan is a file a person edits, so `check` and `apply` must not trust it: it cannot select a
pack by path, carry evidence the pack or the project does not support, or send the scanner outside
the project; and a re-run must not throw away a scaffold someone has filled in."""

from __future__ import annotations

import shutil
from collections.abc import Callable
from pathlib import Path

import pytest

from riskrated.errors import RiskratedError
from riskrated.plan.check import check_plan
from riskrated.plan.cli import main as plan_main
from riskrated.plan.cli import report_main
from riskrated.plan.facts import load_facts
from riskrated.plan.generate import ApplyResult, _write
from riskrated.plan.planfile import read_plan, write_plan
from riskrated.plan.report import render_report
from riskrated.standards.loader import CONSTITUTION_FILE, PACK_FILE, load_pack
from riskrated.standards.registry import resolve_pack_dir
from riskrated.standards.yamlio import dump_yaml, load_strict_yaml

from .conftest import AUTH, Data, Env, clause, edit_plan, recommend, sha256_file


def forge(path: Path, fn: Callable[[Data], None]) -> None:
    """Edit a plan the way a forger would: change it, then recompute every hash it carries."""
    edit_plan(path, fn)
    plan, problems = read_plan(path)
    assert plan is not None, problems
    for c in plan.clauses:
        c.evidence_hash = c.compute_evidence_hash()
    plan.generation_hash = plan.compute_generation_hash()
    write_plan(path, plan)


def _project_check(env: Env, plan: Path, *extra: str) -> int:
    return plan_main(["check", str(plan), *env.project_args(), *extra])


def _problems(plan: Path) -> list[str]:
    verdict = check_plan(plan)
    assert not verdict.passed
    return verdict.problems


@pytest.mark.parametrize("ref", ["forged", "./nist-ssdf"])
def test_a_plan_cannot_select_a_pack_from_a_path(
    plan_path: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ref: str
) -> None:
    """The reviewer's attack: a forged pack in the cwd, `generated.standard.id` pointing at it,
    every hash recomputed. It used to print PASS."""
    work = tmp_path / "cwd"
    work.mkdir()
    shutil.copytree(resolve_pack_dir("nist-ssdf"), work / "forged")
    shutil.copytree(resolve_pack_dir("nist-ssdf"), work / "nist-ssdf")
    monkeypatch.chdir(work)
    forge(plan_path, lambda d: d["generated"]["standard"].update(id=ref))
    problems = _problems(plan_path)
    assert any("not a shipped or installed pack" in p for p in problems), problems


def test_a_plan_recording_another_pack_status_fails(plan_path: Path) -> None:
    def edit(d: Data) -> None:
        d["generated"]["standard"]["pack_status"] = "practitioner-reviewed"

    forge(plan_path, edit)
    assert any("pack_status" in p for p in _problems(plan_path))


def test_forged_verification_with_recomputed_hashes_is_caught_by_the_pack(
    plan_path: Path,
) -> None:
    def edit(d: Data) -> None:
        clause(d, "PW.8.2")["evidence"][0]["verification"] = "practitioner-reviewed"

    forge(plan_path, edit)
    assert any("verification" in p for p in _problems(plan_path))


def test_a_malformed_evidence_entry_is_a_problem_and_never_crashes_the_report(
    env: Env, plan_path: Path, tmp_path: Path
) -> None:
    forge(plan_path, lambda d: clause(d, "PW.8.2")["evidence"].__setitem__(0, "garbage"))
    assert any("malformed" in p or "evidence" in p for p in _problems(plan_path))
    assert report_main(
        ["--standard", "nist-ssdf", "--plan", str(plan_path), "--out", str(tmp_path / "r.md"),
         *env.project_args()]
    ) == 1  # fmt: skip


def test_forged_evidence_with_recomputed_hashes_is_caught_by_rederiving(
    env: Env, plan_path: Path, tmp_path: Path
) -> None:
    """The reviewer's second attack: evidence turned to found/strong, hashes recomputed."""

    def edit(d: Data) -> None:
        c = clause(d, "PW.8.2")
        for entry in c["evidence"]:
            entry.update(status="ok", strength="strong", summary="everything is covered")
        c["evidence_state"] = "evidence-found"
        c["gap"] = ""

    forge(plan_path, edit)
    # on its own the plan is self-consistent, so the project is what exposes it
    assert check_plan(plan_path).passed
    assert _project_check(env, plan_path) == 1
    out = tmp_path / "out-forged"
    assert plan_main(["apply", str(plan_path), *env.project_args(), "--out-dir", str(out)]) == 1
    assert not out.exists()
    report = tmp_path / "r.md"
    assert report_main(
        ["--standard", "nist-ssdf", "--plan", str(plan_path), "--out", str(report),
         *env.project_args()]
    ) == 1  # fmt: skip
    assert not report.exists()


def test_a_project_change_makes_stale_evidence_a_warning_unless_strict(
    env: Env, plan_path: Path
) -> None:
    env.register.write_text(env.register.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    assert _project_check(env, plan_path) == 0
    assert _project_check(env, plan_path, "--strict") == 1


def test_the_report_ignores_a_verification_claim_in_the_plan(env: Env, plan_path: Path) -> None:
    pack = load_pack(resolve_pack_dir("nist-ssdf"))
    plan, _ = read_plan(plan_path)
    assert plan is not None
    target = plan.clause("PW.8.2")
    assert target is not None
    target.evidence[0]["verification"] = "practitioner-reviewed"
    text = render_report(pack, plan, plan_sha256=None)
    assert "PRACTITIONER-REVIEWED" not in text
    assert "UNVERIFIED" in text


def test_a_decisions_root_outside_the_project_is_refused(env: Env, plan_path: Path) -> None:
    outside = env.out.parent / "outside"
    outside.mkdir()
    (outside / "x.py").write_text(AUTH, encoding="utf-8")
    forge(plan_path, lambda d: d["generated"]["inputs"].update(decisions_root=str(outside)))
    out = env.out.parent / "out-outside"
    args = ["--config", str(env.config), "--root", str(env.root), "--map", str(env.map_path)]
    assert plan_main(["apply", str(plan_path), *args, "--out-dir", str(out)]) != 0
    assert not out.exists()
    with pytest.raises(RiskratedError, match="outside the project"):
        load_facts(env.config, root=env.root, map_path=env.map_path, decisions_root="../..")
    assert recommend(env, env.out.parent / "p2.yaml", "--decisions-root", str(outside)) != 0


def test_apply_never_overwrites_a_scaffold_someone_edited(env: Env, plan_path: Path) -> None:
    assert plan_main(["apply", str(plan_path), *env.project_args(), "--out-dir", str(env.out)]) == 0
    scaffolds = sorted((env.out / "scaffolds").rglob("*.py"))
    assert scaffolds
    mine = scaffolds[0]
    mine.write_text(mine.read_text(encoding="utf-8") + "\n# my real assertions\n", encoding="utf-8")
    before = sha256_file(mine)
    manifest = sha256_file(env.out / "apply-manifest.yaml")
    rc = plan_main(["apply", str(plan_path), *env.project_args(), "--out-dir", str(env.out)])
    assert rc != 0
    assert sha256_file(mine) == before
    assert sha256_file(env.out / "apply-manifest.yaml") == manifest
    # an untouched tree is still safe to regenerate
    mine.unlink()
    assert plan_main(["apply", str(plan_path), *env.project_args(), "--out-dir", str(env.out)]) == 0


def test_two_targets_that_collapse_to_one_file_name_are_not_silently_dropped(
    plan_path: Path,
) -> None:
    plan, _ = read_plan(plan_path)
    assert plan is not None
    action = next(a for c in plan.clauses for a in c.actions)
    res = ApplyResult()
    _write(res, "scaffolds/rows/fin_21.py", "first", "PW.8.2", action)
    _write(res, "scaffolds/rows/fin_21.py", "second", "PW.8.2", action)
    assert res.files["scaffolds/rows/fin_21.py"] == "first"
    assert len(res.skipped) == 1
    assert "file name" in res.skipped[0].reason


def test_an_external_pack_works_for_check_apply_and_report(
    env: Env, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    mine = tmp_path / "mypack"
    shutil.copytree(resolve_pack_dir("nist-ssdf"), mine)
    for name, key in ((PACK_FILE, "id"), (CONSTITUTION_FILE, "pack")):
        data = load_strict_yaml(mine / name)
        data[key] = "mypack"
        (mine / name).write_text(dump_yaml(data), encoding="utf-8")
    plan = tmp_path / "mine.plan.yaml"
    assert plan_main(["recommend", "--standard", str(mine), *env.project_args(),
                      "--out", str(plan)]) == 0  # fmt: skip
    assert "--pack-dir" in capsys.readouterr().out
    assert plan_main(["check", str(plan), *env.project_args()]) == 1  # not shipped
    assert plan_main(["check", str(plan), *env.project_args(), "--pack-dir", str(mine)]) == 0
    out = tmp_path / "ext-out"
    assert plan_main(["apply", str(plan), *env.project_args(), "--pack-dir", str(mine),
                      "--out-dir", str(out)]) == 0  # fmt: skip
    report = tmp_path / "ext.md"
    assert report_main(["--standard", str(mine), "--plan", str(plan), "--out", str(report),
                        *env.project_args()]) == 0  # fmt: skip
    assert report.read_text(encoding="utf-8").startswith("# Evidence against")


def test_check_finds_riskrated_toml_in_the_cwd_without_a_flag(
    env: Env, plan_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Regression: `check` crashed (None.is_file) when ./riskrated.toml existed and --config was
    not given."""
    shutil.copy(env.config, Path("riskrated.toml"))
    rc = plan_main(
        ["check", str(plan_path), "--root", str(env.root), "--map", str(env.map_path),
         "--decisions-root", "src", "--record", str(env.out.parent / "rec.json")]
    )  # fmt: skip
    out = capsys.readouterr().out
    assert rc == 0, out
    assert "evidence re-derived from the project: yes" in out


def test_check_without_a_project_says_the_evidence_was_not_re_derived(
    env: Env, plan_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    record = env.out.parent / "rec.json"
    assert not Path("riskrated.toml").exists()
    assert plan_main(["check", str(plan_path), "--record", str(record)]) == 0
    out = capsys.readouterr().out
    assert "Evidence re-derived from the project: NO (plan content unverified" in out
    assert "evidence re-derived from the project: NO" in out
    assert '"evidence_rederived_from_project": false' in record.read_text(encoding="utf-8")
    assert plan_main(["check", str(plan_path), "--strict", "--record", str(record)]) == 1


def test_report_and_apply_refuse_a_plan_that_cannot_be_re_derived(
    env: Env, plan_path: Path, tmp_path: Path
) -> None:
    missing = tmp_path / "nowhere" / "riskrated.toml"
    out = tmp_path / "r.md"
    assert report_main(["--standard", "nist-ssdf", "--plan", str(plan_path), "--out", str(out),
                        "--config", str(missing)]) == 1  # fmt: skip
    assert not out.exists()
    assert check_plan(plan_path, strict=True).passed is False
    assert any("re-derived from the project: NO" in p for p in _problems_strict(plan_path))
    odir = tmp_path / "apply-out"
    assert plan_main(["apply", str(plan_path), "--config", str(missing),
                      "--out-dir", str(odir)]) != 0  # fmt: skip
    assert not odir.exists()


def _problems_strict(plan: Path) -> list[str]:
    return check_plan(plan, strict=True).problems


def test_a_report_states_that_the_evidence_was_re_derived(
    env: Env, plan_path: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "r.md"
    assert report_main(["--standard", "nist-ssdf", "--plan", str(plan_path), "--out", str(out),
                        *env.project_args()]) == 0  # fmt: skip
    assert "Evidence re-derived from the project: yes" in out.read_text(encoding="utf-8")
    assert "warning: pack status" in capsys.readouterr().err  # warnings are not swallowed
    pack = load_pack(resolve_pack_dir("nist-ssdf"))
    plan, _ = read_plan(plan_path)
    assert plan is not None
    assert "Evidence re-derived from the project: NO (plan content unverified" in render_report(
        pack, plan, plan_sha256=None
    )


def test_the_report_summary_carries_the_code_verifiable_line(env: Env, plan_path: Path) -> None:
    pack = load_pack(resolve_pack_dir("nist-ssdf"))
    plan, _ = read_plan(plan_path)
    assert plan is not None
    text = render_report(pack, plan, plan_sha256=None)
    assert f"- Code-verifiable: {pack.coverage_line()}" in text
    assert (
        "7 of 20 code-verifiable clauses have an encoded monitor (13 more could be encoded)" in text
    )
