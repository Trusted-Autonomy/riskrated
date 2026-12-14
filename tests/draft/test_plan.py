"""The run plan, the coverage ledger, durable runs and `--resume`: no network, no real model."""

from __future__ import annotations

import json
import re
import threading
from pathlib import Path
from typing import Any

import pytest

from riskrated.config import load_config
from riskrated.draft import proposals
from riskrated.draft.cli import main as draft_main
from riskrated.draft.drafter import RiskDrafter
from riskrated.draft.facts import build_facts
from riskrated.draft.runner import DraftRun, identify_jobs, temporary_warnings
from riskrated.draft.runplan import plan_run, resolve_limits
from riskrated.draft_limits import DraftLimits
from riskrated.errors import ConfigError
from riskrated.llm.egress import path_allowed
from riskrated.llm.provider import Completion, Message, ProviderError
from riskrated.standards.yamlio import load_strict_yaml

from ..conftest import MakeProject, config_text

PAD = "    # " + "x" * 80 + "\n"
EMPTY = {"_model": "m", "drafts": []}


def _project(
    make_project: MakeProject, names: tuple[str, ...] = ("alpha", "beta", "gamma")
) -> Path:
    cfg = make_project()
    app = cfg.parent / "app"
    for name in names:
        body = f"def {name}(a, b):\n    if a > b:\n        return a\n" + PAD * 6 + "    return b\n"
        (app / f"{name}.py").write_text(body, encoding="utf-8")
    return cfg.parent


def _responses(root: Path) -> Path:
    d = root / "responses"
    d.mkdir(exist_ok=True)
    (d / "default.json").write_text(json.dumps(EMPTY), encoding="utf-8")
    return d


def _args(root: Path, *extra: str) -> list[str]:
    return [str(root), "--provider", "file", "--responses", str(_responses(root)),
            "--allow", "app/**", "--component", "app", "--max-input-chars", "1000", *extra]


def _doc(root: Path) -> dict[str, Any]:
    path = next((root / ".riskrated" / "drafts").glob("*/register-proposals.yaml"))
    doc = load_strict_yaml(path)
    assert isinstance(doc, dict)
    return doc


class FakeProvider:
    """Counts calls; fails or stops on chosen ones."""

    name = "fake"

    def __init__(self, *, fail_on: set[int] = frozenset(), stop_on: int | None = None) -> None:  # type: ignore[assignment]
        self.calls = 0
        self.fail_on = fail_on
        self.stop_on = stop_on
        self._lock = threading.Lock()

    def complete(self, messages: Any, response_schema: dict[str, Any], *, schema_name: str,
                 request_sha256: str) -> Completion:
        with self._lock:
            self.calls += 1
            n = self.calls
        assert all(isinstance(m, Message) for m in messages)
        if n == self.stop_on:
            raise KeyboardInterrupt
        if n in self.fail_on:
            raise ProviderError(f"host down on call {n}")
        return Completion(data={"drafts": [], "open_questions": []}, model_id="m",
                          provider="fake", usage={"input_tokens": 100, "output_tokens": 10})


def _run_with(
    root: Path, provider: FakeProvider, *, run_dir: Path, run_id: str = "run-1",
    resume: bool = False, workers: int = 1, take_all: bool = True, max_total: int | None = None,
) -> DraftRun:
    facts = build_facts(root)
    limits = resolve_limits(DraftLimits(), max_input_chars=1000, take_all=take_all,
                            max_total_chars=max_total)
    allowed = lambda rel: path_allowed(rel, ("app/**",))  # noqa: E731
    plan = plan_run(facts, root, components=["app"], clause_keys=(), allowed=allowed, limits=limits)
    drafter = RiskDrafter(provider, facts, root, allowed=allowed,  # type: ignore[arg-type]
                          segmented=plan.segmented, max_input_chars=limits.max_input_chars)
    return DraftRun(facts=facts, plan=plan, drafter=drafter, jobs=identify_jobs(plan, ()),
                    provider="fake", run_id=run_id, run_dir=run_dir, limits=limits,
                    workers=workers, resume=resume, write_interval=0)


# --- plan ---------------------------------------------------------------------------------


def test_plan_prints_the_totals_and_the_command_and_writes_nothing(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _project(make_project)
    assert draft_main(["plan", *_args(root, "--all")]) == 0
    out = capsys.readouterr().out
    assert "Total:" in out and "input tokens" in out and "To run this plan" in out
    assert "--all" in out.split("To run this plan")[1]
    assert "cost is not worked out" in out  # no price is built in
    assert not (root / ".riskrated").exists()


def test_plan_json_has_per_request_and_per_component_numbers(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _project(make_project)
    assert draft_main(["plan", *_args(root, "--all"), "--json", "-"]) == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["totals"]["requests"] > 1 and plan["totals"]["slices"] >= 3
    assert plan["totals"]["lines_read"] == plan["totals"]["lines_total"]
    [comp] = plan["components"]
    assert comp["requests"] == plan["totals"]["requests"] and comp["chars"] > 0
    assert plan["cut"] == [] and plan["cost"]["usd"] is None


def test_dry_run_and_plan_agree(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _project(make_project)
    assert draft_main(["plan", *_args(root, "--all")]) == 0
    planned = re.search(r"Total: (.*?) \(", capsys.readouterr().out)
    assert draft_main(["run", *_args(root, "--all"), "--dry-run"]) == 0
    out = capsys.readouterr().out
    dry = re.search(r"Total: (.*?) \(", out)
    assert planned and dry and planned.group(1) == dry.group(1)
    assert "Nothing was sent" in out and not (root / ".riskrated").exists()


def test_prices_in_the_config_give_a_cost_and_none_gives_no_cost(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _project(make_project)
    cfg = root / "riskrated.toml"
    cfg.write_text(cfg.read_text() + "\n[draft]\nusd_per_mtok_in = 3.0\nusd_per_mtok_out = 15.0\n",
                   encoding="utf-8")
    assert draft_main(["plan", *_args(root, "--all")]) == 0
    assert "Cost: about $" in capsys.readouterr().out


def test_without_all_the_old_budget_applies_and_all_lifts_it(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _project(make_project)
    assert draft_main(["plan", *_args(root), "--json", "-"]) == 0
    capped = json.loads(capsys.readouterr().out)
    assert capped["settings"]["max_chunks"] == 3 and not capped["settings"]["all"]
    assert draft_main(["plan", *_args(root, "--all"), "--json", "-"]) == 0
    full = json.loads(capsys.readouterr().out)
    assert full["settings"]["max_chunks"] is None and full["settings"]["max_total_chars"] is None


def test_a_plan_over_max_requests_warns_and_run_refuses(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _project(make_project)
    assert draft_main(["plan", *_args(root, "--all", "--max-requests", "1")]) == 0
    assert "WARNING" in capsys.readouterr().out
    assert draft_main(["run", *_args(root, "--all", "--max-requests", "1")]) == 2
    assert "exceeds --max-requests 1" in capsys.readouterr().err
    assert not (root / ".riskrated" / "drafts").exists()


# --- the ledger ---------------------------------------------------------------------------


def test_all_reads_every_line_and_the_ledger_says_so(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _project(make_project)
    assert draft_main(["run", *_args(root, "--all")]) == 0
    cov = _doc(root)["coverage"]
    t = cov["totals"]
    assert t["lines_read"] == t["lines_total"] > 0
    assert t["components_read"] == t["components_total"]
    assert all(f["status"] == "read" for f in cov["files"] if f["path"].startswith("app/"))
    assert _doc(root)["run"]["status"] == "complete"
    assert _doc(root)["run"]["metrics"]["requests_answered"] == t["requests_planned"]


def test_the_ledger_lists_what_a_total_budget_cut(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _project(make_project)
    assert draft_main(["plan", *_args(root, "--all"), "--json", "-"]) == 0
    first = json.loads(capsys.readouterr().out)["requests"][0]["chars"]
    assert draft_main(["run", *_args(root, "--all", "--max-total-chars", str(first + 10))]) == 0
    doc = _doc(root)
    t = doc["coverage"]["totals"]
    assert t["requests_planned"] == 1 and t["requests_cut"] >= 1
    assert 0 < t["lines_read"] < t["lines_total"]
    files = doc["coverage"]["files"]
    left = [f for f in files if f["status"] != "read" and f["path"].startswith("app/")]
    assert left and all(n["reason"] == "budget" for f in left for n in f.get("not_read", ()))
    [comp] = [c for c in doc["coverage"]["components"] if c["name"] == "app"]
    assert comp["status"] == "partial" and comp["requests"]["cut"] >= 1
    capsys.readouterr()
    assert draft_main(["show", str(root / ".riskrated" / "drafts")]) == 0
    shown = capsys.readouterr().out
    assert shown.index("COVERAGE") < shown.index("PROPOSED") + 200
    assert "partial" in shown and "Risks in code that was not read are not in this list" in shown


def test_files_the_policy_does_not_allow_are_listed_as_not_allowed(
    make_project: MakeProject,
) -> None:
    root = _project(make_project)
    assert draft_main(["run", str(root), "--provider", "file", "--responses",
                       str(_responses(root)), "--allow", "app/alpha.py", "--component", "app",
                       "--all"]) == 0
    files = {f["path"]: f for f in _doc(root)["coverage"]["files"]}
    assert files["app/alpha.py"]["status"] == "read"
    assert files["app/beta.py"]["status"] == "not-read"
    assert files["app/beta.py"]["reason"] == "not-allowed"


def test_components_that_were_not_selected_are_still_in_the_ledger(
    make_project: MakeProject,
) -> None:
    root = _project(make_project)
    (root / "lib").mkdir()
    (root / "lib" / "x.py").write_text("def x(a):\n    if a:\n        return 1\n    return 2\n")
    assert draft_main(["run", *_args(root, "--all")]) == 0
    cov = _doc(root)["coverage"]
    lib = next(c for c in cov["components"] if c["name"] == "(root)")  # files outside a package
    assert lib["status"] == "not-read"
    assert next(f for f in cov["files"] if f["path"] == "lib/x.py")["reason"] == "not-selected"
    assert cov["totals"]["components_not_read"] >= 1


def test_show_tolerates_a_file_without_a_ledger(make_project: MakeProject) -> None:
    root = _project(make_project)
    assert draft_main(["run", *_args(root, "--all")]) == 0
    doc = _doc(root)
    for old in ([], {}, [{"component": "app", "requests": 1}]):
        doc["coverage"] = old
        text = proposals.render_show(doc, reveal=False, stale=[])
        assert "COVERAGE" in text


# --- durability: resume, failures, parallel -------------------------------------------------


def test_resume_does_not_ask_again_for_answered_requests(
    make_project: MakeProject, tmp_path: Path
) -> None:
    root = _project(make_project, ("a1", "b2", "c3", "d4", "e5"))
    run_dir = tmp_path / "run-1"
    first = FakeProvider(stop_on=3)
    run = _run_with(root, first, run_dir=run_dir)
    total = len(run.plan.selected)  # type: ignore[union-attr]
    assert total >= 4
    with pytest.raises(KeyboardInterrupt):
        run.execute()
    assert first.calls == 3
    doc = load_strict_yaml(run_dir / "register-proposals.yaml")
    assert doc["run"]["status"] == "interrupted"
    assert doc["coverage"]["totals"]["requests_done"] == 2
    assert doc["coverage"]["totals"]["requests_pending"] == total - 2

    second = FakeProvider()
    again = _run_with(root, second, run_dir=run_dir, resume=True)
    outcomes = again.execute()
    assert second.calls == total - 2  # the two answered requests were not asked again
    assert len(outcomes) == total and all(o.ok for o in outcomes)
    done = load_strict_yaml(run_dir / "register-proposals.yaml")
    assert done["run"]["status"] == "complete"
    assert done["run"]["metrics"]["requests_replayed"] == 2
    assert done["coverage"]["totals"]["lines_read"] == done["coverage"]["totals"]["lines_total"]


def test_a_failed_request_is_marked_and_retried_by_resume(
    make_project: MakeProject, tmp_path: Path
) -> None:
    root = _project(make_project)
    run_dir = tmp_path / "run-2"
    provider = FakeProvider(fail_on={2})
    run = _run_with(root, provider, run_dir=run_dir)
    outcomes = run.execute()
    assert [o.ok for o in outcomes].count(False) == 1
    doc = load_strict_yaml(run_dir / "register-proposals.yaml")
    assert len(doc["failures"]) == 1 and "host down" in doc["failures"][0]["error"]
    reasons = {n["reason"] for f in doc["coverage"]["files"] for n in f.get("not_read", ())}
    assert reasons == {"request-failed"}
    assert doc["coverage"]["totals"]["requests_failed"] == 1
    assert doc["coverage"]["totals"]["lines_read"] < doc["coverage"]["totals"]["lines_total"]

    retry = FakeProvider()
    _run_with(root, retry, run_dir=run_dir, resume=True).execute()
    assert retry.calls == 1  # only the failed request
    final = load_strict_yaml(run_dir / "register-proposals.yaml")
    assert final["failures"] == [] and final["coverage"]["totals"]["requests_failed"] == 0


def test_cli_run_reports_a_failed_request_and_how_to_resume(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _project(make_project)
    empty = root / "none"
    empty.mkdir()
    args = ["run", str(root), "--provider", "file", "--responses", str(empty), "--allow",
            "app/**", "--component", "app", "--max-input-chars", "1000", "--all"]
    assert draft_main(args) == 2  # no recorded response: every request fails
    err = capsys.readouterr().err
    assert "FAILED identify:app" in err and "--resume" in err
    doc = _doc(root)
    assert doc["coverage"]["totals"]["requests_failed"] == doc["coverage"]["totals"][
        "requests_planned"]


def test_resume_needs_the_earlier_run(make_project: MakeProject, capsys: pytest.CaptureFixture[str]
                                      ) -> None:
    root = _project(make_project)
    assert draft_main(["run", *_args(root, "--all"), "--resume", "nope"]) == 2
    assert "cannot resume nope" in capsys.readouterr().err


def test_jobs_run_components_in_parallel_with_the_same_result(
    make_project: MakeProject, tmp_path: Path
) -> None:
    root = _project(make_project)
    serial = FakeProvider()
    one = _run_with(root, serial, run_dir=tmp_path / "s").execute()
    parallel = FakeProvider()
    many = _run_with(root, parallel, run_dir=tmp_path / "p", workers=4).execute()
    assert serial.calls == parallel.calls == len(one) == len(many)
    assert [o.request.request_sha256 for o in one] == [o.request.request_sha256 for o in many]
    assert (tmp_path / "p" / "run-state.jsonl").read_text().count('"type": "answer"') == len(many)


def test_the_proposals_file_is_replaced_atomically_after_each_request(
    make_project: MakeProject, tmp_path: Path
) -> None:
    root = _project(make_project)
    seen: list[str] = []

    class Spy(FakeProvider):
        def complete(self, *a: Any, **k: Any) -> Completion:
            path = tmp_path / "run-3" / "register-proposals.yaml"
            if path.exists():
                seen.append(load_strict_yaml(path)["run"]["status"])  # always whole and readable
            return super().complete(*a, **k)

    _run_with(root, Spy(), run_dir=tmp_path / "run-3").execute()
    assert seen and set(seen) == {"in-progress"}
    assert not list((tmp_path / "run-3").glob("*.tmp"))


def test_work_under_a_temporary_folder_is_warned_about() -> None:
    assert temporary_warnings({"output folder": Path("/tmp/x")})
    assert temporary_warnings({"output folder": Path("/var/folders/ab/cd/T/x")})
    assert not temporary_warnings({"output folder": Path.home() / "work"})


# --- config -------------------------------------------------------------------------------


def test_draft_limit_keys_are_read_and_checked(tmp_path: Path) -> None:
    def load(extra: str) -> Any:
        path = tmp_path / "riskrated.toml"
        path.write_text(config_text(extra=extra), encoding="utf-8")
        return load_config(path)

    cfg = load("\n[draft]\nmax_input_chars = 30000\nmax_requests = 50\nmax_total_chars = 900000\n"
               "max_chunks = 4\nusd_per_mtok_in = 3.0\nusd_per_mtok_out = 15\n")
    lim = cfg.draft.limits
    assert (lim.max_input_chars, lim.max_requests, lim.max_total_chars, lim.max_chunks) == (
        30000, 50, 900000, 4)
    assert lim.usd_per_mtok_in == 3.0 and lim.usd_per_mtok_out == 15
    assert load("").draft.limits == DraftLimits()
    with pytest.raises(ConfigError):
        load("\n[draft]\nmax_requests = 0\n")
    with pytest.raises(ConfigError):
        load("\n[draft]\nusd_per_mtok_in = -1\n")
    with pytest.raises(ConfigError):
        load("\n[draft]\nmax_everything = 5\n")
