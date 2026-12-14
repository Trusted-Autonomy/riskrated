"""`rr review tests | show` end to end through main(), fixture backend, no network."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from riskrated.cli import main
from riskrated.review.run import map_fact

from ..conftest import MakeProject
from .conftest import Spy, answers, review_row, tid

ProjectFactory = Callable[..., Path]
SpyFactory = Callable[..., Spy]


def run(cfg: Path, *argv: str) -> int:
    return main(["review", "tests", "--config", str(cfg), *argv])


def show(cfg: Path, *argv: str) -> int:
    return main(["review", "show", "--config", str(cfg), *argv])


def sidecar(cfg: Path) -> dict[str, Any]:
    return json.loads((cfg.parent / ".riskrated" / "review.json").read_text())  # type: ignore[no-any-return]


def entry(cfg: Path, row: str, test: str) -> dict[str, Any]:
    return sidecar(cfg)["rows"][row]["tests"][test]  # type: ignore[no-any-return]


def rows_for(*tests: str) -> list[dict[str, Any]]:
    return [review_row(*[tid(t) for t in tests])]


# ---- off by default, strict config

def test_without_a_review_table_the_feature_is_off_and_says_how_to_enable_it(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_project()
    assert run(cfg) == 2
    err = capsys.readouterr().err
    assert "no [review] table" in err and 'backend = "fixture"' in err


@pytest.mark.parametrize(
    "table",
    [
        '[review]\nbackend = "hosted"\n',
        '[review]\nmodel_label = "x"\n',
        '[review]\nbackend = "fixture"\nbogus = 1\n',
        '[review]\nbackend = "decider"\nurl = "http://api.example.com"\n',
        '[review]\nbackend = "decider"\nurl = "https://127.0.0.1:8700"\n',
        '[review]\nbackend = "fixture"\nmax_context_chars = 10\n',
        '[review]\nbackend = "fixture"\ntimeout_seconds = 0\n',
        '[review]\nbackend = "fixture"\nsidecar = "../out.json"\n',
        '[review]\nbackend = "fixture"\nmin_row_score = -1\n',
    ],
)
def test_a_bad_review_table_is_a_config_error_for_every_command(
    review_project: ProjectFactory, table: str
) -> None:
    cfg = review_project(extra="\n" + table)
    assert run(cfg, "--dry-run") == 2
    assert main(["check", "coverage", "--config", str(cfg), "--allow-missing-run"]) == 2


def test_unknown_row_ids_and_a_bad_map_file_exit_2(
    review_project: ProjectFactory, tmp_path: Path
) -> None:
    cfg = review_project()
    assert run(cfg, "--rows", "NOPE-1") == 2
    assert run(cfg, "--map", str(tmp_path / "missing.json")) == 2
    bad = tmp_path / "m.json"
    bad.write_text('{"schema": "something-else"}')
    assert run(cfg, "--map", str(bad)) == 2


# ---- a fixture-backend run

def test_a_fixture_run_writes_a_versioned_advisory_sidecar_and_exits_0(
    review_project: ProjectFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = review_project(rows_for("test_x.py::test_alpha"))
    assert run(cfg) == 0
    out = capsys.readouterr().out
    assert "FIXTURE BACKEND" in out and "UNCALIBRATED" in out and "exit 0 whatever" in out
    doc = sidecar(cfg)
    assert doc["schema"] == "rr-review" and doc["advisory"] is True
    assert doc["produced_by"] == "model" and doc["question_set_version"] == "1"
    e = entry(cfg, "FIN-01", tid("test_x.py::test_alpha"))
    assert e["status"] == "reviewed" and e["advisory"] is True and e["produced_by"] == "model"
    assert [q["question_id"] for q in e["questions"]] == [
        "relevance", "assertion_strength", "would_catch"]
    assert all(q["model_id"].startswith("fixture:") and "confidence" in q for q in e["questions"])
    assert e["verdict"] == "supports" and e["verdict_confidence"] == 0.7  # min(.9, .8, .7)
    assert len(e["source_digest"]) == 64 and len(e["context_digest"]) == 64
    assert e["facts"]["references_implementation_symbol"] is True
    assert "generated_at" in doc["meta"]


def test_an_awful_verdict_never_fails_the_build(
    review_project: ProjectFactory, spy: SpyFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = review_project(rows_for("test_x.py::test_no_assert"))
    spy(table=answers(False, "no_meaningful_assertion", False))
    assert run(cfg) == 0
    assert entry(cfg, "FIN-01", tid("test_x.py::test_no_assert"))["verdict"] == "contradicts"
    capsys.readouterr()
    assert show(cfg) == 0  # there is no exit 1 anywhere in rr review


def test_the_sidecar_is_deterministic_apart_from_the_meta_block(
    review_project: ProjectFactory,
) -> None:
    cfg = review_project(rows_for("test_x.py::test_alpha", "test_x.py::test_raises"))
    assert run(cfg) == 0
    first = sidecar(cfg)
    assert run(cfg, "--refresh") == 0
    second = sidecar(cfg)
    first.pop("meta"), second.pop("meta")
    assert first == second
    text = (cfg.parent / ".riskrated" / "review.json").read_text()
    assert text.index('"advisory"') < text.index('"rows"')  # sorted keys


def test_tier1_facts_for_crafted_tests_reach_the_sidecar(review_project: ProjectFactory) -> None:
    cfg = review_project(rows_for(
        "test_x.py::test_no_assert", "test_x.py::test_weak", "test_x.py::test_raises",
        "test_x.py::test_param", "test_x.py::TestGroup::test_member", "test_other.py::test_nothing",
    ))
    assert run(cfg) == 0

    def facts(name: str) -> dict[str, Any]:
        return entry(cfg, "FIN-01", tid(name))["facts"]  # type: ignore[no-any-return]

    assert facts("test_x.py::test_no_assert")["has_no_assertion"] is True
    weak = facts("test_x.py::test_weak")
    assert weak["assert_statements"] == 2 and weak["trivial_assertions"] == 2
    assert facts("test_x.py::test_raises")["raises_blocks"] == 1
    assert facts("test_x.py::test_param")["assert_statements"] == 1  # parametrized id resolved
    assert facts("test_x.py::TestGroup::test_member")["assert_statements"] == 1
    other = facts("test_other.py::test_nothing")
    assert other["references_implementation_file"] is False
    assert other["references_implementation_symbol"] is False


def test_manifest_scenarios_dead_citations_and_whole_files_are_unreviewable_with_reasons(
    review_project: ProjectFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    row = review_row(
        tid("test_x.py::test_alpha"), "functional:scenario_a",
        tid("test_x.py::test_gone"), tid("test_x.py"),
    )
    cfg = review_project([row])
    assert run(cfg) == 0
    tests = sidecar(cfg)["rows"]["FIN-01"]["tests"]
    manifest = tests["functional:scenario_a"]
    assert manifest["status"] == "unreviewable" and "no test source text" in manifest["reason"]
    assert manifest["verdict"] is None and "questions" not in manifest
    assert "dead" in tests[tid("test_x.py::test_gone")]["reason"]
    assert "whole file" in tests[tid("test_x.py")]["reason"]
    assert tests[tid("test_x.py::test_alpha")]["status"] == "reviewed"
    capsys.readouterr()
    assert show(cfg) == 0
    assert "[unreviewable]" in capsys.readouterr().out


# ---- bounds, secrets, dry run

def test_the_context_sent_never_exceeds_the_configured_limit(
    review_project: ProjectFactory, spy: SpyFactory
) -> None:
    big = "def test_big():\n" + "    assert 1 == 1\n" * 500
    cfg = review_project(
        rows_for("test_x.py::test_big"),
        extra='\n[review]\nbackend = "fixture"\nmax_context_chars = 600\n',
        tests_py=big,
    )
    backend = spy()
    assert run(cfg) == 0
    assert backend.contexts and all(len(c) <= 600 for c in backend.contexts)
    e = entry(cfg, "FIN-01", tid("test_x.py::test_big"))
    assert e["truncated"] is True and e["context_chars"] <= 600
    assert "TRUNCATED by riskrated" in backend.contexts[0]


def test_a_test_holding_a_credential_shape_is_withheld_and_nothing_is_sent_for_it(
    review_project: ProjectFactory, spy: SpyFactory
) -> None:
    token = "ghp_" + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD"
    tests_py = (
        f"def test_leaky():\n    key = '{token}'\n    assert key\n\n"
        "def test_clean():\n    assert 1\n"
    )
    cfg = review_project(rows_for("test_x.py::test_leaky", "test_x.py::test_clean"),
                         tests_py=tests_py)
    backend = spy()
    assert run(cfg) == 0
    leaky = entry(cfg, "FIN-01", tid("test_x.py::test_leaky"))
    assert leaky["status"] == "withheld" and "possible secret" in leaky["reason"]
    assert "questions" not in leaky and leaky["verdict"] is None
    assert all(token not in c for c in backend.contexts)
    assert len(backend.contexts) == 3  # only test_clean was asked about (three questions)
    assert token not in (cfg.parent / ".riskrated" / "review.json").read_text()


def test_dry_run_prints_what_would_be_sent_sends_nothing_and_writes_no_sidecar(
    review_project: ProjectFactory, spy: SpyFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = review_project(rows_for("test_x.py::test_alpha", "functional:scenario_a"))
    backend = spy()
    assert run(cfg, "--dry-run") == 0
    out = capsys.readouterr().out
    assert backend.calls == 0
    assert not (cfg.parent / ".riskrated" / "review.json").exists()
    assert "DRY RUN" in out and "truncated: no" in out and "bytes" in out
    assert "Does this test exercise the behaviour that the risk describes?" in out
    assert "options ['asserts_outcome', 'asserts_weak', 'no_meaningful_assertion']" in out
    assert "def test_alpha():" in out and "RISK DESCRIPTION: A transfer must reject" in out
    assert "unreviewable" in out


def test_dry_run_with_a_decider_that_is_not_running_still_exits_0(
    review_project: ProjectFactory,
) -> None:
    cfg = review_project(extra='\n[review]\nbackend = "decider"\nurl = "http://127.0.0.1:1"\n')
    assert run(cfg, "--dry-run") == 0


# ---- the backend being down is exit 2 with what was attempted

def test_a_decider_that_is_down_is_exit_2_naming_what_was_attempted(
    review_project: ProjectFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = review_project(
        extra='\n[review]\nbackend = "decider"\nurl = "http://127.0.0.1:1"\ntimeout_seconds = 2\n'
    )
    assert run(cfg) == 2
    err = capsys.readouterr().err
    assert "http://127.0.0.1:1/decide" in err and "relevance" in err
    assert "start the local Decider server" in err


# ---- reuse, staleness, refresh

def test_unchanged_tests_reuse_stored_answers_and_refresh_asks_again(
    review_project: ProjectFactory, spy: SpyFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = review_project(rows_for("test_x.py::test_alpha"))
    backend = spy()
    assert run(cfg) == 0
    assert backend.calls == 3
    capsys.readouterr()
    assert run(cfg) == 0
    assert backend.calls == 3  # nothing asked again
    assert "1 stored answer(s) reused" in capsys.readouterr().out
    assert run(cfg, "--refresh") == 0
    assert backend.calls == 6


def test_a_changed_test_is_flagged_stale_then_asked_again(
    review_project: ProjectFactory, spy: SpyFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = review_project(rows_for("test_x.py::test_alpha"))
    backend = spy()
    assert run(cfg) == 0
    test_file = cfg.parent / "app" / "tests" / "test_x.py"
    test_file.write_text(test_file.read_text().replace("== 3", "== 4"))
    capsys.readouterr()
    assert show(cfg) == 0
    assert "STALE: the test changed" in capsys.readouterr().out
    assert run(cfg) == 0
    assert backend.calls == 6
    capsys.readouterr()
    assert show(cfg) == 0
    assert "STALE" not in capsys.readouterr().out


def test_a_changed_model_label_or_row_text_is_not_reused(
    review_project: ProjectFactory, spy: SpyFactory
) -> None:
    cfg = review_project(rows_for("test_x.py::test_alpha"))
    backend = spy()
    assert run(cfg) == 0
    (cfg.parent / "riskrated.toml").write_text(
        (cfg.parent / "riskrated.toml").read_text().replace('"unit"', '"unit-2"')
    )
    assert run(cfg) == 0
    assert backend.calls == 6
    register = cfg.parent / "register.yaml"
    register.write_text(register.read_text().replace("negative amount", "negative sum"))
    assert run(cfg) == 0
    assert backend.calls == 9


def test_a_run_for_other_rows_keeps_stored_rows(
    review_project: ProjectFactory,
) -> None:
    rows = [review_row(tid("test_x.py::test_alpha")),
            review_row(tid("test_x.py::test_raises"), id="FIN-02", score=15)]
    cfg = review_project(rows)
    assert run(cfg) == 0
    assert run(cfg, "--rows", "FIN-02", "--refresh") == 0
    assert set(sidecar(cfg)["rows"]) == {"FIN-01", "FIN-02"}


def test_only_rows_at_or_above_min_row_score_are_reviewed(review_project: ProjectFactory) -> None:
    rows = [review_row(tid("test_x.py::test_alpha")),
            review_row(tid("test_x.py::test_raises"), id="LOW-1", score=5)]
    cfg = review_project(rows)
    assert run(cfg) == 0
    assert set(sidecar(cfg)["rows"]) == {"FIN-01"}  # gate min_score 12
    cfg = review_project(rows, extra='\n[review]\nbackend = "fixture"\nmin_row_score = 5\n')
    assert run(cfg, "--refresh") == 0
    assert set(sidecar(cfg)["rows"]) == {"FIN-01", "LOW-1"}


# ---- show

def test_show_starts_with_the_banner_and_marks_critical_rows_not_independent(
    review_project: ProjectFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    rows = [review_row(tid("test_x.py::test_alpha")),
            review_row(tid("test_x.py::test_raises"), id="HIGH-1", score=15)]
    cfg = review_project(rows)
    assert run(cfg) == 0
    capsys.readouterr()
    assert show(cfg) == 0
    out = capsys.readouterr().out
    assert out.startswith("ADVISORY")
    assert "UNCALIBRATED (the model's own number; not a probability)" in out
    crit, high = out.split("row HIGH-1")[0], out.split("row HIGH-1")[1]
    assert "row FIN-01 (score 25, CRITICAL)" in crit and "not an independent assessment" in crit
    assert "not an independent assessment" not in high
    assert "relevance: yes (confidence 0.90, model fixture:unit" in out
    assert "verdict (advisory): supports" in out and "name-level only" in out


def test_show_notes_when_the_model_and_the_facts_disagree(
    review_project: ProjectFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = review_project(rows_for("test_x.py::test_no_assert"))
    assert run(cfg) == 0  # the default fixture says "asserts_outcome"
    capsys.readouterr()
    assert show(cfg) == 0
    out = capsys.readouterr().out
    assert "no assertion at all: YES" in out and "Tier 1 found no assertion" in out


def test_show_of_a_missing_or_foreign_sidecar_is_exit_2(
    review_project: ProjectFactory, tmp_path: Path
) -> None:
    cfg = review_project()
    assert show(cfg) == 2
    foreign = tmp_path / "x.json"
    foreign.write_text('{"hello": 1}')
    assert show(cfg, "--sidecar", str(foreign)) == 2


# ---- rr map input

def test_map_verdicts_become_a_tier1_fact(review_project: ProjectFactory, tmp_path: Path) -> None:
    cfg = review_project(rows_for("test_x.py::test_alpha", "test_x.py::test_raises"))
    mapping = {"schema": "rr-test-mapping", "rows": [{"id": "FIN-01", "citations": [
        {"entry": tid("test_x.py::test_alpha"), "verdict": "confirmed-dynamic"},
        {"entry": tid("test_x.py::test_raises"), "verdict": "suspect-static"},
    ]}]}
    path = tmp_path / "test-mapping.json"
    path.write_text(json.dumps(mapping))
    assert run(cfg, "--map", str(path)) == 0
    alpha = entry(cfg, "FIN-01", tid("test_x.py::test_alpha"))["facts"]["map"]
    raises = entry(cfg, "FIN-01", tid("test_x.py::test_raises"))["facts"]["map"]
    assert alpha == {
        "checked": True, "verdict": "confirmed-dynamic", "reaches_implementation": True,
    }
    assert raises["reaches_implementation"] is False and raises["verdict"] == "suspect-static"


def test_map_fact_is_explicit_about_what_it_could_not_find() -> None:
    doc = {"rows": [{"id": "R", "citations": []}]}
    assert map_fact(None, "R", "t") == {"checked": False}
    assert map_fact(doc, "R", "t")["reaches_implementation"] is None
    assert "no such row" in map_fact(doc, "OTHER", "t")["note"]
