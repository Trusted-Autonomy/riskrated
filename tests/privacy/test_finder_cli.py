"""`rr privacy candidates` end to end through the top-level `main`: output formats, the limits,
the zero-candidate wording, exit codes, and `--by-system`."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from riskrated.cli import EXIT_CONFIG_ERROR, EXIT_OK, main
from riskrated.privacy.finder import LIMITS, find_candidates

from ..conftest import MakeProject
from ..datamap.conftest import base_map
from .finder_fixtures import EXPECTED, materialize, write

DATA_TABLE = '\n[data]\nmap = "riskrated.data.yaml"\n'


def run(*argv: str) -> int:
    return main(["privacy", "candidates", *argv])


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    return materialize(tmp_path / "fx")


def test_text_report_groups_by_category_then_file_and_prints_every_limit(
    tree: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run("--root", str(tree)) == EXIT_OK
    out = capsys.readouterr().out
    total = sum(len(rows) for rows in EXPECTED.values())
    assert f"{total} candidates listed under the name rules" in out
    assert out.index("\nidentity (") < out.index("\ncontact (") < out.index("\ndate-of-birth (")
    assert "  python/customer.py\n" in out
    assert "       19  first_name  [field]  def register(first_name, surname, *, ip_address" in out
    assert "[log-call]  logger.info(<value>, first_name)" in out
    assert "Limits:" in out
    for item in LIMITS:
        assert item in out
    assert "jane.doe" not in out and "555" not in out


def test_zero_candidates_exit_zero_and_never_claim_absence(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write(tmp_path, "a.py", "count = 1\n")
    assert run("--root", str(tmp_path)) == EXIT_OK
    out = capsys.readouterr().out
    assert "0 candidates were listed under these name rules" in out
    assert "does not mean the code holds no personal data" in out
    assert "Limits:" in out and "zero were listed" in out
    lowered = out.lower()
    assert "no personal data found" not in lowered
    assert "no personal data" not in lowered.replace("holds no personal data", "")


@pytest.mark.parametrize("fmt", ["text", "json", "md"])
def test_zero_candidates_wording_in_every_format(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], fmt: str
) -> None:
    assert run("--root", str(tmp_path), "--format", fmt) == EXIT_OK
    out = capsys.readouterr().out
    assert "0 candidates were listed under these name rules" in out
    for item in LIMITS:
        assert json.dumps(item)[1:-1] in out if fmt == "json" else item in out


def test_json_report_matches_the_api(tree: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run("--root", str(tree), "--format", "json") == EXIT_OK
    doc = json.loads(capsys.readouterr().out)
    report = find_candidates(tree)
    assert doc["schema"] == "rr-privacy-candidates-report"
    assert doc["candidate_count"] == len(report.candidates)
    assert (doc["files_scanned"], doc["files_skipped"]) == (11, 1)
    assert doc["candidates"] == [
        {"path": c.path, "line": c.line, "name": c.name, "kind": c.kind,
         "category": c.category, "context": c.context}
        for c in report.candidates
    ]
    assert doc["limits"][: len(LIMITS)] == list(LIMITS)
    assert "by_system" not in doc


def test_markdown_report_has_tables_and_limits(
    tree: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run("--root", str(tree), "--format", "md", "--include", "sql/**") == EXIT_OK
    out = capsys.readouterr().out
    assert out.startswith("# Personal-data candidates")
    assert "| line | name | kind | context |" in out
    assert "| 5 | `email_address` | column |" in out
    assert "## Limits" in out and all(f"- {item}" in out for item in LIMITS)


def test_output_file_is_written_and_stdout_still_prints_the_limits(
    tree: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "report" / "out.json"
    target.parent.mkdir()
    assert run("--root", str(tree), "--format", "json", "--output", str(target)) == EXIT_OK
    assert json.loads(target.read_text())["candidate_count"] > 0
    out = capsys.readouterr().out
    assert f"wrote {target}" in out
    for item in LIMITS:
        assert item in out


def test_include_and_exclude_reach_the_scan(tree: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run("--root", str(tree), "--format", "json", "--include", "native/**",
               "--exclude", "**/*.go", "--exclude", "**/*.rs") == EXIT_OK
    paths = {c["path"] for c in json.loads(capsys.readouterr().out)["candidates"]}
    assert paths == {"native/Account.cs", "native/User.java", "native/record.c",
                     "native/record.cpp"}


def test_extra_name_table_is_applied(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write(tmp_path, "src/a.py", "loyalty_number = 1\n")
    names = write(
        tmp_path, "names.yaml",
        "schema: rr-privacy-candidates\nschema_version: 1\n"
        "categories:\n  other: [loyalty_number]\n",
    )
    assert run("--root", str(tmp_path / "src"), "--format", "json") == EXIT_OK
    assert json.loads(capsys.readouterr().out)["candidate_count"] == 0
    assert run("--root", str(tmp_path / "src"), "--format", "json", "--names", str(names)) == 0
    doc = json.loads(capsys.readouterr().out)
    assert [(c["name"], c["category"]) for c in doc["candidates"]] == [("loyalty_number", "other")]


# ---- exit code 2: input errors ----


@pytest.mark.parametrize("argv", [
    ["--root", "does-not-exist"],
    ["--include", " "],
    ["--exclude", ""],
    ["--format", "xml"],
    ["--names", "does-not-exist.yaml"],
    ["--no-such-option"],
])
def test_input_errors_exit_two(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], argv: list[str]
) -> None:
    write(tmp_path, "a.py", "email = 1\n")
    root = ["--root", str(tmp_path)] if "--root" not in argv else []
    assert run(*root, *argv) == EXIT_CONFIG_ERROR
    captured = capsys.readouterr()
    assert captured.err  # said why, on stderr
    assert "Limits:" not in captured.out


def test_an_unwritable_output_path_exits_two(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write(tmp_path, "a.py", "email = 1\n")
    assert run("--root", str(tmp_path), "--output", str(tmp_path / "no-dir" / "x.txt")) == 2
    assert "cannot write" in capsys.readouterr().err


# ---- --by-system ----


def project(make_project: MakeProject, raw: dict[str, Any] | None = None) -> Path:
    cfg = make_project(None, extra=DATA_TABLE)
    data = raw if raw is not None else base_map()
    (cfg.parent / "riskrated.data.yaml").write_text(yaml.safe_dump(data, sort_keys=False))
    return cfg


def test_by_system_groups_by_matching_paths_and_lists_unmapped(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = project(make_project)
    root = cfg.parent
    write(root, "src/ledger/a.py", "email = 1\n")
    write(root, "src/support/b.py", "phone = 1\n")
    write(root, "other/c.py", "surname = 1\n")
    assert run("--config", str(cfg), "--by-system", "--format", "json") == EXIT_OK
    doc = json.loads(capsys.readouterr().out)
    by = doc["by_system"]
    named = {s["system"]: [c["path"] for c in s["candidates"]] for s in by["systems"]}
    assert named == {"ledger": ["src/ledger/a.py"], "support": ["src/support/b.py"], "site": []}
    assert [c["path"] for c in by["unmapped"]] == ["other/c.py"]
    assert by["excluded_by_data_map"] == []
    assert doc["candidate_count"] == 3


def test_by_system_text_shows_every_system_even_with_zero_listed(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = project(make_project)
    write(cfg.parent, "src/ledger/a.py", "email = 1\n")
    assert run("--config", str(cfg), "--by-system") == EXIT_OK
    out = capsys.readouterr().out
    assert "== system ledger (1 listed)" in out
    assert "== system site (0 listed)" in out
    assert "== unmapped (files matching no data-map system) (0 listed)" in out
    assert "Limits:" in out


def test_by_system_puts_data_map_excluded_paths_in_their_own_group(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    raw = base_map()
    raw["exclude_paths"] = ["**/fixtures/**"]
    cfg = project(make_project, raw)
    write(cfg.parent, "src/ledger/fixtures/f.py", "email = 1\n")
    assert run("--config", str(cfg), "--by-system", "--format", "json") == EXIT_OK
    by = json.loads(capsys.readouterr().out)["by_system"]
    assert [c["path"] for c in by["excluded_by_data_map"]] == ["src/ledger/fixtures/f.py"]
    assert all(s["candidates"] == [] for s in by["systems"])


def test_a_file_matching_two_systems_is_listed_under_both_but_counted_once(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    raw = base_map()
    raw["systems"][2]["paths"] = ["src/ledger/**"]  # site now overlaps ledger
    cfg = project(make_project, raw)
    write(cfg.parent, "src/ledger/a.py", "email = 1\n")
    assert run("--config", str(cfg), "--by-system", "--format", "json") == EXIT_OK
    doc = json.loads(capsys.readouterr().out)
    named = {s["system"]: len(s["candidates"]) for s in doc["by_system"]["systems"]}
    assert named["ledger"] == 1 and named["site"] == 1
    assert doc["candidate_count"] == 1


def test_by_system_without_a_data_table_or_config_exits_two(
    make_project: MakeProject, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_project(None)  # no [data] table
    assert run("--config", str(cfg), "--by-system") == EXIT_CONFIG_ERROR
    assert "[data]" in capsys.readouterr().err
    assert run("--config", str(tmp_path / "missing.toml"), "--by-system") == EXIT_CONFIG_ERROR
    assert "config not found" in capsys.readouterr().err


def test_by_system_with_a_missing_data_map_exits_two(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_project(None, extra=DATA_TABLE)  # [data] names a map that was never written
    assert run("--config", str(cfg), "--by-system") == EXIT_CONFIG_ERROR
    assert "data map not found" in capsys.readouterr().err
