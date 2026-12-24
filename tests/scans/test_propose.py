"""`rr scans propose`: which unbaselined findings become proposed rows, and what stays alone."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

from riskrated.cli import EXIT_CONFIG_ERROR, EXIT_OK, main

from .helpers import good_row, sec_row, write_json
from .sarif_helpers import sarif, semgrep_result, semgrep_run
from .test_scans_cli import Env

SCANS = '\n[scans]\nfail_on_severity = "high"\n'
EVAL_RULE = "python.lang.security.audit.eval"


def _run(*results: dict[str, Any]) -> dict[str, Any]:
    run = semgrep_run(list(results))
    run["tool"]["driver"]["rules"].append({
        "id": EVAL_RULE, "name": "eval", "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["CWE-95: Eval injection"]},
    })
    return run


def sqli(uri: str = "server/src/app/db.py", line: int = 42, **extra: Any) -> dict[str, Any]:
    return semgrep_result(uri=uri, line=line, **extra)


def evil(uri: str = "server/src/app/calc.py") -> dict[str, Any]:
    return semgrep_result(rule_id=EVAL_RULE, uri=uri, snippet="    return eval(expr)")


class Project:
    def __init__(self, tmp_path: Path, rows: list[dict[str, Any]], scans: str = SCANS) -> None:
        self.env = Env(tmp_path, scans, rows)
        self.root = self.env.root
        # `rr draft apply` appends to a block-style register, not to a flow-style (JSON) list
        (self.root / "register.yaml").write_text(
            yaml.safe_dump(rows, sort_keys=False), encoding="utf-8")

    def record(self, *results: dict[str, Any], name: str = "semgrep") -> None:
        report = write_json(self.env.reports / f"{name}.sarif", sarif(_run(*results)))
        code = self.env.rr("record", "--name", name, "--kind", "sast", "--report", str(report),
                           "--tool-version", "1.99.0", "--db-version", "rules-1")
        assert code == EXIT_OK

    def propose(self, *argv: str) -> int:
        return self.env.rr("propose", *argv, as_of="2026-11-10")

    def doc(self) -> dict[str, Any]:
        (path,) = (self.root / ".riskrated" / "drafts").glob("*/register-proposals.yaml")
        return yaml.safe_load(path.read_text(encoding="utf-8"))  # type: ignore[no-any-return]

    def files(self) -> list[Path]:
        return sorted((self.root / ".riskrated" / "drafts").glob("*/register-proposals.yaml"))

    def register_bytes(self) -> bytes:
        return (self.root / "register.yaml").read_bytes()


def unrelated() -> dict[str, Any]:
    return good_row(id="SEC-01", domain="SEC", description="an unrelated row")


@pytest.fixture
def project(tmp_path: Path) -> Project:
    return Project(tmp_path, [good_row(), unrelated()])


def add_rows(doc: dict[str, Any]) -> list[dict[str, Any]]:
    return [p for p in doc["proposals"] if p["kind"] == "add_row"]


def test_uncovered_cluster_becomes_a_proposed_gap_row(
    project: Project, capsys: pytest.CaptureFixture[str]
) -> None:
    project.record(sqli(), sqli(line=90, snippet="    q = f(uid)"))
    before = project.register_bytes()
    assert project.propose() == EXIT_OK
    out = capsys.readouterr().out
    (item,) = add_rows(project.doc())
    row = item["draft_row"]
    assert item["status"] == "proposed" and item["evidence_status"] == "not-evidence"
    assert row["description"].startswith("SQL injection (CWE-89) flagged by scan semgrep in "
                                         "server/src/app (2 finding(s), highest high). Harm: ")
    assert row["domain"] == "SEC" and item["suggested_id"] == "SEC-02"
    assert row["implementation"] == ["server/src/app/db.py"]
    assert row["impact_class"] is None and row["likelihood"] is None
    assert row["covering_tests"] == ["scan:semgrep"]
    assert item["suggested_rating"] is None and item["confidence"] is None
    assert "quote" in item["recommended_test"]["asserts"]
    assert item["recommended_test"]["name"].startswith("test_sql_injection")
    assert "2 unbaselined finding(s)" in out and "in 1 cluster(s)" in out
    assert project.register_bytes() == before  # the register is never edited
    assert "not a compliance or certification tool" in out


def test_findings_group_by_class_and_folder(project: Project) -> None:
    project.record(sqli(), sqli("server/src/app/other.py", snippet="    q = g(uid)"),
                   sqli("server/src/billing/pay.py"), evil())
    assert project.propose() == EXIT_OK
    items = add_rows(project.doc())
    assert sorted((i["outcome"], i["draft_row"]["implementation"][0].rsplit("/", 1)[0])
                  for i in items) == [
        ("Eval injection (CWE-95)", "server/src/app"),
        ("SQL injection (CWE-89)", "server/src/app"),
        ("SQL injection (CWE-89)", "server/src/billing"),
    ]
    sql_app = next(i for i in items if i["draft_row"]["implementation"][0].endswith("db.py"))
    assert sql_app["draft_row"]["implementation"] == [
        "server/src/app/db.py", "server/src/app/other.py"]


def test_baselined_and_below_threshold_findings_are_not_proposed(
    project: Project, capsys: pytest.CaptureFixture[str]
) -> None:
    low = semgrep_result(rule_id="python.lang.security.audit.sqli", level="note", line=5,
                         snippet="x = 1", uri="server/src/app/low.py")
    project.record(sqli(), low)
    assert project.env.rr("baseline", "--name", "semgrep", "--reason", "known",
                          "--accepted-by", "T") == EXIT_OK
    assert project.propose() == EXIT_OK
    assert "Nothing to propose" in capsys.readouterr().out
    assert not project.files()
    assert project.propose("--min-severity", "low") == EXIT_OK
    (item,) = add_rows(project.doc())
    assert item["draft_row"]["implementation"] == ["server/src/app/low.py"]


@pytest.mark.parametrize("row_over, because", [
    ({"description": "a query built by hand allows CWE-089 style attacks"}, "names-class"),
    ({"description": "sql injection in the license query"}, "names-class"),
    ({"description": "the CWE-89 row", "implementation": ["server/src/app"],
      "covering_tests": ["pytest:app/tests/test_x.py::test_alpha", "scan:semgrep"]},
     "names-class, names-file, cites-scan"),
    ({"implementation": ["server/src/app/db.py::find"],
      "covering_tests": ["pytest:app/tests/test_x.py::test_alpha", "scan:semgrep"]},
     "names-file, cites-scan"),
])
def test_a_row_that_covers_the_cluster_suppresses_the_proposal(
    tmp_path: Path, row_over: dict[str, Any], because: str, capsys: pytest.CaptureFixture[str]
) -> None:
    p = Project(tmp_path, [good_row(**row_over)])
    p.record(sqli())
    capsys.readouterr()
    assert p.propose() == EXIT_OK
    out = capsys.readouterr().out
    assert "proposed new rows: 0; clusters a register row already covers: 1" in out
    assert f"FIN-01 ({because})" in out
    assert not any(i["kind"] == "add_row" for f in p.files() for i in
                   yaml.safe_load(f.read_text(encoding="utf-8"))["proposals"])


@pytest.mark.parametrize("row_over", [
    {"implementation": ["server/src/app/db.py::find"]},  # the file alone
    {"implementation": ["server/src/app"]},  # a folder above it
    # the scan alone
    {"covering_tests": ["pytest:app/tests/test_x.py::test_alpha", "scan:semgrep"]},
    {"description": "the sqlite3 driver is pinned"},  # a word that only contains a class name
])
def test_file_overlap_or_a_bare_citation_alone_is_not_coverage(
    tmp_path: Path, row_over: dict[str, Any]
) -> None:
    p = Project(tmp_path, [good_row(**row_over)])
    p.record(sqli())
    assert p.propose() == EXIT_OK
    kinds = [i["kind"] for i in p.doc()["proposals"]]
    assert kinds == ["add_row"]


def test_rows_that_only_share_a_file_get_one_new_row_and_no_citation_suggestions(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rows = [
        good_row(id=f"CFG-0{n}", domain="OPS", description=f"{why} of the config",
                 implementation=["src/config.py"], covering_tests=["pytest:t.py::test_a"])
        for n, why in enumerate(
            ["loading", "defaults", "reload", "validation", "environment overrides"], 1)
    ]
    p = Project(tmp_path, rows)
    p.record(sqli(uri="src/config.py"))
    assert p.propose() == EXIT_OK
    out = capsys.readouterr().out
    kinds = [i["kind"] for i in p.doc()["proposals"]]
    assert kinds == ["add_row"]
    assert "proposed scan citations for existing rows: 0" in out and "add `scan:" not in out


def test_covering_row_that_does_not_cite_the_scan_gets_one_citation_suggestion(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    p = Project(tmp_path, [good_row(description="queries are built with CWE-89 in mind")])
    p.record(sqli(), sqli("server/src/other/q.py", snippet="    q = g(uid)"))  # two clusters
    assert p.propose() == EXIT_OK
    (item,) = p.doc()["proposals"]
    assert item["kind"] == "add_covering_test"
    assert item["row"] == "FIN-01" and item["entry"] == "scan:semgrep"
    assert "FIN-01: add `scan:semgrep`" in capsys.readouterr().out


def test_cwe_names_added_to_the_table_read_in_plain_words(tmp_path: Path) -> None:
    ids = (326, 915, 939, 605, 703)
    run = semgrep_run([
        semgrep_result(rule_id=f"r.c{n}", uri=f"src/p{n}/a.py", snippet=f"x{n}") for n in ids
    ])
    run["tool"]["driver"]["rules"] = [
        {"id": f"r.c{n}", "defaultConfiguration": {"level": "error"},
         "properties": {"tags": [f"CWE-{n}: some title"]}} for n in ids
    ]
    p = Project(tmp_path, [good_row()])
    report = write_json(p.env.reports / "semgrep.sarif", sarif(run))
    assert p.env.rr("record", "--name", "semgrep", "--kind", "sast", "--report", str(report),
                    "--tool-version", "1.99.0", "--db-version", "rules-1") == EXIT_OK
    assert p.propose() == EXIT_OK
    items = add_rows(p.doc())
    assert sorted(i["outcome"] for i in items) == sorted([
        "Inadequate encryption strength (CWE-326)", "Unsafe object attribute update (CWE-915)",
        "Missing check on a custom URL handler (CWE-939)",
        "Multiple binds to the same port (CWE-605)",
        "Improper handling of exceptional conditions (CWE-703)",
    ])
    assert all("Harm: " in i["draft_row"]["description"] for i in items)


def test_excluded_paths_are_listed_not_proposed_and_the_gate_still_counts_them(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    p = Project(tmp_path, [good_row(covering_tests=["scan:semgrep"])],
                scans=SCANS + 'exclude = ["scripts/**", "tests/**"]\n')
    p.record(sqli(), sqli("scripts/tool/seed.py"), sqli("tests/unit/t.py", snippet="    q = t"))
    assert p.propose() == EXIT_OK
    out = capsys.readouterr().out
    (item,) = add_rows(p.doc())
    assert item["draft_row"]["implementation"] == ["server/src/app/db.py"]
    assert ("excluded from proposals by [scans].exclude: 2 finding(s) (semgrep 2); "
            "`rr check scans` still counts them") in out
    assert p.doc()["inputs"]["excluded_by_scans_exclude"] == {"semgrep": 2}
    assert p.env.rr("check") == 1  # the gate sees all three findings
    assert "3 finding(s)" in capsys.readouterr().out


def test_reverse_gap_lists(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rows = [
        sec_row("bandit", mitigations=["parameterised queries everywhere"]),
        good_row(id="SEC-02", domain="SEC", description="token check", covering_tests=[],
                 mitigations=["the admin endpoint rejects a missing token"]),
        good_row(id="SEC-03", domain="SEC", description="no mitigation stated",
                 covering_tests=[]),
        good_row(id="FIN-02", description="rounding", covering_tests=[],
                 mitigations=["round half up"]),
    ]
    p = Project(tmp_path, rows)
    p.record(evil())
    assert p.propose() == EXIT_OK
    out = capsys.readouterr().out
    gaps = p.doc()["reverse_gaps"]
    assert gaps["mitigation_without_test_or_scan"] == [
        {"row": "SEC-02", "mitigation": "the admin endpoint rejects a missing token"}]
    assert gaps["finding_class_without_row"] == [
        {"class": "Eval injection (CWE-95)", "findings": 1, "scans": ["semgrep"]}]
    assert "SEC-02: the admin endpoint rejects a missing token" in out
    assert "Eval injection (CWE-95): 1 finding(s) [semgrep]" in out


def test_output_is_deterministic_and_a_rerun_changes_nothing(
    project: Project, capsys: pytest.CaptureFixture[str]
) -> None:
    project.record(sqli())
    assert project.propose() == EXIT_OK
    (first,) = project.files()
    text = first.read_text(encoding="utf-8")
    assert project.propose() == EXIT_OK
    assert "Already written (same inputs)" in capsys.readouterr().out
    assert project.files() == [first] and first.read_text(encoding="utf-8") == text
    assert project.env.rr("propose", "--out", str(project.root / "elsewhere"),
                          as_of="2026-11-10") == EXIT_OK
    other = next((project.root / "elsewhere").glob("*/register-proposals.yaml"))
    assert other.read_text(encoding="utf-8") == text


def test_the_draft_commands_take_the_file(
    project: Project, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    project.record(sqli(), evil(), sqli("server/src/billing/pay.py"))
    assert project.propose() == EXIT_OK
    before = project.register_bytes()
    cfg = ["--config", str(project.env.cfg), "--root", str(project.root)]
    monkeypatch.chdir(project.root)  # `rr draft` looks under ./.riskrated/drafts
    capsys.readouterr()
    assert main(["draft", "show"]) == EXIT_OK
    shown = capsys.readouterr().out
    assert "from scan findings" in shown and "test to write:" in shown
    assert main(["draft", "apply", "--dry-run", *cfg]) == EXIT_OK
    assert "would add" in capsys.readouterr().out
    assert project.register_bytes() == before
    assert main(["draft", "apply", *cfg]) == EXIT_OK
    rows = yaml.safe_load(project.register_bytes())
    new = [r for r in rows if r.get("status") == "provisional"]
    assert len(new) == 3
    assert all(r["covering_tests"] == ["scan:semgrep"] and r["implementation"] for r in new)
    assert all("score" not in r for r in new)  # unscored: a person rates and promotes
    explained = (project.root / "register.explained.md").read_text(encoding="utf-8")
    assert "Drafted by `rr scans propose`" in explained


def test_apply_skips_citation_suggestions_without_failing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    p = Project(tmp_path, [good_row(description="sql injection is guarded"), unrelated()])
    p.record(sqli(), evil())
    assert p.propose() == EXIT_OK
    kinds = sorted(i["kind"] for i in p.doc()["proposals"])
    assert kinds == ["add_covering_test", "add_row"]
    monkeypatch.chdir(p.root)
    assert main(["draft", "apply", "--config", str(p.env.cfg), "--root", str(p.root)]) == EXIT_OK
    rows = yaml.safe_load(p.register_bytes())
    assert [r["id"] for r in rows if r.get("status") == "provisional"] == ["SEC-02"]


def test_a_domain_the_project_does_not_use_is_left_for_a_person(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    p = Project(tmp_path, [good_row(domain="FIN"), good_row(id="FIN-02", domain="FIN")])
    # the register only knows FIN, so the SEC the class table wants is not one of its domains
    p.record(sqli())
    assert p.propose() == EXIT_OK
    (item,) = add_rows(p.doc())
    assert item["domain"] is None and item["suggested_id"] is None
    assert item["domain_status"] == "needs-human"
    monkeypatch.chdir(p.root)
    assert main(["draft", "apply", "--dry-run", "--config", str(p.env.cfg), "--root",
                 str(p.root)]) == EXIT_OK


def test_unknown_scan_name_is_noted_and_missing_scans_table_is_an_error(
    project: Project, capsys: pytest.CaptureFixture[str]
) -> None:
    project.record(sqli())
    assert project.propose("--name", "nope") == EXIT_OK
    assert "no scan record named 'nope'" in capsys.readouterr().out
    bare = Env(project.root.parent / "bare", scans="", rows=[good_row()])
    assert bare.rr("propose") == EXIT_CONFIG_ERROR


def test_a_project_with_no_register_yet_still_gets_proposals(tmp_path: Path) -> None:
    p = Project(tmp_path, [good_row()])
    (p.root / "register.yaml").unlink()
    p.record(sqli())
    assert p.propose() == EXIT_OK
    (item,) = add_rows(p.doc())
    assert item["suggested_id"] == "SEC-01"  # the default domains: SEC is offered
