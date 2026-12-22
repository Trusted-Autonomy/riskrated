"""The one waivable trace gap: a SQL predicate the database evaluates (`database-evaluated`).

Invented project: two ordinary decisions with full test pairs, one SQLAlchemy-style `.where(a,
or_(b, c))` predicate (never imported by a test, as in a real query module), and, in the second
project, a comprehension filter that is untraceable for a different reason. Real pytest runs, the
real gate; the dispositions file is rewritten between evaluations of the same stored run.
"""

from __future__ import annotations

import json
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import pytest

from riskrated.decisions.dispositions import MAX_WAIVER_DAYS
from riskrated.tracing import cli as trace_cli
from riskrated.tracing import evidence as ev
from riskrated.tracing.context import load_context
from riskrated.tracing.gate import (
    GateContext,
    GateResult,
    Target,
    build_document,
    check_waivers,
    evaluate,
)
from riskrated.tracing.report import render_markdown

from .fixture_project import ALLOW_ID, trace, write_lock, write_project

QUERIES = '''\
from sqlalchemy import or_, select


def active_licenses(now):
    return select(License).where(
        License.status == "active",
        or_(License.expires_at.is_(None), License.expires_at > now),
    )
'''
FILTER = '''

def keep(items):
    return [x for x in items if x > 1 if x < 10]
'''
SQL_ID = "app/queries.py::active_licenses::sql1"
FILTER_ID = "app/queries.py::keep::1"
EMPTY = json.dumps({"schema_version": 1, "dispositions": []})
TODAY = date.today()


class Run:
    def __init__(self, root: Path, run_dir: Path, gate: GateResult) -> None:
        self.root, self.run_dir, self.first = root, run_dir, gate

    def source_hash(self, did: str) -> str:
        lock = json.loads((self.root / "src" / "riskrated.decisions.lock.json").read_text())
        return str(next(e for e in lock["decisions"] if e["id"] == did)["source_hash"])

    def waiver(self, did: str = SQL_ID, **over: Any) -> dict[str, Any]:
        rec: dict[str, Any] = {
            "gap": f"{did}#trace:database-evaluated",
            "kind": "waived",
            "register_row": "REQ-1",
            "reviewer": "ana",
            "date": TODAY.isoformat(),
            "independence": "did not write the query",
            "justification": "row filter is covered by the database integration suite",
            "expires": (TODAY + timedelta(days=30)).isoformat(),
            "source_hash": self.source_hash(did)[:12],
        }
        rec.update(over)
        return {k: v for k, v in rec.items() if v is not None}

    def judge(self, *records: dict[str, Any]) -> tuple[GateContext, GateResult]:
        text = json.dumps({"schema_version": 1, "dispositions": list(records)})
        (self.root / "d.json").write_text(text, encoding="utf-8")
        ctx = load_context(self.run_dir, self.root, check_tree=False, tool_version="test")
        return ctx, evaluate(ctx)


def by_id(gate: GateResult, did: str) -> Any:
    return next(d for d in gate.decisions if d.decision_id == did)


def start(root: Path, extra_source: str = "") -> Run:
    lock = write_project(
        root, extra={"src/app/queries.py": QUERIES + extra_source, "d.json": EMPTY}
    )
    run_dir, gate = trace(root, lock, dispositions="d.json")
    return Run(root, run_dir, gate)


@pytest.fixture(scope="module")
def sql(tmp_path_factory: pytest.TempPathFactory) -> Run:
    return start(tmp_path_factory.mktemp("sql"))


@pytest.fixture(scope="module")
def mixed(tmp_path_factory: pytest.TempPathFactory) -> Run:
    return start(tmp_path_factory.mktemp("mixed"), FILTER)


def test_unwaived_sql_predicate_fails_with_the_machine_code(sql: Run) -> None:
    record = ev.load_record(sql.run_dir)
    assert record["targets"][SQL_ID]["untraceable_code"] == "database-evaluated"
    assert record["targets"][ALLOW_ID]["untraceable_code"] is None
    _, gate = sql.judge()
    assert not gate.passed
    d = by_id(gate, SQL_ID)
    assert d.status == "FAIL" and d.untraceable_code == "database-evaluated"
    assert f"{SQL_ID}#trace:database-evaluated" in d.reasons[0]  # says how to waive it
    assert gate.summary_line() == "2 passed, 0 waived, 1 failed"


def test_valid_waiver_is_waived_not_passed_and_the_gate_goes_green(sql: Run) -> None:
    rec = sql.waiver()
    ctx, gate = sql.judge(rec)
    assert gate.findings == [] and gate.passed
    d = by_id(gate, SQL_ID)
    assert d.status == "WAIVED" and d.reasons == [] and d.trace is None
    assert d.waived_line() == (
        f"WAIVED (database-evaluated) until {rec['expires']}: "
        "row filter is covered by the database integration suite"
    )
    assert gate.counts() == {"passed": 2, "waived": 1, "failed": 0}
    assert gate.summary_line() == "2 passed, 1 waived, 0 failed"
    doc = build_document(ctx, gate)
    item = next(x for x in doc["decisions"] if x["decision_id"] == SQL_ID)
    assert item["status"] == "WAIVED" and item["waived_line"] == d.waived_line()
    assert item["waiver"]["source_hash"] == rec["source_hash"]
    assert "per_condition" not in item  # nothing was observed: it is not coverage
    assert doc["verdict"] == "PASS" and doc["summary"] == gate.counts()
    md = render_markdown(doc, ctx.tracer)
    assert "Decisions: 2 passed, 1 waived, 0 failed." in md
    assert f"**{d.waived_line()}**" in md


def test_verdict_output_counts_waived_apart(sql: Run, capsys: pytest.CaptureFixture[str]) -> None:
    _, gate = sql.judge(sql.waiver())
    assert trace_cli._print_verdict(sql.run_dir, gate) == 0
    out = capsys.readouterr().out
    assert "WAIVED  " + SQL_ID in out
    assert "decisions: 2 passed, 1 waived, 0 failed" in out
    _, red = sql.judge()
    assert trace_cli._print_verdict(sql.run_dir, red) == 1


def test_waiver_on_a_traceable_decision_is_refused(sql: Run) -> None:
    _, gate = sql.judge(sql.waiver(), sql.waiver(ALLOW_ID))
    allow = by_id(gate, ALLOW_ID)
    assert allow.status == "FAIL"
    assert allow.reasons[0].startswith("invalid-disposition:")
    assert "traceable" in allow.reasons[0]
    assert by_id(gate, SQL_ID).status == "WAIVED"  # the valid one is untouched
    assert not gate.passed


def test_waiver_on_a_decision_untraceable_for_another_reason_is_refused(mixed: Run) -> None:
    _, gate = mixed.judge(mixed.waiver(FILTER_ID), mixed.waiver())
    keep = by_id(gate, FILTER_ID)
    assert keep.status == "FAIL" and keep.untraceable_code is None
    assert any(
        r.startswith("invalid-disposition:") and "another reason" in r for r in keep.reasons
    )
    assert by_id(gate, SQL_ID).status == "WAIVED"
    assert gate.counts() == {"passed": 2, "waived": 1, "failed": 1}
    assert not gate.passed  # a valid waiver excuses its own decision only


def test_unknown_waiver_class_is_refused(sql: Run) -> None:
    rec = sql.waiver(gap=f"{SQL_ID}#trace:flaky")
    _, gate = sql.judge(rec)
    d = by_id(gate, SQL_ID)
    assert d.status == "FAIL"
    assert any("`flaky` is not a waivable class" in r for r in d.reasons)


@pytest.mark.parametrize(
    "field", ["reviewer", "justification", "expires", "source_hash", "register_row", "date"]
)
def test_waiver_missing_a_required_field_is_refused(sql: Run, field: str) -> None:
    _, gate = sql.judge(sql.waiver(**{field: None}))
    d = by_id(gate, SQL_ID)
    assert d.status == "FAIL"
    assert any(r.startswith("invalid-disposition:") and field in r for r in d.reasons)
    assert not gate.passed


def test_waiver_with_an_unparsable_expiry_is_refused(sql: Run) -> None:
    _, gate = sql.judge(sql.waiver(expires="next spring"))
    assert by_id(gate, SQL_ID).status == "FAIL"


def test_expired_waiver_fails_again(sql: Run) -> None:
    old = (TODAY - timedelta(days=1)).isoformat()
    _, gate = sql.judge(sql.waiver(expires=old))
    d = by_id(gate, SQL_ID)
    assert d.status == "FAIL"
    assert any(r.startswith("expired-waiver:") and old in r for r in d.reasons)
    assert not gate.passed


def test_stale_hash_fails_until_re_waived(sql: Run) -> None:
    _, gate = sql.judge(sql.waiver(source_hash="0" * 12))
    d = by_id(gate, SQL_ID)
    assert d.status == "FAIL"
    assert any(r.startswith("stale-waiver:") for r in d.reasons)
    _, short = sql.judge(sql.waiver(source_hash=sql.source_hash(SQL_ID)[:4]))
    assert any(r.startswith("stale-waiver:") for r in by_id(short, SQL_ID).reasons)  # short pin
    _, again = sql.judge(sql.waiver(source_hash=sql.source_hash(SQL_ID)))  # a full hash is fine
    assert by_id(again, SQL_ID).status == "WAIVED"


def test_waiver_for_a_decision_that_no_longer_exists_is_an_orphan(sql: Run) -> None:
    gone = sql.waiver(gap="app/queries.py::gone::sql1#trace:database-evaluated")
    _, gate = sql.judge(sql.waiver(), gone)
    assert any(f.startswith("orphaned-disposition:") and "gone" in f for f in gate.findings)
    assert not gate.passed
    assert by_id(gate, SQL_ID).status == "WAIVED"


def test_editing_the_predicate_makes_the_waiver_stale(tmp_path: Path) -> None:
    run = start(tmp_path)
    rec = run.waiver()
    assert by_id(run.judge(rec)[1], SQL_ID).status == "WAIVED"
    queries = tmp_path / "src" / "app" / "queries.py"
    queries.write_text(queries.read_text().replace('"active"', '"trial"'), encoding="utf-8")
    lock = write_lock(tmp_path)  # the reviewed lock follows the edit; the waiver does not
    run_dir, gate = trace(tmp_path, lock, dispositions="d.json")
    assert by_id(gate, SQL_ID).status == "FAIL"
    assert any(r.startswith("stale-waiver:") for r in by_id(gate, SQL_ID).reasons)
    assert not gate.passed
    renewed = Run(tmp_path, run_dir, gate).waiver()  # re-waived against the new hash
    assert renewed["source_hash"] != rec["source_hash"]
    assert by_id(Run(tmp_path, run_dir, gate).judge(renewed)[1], SQL_ID).status == "WAIVED"


def test_two_records_for_one_decision_are_refused(sql: Run) -> None:
    _, gate = sql.judge(sql.waiver(), sql.waiver())
    assert by_id(gate, SQL_ID).status == "FAIL"


def test_waiver_horizon_is_inclusive_at_the_limit(sql: Run) -> None:
    ctx, _ = sql.judge()
    limit = TODAY + timedelta(days=MAX_WAIVER_DAYS)
    ctx.waiver_records = [sql.waiver(expires=limit.isoformat())]
    assert SQL_ID in check_waivers(ctx, TODAY).accepted
    over = (limit + timedelta(days=1)).isoformat()
    ctx.waiver_records = [sql.waiver(expires=over)]
    out = check_waivers(ctx, TODAY)
    assert out.accepted == {}
    (problem,) = out.problems[SQL_ID]
    assert problem.startswith("invalid-disposition:") and str(MAX_WAIVER_DAYS) in problem


def test_a_waiver_for_a_target_with_a_problem_is_not_eligible(sql: Run) -> None:
    ctx, _ = sql.judge(sql.waiver())
    targets = [Target(t.decision_id, t.entry, None, "x") if t.decision_id == SQL_ID else t
               for t in ctx.targets]
    ctx.targets = targets
    out = check_waivers(ctx, TODAY)
    assert out.accepted == {} and out.problems[SQL_ID]


def test_scan_records_in_the_same_file_only_annotate(sql: Run) -> None:
    note = {"gap": f"{ALLOW_ID}#C1", "kind": "requirement-test-added", "reviewer": "ana"}
    ctx, gate = sql.judge(note, sql.waiver())
    assert ctx.dispositions == {(ALLOW_ID, "C1"): [note]}
    assert gate.passed
    assert by_id(gate, ALLOW_ID).status == "PASS"
