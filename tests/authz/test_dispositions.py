"""The disposition evaluator shared by `rr scan`, `rr check authz` and `rr check mutation`."""

from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import Any

from riskrated.decisions.dispositions import (
    MUTANT_FIELDS,
    MUTANT_KINDS,
    Gap,
    evaluate_dispositions,
    evaluate_records,
    is_foreign_key,
)
from riskrated.decisions.engine import Config, analyze_decision
from riskrated.decisions.lockfile import build_lock
from riskrated.decisions.scan import scan_path

TODAY = date(2026, 11, 12)
KEY = "m.py::f::1#mutant:A"


def record(**over: Any) -> dict[str, Any]:
    base = {
        "gap": KEY,
        "kind": "waived",
        "register_row": "SEC-01",
        "reviewer": "ana",
        "date": "2026-11-01",
        "independence": "did not write it",
        "justification": "reviewed",
        "expires": "2027-01-01",
    }
    base.update(over)
    return base


def gaps() -> dict[str, Gap]:
    return {KEY: Gap(KEY, "m.py::f::1", "mutant-survived", "A", "m.py", "f")}


def evaluate(*records: dict[str, Any]) -> tuple[list[str], set[str]]:
    findings, accepted, _ = evaluate_records(
        records, gaps(), MUTANT_KINDS, MUTANT_FIELDS, None, "", TODAY, orphan_hint="gone"
    )
    return [f.kind for f in findings], accepted


def test_foreign_keys_are_recognised() -> None:
    assert is_foreign_key("a.py::f::1#authz:B")
    assert is_foreign_key("a.py::f::1#mutant:B")
    assert is_foreign_key("a.py::f::sql1#trace:database-evaluated")
    assert not is_foreign_key("a.py::f::1#B")
    assert not is_foreign_key("a.py::f::1#decision")


def test_waived_needs_a_future_expiry_and_equivalent_needs_its_argument() -> None:
    assert evaluate(record()) == ([], {KEY})
    assert evaluate(record(expires="2026-11-11"))[0] == ["expired-waiver"]
    findings, accepted = evaluate(record(kind="equivalent-mutant"))
    assert findings == ["invalid-disposition"] and accepted == set()
    ok = record(kind="equivalent-mutant", equivalence_argument="never reached", source_hash="ab12")
    assert evaluate(ok) == ([], {KEY})


def test_a_scan_only_kind_is_not_a_mutant_kind() -> None:
    findings, accepted = evaluate(record(kind="unreachable"))
    assert findings == ["invalid-disposition"] and accepted == set()


def test_record_for_a_gap_that_does_not_exist_is_an_orphan() -> None:
    findings, _ = evaluate(record(gap="m.py::f::1#mutant:Z"))
    assert findings == ["orphaned-disposition"]


def test_rr_scan_evaluator_ignores_authz_and_mutant_records(tmp_path: Path) -> None:
    (tmp_path / "m.py").write_text(
        "def f(a, b):\n    if a and b:\n        return 1\n    return 0\n"
    )
    scan = scan_path(tmp_path, tmp_path)
    analyses = [analyze_decision(d, Config()) for d in scan.decisions]
    lock = build_lock(analyses, Config(), scope=[], requirement_ids={})
    foreign = [
        record(gap="m.py::f::1#authz:A"),
        record(gap="m.py::f::1#mutant:A"),
        record(gap="m.py::f::1#trace:database-evaluated"),
    ]
    findings, _ = evaluate_dispositions(lock, foreign, today=TODAY)
    assert [f.kind for f in findings if f.kind == "orphaned-disposition"] == []
    still_orphan, _ = evaluate_dispositions(lock, [record(gap="m.py::f::1#Z")], today=TODAY)
    assert any(f.kind == "orphaned-disposition" for f in still_orphan)
