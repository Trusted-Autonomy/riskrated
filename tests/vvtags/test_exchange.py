"""The harness exchange format and `rr vv compare` (independent of the solver)."""

from __future__ import annotations

import copy
import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from riskrated.decisions import analyzer_python as ap
from riskrated.decisions.engine import analyze_decision
from riskrated.decisions.lockfile import build_entry
from riskrated.vvtags import exchange as ex
from tests.decisions.test_golden import GATE_AND, GATE_OR, SCOPE3

GOLDEN_JSON = Path(__file__).resolve().parent / "fixtures" / "harness.json"


def entry(source: str, path: str, name: str = "f") -> dict[str, Any]:
    (d,) = ap.extract(source, path)
    return build_entry(analyze_decision(d))


@pytest.fixture(scope="module")
def entries() -> dict[str, dict[str, Any]]:
    return {
        "GATE-AND": entry(GATE_AND, "gate_and.py"),
        "GATE-OR": entry(GATE_OR, "gate_or.py"),
        "SCOPE-3": entry(SCOPE3, "scope3.py"),
    }


def golden_doc() -> ex.HarnessDoc:
    return ex.loads_harness(GOLDEN_JSON.read_text(encoding="utf-8"))


# ---- canonical hashing ----------------------------------------------------------------------


def test_table_hash_is_sha256_over_the_harness_canonical_json() -> None:
    import hashlib

    h = ex.table_hash(2, "0001")
    expected = hashlib.sha256(b'{"n":2,"table":"0001"}').hexdigest()
    assert h == f"sha256:{expected}"
    assert (
        ex.canonical_json({"b": 1, "a": [1, {"d": 2, "c": 3}]}) == '{"a":[1,{"c":3,"d":2}],"b":1}'
    )


def test_table_hash_distinguishes_n_and_table() -> None:
    assert ex.table_hash(2, "0001") != ex.table_hash(2, "0111")
    assert ex.table_hash(1, "01") != ex.table_hash(2, "0101")


def test_truth_table_from_lock_expression_matches_hand_tables() -> None:
    and2 = ex.expr_from_lock({"and": ["A", "B"]})
    or2 = ex.expr_from_lock({"or": ["A", "B"]})
    assert ex.table_of(and2, ["A", "B"]) == "0001"
    assert ex.table_of(or2, ["A", "B"]) == "0111"
    assert ex.table_of(ex.expr_from_lock({"not": "A"}), ["A"]) == "10"


# ---- the exchange document ------------------------------------------------------------------


def test_golden_json_loads_and_round_trips() -> None:
    doc = golden_doc()
    assert [d.id for d in doc.decisions] == ["GATE-AND", "GATE-OR", "SCOPE-3"]
    again = ex.loads_harness(ex.dumps_harness(doc))
    assert ex.dumps_harness(again) == ex.dumps_harness(doc)
    assert [d.declared_hash for d in again.decisions] == [d.table_hash for d in doc.decisions]


def test_loader_is_strict() -> None:
    base = json.loads(GOLDEN_JSON.read_text(encoding="utf-8"))

    def bad(mutate: Any, needle: str) -> None:
        doc = copy.deepcopy(base)
        mutate(doc)
        with pytest.raises(ex.ExchangeError, match=needle):
            ex.loads_harness(json.dumps(doc))

    bad(lambda d: d.update(format="rr-vv-harness/2"), "format")
    bad(lambda d: d.update(extra=1), "extra")
    bad(lambda d: d["decisions"][0].update(truth_table="000"), "truth_table")
    bad(lambda d: d["decisions"][0].update(truth_table="00x1"), "truth_table")
    bad(lambda d: d["decisions"][0]["rows"][0].update(values=[True]), "values")
    bad(lambda d: d["decisions"][0].update(conditions=["a", "a"]), "condition")
    bad(lambda d: d["decisions"][1].update(id="GATE-AND"), "duplicate")
    with pytest.raises(ex.ExchangeError):
        ex.loads_harness("not json")


# ---- the golden decisions -------------------------------------------------------------------


def test_golden_decisions_agree_with_the_solver_vector_sets(
    entries: dict[str, dict[str, Any]],
) -> None:
    doc = golden_doc()
    report = ex.compare(doc, list(entries.values()), {})
    by = {c.harness_id: c for c in report.comparisons}
    for hid, c in by.items():
        errors = [f for f in c.findings if f.severity == "error"]
        assert errors == [], (hid, errors)
        assert c.rr_id == entries[hid]["id"], hid
        assert c.matched_by == "table"
        # every vector the solver requires is realised by a row, every pair is realised
        assert all(p["both_realised"] for p in c.pairs), (hid, c.pairs)
        assert {r["vector"] for r in c.row_vectors} == {v["id"] for v in entries[hid]["vectors"]}, (
            hid
        )
    assert report.counts()["disagree"] == 0


def test_a_changed_hand_table_row_is_a_disagreement(entries: dict[str, dict[str, Any]]) -> None:
    doc = golden_doc()
    gate_and = doc.decisions[0]
    wrong = replace(
        gate_and,
        rows=(*gate_and.rows[:2], ex.HarnessRow("r3", (True, True), True, "GATE-AND.r3")),  # = r1
    )
    report = ex.compare(ex.HarnessDoc({}, (wrong,)), [entries["GATE-AND"]], {})
    (c,) = report.comparisons
    codes = {f.code for f in c.findings}
    assert "harness-row-vs-table" not in codes
    assert "rr-vector-not-exercised" in codes
    assert any(not p["both_realised"] for p in c.pairs)


def test_a_different_function_is_reported_not_forced(entries: dict[str, dict[str, Any]]) -> None:
    doc = golden_doc()
    gate_or = doc.decisions[1]
    # harness decision GATE-OR compared against the lock's GATE-AND (and, not or)
    report = ex.compare(
        ex.HarnessDoc({}, (gate_or,)), [entries["GATE-AND"]], {"GATE-OR": entries["GATE-AND"]["id"]}
    )
    (c,) = report.comparisons
    assert c.status == "disagree"
    assert any(f.code == "different-function" for f in c.findings)


def test_harness_without_a_unique_cause_pair_is_flagged(
    entries: dict[str, dict[str, Any]],
) -> None:
    gate_and = golden_doc().decisions[0]
    thin = replace(gate_and, rows=gate_and.rows[:2])
    (c,) = ex.compare(ex.HarnessDoc({}, (thin,)), [entries["GATE-AND"]], {}).comparisons
    assert any(f.code == "harness-condition-without-pair" for f in c.findings)
    assert c.status == "disagree"


def test_hash_declared_in_the_document_is_verified() -> None:
    raw = json.loads(GOLDEN_JSON.read_text(encoding="utf-8"))
    raw["decisions"][0]["table_hash"] = ex.table_hash(2, "0001")
    assert ex.loads_harness(json.dumps(raw)).decisions[0].declared_hash == ex.table_hash(2, "0001")
    raw["decisions"][0]["table_hash"] = ex.table_hash(2, "0111")
    doc = ex.loads_harness(json.dumps(raw))
    c = ex.compare_decision(doc.decisions[0], {}, {})
    assert any(f.code == "harness-table-hash-mismatch" for f in c.findings)


def test_unmatched_and_unknown_bindings(entries: dict[str, dict[str, Any]]) -> None:
    gate_and = golden_doc().decisions[0]
    report = ex.compare(ex.HarnessDoc({}, (gate_and,)), [entries["GATE-OR"]], {})
    (c,) = report.comparisons
    assert c.status == "unmatched" and c.rr_id is None
    assert any(f.code == "unmatched-harness-decision" for f in c.findings)
    bind = {"GATE-AND": "nope::f::9"}
    report = ex.compare(ex.HarnessDoc({}, (gate_and,)), [entries["GATE-AND"]], bind)
    assert any(f.code == "unknown-riskrated-decision" for f in report.comparisons[0].findings)


def _reordered(map_conditions: bool) -> ex.DecisionComparison:
    src = "def f(a, b, c):\n    if a and (b or c):\n        pass\n"
    lock_entry = entry(src, "m.py")
    conds = [c["id"] for c in lock_entry["conditions"]]
    assert conds == ["A", "B", "C"]
    expr = ex.expr_from_lock(lock_entry["expression"])
    order = ["C", "A", "B"]  # the harness lists the conditions as (c, a, b)
    rows = []
    for k in range(8):
        vals = [bool((k >> j) & 1) for j in range(3)]
        outcome = ex.eval_full(expr, dict(zip(order, vals, strict=True)))
        rows.append(ex.HarnessRow(f"k{k}", tuple(vals), outcome, f"X.k{k}"))
    h = ex.HarnessDecision(
        "X",
        ("c", "a", "b"),
        ex.table_of(expr, order),
        tuple(rows),
        condition_map={"a": "A", "b": "B", "c": "C"} if map_conditions else {},
    )
    (c,) = ex.compare(ex.HarnessDoc({}, (h,)), [lock_entry], {}).comparisons
    return c


def test_condition_order_is_realigned_and_symmetric_conditions_are_reported() -> None:
    c = _reordered(False)
    assert c.status == "agree-with-notes"
    codes = {f.code for f in c.findings}
    assert {"condition-order-differs", "alignment-ambiguous"} <= codes  # b and c are symmetric
    assert c.alignment["A"] == "a"
    assert all(p["both_realised"] for p in c.pairs)


def test_condition_map_pins_the_alignment() -> None:
    c = _reordered(True)
    assert c.alignment == {"A": "a", "B": "b", "C": "c"}
    assert "alignment-ambiguous" not in {f.code for f in c.findings}
    assert all(p["both_realised"] for p in c.pairs)
