"""`rr score compare|export|map-legacy` (plan 01 5.3 two-rater calibration tooling)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from riskrated.assurance.calibration import FORMAT, cohen_kappa

from ..conftest import MakeProject, good_row
from .conftest import MakeV2, rr, v2_row


def _ratings(path: Path, rater: str, items: list[dict[str, object]]) -> Path:
    path.write_text(json.dumps(
        {"format": FORMAT, "rater": rater, "model": "impact-led-v2", "ratings": items}
    ))
    return path


def _item(rid: str, klass: str, likelihood: int, det: int | None = None) -> dict[str, object]:
    item: dict[str, object] = {"id": rid, "impact_class": klass, "likelihood": likelihood}
    if det is not None:
        item["detectability"] = det
    return item


def test_kappa_basics() -> None:
    assert cohen_kappa(["A", "B", "A", "B"], ["A", "B", "A", "B"]) == 1.0
    assert cohen_kappa(["A", "A"], ["A", "A"]) is None  # no variation: undefined, not 1.0
    k = cohen_kappa(["A", "A", "B", "B"], ["A", "B", "A", "B"])
    assert k is not None and abs(k) < 1e-9


def test_compare_reports_disagreements_and_tier_differences(
    make_v2: MakeV2, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_v2()
    a = _ratings(tmp_path / "a.json", "alice", [
        _item("R1", "I3", 3), _item("R2", "I2", 2), _item("R3", "I4", 1), _item("R4", "I1", 1),
    ])
    b = _ratings(tmp_path / "b.json", "bob", [
        _item("R1", "I3", 3), _item("R2", "I3", 2), _item("R3", "I4", 1, 3), _item("R5", "I1", 1),
    ])
    assert rr(cfg, "score", "compare", str(a), str(b)) == 0
    out = capsys.readouterr().out
    assert "rows rated by both: 3; only A: 1; only B: 1" in out
    assert "disagreements: 2" in out
    assert "R2: MEDIUM vs HIGH; differ in impact_class" in out  # a tier-changing disagreement
    assert "R3: CRITICAL (same tier); differ in detectability" in out
    assert "rated only by A: R4" in out and "rated only by B: R5" in out
    assert "Cohen's kappa: tier" in out
    assert rr(cfg, "score", "compare", str(a), str(b), "--strict") == 1


def test_compare_refuses_one_rater_twice_and_bad_files(make_v2: MakeV2, tmp_path: Path) -> None:
    cfg = make_v2()
    a = _ratings(tmp_path / "a.json", "alice", [_item("R1", "I3", 3)])
    again = _ratings(tmp_path / "again.json", "Alice", [_item("R1", "I3", 3)])
    assert rr(cfg, "score", "compare", str(a), str(again)) == 2
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"format": FORMAT, "rater": "bob", "ratings": [
        {"id": "R1", "impact_class": "I9", "likelihood": 3}]}))
    assert rr(cfg, "score", "compare", str(a), str(bad)) == 2
    assert rr(cfg, "score", "compare", str(a), str(tmp_path / "missing.json")) == 2


def test_compare_accepts_a_register_as_one_side(make_v2: MakeV2, tmp_path: Path) -> None:
    cfg = make_v2()
    mine = _ratings(tmp_path / "mine.json", "bob", [_item("FIN-01", "I3", 3)])
    assert rr(cfg, "score", "compare", str(cfg.parent / "register.yaml"), str(mine)) == 0


def test_export_round_trips_through_compare(
    make_v2: MakeV2, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_v2([v2_row(), v2_row(id="FIN-02", impact_class="I2", likelihood=2, score=10)])
    out = tmp_path / "exported.json"
    assert rr(cfg, "score", "export", "--rater", "carol", "--out", str(out)) == 0
    capsys.readouterr()
    assert rr(cfg, "score", "compare", str(cfg.parent / "register.yaml"), str(out)) == 0
    assert "disagreements: 0" in capsys.readouterr().out


def test_map_legacy_shows_which_rows_change_tier(
    make_project: MakeProject, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rows = [
        good_row(id="A-1", likelihood=5, impact=5, score=25),   # CRITICAL -> CRITICAL (I4)
        good_row(id="A-2", likelihood=2, impact=5, score=10),   # MEDIUM -> CRITICAL (I4 floor)
        good_row(id="A-3", likelihood=5, impact=2, score=10),   # MEDIUM -> MEDIUM? I1 L5 = MEDIUM
        good_row(id="A-4", likelihood=4, impact=4, score=16),   # HIGH -> CRITICAL? I3 L4 = CRITICAL
    ]
    cfg = make_project(rows)
    out = tmp_path / "mapped.json"
    assert rr(cfg, "score", "map-legacy", "--report", "--out", str(out)) == 0
    text = capsys.readouterr().out
    assert "mechanical, not a human" in text
    assert "A-2: MEDIUM -> CRITICAL" in text and "impact I4 sets minimum CRITICAL" in text
    assert "A-1:" not in text.split("rows whose tier changes")[1]
    data = json.loads(out.read_text())
    assert data["rater"].startswith("legacy-map-v0")
    assert {r["id"]: r["impact_class"] for r in data["ratings"]}["A-3"] == "I1"
