"""Rust-style harness JSON (tests/vvtags/fixtures/polarity-sample.json) against a Python
decision of the same shape: the negated atom `not f` is one lock condition, `f` is the harness's."""

from __future__ import annotations

import json
from pathlib import Path

from riskrated.decisions import analyzer_python as ap
from riskrated.decisions.engine import Config, analyze_decision
from riskrated.decisions.lockfile import build_lock, dumps
from riskrated.vvtags.cli import main as vv_main

SAMPLE = Path(__file__).resolve().parent / "fixtures" / "polarity-sample.json"
D8 = "def d8(r, l, p, f):\n    if r and (l or (p and not f)):\n        return 1\n    return 0\n"


def test_negated_atom_is_matched_in_positive_polarity(tmp_path: Path, capsys: object) -> None:
    (decision,) = ap.extract(D8, "m.py")
    lock = tmp_path / "lock.json"
    lock.write_text(dumps(build_lock([analyze_decision(decision)], Config(), [])), "utf-8")
    out = tmp_path / "cmp.json"
    rc = vv_main(["compare", str(SAMPLE), "--lock", str(lock), "--root", str(tmp_path),
                  "--format", "json", "--out", str(out)])  # fmt: skip
    doc = json.loads(out.read_text())
    by_id = {d["harness_decision"]: d for d in doc["decisions"]}
    d8 = by_id["example::shape_negated::shape_negated"]
    assert d8["status"] == "agree-with-notes" and d8["riskrated_decision"] == "m.py::d8::1"
    assert "polarity-verified" in {f["code"] for f in d8["findings"]}
    assert (
        by_id["example::shape_three::shape_three"]["status"]
        == "unmatched"
    )
    assert rc == 0
