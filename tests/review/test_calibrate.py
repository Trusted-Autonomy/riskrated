"""Tier 3 calibration math on a tiny labelled set, with the numbers worked out by hand."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from riskrated.cli import main
from riskrated.review.calibrate import (
    SMALL_SAMPLE,
    CalibrationError,
    _bin_index,
    calibrate,
    load_labels,
    render,
)


def entry(verdict: str | None, conf: float | None) -> dict[str, Any]:
    return {"status": "reviewed", "verdict": verdict, "verdict_confidence": conf,
            "model_label": "m"}


# model verdict (confidence) vs human label
#   t1 supports(0.90) vs supports  agree
#   t2 supports(0.70) vs weak      disagree
#   t3 weak(0.50)     vs weak      agree
#   t4 contradicts(0.30) vs contradicts agree
#   t5 unclear(0.95)  vs supports  disagree
#   t6 has no verdict (never reviewed) -> left out, reported
SIDECAR = {
    "question_set_version": "1",
    "rows": {"R1": {"tests": {
        "t1": entry("supports", 0.90), "t2": entry("supports", 0.70), "t3": entry("weak", 0.50),
        "t4": entry("contradicts", 0.30), "t5": entry("unclear", 0.95),
        "t6": {"status": "unreviewable", "verdict": None},
    }}},
}
HUMAN = {"t1": "supports", "t2": "weak", "t3": "weak", "t4": "contradicts", "t5": "supports",
         "t6": "weak"}


def write_labels(path: Path, human: dict[str, str]) -> Path:
    path.write_text(yaml.safe_dump(
        {"labels": [{"row": "R1", "test": t, "verdict": v} for t, v in human.items()]}
    ))
    return path


def test_accuracy_confusion_and_reliability_match_the_hand_computed_values(tmp_path: Path) -> None:
    cal = calibrate(load_labels(write_labels(tmp_path / "l.yaml", HUMAN)), SIDECAR)
    assert cal.sample_size == 5 and cal.agreed == 3 and cal.accuracy == 0.6
    assert cal.unmatched == ["R1 / t6"]
    c = cal.confusion
    assert c["supports"] == {"supports": 1, "weak": 0, "unclear": 1, "contradicts": 0}
    assert c["weak"] == {"supports": 1, "weak": 1, "unclear": 0, "contradicts": 0}
    assert c["contradicts"]["contradicts"] == 1 and sum(c["unclear"].values()) == 0
    bins = {b["bin"].split()[0]: b for b in cal.reliability}
    assert bins["0.0-0.2"]["n"] == 0 and bins["0.0-0.2"]["observed_agreement"] is None
    assert (bins["0.2-0.4"]["n"], bins["0.2-0.4"]["observed_agreement"]) == (1, 1.0)   # t4
    assert (bins["0.4-0.6"]["n"], bins["0.4-0.6"]["observed_agreement"]) == (1, 1.0)   # t3
    assert (bins["0.6-0.8"]["n"], bins["0.6-0.8"]["observed_agreement"]) == (1, 0.0)   # t2
    top = bins["0.8-1.0"]                                                              # t1, t5
    assert (top["n"], top["mean_confidence"], top["observed_agreement"]) == (2, 0.925, 0.5)


def test_bin_edges_belong_to_the_upper_bin_and_one_belongs_to_the_last() -> None:
    assert [_bin_index(c) for c in (0.0, 0.1999, 0.2, 0.7999, 0.8, 1.0)] == [0, 0, 1, 3, 4, 4]


def test_the_rendering_states_the_sample_size_and_warns_when_it_is_small(tmp_path: Path) -> None:
    cal = calibrate(load_labels(write_labels(tmp_path / "l.yaml", HUMAN)), SIDECAR)
    text = "\n".join(render(cal))
    assert "5 labelled test(s)" in text and "accuracy 60.0%" in text
    assert f"fewer than {SMALL_SAMPLE}" in text and "confusion" in text and "reliability" in text


def test_no_matching_verdicts_is_an_error_that_says_what_to_check(tmp_path: Path) -> None:
    labels = load_labels(write_labels(tmp_path / "l.yaml", {"zzz": "weak"}))
    with pytest.raises(CalibrationError, match="none of the labelled tests"):
        calibrate(labels, SIDECAR)


@pytest.mark.parametrize(
    "body",
    [
        "labels: []",
        "labels: [{row: R1, test: t1}]",
        "labels: [{row: R1, test: t1, verdict: great}]",
        "labels: [{row: R1, test: t1, verdict: weak, note: x}]",
        "labels: [{row: R1, test: t1, verdict: weak}, {row: R1, test: t1, verdict: weak}]",
        "other: 1",
        "- just a list",
        "labels: [",
    ],
)
def test_labels_files_are_strict(tmp_path: Path, body: str) -> None:
    path = tmp_path / "l.yaml"
    path.write_text(body)
    with pytest.raises(CalibrationError):
        load_labels(path)


def test_calibrate_command_prints_records_and_show_then_reports_calibrated(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    results = tmp_path / "review.json"
    doc = {
        "schema": "rr-review", "schema_version": 1, "tool_version": "t", "meta": {},
        "question_set_version": "1", "backend": {"kind": "fixture", "model_label": "m"},
        "calibration": None,
        "rows": {"R1": {"score": 25, "band": "CRITICAL", "tests": {
            k: {**v, "test_id": k, "advisory": True, "facts": None}
            for k, v in SIDECAR["rows"]["R1"]["tests"].items()}}},
    }
    results.write_text(json.dumps(doc))
    labels = write_labels(tmp_path / "labels.yaml", HUMAN)
    out = tmp_path / "cal" / "calibration.json"
    argv = ["review", "calibrate", "--labels", str(labels), "--results", str(results)]
    assert main([*argv, "--record"]) == 2  # --record needs --out
    assert main([*argv, "--out", str(out), "--record"]) == 0
    printed = capsys.readouterr().out
    assert "accuracy 60.0%" in printed and printed.startswith("ADVISORY")

    assert main(["review", "show", "--sidecar", str(results), "--config", "none.toml"]) == 0
    shown = capsys.readouterr().out
    assert "UNCALIBRATED" not in shown
    assert "5 human-labelled test(s)" in shown and "accuracy 60.0%" in shown

    out.write_text(out.read_text() + " ")  # the referenced file changed
    assert main(["review", "show", "--sidecar", str(results), "--config", "none.toml"]) == 0
    assert "UNCALIBRATED" in capsys.readouterr().out
