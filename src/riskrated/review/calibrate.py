"""Tier 3: compare the model's per-test verdicts to a human-labelled sample.

`labels.yaml`:

    labels:
      - row: FIN-01
        test: "pytest:app/tests/test_x.py::test_alpha"
        verdict: supports            # supports | weak | unclear | contradicts

Reports accuracy, a confusion table (human rows, model columns) and a reliability table
(confidence bins against observed agreement) with the sample size. A small sample proves little.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from ..errors import RiskratedError
from .combine import VERDICTS

BIN_EDGES = (0.0, 0.2, 0.4, 0.6, 0.8, 1.0)  # five bins; the last includes 1.0
SMALL_SAMPLE = 30
_MAX_LABEL_BYTES = 1024 * 1024


class CalibrationError(RiskratedError):
    """The labels or results cannot be used."""


@dataclass(frozen=True)
class Label:
    row: str
    test: str
    verdict: str


def load_labels(path: Path) -> list[Label]:
    if not path.is_file():
        raise CalibrationError(f"{path}: labels file not found; pass --labels labels.yaml")
    if path.stat().st_size > _MAX_LABEL_BYTES:
        raise CalibrationError(f"{path}: labels file larger than {_MAX_LABEL_BYTES} bytes")
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        raise CalibrationError(f"{path}: invalid labels file ({exc})") from exc
    if not isinstance(data, dict) or set(data) != {"labels"} or not isinstance(
        data["labels"], list
    ):
        raise CalibrationError(
            f"{path}: expected a mapping with exactly one key, `labels` (a list)"
        )
    out: list[Label] = []
    seen: set[tuple[str, str]] = set()
    for i, item in enumerate(data["labels"], 1):
        where = f"{path}: labels[{i}]"
        if not isinstance(item, dict) or set(item) != {"row", "test", "verdict"}:
            raise CalibrationError(f"{where}: needs exactly the keys row, test, verdict")
        if not all(isinstance(item[k], str) and item[k] for k in ("row", "test", "verdict")):
            raise CalibrationError(f"{where}: row, test and verdict must be non-empty strings")
        if item["verdict"] not in VERDICTS:
            raise CalibrationError(
                f"{where}: verdict {item['verdict']!r} must be one of {', '.join(VERDICTS)}"
            )
        key = (item["row"], item["test"])
        if key in seen:
            raise CalibrationError(f"{where}: duplicate label for {key[0]} / {key[1]}")
        seen.add(key)
        out.append(Label(item["row"], item["test"], item["verdict"]))
    if not out:
        raise CalibrationError(f"{path}: the labels list is empty")
    return out


@dataclass(frozen=True)
class Calibration:
    sample_size: int
    agreed: int
    accuracy: float
    confusion: dict[str, dict[str, int]]  # human -> model -> count
    reliability: list[dict[str, Any]]
    unmatched: list[str]  # labelled tests with no model verdict in the results
    model_labels: list[str]
    question_set_version: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "sample_size": self.sample_size, "agreed": self.agreed, "accuracy": self.accuracy,
            "confusion_human_by_model": self.confusion, "reliability": self.reliability,
            "unmatched_labels": self.unmatched, "model_labels": self.model_labels,
            "question_set_version": self.question_set_version,
        }


def _bin_index(confidence: float) -> int:
    for i in range(len(BIN_EDGES) - 1):
        if confidence < BIN_EDGES[i + 1]:
            return i
    return len(BIN_EDGES) - 2


def calibrate(labels: list[Label], sidecar: dict[str, Any]) -> Calibration:
    confusion = {h: {m: 0 for m in VERDICTS} for h in VERDICTS}
    bins: list[list[tuple[float, bool]]] = [[] for _ in range(len(BIN_EDGES) - 1)]
    unmatched: list[str] = []
    agreed = 0
    labels_used: set[str] = set()
    for label in labels:
        entry = sidecar["rows"].get(label.row, {}).get("tests", {}).get(label.test)
        verdict = entry.get("verdict") if entry else None
        if verdict not in VERDICTS:
            unmatched.append(f"{label.row} / {label.test}")
            continue
        confidence = float(entry["verdict_confidence"])
        confusion[label.verdict][verdict] += 1
        hit = verdict == label.verdict
        agreed += hit
        bins[_bin_index(confidence)].append((confidence, hit))
        labels_used.add(str(entry.get("model_label", "")))
    n = sum(sum(r.values()) for r in confusion.values())
    if n == 0:
        raise CalibrationError(
            "none of the labelled tests has a model verdict in the results file; check that "
            "--results is the sidecar `rr review tests` wrote and that row and test ids match"
        )
    reliability = []
    for i, items in enumerate(bins):
        lo, hi = BIN_EDGES[i], BIN_EDGES[i + 1]
        count = len(items)
        reliability.append({
            "bin": f"{lo:.1f}-{hi:.1f}" + (" (incl.)" if i == len(bins) - 1 else ""),
            "n": count,
            "mean_confidence": round(sum(c for c, _ in items) / count, 4) if count else None,
            "observed_agreement": round(sum(h for _, h in items) / count, 4) if count else None,
        })
    return Calibration(
        sample_size=n, agreed=agreed, accuracy=round(agreed / n, 4), confusion=confusion,
        reliability=reliability, unmatched=unmatched, model_labels=sorted(labels_used),
        question_set_version=str(sidecar.get("question_set_version", "")),
    )


def render(cal: Calibration) -> list[str]:
    lines = [
        f"sample size: {cal.sample_size} labelled test(s); agreement "
        f"{cal.agreed}/{cal.sample_size} = accuracy {cal.accuracy:.1%}",
    ]
    if cal.sample_size < SMALL_SAMPLE:
        lines.append(
            f"WARNING: fewer than {SMALL_SAMPLE} labelled tests; these numbers are anecdote, "
            f"not a measured error rate"
        )
    if cal.unmatched:
        lines.append(f"{len(cal.unmatched)} label(s) had no model verdict and were left out:")
        lines += [f"  - {u}" for u in cal.unmatched]
    width = max(len(v) for v in VERDICTS)
    lines += ["", "confusion (rows: human label, columns: model verdict)"]
    lines.append(f"  {'':<{width}}  " + "  ".join(f"{v:>{width}}" for v in VERDICTS))
    for human in VERDICTS:
        row = cal.confusion[human]
        lines.append(f"  {human:<{width}}  " + "  ".join(f"{row[m]:>{width}}" for m in VERDICTS))
    lines += ["", "reliability (confidence bin vs observed agreement with the human label)"]
    lines.append(f"  {'bin':<14} {'n':>4} {'mean conf':>10} {'agreement':>10}")
    for b in cal.reliability:
        mean = "-" if b["n"] == 0 else f"{b['mean_confidence']:.3f}"
        obs = "-" if b["n"] == 0 else f"{b['observed_agreement']:.3f}"
        lines.append(f"  {b['bin']:<14} {b['n']:>4} {mean:>10} {obs:>10}")
    lines += [
        "",
        "If agreement sits well below mean confidence in a bin, the model is overconfident there.",
    ]
    return lines
