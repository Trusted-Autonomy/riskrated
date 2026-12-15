"""`rr draft groom eval`: the scores a reviewer's verdicts give a groom run. Invented ids."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from riskrated.draft.cli import main as draft_main
from riskrated.draft.groom_eval import evaluate, render


def rec(cid: str, groom: str, questions: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {"id": cid, "groom": groom, "questions": questions or [], "flags": [], "reason": ""}


def q(qid: str, signal: str | None, p: float = 0.99, *, pair: str | None = None,
      confident: bool = True) -> dict[str, Any]:
    return {"id": qid, "signal": signal, "probability": p, "pair_with": pair,
            "confident": confident, "answer": True}


REVIEW = {
    "c1": {"id": "c1", "verdict": "confirmed"},
    "c2": {"id": "c2", "verdict": "confirmed"},
    "c3": {"id": "c3", "verdict": "confirmed"},
    "c4": {"id": "c4", "verdict": "confirmed"},
    "d1": {"id": "d1", "verdict": "by-design"},
    "d2": {"id": "d2", "verdict": "by-design"},
    "m1": {"id": "m1", "verdict": "mitigated-elsewhere"},
    "o1": {"id": "o1", "verdict": "needs-owner"},
    "x1": {"id": "x1", "verdict": "duplicate-of:c1"},
    "x2": {"id": "x2", "verdict": "duplicate-of:REG-9"},
    "f1": {"id": "f1", "verdict": "false-positive"},
}
RECORDS = [
    rec("c1", "keep"), rec("c2", "needs-human"),
    rec("c3", "likely-by-design", [q("documented_intent", "intended")]),  # a lost confirmed one
    rec("c4", "keep", [q("reachable", "reachable")]),
    rec("d1", "likely-by-design", [q("documented_intent", "intended")]),
    rec("d2", "needs-human", [q("documented_intent", "not_intended", 0.9)]),
    rec("m1", "likely-dead-code"),  # demoted, but the reviewer says mitigated: wrong class
    rec("o1", "likely-mitigated"),  # needs-owner demoted: a person should have seen it
    rec("x1", "duplicate-of:c1", [q("same_risk_as", "same_risk", pair="c1")]),
    rec("x2", "keep"),
    rec("f1", "likely-mitigated"),
    rec("extra", "keep"),
]


def test_recall_of_confirmed_counts_only_demotions_as_losses_and_names_them() -> None:
    ev = evaluate(RECORDS, REVIEW)
    rc = ev["recall_of_confirmed"]
    assert (rc["confirmed"], rc["left_alone"], rc["demoted"]) == (4, 3, 1)
    assert rc["recall"] == 0.75
    assert rc["false_negatives"] == [{"id": "c3", "groom": "likely-by-design"}]
    assert rc["needs_owner_demoted"] == [{"id": "o1", "groom": "likely-mitigated"}]


def test_precision_is_per_class_strict_and_against_not_confirmed() -> None:
    ev = evaluate(RECORDS, REVIEW)["precision"]
    assert ev["likely-by-design"]["demoted"] == 2 and ev["likely-by-design"]["right"] == 1
    assert ev["likely-by-design"]["precision_not_confirmed"] == 0.5
    assert ev["likely-dead-code"]["demoted"] == 1 and ev["likely-dead-code"]["right"] == 0
    assert ev["likely-dead-code"]["precision_not_confirmed"] == 1.0  # wrong class, not a real one
    assert ev["likely-mitigated"] == {
        "demoted": 2, "right": 1, "precision": 0.5, "not_confirmed": 2,
        "precision_not_confirmed": 1.0}  # a false-positive verdict accepts any demotion
    assert ev["duplicate-of"]["right"] == 1


def test_duplicate_scores_separate_what_groom_could_see_from_what_it_could_not() -> None:
    d = evaluate(RECORDS, REVIEW)["duplicates"]
    assert d["reviewer_duplicates"] == 2
    # x2 points at a register row that was never given to groom; x1's group has c1 in it
    assert d["of_which_another_groomed_candidate_is_in_the_group"] == 1
    assert d["predicted"] == 1 and d["predicted_right"] == 1 and d["precision"] == 1.0
    assert d["recall_among_detectable"] == 1.0 and d["recall_among_all"] == 0.5


def test_a_duplicate_pointing_at_the_wrong_group_is_not_right() -> None:
    records = [rec("c1", "keep"), rec("x1", "duplicate-of:c2"), rec("c2", "keep")]
    review = {"c1": {"verdict": "confirmed"}, "c2": {"verdict": "confirmed"},
              "x1": {"verdict": "duplicate-of:c1"}}
    d = evaluate(records, review)["duplicates"]
    assert d["predicted"] == 1 and d["predicted_right"] == 0


def test_per_question_accuracy_and_calibration_follow_the_reviewer() -> None:
    ev = evaluate(RECORDS, REVIEW)
    intent = ev["per_question"]["documented_intent"]
    # c3: intended but confirmed (wrong); d1: intended, by-design (right);
    # d2: not_intended, by-design (wrong)
    assert intent["answered"] == 3 and intent["right"] == 1
    assert ev["per_question"]["reachable"]["right"] == 1  # reachable + confirmed
    assert ev["per_question"]["same_risk_as"]["right"] == 1
    top = ev["calibration"]["0.99-1.00 (>= 0.99)"]
    assert top["answered"] == 4 and top["right"] == 3


def test_workload_is_the_share_of_non_kept_candidates_correctly_demoted() -> None:
    w = evaluate(RECORDS, REVIEW)["workload"]
    # not kept by the reviewer: d1 d2 m1 x1 x2 f1 -> correctly demoted: d1 x1 f1
    assert w["reviewer_rejected_or_duplicate"] == 6 and w["correctly_demoted"] == 3


def test_old_groomed_files_without_the_unwired_flag_or_features_still_score() -> None:
    # records written before `unwired_public` existed carry no such flag and no features at all
    old = [{"id": "c1", "groom": "likely-dead-code", "questions": []}, rec("c2", "keep")]
    ev = evaluate(old, {"c1": {"id": "c1", "verdict": "confirmed"},
                        "c2": {"id": "c2", "verdict": "confirmed"}})
    assert ev["recall_of_confirmed"]["demoted"] == 1 and ev["unwired_public"]["flagged"] == 0
    assert "UNWIRED" not in render(ev)


def test_unwired_public_drafts_are_counted_by_reviewer_verdict() -> None:
    records = [
        {**rec("u1", "needs-human"), "flags": ["no_callers", "unwired_public"]},
        {**rec("u2", "needs-human"), "flags": ["no_callers", "unwired_public"]},
        {**rec("u3", "likely-by-design"), "flags": ["unwired_public"]},
        rec("k1", "keep"),
    ]
    review = {i: {"id": i, "verdict": v} for i, v in
              (("u1", "confirmed"), ("u2", "confirmed"), ("u3", "by-design"), ("k1", "confirmed"))}
    ev = evaluate(records, review)
    assert ev["unwired_public"] == {
        "flagged": 3, "demoted": 1, "by_verdict": {"by-design": 1, "confirmed": 2}}
    text = render(ev)
    assert "UNWIRED PUBLIC CODE" in text and "confirmed 2" in text


def test_records_without_a_verdict_are_not_scored() -> None:
    ev = evaluate(RECORDS, REVIEW)
    assert ev["not_in_review"] == 1 and ev["scored"] == 11


def test_the_report_leads_with_recall_of_confirmed_and_lists_the_lost_ids() -> None:
    text = render(evaluate(RECORDS, REVIEW))
    assert text.startswith("RECALL OF CONFIRMED")
    assert "3 of 4 confirmed candidates were left alone" in text and "c3  likely-by-design" in text


def test_the_command_reads_the_folder_groom_wrote(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "groomed.json").write_text(json.dumps({"candidates": RECORDS}), encoding="utf-8")
    review = tmp_path / "r.tsv"
    rows = "".join(f"{i}\t{r['verdict']}\n" for i, r in REVIEW.items())
    review.write_text("id\tverdict\n" + rows, encoding="utf-8")
    code = draft_main(["groom", "eval", "--groomed", str(tmp_path), "--review", str(review),
                       "--json"])
    assert code == 0
    assert json.loads(capsys.readouterr().out)["recall_of_confirmed"]["recall"] == 0.75
    assert draft_main(["groom", "eval", "--groomed", str(tmp_path / "nope"),
                       "--review", str(review)]) == 2
