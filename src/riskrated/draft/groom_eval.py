"""`rr draft groom eval`: score a groom run against a reviewer's verdicts. Plain code, no model.

The headline is RECALL OF CONFIRMED: of the candidates the reviewer confirmed, how many did groom
leave alone (`keep` or `needs-human`). A demoted confirmed candidate is the costly mistake: a real
risk a person would no longer look at. Precision of each demotion class and the share of reviewer
work groom took away are reported next to it.

Verdict mapping (the reviewer's words -> what groom should have said):
    confirmed, needs-owner          keep or needs-human (never a demotion)
    by-design                       likely-by-design
    mitigated-elsewhere, fixed-in-head   likely-mitigated
    not-reproducible                likely-dead-code
    duplicate-of:<target>           duplicate-of:<an id in the same reviewer group>
    false-positive                  any demotion counts as right
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .groom import GROOMED_JSON
from .groom_bank import DEAD, DESIGN, DUP, MITIGATED, SIGNALS
from .model import DraftError

KEEP_VERDICTS = ("confirmed", "needs-owner")
VERDICT_CLASS = {
    "by-design": DESIGN, "mitigated-elsewhere": MITIGATED, "fixed-in-head": MITIGATED,
    "not-reproducible": DEAD,
}
GROOM_CLASS = {
    "likely-by-design": DESIGN, "likely-mitigated": MITIGATED, "likely-dead-code": DEAD,
}
CLASSES = (DEAD, DUP, MITIGATED, DESIGN)
BUCKETS = ((0.0, 0.6), (0.6, 0.8), (0.8, 0.9), (0.9, 0.99), (0.99, 1.01))


def verdict_kind(verdict: str) -> str:
    """confirmed | needs-owner | by-design ... | duplicate-of | false-positive | other"""
    return "duplicate-of" if verdict.startswith("duplicate-of:") else verdict


def groom_class(groom: str) -> str | None:
    """The demotion class of a groom value, or None for keep and needs-human."""
    if groom.startswith("duplicate-of:"):
        return DUP
    return GROOM_CLASS.get(groom)


def reviewer_class(verdict: str) -> str | None:
    if verdict.startswith("duplicate-of:"):
        return DUP
    return VERDICT_CLASS.get(verdict)


def load_groomed(dir_: Path) -> list[dict[str, Any]]:
    path = dir_ / GROOMED_JSON
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise DraftError(f"cannot read {path}: {exc}") from exc
    recs = doc.get("candidates")
    if not isinstance(recs, list):
        raise DraftError(f"{path}: no `candidates` list")
    return recs


def _duplicate_groups(verdicts: Mapping[str, str]) -> dict[str, set[str]]:
    groups: dict[str, set[str]] = defaultdict(set)
    for i, v in verdicts.items():
        if v.startswith("duplicate-of:"):
            target = v.split(":", 1)[1].strip()
            groups[target].add(i)
            groups[target].add(target)
    return groups


def _same_group(groups: Mapping[str, set[str]], a: str, b: str) -> bool:
    return any(a in m and b in m for m in groups.values())


def _bucket(p: float) -> str:
    for lo, hi in BUCKETS:
        if lo <= p < hi:
            return f"{lo:.2f}-{min(hi, 1.0):.2f}" if hi <= 1.0 else f"{lo:.2f}-1.00 (>= {lo:.2f})"
    return "other"


def _ratio(a: int, b: int) -> float | None:
    return round(a / b, 4) if b else None


def evaluate(
    records: Sequence[Mapping[str, Any]], review: Mapping[str, Mapping[str, str]],
) -> dict[str, Any]:
    verdicts = {i: r["verdict"].strip() for i, r in review.items()}
    groups = _duplicate_groups(verdicts)
    scored = [r for r in records if r["id"] in verdicts]
    ids = {r["id"] for r in scored}
    matrix: dict[str, Counter[str]] = defaultdict(Counter)
    for r in scored:
        matrix[verdict_kind(verdicts[r["id"]])][verdict_kind(r["groom"])] += 1

    # --- recall of confirmed
    confirmed = [r for r in scored if verdicts[r["id"]] == "confirmed"]
    lost = [r for r in confirmed if groom_class(r["groom"])]
    kept_owner = [r for r in scored if verdicts[r["id"]] == "needs-owner"
                  and groom_class(r["groom"])]
    recall = {
        "confirmed": len(confirmed), "left_alone": len(confirmed) - len(lost),
        "demoted": len(lost), "recall": _ratio(len(confirmed) - len(lost), len(confirmed)),
        "false_negatives": [{"id": r["id"], "groom": r["groom"]} for r in lost],
        "needs_owner_demoted": [{"id": r["id"], "groom": r["groom"]} for r in kept_owner],
    }

    # --- demotion precision per class
    precision: dict[str, dict[str, Any]] = {}
    for klass in CLASSES:
        picked = [r for r in scored if groom_class(r["groom"]) == klass]
        strict = [r for r in picked if _right(r, verdicts, groups)]
        not_conf = [r for r in picked if verdicts[r["id"]] != "confirmed"]
        precision[klass] = {
            "demoted": len(picked), "right": len(strict),
            "precision": _ratio(len(strict), len(picked)),
            "not_confirmed": len(not_conf),
            "precision_not_confirmed": _ratio(len(not_conf), len(picked)),
        }

    # --- workload: what a person no longer has to read
    not_keep = [r for r in scored if verdicts[r["id"]] not in KEEP_VERDICTS]
    taken = [r for r in not_keep if groom_class(r["groom"]) and _right(r, verdicts, groups)]
    workload = {
        "reviewer_rejected_or_duplicate": len(not_keep), "correctly_demoted": len(taken),
        "share": _ratio(len(taken), len(not_keep)),
    }

    # --- duplicates
    dups = [r for r in scored if verdicts[r["id"]].startswith("duplicate-of:")]
    detectable = [
        r for r in dups
        if any(r["id"] in m and (m - {r["id"]}) & ids for m in groups.values())
    ]
    predicted = [r for r in scored if r["groom"].startswith("duplicate-of:")]
    correct_pred = [r for r in predicted if _right(r, verdicts, groups)]
    found = [r for r in detectable if r["groom"].startswith("duplicate-of:")
             and _right(r, verdicts, groups)]
    duplicates = {
        "reviewer_duplicates": len(dups),
        "of_which_another_groomed_candidate_is_in_the_group": len(detectable),
        "predicted": len(predicted), "predicted_right": len(correct_pred),
        "precision": _ratio(len(correct_pred), len(predicted)),
        "recall_among_detectable": _ratio(len(found), len(detectable)),
        "recall_among_all": _ratio(len(found), len(dups)),
    }

    # --- per question and calibration
    per_q: dict[str, Counter[str]] = defaultdict(Counter)
    calib: dict[str, Counter[str]] = defaultdict(Counter)
    for r in scored:
        for q in r["questions"]:
            ok = _question_right(q, r["id"], verdicts, groups)
            if ok is None:
                continue
            conf_key = "confident" if q.get("confident") else "unsure"
            per_q[q["id"]]["answered"] += 1
            per_q[q["id"]]["right"] += int(ok)
            per_q[q["id"]][f"{conf_key}_answered"] += 1
            per_q[q["id"]][f"{conf_key}_right"] += int(ok)
            b = _bucket(float(q["probability"]))
            calib[b]["answered"] += 1
            calib[b]["right"] += int(ok)
    per_question = {
        k: {**dict(v), "accuracy": _ratio(v["right"], v["answered"]),
            "accuracy_confident": _ratio(v["confident_right"], v["confident_answered"])}
        for k, v in sorted(per_q.items())
    }
    calibration = {
        k: {**dict(v), "accuracy": _ratio(v["right"], v["answered"])}
        for k, v in sorted(calib.items())
    }
    # --- unwired public code: groomed files from before the flag existed simply have none
    unwired = [r for r in scored if "unwired_public" in r.get("flags", ())]
    unwired_by_verdict = Counter(verdict_kind(verdicts[r["id"]]) for r in unwired)
    unwired_public = {
        "flagged": len(unwired), "demoted": sum(1 for r in unwired if groom_class(r["groom"])),
        "by_verdict": dict(sorted(unwired_by_verdict.items())),
    }
    return {
        "scored": len(scored), "records": len(records),
        "unwired_public": unwired_public,
        "not_in_review": len(records) - len(scored),
        "review_rows_not_groomed": len(set(verdicts) - ids),
        "matrix": {k: dict(v) for k, v in sorted(matrix.items())},
        "recall_of_confirmed": recall, "precision": precision, "workload": workload,
        "duplicates": duplicates, "per_question": per_question, "calibration": calibration,
    }


def _right(
    r: Mapping[str, Any], verdicts: Mapping[str, str], groups: Mapping[str, set[str]],
) -> bool:
    """Is this demotion consistent with the reviewer's verdict?"""
    v = verdicts[r["id"]]
    g = r["groom"]
    if v == "false-positive":
        return groom_class(g) is not None
    if g.startswith("duplicate-of:"):
        target = g.split(":", 1)[1]
        return v.startswith("duplicate-of:") and (
            v.split(":", 1)[1].strip() == target or _same_group(groups, r["id"], target)
        )
    want = reviewer_class(v)
    return want is not None and want == groom_class(g)


def _question_right(
    q: Mapping[str, Any], cid: str, verdicts: Mapping[str, str], groups: Mapping[str, set[str]],
) -> bool | None:
    """Did the answer point the way the reviewer went? None when the answer maps to no signal or
    there is no verdict to compare with."""
    signal = q.get("signal")
    if signal is None or q.get("probability") is None:
        return None
    v = verdicts[cid]
    klass = SIGNALS[signal].klass
    if klass == DUP:
        partner = q.get("pair_with")
        return bool(partner) and v.startswith("duplicate-of:") and (
            v.split(":", 1)[1].strip() == partner or _same_group(groups, cid, str(partner))
        )
    if klass is not None:
        if v == "false-positive":
            return True
        return reviewer_class(v) == klass
    if q.get("pair_with"):  # a "not the same risk" answer
        partner = str(q["pair_with"])
        return not (v.startswith("duplicate-of:") and _same_group(groups, cid, partner))
    return v in KEEP_VERDICTS


# --- text --------------------------------------------------------------------------------------

def _pct(x: float | None) -> str:
    return "n/a" if x is None else f"{x * 100:.1f}%"


def render(ev: Mapping[str, Any]) -> str:
    rc = ev["recall_of_confirmed"]
    lines = [
        "RECALL OF CONFIRMED (the number that matters)",
        f"  {rc['left_alone']} of {rc['confirmed']} confirmed candidates were left alone "
        f"(keep or needs-human): {_pct(rc['recall'])}",
    ]
    if rc["false_negatives"]:
        lines.append("  Confirmed candidates groom demoted:")
        lines += [f"    {f['id']}  {f['groom']}" for f in rc["false_negatives"]]
    if rc["needs_owner_demoted"]:
        lines.append("  needs-owner candidates groom demoted (a person should have seen them):")
        lines += [f"    {f['id']}  {f['groom']}" for f in rc["needs_owner_demoted"]]
    lines += ["", f"Scored {ev['scored']} of {ev['records']} groomed candidates "
              f"({ev['not_in_review']} have no reviewer verdict; "
              f"{ev['review_rows_not_groomed']} reviewer rows were not groomed).", ""]
    lines.append("DEMOTION PRECISION")
    for k, p in ev["precision"].items():
        lines.append(
            f"  {k:<10} demoted {p['demoted']:>4}  matches reviewer {p['right']:>4} "
            f"({_pct(p['precision'])});  reviewer did not confirm {p['not_confirmed']:>4} "
            f"({_pct(p['precision_not_confirmed'])})"
        )
    w = ev["workload"]
    lines += ["", "WORKLOAD TAKEN OFF THE REVIEWER",
              f"  {w['correctly_demoted']} of {w['reviewer_rejected_or_duplicate']} candidates the "
              f"reviewer did not keep were correctly demoted ({_pct(w['share'])})", ""]
    d = ev["duplicates"]
    lines += ["DUPLICATES",
              f"  reviewer marked {d['reviewer_duplicates']} as duplicates; "
              f"{d['of_which_another_groomed_candidate_is_in_the_group']} of them have another "
              "groomed candidate in the same group (the rest point at something groom was not "
              "given, such as a register row)",
              f"  groom predicted {d['predicted']}, {d['predicted_right']} right "
              f"({_pct(d['precision'])}); recall among detectable "
              f"{_pct(d['recall_among_detectable'])}, among all {_pct(d['recall_among_all'])}",
              ""]
    lines.append("CONFUSION (rows: reviewer verdict; columns: groom)")
    cols = sorted({c for row in ev["matrix"].values() for c in row})
    lines.append("  " + f"{'':<20}" + "".join(f"{c:>18}" for c in cols))
    for k, row in ev["matrix"].items():
        lines.append("  " + f"{k:<20}" + "".join(f"{row.get(c, 0):>18}" for c in cols))
    uw = ev["unwired_public"]
    if uw["flagged"]:
        lines += ["", "UNWIRED PUBLIC CODE (public or exported, no callers: needs-human, not dead)",
                  f"  {uw['flagged']} scored candidates carry `unwired_public`; "
                  "by reviewer verdict: "
                  + ", ".join(f"{k} {n}" for k, n in uw["by_verdict"].items())]
    lines += ["", "PER QUESTION (did the answer point the way the reviewer went)"]
    for k, q in ev["per_question"].items():
        lines.append(
            f"  {k:<26} answered {q['answered']:>4}  right {_pct(q['accuracy']):>6}  "
            f"confident-only {_pct(q['accuracy_confident']):>6}"
        )
    lines += ["", "CALIBRATION (answer probability vs how often the answer pointed right)"]
    for k, c in ev["calibration"].items():
        lines.append(f"  p {k:<22} answers {c['answered']:>4}  right {_pct(c['accuracy']):>6}")
    return "\n".join(lines) + "\n"
