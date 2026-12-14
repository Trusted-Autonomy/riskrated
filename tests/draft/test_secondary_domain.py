"""Primary and secondary domain, the signals that check them, the computed status, `rr draft
resolve`, and the eval numbers. Replay (`file` provider) and a fake loopback Decider only: no
real model and no real TypedAsk. The wire format against a real TypedAsk is NOT tried."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from riskrated.draft import proposals, signals
from riskrated.draft.cli import main as draft_main
from riskrated.draft.evaluate import evaluate
from riskrated.draft.model import DraftError, parse_batch, response_json_schema
from riskrated.draft.resolution import Decision, resolve

from ..conftest import MakeProject, good_row
from .test_cli_flow import GOOD
from .test_domain_check import FakeDecider
from .test_domains import _doc, _project, _run

ROWS = [good_row(id="FIN-01"), good_row(id="SEC-01", domain="SEC")]
VOCAB = ["FIN", "SEC"]
SEC_REASON = "the same call also lacks a caller check"


def draft(title: str, quote: str, **over: Any) -> dict[str, Any]:
    return {**GOOD, "title": title, "quotes": [{"path": "app/billing.py", "text": quote}], **over}


# A: hint FIN = primary -> agreed. B: hint SEC, primary FIN -> needs-human.
# C: hint SEC = secondary -> agreed. D: a tie outcome, no hint -> model-only.
A = draft("Charge skips the owner check", "balance -= amount")
B = draft("Anyone can charge another account", "raise ValueError",
          outcome="unauthorized-access", domain_reason="a charge moves money")
C = draft("Charge reaches accounts it should not", "return balance",
          outcome="unauthorized-access",
          secondary_domain="SEC", secondary_reason=SEC_REASON)
D = draft("Balance details leak in the error", "if amount > balance",
          outcome="data-exposure")


def _drafts_dir(root: Path) -> str:
    return str(root / ".riskrated" / "drafts")


def _by_title(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {p["draft_row"]["description"].split(". Harm:")[0]: p for p in doc["proposals"]}


# --- schema --------------------------------------------------------------------------------


def test_schema_offers_secondary_fields_but_requires_neither() -> None:
    schema = response_json_schema(["financial-loss"], ["FIN", "SEC"])
    item = schema["properties"]["drafts"]["items"]
    assert item["properties"]["secondary_domain"]["enum"] == ["FIN", "SEC", None]
    assert item["properties"]["secondary_reason"]["type"] == ["string", "null"]
    assert "secondary_domain" not in item["required"]
    assert "secondary_reason" not in item["required"]
    assert "id" not in item["properties"]  # the model still writes no id


def test_a_draft_without_the_new_fields_loads_with_none() -> None:
    [d] = parse_batch({"drafts": [GOOD], "open_questions": []}).drafts
    assert d.secondary_domain is None and d.secondary_reason is None
    [e] = parse_batch({"drafts": [
        {**GOOD, "secondary_domain": "SEC", "secondary_reason": "why"}]}).drafts
    assert (e.secondary_domain, e.secondary_reason) == ("SEC", "why")


def test_a_model_written_id_is_still_refused(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _project(make_project, ROWS)
    assert _run(root, [{**GOOD, "id": "SEC-01"}]) != 0
    assert "unknown key(s): id" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("changes", "needle"),
    [
        ({"secondary_domain": "FIN", "secondary_reason": "same"}, "must differ from domain"),
        ({"secondary_domain": "LEGAL", "secondary_reason": "x"},
         "secondary_domain 'LEGAL' is not in the domain vocabulary"),
        ({"secondary_domain": "SEC"}, "secondary_reason is required"),
        ({"secondary_domain": "SEC", "secondary_reason": "  "}, "secondary_reason is required"),
        ({"secondary_domain": "SEC", "secondary_reason": "a\nb"}, "secondary_reason must be one"),
        ({"secondary_reason": "stray"}, "secondary_reason given without a secondary_domain"),
        ({"secondary_domain": "SEC", "secondary_reason": "x" * 2000}, "secondary_reason"),
    ],
)
def test_bad_secondary_domains_are_rejected_with_the_reason(
    make_project: MakeProject, changes: dict[str, Any], needle: str
) -> None:
    root = _project(make_project, ROWS)
    assert _run(root, [{**GOOD, **changes}]) == 0
    doc = _doc(root)
    assert doc["proposals"] == []
    assert needle in " ".join(doc["rejected"][0]["reasons"])


def test_a_good_secondary_is_kept_and_null_secondary_is_fine(make_project: MakeProject) -> None:
    root = _project(make_project, ROWS)
    both = {**GOOD, "secondary_domain": "SEC", "secondary_reason": SEC_REASON}
    nulls = draft("Null secondary", "return balance", secondary_domain=None,
                  secondary_reason=None)
    assert _run(root, [both, nulls]) == 0
    got = _by_title(_doc(root))
    p = got[GOOD["title"]]
    assert (p["secondary_domain"], p["secondary_reason"]) == ("SEC", SEC_REASON)
    assert p["domain"] == "FIN" and p["suggested_id"].startswith("FIN-")  # id follows primary
    assert got["Null secondary"]["secondary_domain"] is None


# --- the hint ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("outcome", "vocab", "expected"),
    [
        ("financial-loss", VOCAB, "FIN"),
        ("unauthorized-access", VOCAB, "SEC"),
        ("cross-tenant-access", VOCAB, "SEC"),
        ("account-takeover", VOCAB, "SEC"),
        ("audit-trail-loss", ["AUD", "SEC"], "AUD"),
        ("unavailability", ["AVAIL"], "AVAIL"),
        ("data-exposure", ["SEC", "COMP"], None),  # two domains: a tie, no hint
        ("abuse-of-resources", ["SEC", "AVAIL"], None),
        ("third-party-compromise", ["SEC", "PROC"], None),
        ("wrong-result", VOCAB, None),  # not in the table
        ("some-project-outcome", VOCAB, None),
        ("unauthorized-access", ["FIN"], None),  # SEC is not in this run's vocabulary
        ("unauthorized-access", ["ACCESS", "FIN"], None),  # a project's own codes get no hint
        (None, VOCAB, None),
    ],
)
def test_the_hint_fires_only_for_a_one_domain_outcome_in_the_vocabulary(
    outcome: str | None, vocab: list[str], expected: str | None
) -> None:
    assert signals.hint_domain(outcome, vocab) == expected


def test_every_table_entry_names_known_codes_and_the_hint_is_labelled() -> None:
    for outcome, codes in signals.OUTCOME_DOMAIN_HINTS.items():
        assert 1 <= len(codes) <= 2, outcome
    p = {"domain": "FIN", "outcome": "unauthorized-access"}
    block = signals.domain_signals(p, VOCAB)
    assert block is not None and block["hint"]["note"] == signals.HINT_NOTE
    assert "not a verdict" in signals.HINT_NOTE


DOMAINS_DOC = Path(__file__).resolve().parents[2] / "docs" / "domains.md"


def test_every_two_domain_tie_has_a_reason_and_nothing_else_does() -> None:
    ties = {o for o, codes in signals.OUTCOME_DOMAIN_HINTS.items() if len(codes) == 2}
    assert ties == {
        "data-exposure", "personal-data-exposure", "abuse-of-resources", "third-party-compromise",
    }
    assert set(signals.TIE_REASONS) == ties
    for reason in signals.TIE_REASONS.values():
        assert reason.strip() and reason.endswith(".") and "\n" not in reason


def test_the_no_hint_note_says_which_domains_and_why_and_only_for_no_hint_outcomes() -> None:
    note = signals.no_hint_note("abuse-of-resources")
    assert note is not None
    assert note.startswith("No domain hint: this outcome sits between SEC and AVAIL, ")
    assert signals.TIE_REASONS["abuse-of-resources"] in note
    assert note.endswith("A person should check the domain.")
    assert signals.no_hint_note("financial-loss") is None
    assert signals.no_hint_note("unavailability") is None
    assert signals.no_hint_note(None) is None
    assert signals.no_hint_note("a-project-added-outcome") is not None


def test_the_shipped_outcomes_outside_the_table_are_the_ones_the_docs_name() -> None:
    from riskrated.draft.context import load_profile, shipped_profiles

    outside = {
        o.id
        for profile in shipped_profiles()
        for o in load_profile(profile)[2]
        if o.id not in signals.OUTCOME_DOMAIN_HINTS
    }
    assert outside == {"wrong-result", "data-loss-or-corruption", "safety-harm"}


def test_the_domains_doc_table_carries_each_tie_with_its_domains_and_reason() -> None:
    doc = DOMAINS_DOC.read_text(encoding="utf-8")
    for outcome, reason in signals.TIE_REASONS.items():
        rows = [ln for ln in doc.splitlines() if ln.startswith(f"| `{outcome}` |")]
        assert len(rows) == 1, outcome
        first, second = signals.OUTCOME_DOMAIN_HINTS[outcome]
        assert f"`{first}` or `{second}`" in rows[0], outcome
        assert reason in rows[0], f"docs/domains.md is out of step with TIE_REASONS for {outcome}"
    assert signals.NOT_IN_TABLE_REASON in " ".join(doc.split())


# --- the status matrix ---------------------------------------------------------------------


def choice(answer: str | None, status: str = "answered") -> dict[str, Any]:
    return {"form": "choice", "status": status, "answer": answer}


def yesno(
    answer: bool | None, second: bool | None = None, status: str = "answered"
) -> dict[str, Any]:
    out: dict[str, Any] = {"form": "yesno", "status": status, "answer": answer}
    if second is not None:
        out["secondary_answer"] = second
    return out


@pytest.mark.parametrize(
    ("outcome", "second", "check", "status"),
    [
        ("wrong-result", None, None, "model-only"),  # no outcome entry, no check
        ("data-exposure", None, None, "model-only"),  # a tie gives no hint
        ("financial-loss", None, None, "agreed"),  # hint = primary
        ("unauthorized-access", "SEC", None, "agreed"),  # hint = secondary
        ("unauthorized-access", None, None, "needs-human"),  # hint is neither
        ("unauthorized-access", "FIN", None, "needs-human"),
        ("wrong-result", None, choice("FIN"), "agreed"),
        ("wrong-result", "SEC", choice("SEC"), "agreed"),
        ("wrong-result", "SEC", choice("OPS"), "needs-human"),
        ("wrong-result", None, choice("SEC"), "needs-human"),
        ("financial-loss", None, choice("SEC"), "needs-human"),  # hint ok, check off
        ("unauthorized-access", None, choice("FIN"), "needs-human"),  # check ok, hint off
        ("financial-loss", None, choice("FIN"), "agreed"),
        ("unauthorized-access", "SEC", choice("FIN"), "agreed"),  # hint = 2nd, check = 1st
        ("wrong-result", None, choice(None, "unavailable"), "model-only"),
        ("wrong-result", None, choice("SEC", "invalid"), "model-only"),
        ("wrong-result", None, yesno(True), "agreed"),
        ("wrong-result", None, yesno(False), "needs-human"),
        ("wrong-result", "SEC", yesno(False, True), "agreed"),
        ("wrong-result", "SEC", yesno(False, False), "needs-human"),
    ],
)
def test_status_matrix(outcome: str, second: str | None, check: dict[str, Any] | None,
                       status: str) -> None:
    p: dict[str, Any] = {"domain": "FIN", "secondary_domain": second, "outcome": outcome}
    if check is not None:
        p["domain_check"] = check
    block = signals.domain_signals(p, VOCAB)
    assert block is not None and block["status"] == status
    assert block["reason"]  # always says why
    assert block["model"] == {"domain": "FIN", "secondary_domain": second}
    signals.apply_signals(p, VOCAB)
    assert p["domain_status"] == status
    assert (p["domain"], p["secondary_domain"]) == ("FIN", second)  # never changed by code


def test_a_proposal_without_a_domain_gets_no_signals() -> None:
    p: dict[str, Any] = {"outcome": "financial-loss"}
    signals.apply_signals(p, VOCAB)
    assert "domain_status" not in p and "domain_signals" not in p


def test_apply_signals_keeps_resolved() -> None:
    p: dict[str, Any] = {"domain": "FIN", "outcome": "unauthorized-access",
                         "domain_status": "resolved"}
    signals.apply_signals(p, VOCAB)
    assert p["domain_status"] == "resolved" and p["domain_signals"]["status"] == "needs-human"


# --- a run: status is written to the file ----------------------------------------------------


def _run_abcd(make_project: MakeProject) -> Path:
    root = _project(make_project, ROWS)
    assert _run(root, [A, B, C, D]) == 0
    return root


def test_a_run_writes_status_signals_and_leaves_the_models_picks(
    make_project: MakeProject,
) -> None:
    got = _by_title(_doc(_run_abcd(make_project)))
    assert {t: p["domain_status"] for t, p in got.items()} == {
        A["title"]: "agreed", B["title"]: "needs-human", C["title"]: "agreed",
        D["title"]: "model-only"}
    b = got[B["title"]]
    assert b["domain"] == "FIN" and b["secondary_domain"] is None  # not moved to SEC
    sig = b["domain_signals"]
    assert sig["hint"]["domain"] == "SEC" and sig["hint"]["matches"] == "neither"
    assert sig["check"] is None and "hint SEC" in sig["reason"]
    assert got[C["title"]]["domain_signals"]["hint"]["matches"] == "secondary"
    assert got[D["title"]]["domain_signals"]["hint"] is None


def test_show_lists_needs_human_first_with_signals(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _run_abcd(make_project)
    ids = {t: p["id"] for t, p in _by_title(_doc(root)).items()}
    capsys.readouterr()
    assert draft_main(["show", _drafts_dir(root)]) == 0
    out = capsys.readouterr().out
    assert f"1 draft(s) need a person to settle the domain (listed first): {ids[B['title']]}" in out
    assert out.index(ids[B["title"]] + "  [") < out.index(ids[A["title"]] + "  [")
    assert "NEEDS A PERSON: domain" in out and "rr draft resolve" in out
    assert "domain status: needs-human: outside the model's picks (FIN): hint SEC" in out
    assert f"also: SEC: {SEC_REASON}" in out
    assert "domain status: model-only" in out


def test_list_needs_human_prints_only_those_ids(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _run_abcd(make_project)
    got = _by_title(_doc(root))
    capsys.readouterr()
    assert draft_main(["list", _drafts_dir(root), "--needs-human"]) == 0
    assert capsys.readouterr().out.split() == [got[B["title"]]["id"]]
    assert draft_main(["list", _drafts_dir(root)]) == 0
    full = capsys.readouterr().out
    assert len(full.strip().splitlines()) == 4 and "needs-human" in full and "FIN+SEC" in full


# --- the domain check agrees with the primary OR the secondary --------------------------------


@pytest.fixture
def decider() -> Iterator[FakeDecider]:
    d = FakeDecider()
    yield d
    d.close()


def _checked(root: Path, url: str, *form: str) -> dict[str, Any]:
    assert _run(root, [C], "--domain-check", *form, "--typedask-url", url) == 0
    [p] = _doc(root)["proposals"]
    return p


def test_choice_answer_equal_to_the_secondary_agrees_and_says_which(
    make_project: MakeProject, decider: FakeDecider, capsys: pytest.CaptureFixture[str]
) -> None:
    decider.says = "SEC"
    root = _project(make_project, ROWS)
    p = _checked(root, decider.url)
    check = p["domain_check"]
    assert check["agrees"] is True and check["matches"] == "secondary"
    assert p["domain"] == "FIN" and p["domain_status"] == "agreed"
    capsys.readouterr()
    assert draft_main(["show", _drafts_dir(root)]) == 0
    assert "agrees with the secondary" in capsys.readouterr().out


def test_choice_answer_equal_to_the_primary_records_primary(
    make_project: MakeProject, decider: FakeDecider
) -> None:
    decider.says = "FIN"
    check = _checked(_project(make_project, ROWS), decider.url)["domain_check"]
    assert check["agrees"] is True and check["matches"] == "primary"


def test_choice_answer_outside_both_picks_needs_a_person(
    make_project: MakeProject, decider: FakeDecider
) -> None:
    root = _project(make_project, [*ROWS, good_row(id="OPS-01", domain="OPS")])
    decider.says = "OPS"
    p = _checked(root, decider.url)
    assert p["domain_check"]["agrees"] is False and p["domain_check"]["matches"] == "neither"
    assert p["domain_status"] == "needs-human"
    assert (p["domain"], p["secondary_domain"]) == ("FIN", "SEC")


def test_yesno_no_then_a_yes_for_the_secondary_agrees_as_secondary(
    make_project: MakeProject, decider: FakeDecider
) -> None:
    root = _project(make_project, ROWS)
    decider.says = "SEC"
    p = _checked(root, decider.url, "yesno")
    check = p["domain_check"]
    assert check["answer"] is False and check["secondary_answer"] is True
    assert check["agrees"] is True and check["matches"] == "secondary"
    assert len(decider.requests) == 2  # the primary question, then the secondary one


def test_yesno_no_to_both_disagrees_and_needs_a_person(
    make_project: MakeProject, decider: FakeDecider
) -> None:
    root = _project(make_project, ROWS)
    decider.says = "AUD"  # a yes only to a domain neither pick names
    p = _checked(root, decider.url, "yesno")
    assert p["domain_check"]["agrees"] is False and p["domain_check"]["matches"] == "neither"
    assert p["domain_status"] == "needs-human"
    assert p["domain"] == "FIN" and p["secondary_domain"] == "SEC"


# --- resolve -------------------------------------------------------------------------------


def _resolve(root: Path, *argv: str) -> int:
    return draft_main(["resolve", *argv, "--drafts", _drafts_dir(root), "--by", "tester"])


def test_resolve_settles_the_domain_and_recomputes_the_id_without_collision(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _run_abcd(make_project)
    before = _by_title(_doc(root))
    b = before[B["title"]]
    assert b["suggested_id"].startswith("FIN-")
    taken = {p["suggested_id"] for p in before.values()}
    assert _resolve(root, b["id"], "--domain", "SEC", "--note", "an access bug") == 0
    got = _by_title(_doc(root))[B["title"]]
    assert got["domain_status"] == "resolved"
    assert got["domain"] == "FIN"  # the model's pick is kept
    assert got["domain_resolution"]["domain"] == "SEC"
    assert got["domain_resolution"]["secondary_domain"] is None
    assert got["domain_resolution"]["resolved_by"] == "tester"
    assert got["domain_resolution"]["note"] == "an access bug"
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT[\d:]+Z", got["domain_resolution"]["at"])
    assert re.fullmatch(r"SEC-\d\d", got["suggested_id"])
    assert got["suggested_id"] not in taken and int(got["suggested_id"][4:]) >= 2
    assert got["draft_row"]["id"] == got["suggested_id"] and got["draft_row"]["domain"] == "SEC"
    assert signals.effective_domains(got) == ("SEC", None)
    assert got["domain_signals"]["status"] == "needs-human"  # what code said stays on record
    ids = [p["suggested_id"] for p in _doc(root)["proposals"]]
    assert len(set(ids)) == len(ids)
    capsys.readouterr()
    assert draft_main(["list", _drafts_dir(root), "--needs-human"]) == 0
    assert capsys.readouterr().out == ""


def test_resolve_ids_stay_unique_across_several_drafts_in_one_call(
    make_project: MakeProject,
) -> None:
    root = _project(make_project, ROWS)
    drafts = [draft(f"Risk {n}", q, outcome="unauthorized-access")
              for n, q in enumerate(["balance -= amount", "raise ValueError", "return balance"])]
    assert _run(root, drafts) == 0
    ids = [p["id"] for p in _doc(root)["proposals"]]
    assert _resolve(root, ids[0], "--id", ids[1], ids[2], "--domain", "SEC",
                    "--secondary", "FIN") == 0
    doc = _doc(root)
    new = sorted(p["suggested_id"] for p in doc["proposals"])
    assert new == ["SEC-02", "SEC-03", "SEC-04"]
    assert all(p["domain_resolution"]["secondary_domain"] == "FIN" for p in doc["proposals"])


def test_resolve_keeps_the_models_secondary_unless_told_otherwise(
    make_project: MakeProject,
) -> None:
    root = _project(make_project, ROWS)
    assert _run(root, [C]) == 0
    [p] = _doc(root)["proposals"]
    assert _resolve(root, p["id"], "--domain", "SEC") == 0
    [p] = _doc(root)["proposals"]
    assert p["domain_resolution"]["domain"] == "SEC"
    assert p["domain_resolution"]["secondary_domain"] is None  # equal to the new primary: dropped
    assert _resolve(root, p["id"], "--domain", "FIN", "--no-secondary") == 0
    [p] = _doc(root)["proposals"]
    assert p["domain_resolution"]["secondary_domain"] is None
    assert p["suggested_id"].startswith("FIN-")


def test_resolve_rejects_bad_codes_and_changes_nothing(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _run_abcd(make_project)
    path = next((root / ".riskrated" / "drafts").glob("*/register-proposals.yaml"))
    raw = path.read_bytes()
    pid = _by_title(_doc(root))[B["title"]]["id"]
    for argv in (
        [pid, "--domain", "LEGAL"],
        [pid, "--domain", "SEC", "--secondary", "LEGAL"],
        [pid, "--domain", "SEC", "--secondary", "SEC"],
        ["DR-NOPE", "--domain", "SEC"],
        [pid, "--domain", "sec"],
        [],
    ):
        assert _resolve(root, *argv) == 2
    err = capsys.readouterr().err
    assert "not in this file's domain vocabulary" in err and "no draft 'DR-NOPE'" in err
    assert "must differ from the primary" in err
    assert path.read_bytes() == raw
    # one bad id in a batch means none is applied
    assert _resolve(root, pid, "DR-NOPE", "--domain", "SEC") == 2
    assert path.read_bytes() == raw


def test_resolve_is_idempotent(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _run_abcd(make_project)
    path = next((root / ".riskrated" / "drafts").glob("*/register-proposals.yaml"))
    pid = _by_title(_doc(root))[B["title"]]["id"]
    assert _resolve(root, pid, "--domain", "SEC", "--note", "n") == 0
    once = path.read_bytes()
    capsys.readouterr()
    assert _resolve(root, pid, "--domain", "SEC", "--note", "n") == 0
    assert path.read_bytes() == once  # same bytes: the first decision's time is kept
    assert "already as asked" in capsys.readouterr().out
    # a different decision replaces the resolution, and the id follows
    assert _resolve(root, pid, "--domain", "FIN") == 0
    p = _by_title(_doc(root))[B["title"]]
    assert p["domain_resolution"]["domain"] == "FIN" and p["suggested_id"].startswith("FIN-")
    assert p["domain_status"] == "resolved"


def test_resolve_from_a_decisions_file(make_project: MakeProject, tmp_path: Path) -> None:
    root = _run_abcd(make_project)
    got = _by_title(_doc(root))
    decisions = tmp_path / "decisions.yaml"
    decisions.write_text(
        "decisions:\n"
        f"  - id: {got[B['title']]['id']}\n    domain: SEC\n    secondary_domain: FIN\n"
        "    note: both apply\n"
        f"  - id: {got[D['title']]['id']}\n    domain: SEC\n    secondary_domain: null\n",
        encoding="utf-8")
    assert draft_main(["resolve", "--decisions", str(decisions), "--drafts",
                       _drafts_dir(root), "--by", "tester"]) == 0
    after = _by_title(_doc(root))
    assert after[B["title"]]["domain_resolution"]["secondary_domain"] == "FIN"
    assert after[D["title"]]["domain_resolution"]["secondary_domain"] is None
    assert after[A["title"]]["domain_status"] == "agreed"  # untouched
    decisions.write_text("decisions:\n  - id: x\n    domain: SEC\n    colour: red\n",
                         encoding="utf-8")
    assert draft_main(["resolve", "--decisions", str(decisions), "--drafts",
                       _drafts_dir(root)]) == 2


def test_resolve_needs_the_domains_of_a_current_file() -> None:
    doc: dict[str, Any] = {"proposals": [{"id": "DR-1"}]}
    with pytest.raises(DraftError, match="no `domains`"):
        resolve(doc, [Decision("DR-1", "FIN")], by="x")


def test_by_defaults_to_the_git_user_or_unknown(make_project: MakeProject) -> None:
    root = _run_abcd(make_project)
    pid = _by_title(_doc(root))[B["title"]]["id"]
    assert draft_main(["resolve", pid, "--domain", "SEC", "--drafts", _drafts_dir(root)]) == 0
    who = _by_title(_doc(root))[B["title"]]["domain_resolution"]["resolved_by"]
    assert isinstance(who, str) and who  # git user.name, else "unknown"


# --- end to end: replay, show, resolve ------------------------------------------------------


def test_replay_needs_human_first_then_resolve_clears_it(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _project(make_project, ROWS)
    assert _run(root, [A, B]) == 0
    got = _by_title(_doc(root))
    a_id, b_id = got[A["title"]]["id"], got[B["title"]]["id"]
    capsys.readouterr()
    assert draft_main(["show", _drafts_dir(root)]) == 0
    out = capsys.readouterr().out
    assert out.index(b_id + "  [") < out.index(a_id + "  [")  # B was drafted second: it is first
    assert draft_main(["list", _drafts_dir(root), "--needs-human"]) == 0
    assert capsys.readouterr().out.split() == [b_id]
    assert _resolve(root, b_id, "--domain", "SEC") == 0
    assert "0 draft(s) still need a person" in capsys.readouterr().out
    assert draft_main(["list", _drafts_dir(root), "--needs-human"]) == 0
    assert capsys.readouterr().out == ""
    assert draft_main(["show", _drafts_dir(root)]) == 0
    after = capsys.readouterr().out
    assert "need a person" not in after and "RESOLVED by tester" in after
    assert "the model said: FIN" in after


# --- old files ------------------------------------------------------------------------------


def test_an_old_file_without_the_new_fields_still_loads_shows_and_lists(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _run_abcd(make_project)
    path = next((root / ".riskrated" / "drafts").glob("*/register-proposals.yaml"))
    doc = proposals.read_drafts(path)
    for p in doc["proposals"]:
        for key in ("secondary_domain", "secondary_reason", "domain_status", "domain_signals"):
            p.pop(key, None)
    proposals.rewrite_drafts(path, doc)
    capsys.readouterr()
    assert draft_main(["show", str(path)]) == 0
    out = capsys.readouterr().out
    assert "NEEDS A PERSON" not in out and "need a person" not in out
    assert draft_main(["list", str(path)]) == 0
    assert "no-status" in capsys.readouterr().out
    assert draft_main(["list", str(path), "--needs-human"]) == 0
    assert capsys.readouterr().out == ""
    legacy = proposals.read_drafts(path)
    assert signals.effective_domains(legacy["proposals"][0]) == ("FIN", None)


# --- eval numbers ----------------------------------------------------------------------------


def _item(
    pid: str, impl: str, domain: str, second: str | None, status: str | None
) -> dict[str, Any]:
    item: dict[str, Any] = {
        "id": pid, "domain": domain, "secondary_domain": second, "mechanism": "m",
        "outcome": "o", "draft_row": {"description": f"{pid} t. Harm: h", "implementation": [impl]},
    }
    if status is not None:
        item["domain_signals"] = {"status": status}
    return item


def _eval_doc(items: list[dict[str, Any]]) -> dict[str, Any]:
    return {"domains": {"source": "default", "domains": [
        {"id": "FIN", "definition": "Money."}, {"id": "SEC", "definition": "Access."}]},
        "proposals": items, "rejected": []}


def _gold(tmp_path: Path) -> Path:
    gold = tmp_path / "gold.yaml"
    gold.write_text(json.dumps([
        good_row(id="FIN-01", implementation=["a.py"]),
        good_row(id="SEC-01", domain="SEC", implementation=["b.py"]),
        good_row(id="SEC-02", domain="SEC", implementation=["c.py"]),
        good_row(id="FIN-02", implementation=["d.py"]),
    ]), encoding="utf-8")
    return gold


def _report(items: list[dict[str, Any]], tmp_path: Path, **kw: Any) -> Any:
    return evaluate([_eval_doc(items)], _gold(tmp_path), thresholds={"agreement_min": 0, **kw},
                    thresholds_sha256="0" * 64, labels={}, raters=1)


ITEMS = [
    _item("P1", "a.py", "FIN", None, "agreed"),  # right
    _item("P2", "b.py", "FIN", "SEC", "needs-human"),  # wrong primary, right secondary
    _item("P3", "c.py", "SEC", None, "agreed"),  # right
    _item("P4", "d.py", "SEC", None, "model-only"),  # wrong
    _item("P5", "e.py", "FIN", None, "model-only"),  # no gold row on this file
]


def test_eval_reports_primary_either_and_the_agreed_and_needs_human_shares(
    tmp_path: Path,
) -> None:
    report = _report(ITEMS, tmp_path)
    dl = report.domain_labels
    assert dl is not None
    rows = {r.group: (r.drafts, r.matched, r.primary, r.either) for r in dl.rows}
    assert rows == {"all": (5, 4, 2, 3), "agreed": (2, 2, 2, 2), "needs-human": (1, 1, 0, 1),
                    "model-only": (2, 1, 0, 0)}
    assert dl.share("agreed") == 0.4 and dl.share("needs-human") == 0.2
    assert dl.agreed_accuracy() == 1.0
    data = report.to_dict()["domain_labels"]
    assert data["agreed_share"] == 0.4 and data["needs_human_share"] == 0.2
    assert data["agreed_accuracy"] == 1.0 and "one rater" in data["caveat"].lower()
    text = report.render()
    assert "agreed" in text and "needs-human" in text and "either" in text
    assert "auto-labelled (agreed): 2 of 5 (0.40), primary right on 1.00 of those matched" in text
    assert "needs-human: 1 of 5 (0.20)" in text
    assert "One rater's labels" in text
    assert "\u2014" not in text and "\u2013" not in text


def test_eval_labels_never_change_failed(tmp_path: Path) -> None:
    ok = _report(ITEMS, tmp_path)
    plain = _report([{k: v for k, v in i.items() if k != "domain_signals"} for i in ITEMS],
                    tmp_path)
    assert plain.domain_labels is None  # an old file adds no block
    assert ok.failed == plain.failed
    # the existing primary threshold still applies, and only to the primary
    assert _report(ITEMS, tmp_path, domain_agreement_min=0.9).failed is True
    assert _report(ITEMS, tmp_path, domain_agreement_min=0.4).failed is False


def test_eval_uses_the_models_pick_not_the_resolution(tmp_path: Path) -> None:
    items = [dict(i) for i in ITEMS]
    items[3]["domain_resolution"] = {"domain": "FIN", "secondary_domain": None}
    items[3]["domain_status"] = "resolved"
    assert _report(items, tmp_path).to_dict()["domain_labels"] == _report(
        ITEMS, tmp_path).to_dict()["domain_labels"]
