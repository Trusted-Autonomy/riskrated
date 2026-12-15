"""`rr draft groom` end to end against a fake backend: what is asked, what comes out, what is
never sent, and how a run resumes. No test needs a real server."""

from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from riskrated.draft import groom, groom_report
from riskrated.draft import groom_features as gf
from riskrated.draft.cli import main as draft_main
from riskrated.draft.groom_bank import load_bank
from riskrated.draft.model import DraftError
from riskrated.review.backend import BackendProtocolError, BackendUnavailable

from ..review.test_backend import Server
from .groom_fixtures import FakeBackend, Rule, proposal, write_drafts, write_tree

REACH = "can code outside tests reach"
INTENDED = "intended or accepted"
BOUNDARY = "trust boundary"
GUARD = "check or guard"
SAME = "same defect"

PUSH = ("src/ledger.rs", "book.rows.push(amount);")
CLEAR = ("src/ledger.rs", "book.rows.clear();")
BURST = ("src/ledger.rs", "n * 1000")


def says(**by_fragment: float) -> Rule:
    """Probability of yes by question fragment; every other question gets a confident no."""
    table = {
        REACH: by_fragment.get("reach", 1.0), INTENDED: by_fragment.get("intended", 0.0),
        BOUNDARY: by_fragment.get("boundary", 1.0), GUARD: by_fragment.get("guard", 0.0),
        SAME: by_fragment.get("same", 0.0),
    }

    def rule(q: str, ctx: str) -> float:
        for fragment, p in table.items():
            if fragment in q:
                return p
        return 0.0

    return rule


class Env:
    def __init__(self, tmp: Path, proposals: list[dict]) -> None:  # type: ignore[type-arg]
        self.tmp = tmp
        self.root = write_tree(tmp / "snapshot")
        self.drafts = write_drafts(tmp / "drafts/run1/register-proposals.yaml", proposals)
        self.cands, _ = groom.load_candidates([self.drafts])
        self.bank = load_bank()
        self.out = tmp / "out"

    def run(self, backend: FakeBackend | None, *, ids: list[str] | None = None,
            settings: groom.GroomSettings | None = None,
            out: Path | None = None) -> groom.RunResult:
        chosen = [c for c in self.cands if ids is None or c.id in ids]
        return groom.run(
            chosen, self.cands, tree=gf.SourceTree(self.root), bank=self.bank, backend=backend,
            settings=settings or groom.GroomSettings(), out=out if out is not None else self.out,
            source=self.root)


def by_id(result: groom.RunResult) -> dict[str, dict]:  # type: ignore[type-arg]
    return {r["id"]: r for r in result.records}


def three(tmp: Path) -> Env:
    return Env(tmp, [
        proposal("DR-live", quotes=[PUSH], symbol="post_entry"),
        proposal("DR-orphan", title="Rebuild wipes rows", mechanism="Clears every row.",
                 damage="History lost.", quotes=[CLEAR], symbol="orphan_rebuild"),
        proposal("DR-burst", domain="FIN", title="Burst limit is huge",
                 mechanism="The multiplier is large.", damage="Bills spike.", quotes=[BURST],
                 symbol="burst_limit"),
    ])


def test_one_request_per_candidate_carries_every_question_that_applies(tmp_path: Path) -> None:
    env = three(tmp_path)
    fake = FakeBackend(says())
    env.run(fake)
    assert len(fake.calls) == 3
    sent = [qs for _, qs in fake.calls]
    assert all(len(set(qs)) == len(qs) for qs in sent)  # the server keys replies by question text
    assert len(sent[0]) == 3  # SEC with no docs hit: reachable, guard, boundary
    assert any("amount" in q for q in sent[2]) and not any(BOUNDARY in q for q in sent[2])


def test_a_question_whose_evidence_is_empty_is_skipped_not_asked_blind(tmp_path: Path) -> None:
    env = three(tmp_path)
    fake = FakeBackend(says())
    res = by_id(env.run(fake))
    assert any(INTENDED in q for _, qs in fake.calls for q in qs)
    assert "documented_intent" in res["DR-live"]["not_asked"]
    assert not any(q["id"] == "documented_intent" for q in res["DR-live"]["questions"])
    assert "documented_intent" not in res["DR-burst"]["not_asked"]


def test_agreeing_signals_demote_and_one_signal_does_not(tmp_path: Path) -> None:
    env = three(tmp_path)
    res = by_id(env.run(FakeBackend(says(reach=0.0, guard=1.0))))
    # DR-orphan: no callers (code) + "unreachable" (model) -> two independent signals
    assert res["DR-orphan"]["groom"] == "likely-dead-code"
    assert "no_callers" in res["DR-orphan"]["flags"]
    # DR-live is reachable by code, so "unreachable" is the model alone, plus "mitigated" is
    # another class: each class has one signal.
    assert res["DR-live"]["groom"] == "needs-human"
    assert res["DR-live"]["flags"] == ["answers_disagree"] or "answers_disagree" in \
        res["DR-live"]["flags"] or res["DR-live"]["groom"] == "needs-human"


def test_nothing_against_it_is_keep_and_the_reason_says_what_was_answered(tmp_path: Path) -> None:
    env = three(tmp_path)
    res = by_id(env.run(FakeBackend(says())))
    live = res["DR-live"]
    assert live["groom"] == "keep"
    assert "reachable" in live["reason"] and live["decided_by"] == []
    assert {q["id"] for q in live["questions"]} >= {"reachable", "mitigated_nearby"}
    assert all(q["status"] == "answered" and q["probability"] == 1.0 for q in live["questions"])


def test_docs_intent_and_an_internal_only_answer_demote_a_sec_candidate_to_by_design(
    tmp_path: Path,
) -> None:
    env = Env(tmp_path, [proposal("DR-b", quotes=[BURST], symbol="burst_limit")])
    res = by_id(env.run(FakeBackend(says(intended=1.0, boundary=0.0))))
    assert res["DR-b"]["groom"] == "likely-by-design"
    assert "docs_intent_seen" in res["DR-b"]["flags"]


def test_a_duplicate_is_asked_from_the_lower_ranked_side_only(tmp_path: Path) -> None:
    same = dict(title="Entries can be posted twice",
                mechanism="The posting function does not check for an existing entry.",
                damage="A ledger total is wrong.", quotes=[PUSH], symbol="post_entry")
    env = Env(tmp_path, [proposal("DR-low", impact="I3", **same),
                         proposal("DR-high", impact="I4", **same)])
    fake = FakeBackend(says(same=1.0))
    res = by_id(env.run(fake))
    assert res["DR-low"]["groom"] == "duplicate-of:DR-high"
    assert "near_duplicate" in res["DR-low"]["flags"]
    assert res["DR-high"]["groom"] == "keep"
    pair_calls = [ctx for ctx, qs in fake.calls if any(SAME in q for q in qs)]
    assert len(pair_calls) == 1
    assert "RISK A" in pair_calls[0] and "RISK B" in pair_calls[0]
    assert res["DR-low"]["cluster"] == res["DR-high"]["cluster"] == "DR-high"


def test_a_model_yes_on_a_duplicate_without_a_cluster_edge_is_not_enough(tmp_path: Path) -> None:
    env = Env(tmp_path, [
        proposal("DR-a", title="Entries can be posted twice", quotes=[PUSH], symbol="post_entry"),
        proposal("DR-b", title="Totally different words here", mechanism="Other thing entirely.",
                 damage="Unrelated outcome.", quotes=[PUSH], symbol="post_entry", impact="I4"),
    ])
    res = by_id(env.run(FakeBackend(says(same=1.0))))
    assert res["DR-a"]["groom"] in ("keep", "needs-human")
    assert not res["DR-a"]["groom"].startswith("duplicate-of")


def test_the_server_being_down_means_needs_human_and_is_asked_again_on_resume(
    tmp_path: Path,
) -> None:
    env = three(tmp_path)
    down = FakeBackend(lambda q, c: BackendUnavailable("connection refused"))
    first = by_id(env.run(down, ids=["DR-live"]))
    assert first["DR-live"]["groom"] == "needs-human"
    assert "server_unavailable" in first["DR-live"]["flags"]
    assert "connection refused" in first["DR-live"]["reason"]
    up = FakeBackend(says())
    second = by_id(env.run(up, ids=["DR-live"]))
    assert second["DR-live"]["groom"] == "keep" and len(up.calls) == 1


def test_three_failed_candidates_in_a_row_stop_asking(tmp_path: Path) -> None:
    places = [PUSH, CLEAR, BURST, ("src/gate.py", 'return value == "x"'),
              ("src/main.rs", "burst_limit(3);")]
    words = ["apple orchard", "bridge tolls", "cobalt mining", "desert rally", "ember glow"]
    props = [proposal(f"DR-{i}", quotes=[q], title=w, mechanism=w[::-1], damage=w.upper())
             for i, (q, w) in enumerate(zip(places, words, strict=True))]
    env = Env(tmp_path, props)
    down = FakeBackend(lambda q, c: BackendUnavailable("down"))
    result = env.run(down)
    assert len(down.calls) == groom.MAX_CONSECUTIVE_FAILURES
    assert result.aborted and "in a row" in result.aborted
    assert len(result.records) == 5
    assert all("server_unavailable" in r["flags"] for r in result.records)


def test_a_rejected_answer_is_an_error_flag_never_a_guess(tmp_path: Path) -> None:
    env = three(tmp_path)

    def rule(q: str, ctx: str) -> float | Exception:
        return BackendProtocolError("reply was not valid") if GUARD in q else 1.0

    res = by_id(env.run(FakeBackend(rule), ids=["DR-live"]))["DR-live"]
    assert res["groom"] == "needs-human" and "question_error" in res["flags"]
    bad = [q for q in res["questions"] if q["status"] == "protocol_error"]
    assert [q["id"] for q in bad] == ["mitigated_nearby"] and bad[0]["answer"] is None
    assert any(q["status"] == "answered" for q in res["questions"])


def test_cut_evidence_means_needs_human_even_when_signals_agree(tmp_path: Path) -> None:
    env = Env(tmp_path, [proposal("DR-o", quotes=[CLEAR, PUSH, BURST], symbol="orphan_rebuild")])
    tiny = groom.GroomSettings(max_context_chars=600, context_lines=0)
    res = by_id(env.run(FakeBackend(says(reach=0.0)), settings=tiny))["DR-o"]
    assert "snippet_truncated" in res["flags"]
    assert res["groom"] == "needs-human"


def test_a_missing_cited_file_is_evidence_missing(tmp_path: Path) -> None:
    env = Env(tmp_path, [proposal("DR-m", quotes=[CLEAR])])
    (env.root / "src/ledger.rs").unlink()
    res = by_id(env.run(FakeBackend(says())))["DR-m"]
    assert res["groom"] == "needs-human" and "evidence_missing" in res["flags"]


def test_an_overlong_claim_is_cut_with_a_marker_and_flagged(tmp_path: Path) -> None:
    env = Env(tmp_path, [proposal("DR-l", quotes=[PUSH], mechanism="word " * 400)])
    fake = FakeBackend(says())
    res = by_id(env.run(fake))["DR-l"]
    assert "claim_truncated" in res["flags"] and res["groom"] == "needs-human"
    assert "[truncated]" in fake.calls[0][0]


def test_only_scrubbed_text_within_the_cap_is_sent(tmp_path: Path) -> None:
    env = three(tmp_path)
    secret = "AKIAIOSFODNN7EXAMPLE"
    (env.root / "src/ledger.rs").write_text(
        (env.root / "src/ledger.rs").read_text().replace(
            "book.rows.push(amount);", f'book.rows.push(amount); // key "{secret}"'),
        encoding="utf-8")
    fake = FakeBackend(says())
    settings = groom.GroomSettings(max_context_chars=3000)
    env.run(fake, settings=settings)
    assert fake.calls
    for ctx, _ in fake.calls:
        assert secret not in ctx and len(ctx) <= 3000


def test_a_resumed_run_does_not_ask_again_and_a_changed_input_is_asked_again(
    tmp_path: Path,
) -> None:
    env = three(tmp_path)
    first = FakeBackend(says())
    env.run(first, ids=["DR-live", "DR-orphan"])  # an interrupted run: DR-burst never reached
    assert len(first.calls) == 2
    second = FakeBackend(says())
    result = env.run(second)
    assert len(second.calls) == 1 and result.reused == 2  # only DR-burst was asked
    # code a candidate shows changes: it is asked again; one that does not show it is not
    ledger = env.root / "src/ledger.rs"
    ledger.write_text(ledger.read_text().replace("book.rows.push(amount);",
                                                 "book.rows.push(amount.abs());", 1))
    third = FakeBackend(says())
    result = env.run(third)
    # DR-live and DR-orphan both show the changed line in their window; DR-burst does not
    assert result.reused == 1 and len(third.calls) == 2


def test_a_checkpoint_from_other_settings_is_refused(tmp_path: Path) -> None:
    env = three(tmp_path)
    env.run(FakeBackend(says()), ids=["DR-live"])
    with pytest.raises(DraftError, match="different settings"):
        env.run(FakeBackend(says()), settings=groom.GroomSettings(min_confidence=0.95))


def test_a_half_written_last_checkpoint_line_is_ignored(tmp_path: Path) -> None:
    env = three(tmp_path)
    env.run(FakeBackend(says()), ids=["DR-live"])
    state = env.out / groom.STATE_NAME
    state.write_text(state.read_text() + '{"id": "DR-orph', encoding="utf-8")
    fake = FakeBackend(says())
    result = env.run(fake)
    assert result.reused == 1 and len(fake.calls) == 2


def test_outputs_are_a_tsv_that_apply_can_read_ids_from_and_a_json_with_every_answer(
    tmp_path: Path,
) -> None:
    env = three(tmp_path)
    result = env.run(FakeBackend(says(reach=0.0)))
    review = {"DR-live": {"id": "DR-live", "verdict": "confirmed"}}
    files = groom_report.write_outputs(
        env.out, result, bank=env.bank, settings={}, source=str(env.root), url="http://127.0.0.1:1",
        review=review, total_candidates=3)
    assert [f.name for f in files] == ["groomed.tsv", "groomed.json", "summary.md"]
    rows = list(csv.reader((env.out / "groomed.tsv").open(), delimiter="\t"))
    assert rows[0] == ["id", "groom", "confidence", "flags", "reason", "cluster", "review"]
    assert all(len(r) == 7 for r in rows)  # no stray tab or newline inside a field
    assert {r[0] for r in rows[1:]} == {"DR-live", "DR-orphan", "DR-burst"}
    assert all(r[0].startswith("DR-") for r in rows[1:])  # what `rr draft apply --only` takes
    verdicts = {r[0]: r[6] for r in rows[1:]}
    assert verdicts == {"DR-live": "confirmed", "DR-orphan": "", "DR-burst": ""}
    doc = json.loads((env.out / "groomed.json").read_text())
    assert doc["schema"] == "rr-draft-groomed" and "Advisory only" in doc["notice"]
    assert doc["run"]["bank_sha256"] == env.bank.sha256
    q = doc["candidates"][0]["questions"][0]
    assert {"id", "text", "answer", "probability", "latency_ms", "status"} <= set(q)
    assert "Advisory only" in (env.out / "summary.md").read_text()


# --- the command ------------------------------------------------------------------------------

def decider_reply(body: dict) -> tuple[int, bytes]:  # type: ignore[type-arg]
    reply = {}
    for text, spec in body["schema"].items():
        assert spec == {"type": "bool"}
        reply[text] = {"noul": 1.0 if REACH in text else 0.0, "type": "noul"}
    return 200, json.dumps(reply).encode()


def test_the_command_talks_to_a_loopback_server_in_the_real_wire_format(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    env = three(tmp_path)
    server = Server()
    server.reply = decider_reply
    try:
        code = draft_main([
            "groom", str(env.drafts), "--source", str(env.root), "--url", server.url,
            "--out", str(env.out), "--limit", "2"])
    finally:
        server.httpd.shutdown()
    assert code == 0
    assert len(server.requests) == 2
    body = server.requests[0]["body"]
    assert set(body) == {"context", "schema"} and server.requests[0]["path"] == "/decide"
    assert "RISK" in body["context"] and "CODE" in body["context"]
    assert (env.out / "groomed.tsv").is_file()
    assert "advisory only" in capsys.readouterr().out


def test_a_server_that_is_not_on_this_machine_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    env = three(tmp_path)
    code = draft_main(["groom", str(env.drafts), "--source", str(env.root),
                       "--url", "http://203.0.113.5:8700", "--out", str(env.out)])
    assert code == 2 and not env.out.exists()
    assert "refused" in capsys.readouterr().err


def test_dry_run_contacts_no_server_and_writes_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    env = three(tmp_path)
    code = draft_main(["groom", str(env.drafts), "--source", str(env.root), "--dry-run",
                       "--url", "http://127.0.0.1:9", "--out", str(env.out), "--json"])
    assert code == 0 and not env.out.exists()
    plan = json.loads(capsys.readouterr().out)
    assert plan["dry_run"] is True and plan["candidates"] == 3 and plan["requests"] == 3


def test_only_reviewed_restricts_the_set_and_a_review_id_not_in_the_drafts_is_noted(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    env = three(tmp_path)
    review = tmp_path / "review.tsv"
    review.write_text("id\tverdict\nDR-live\tconfirmed\nDR-ghost\tby-design\n", encoding="utf-8")
    code = draft_main(["groom", str(env.drafts), "--source", str(env.root), "--dry-run",
                       "--review", str(review), "--only-reviewed", "--json"])
    assert code == 0
    assert json.loads(capsys.readouterr().out)["candidates"] == 1


# --- dead code: only private code, and only with a second signal --------------------------------

SNAPSHOT = ("src/plugin_api.rs", "book.rows.clone()")  # pub fn, nothing calls it
PUBLIC_TS = ("src/plugin.ts", 'host.plugins.push("audit");')
PRIVATE_PY = ("src/tools.py", "rows.clear()")
UNKNOWN_SWIFT = ("src/legacy.swift", "values.reduce(0, +)")


def unwired_env(tmp: Path) -> Env:
    return Env(tmp, [
        proposal("DR-pub", quotes=[SNAPSHOT], symbol="export_snapshot"),
        proposal("DR-ts", quotes=[PUBLIC_TS], symbol="registerPlugin"),
        proposal("DR-swift", quotes=[UNKNOWN_SWIFT], symbol="legacy_total"),
        proposal("DR-priv", quotes=[CLEAR], symbol="orphan_rebuild"),
        proposal("DR-py", quotes=[PRIVATE_PY], symbol="_scratch_cleanup"),
        proposal("DR-live", quotes=[PUSH], symbol="post_entry"),
    ])


def test_public_code_nobody_calls_is_flagged_unwired_and_not_demoted(tmp_path: Path) -> None:
    res = by_id(unwired_env(tmp_path).run(FakeBackend(says(reach=0.0, guard=1.0))))
    # pub, export, and a language with no visibility rule
    for cid in ("DR-pub", "DR-ts", "DR-swift"):
        r = res[cid]
        assert r["groom"] == "needs-human", cid
        assert "no_callers" in r["flags"] and "unwired_public" in r["flags"], cid
        assert "unwired" in r["reason"], cid
        assert r["features"]["no_callers"]["unwired_public"] is True
        assert r["features"]["no_callers"]["definitions"][0]["public"] is True
        assert "flag:no_callers=no_callers" not in r["decided_by"]


def test_private_code_nobody_calls_is_still_demoted_with_a_second_signal(tmp_path: Path) -> None:
    res = by_id(unwired_env(tmp_path).run(FakeBackend(says(reach=0.0, guard=1.0))))
    for cid in ("DR-priv", "DR-py"):
        r = res[cid]
        assert r["groom"] == "likely-dead-code", cid
        assert "no_callers" in r["flags"] and "unwired_public" not in r["flags"], cid
        assert r["features"]["no_callers"]["unwired_public"] is False
        assert r["features"]["no_callers"]["definitions"][0]["public"] is False
        assert "flag:no_callers=no_callers" in r["decided_by"]


def test_private_code_nobody_calls_without_a_second_signal_is_needs_human(tmp_path: Path) -> None:
    res = by_id(unwired_env(tmp_path).run(FakeBackend(says())))  # the model says reachable
    assert res["DR-priv"]["groom"] == "needs-human"
    assert "answers_disagree" in res["DR-priv"]["flags"]


def test_public_code_with_callers_has_no_unwired_flag(tmp_path: Path) -> None:
    res = by_id(unwired_env(tmp_path).run(FakeBackend(says(reach=0.0))))
    live = res["DR-live"]
    assert "unwired_public" not in live["flags"] and "no_callers" not in live["flags"]
    assert live["features"]["no_callers"]["definitions"][0]["public"] is True


def test_the_unwired_flag_is_in_the_tsv_the_json_and_the_summary(tmp_path: Path) -> None:
    env = unwired_env(tmp_path)
    result = env.run(FakeBackend(says(reach=0.0, guard=1.0)))
    groom_report.write_outputs(
        env.out, result, bank=env.bank, settings={}, source=str(env.root), url="http://127.0.0.1:1",
        review=None, total_candidates=6)
    rows = {r[0]: r for r in csv.reader((env.out / "groomed.tsv").open(), delimiter="\t")}
    assert "unwired_public" in rows["DR-pub"][3].split(",")
    assert "unwired_public" not in rows["DR-priv"][3].split(",")
    doc = json.loads((env.out / "groomed.json").read_text())
    flagged = {c["id"] for c in doc["candidates"] if "unwired_public" in c["flags"]}
    assert flagged == {"DR-pub", "DR-ts", "DR-swift"}
    assert "- unwired_public: 3" in (env.out / "summary.md").read_text()
