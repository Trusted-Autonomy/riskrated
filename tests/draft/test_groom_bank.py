"""The groom question bank: the shipped file loads, and a bad file is refused with a reason."""

from __future__ import annotations

from pathlib import Path

import pytest

from riskrated.draft.groom_bank import SIGNALS, load_bank
from riskrated.draft.model import DraftError

HEAD = "schema: rr-groom-bank\nversion: 1\nquestions:\n"
GOOD_Q = """\
  - id: only_one
    text: Does the CODE check the input?
    schema: yesno
    evidence: [candidate, snippet]
    categories: ["*"]
    signal: {"yes": mitigated, "no": not_mitigated}
"""


def bank_file(tmp_path: Path, body: str) -> Path:
    p = tmp_path / "bank.yaml"
    p.write_text(HEAD + body, encoding="utf-8")
    return p


def test_shipped_bank_loads_and_every_signal_it_uses_is_known() -> None:
    bank = load_bank()
    assert len(bank.questions) >= 5
    for q in bank.questions:
        assert set(q.signal.values()) <= set(SIGNALS)
        assert q.schema.kind == "bool"
    assert [q.id for q in bank.for_domain("FIN", pairwise=True)] == ["same_risk_as"]
    ids = {q.id for q in bank.for_domain("FIN", pairwise=False)}
    assert "amount_agent_controlled" in ids and "crosses_trust_boundary" not in ids
    assert "crosses_trust_boundary" in {q.id for q in bank.for_domain("SEC", pairwise=False)}


def test_a_custom_bank_replaces_the_shipped_one(tmp_path: Path) -> None:
    bank = load_bank(bank_file(tmp_path, GOOD_Q))
    assert [q.id for q in bank.questions] == ["only_one"]
    assert load_bank(bank_file(tmp_path, GOOD_Q)).sha256 == bank.sha256
    assert bank.sha256 != load_bank().sha256


@pytest.mark.parametrize("edit,message", [
    (lambda s: s.replace("{\"yes\": mitigated", "{\"yes\": made_up_signal"), "unknown signal"),
    (lambda s: s.replace("schema: yesno", "schema: maybe"), "schema"),
    (lambda s: s.replace("[candidate, snippet]", "[candidate, nowhere]"), "evidence"),
    (lambda s: s.replace("[candidate, snippet]", "[snippet]"), "candidate"),
    (lambda s: s.replace('["*"]', "[sec]"), "categor"),
    (lambda s: s + "    extra: 1\n", "unknown key"),
    (lambda s: s + s.replace("only_one", "two"), "duplicate question"),
])
def test_bad_banks_are_refused_with_a_reason(tmp_path: Path, edit, message: str) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(DraftError, match=message):
        load_bank(bank_file(tmp_path, edit(GOOD_Q)))


def test_two_questions_with_the_same_text_are_refused(tmp_path: Path) -> None:
    # the server keys its reply by question text, so equal texts could not be told apart
    second = GOOD_Q.replace("only_one", "two")
    with pytest.raises(DraftError, match="duplicate question"):
        load_bank(bank_file(tmp_path, GOOD_Q + second))


def test_a_pairwise_question_must_cite_the_other_candidate(tmp_path: Path) -> None:
    body = GOOD_Q + "    pairwise: true\n"
    with pytest.raises(DraftError, match="pair"):
        load_bank(bank_file(tmp_path, body))


def test_wrong_file_type_and_missing_file_are_refused(tmp_path: Path) -> None:
    p = tmp_path / "x.yaml"
    p.write_text("schema: something-else\nversion: 1\nquestions: []\n", encoding="utf-8")
    with pytest.raises(DraftError, match="rr-groom-bank"):
        load_bank(p)
    with pytest.raises(DraftError, match="cannot read"):
        load_bank(tmp_path / "absent.yaml")
