"""`rr draft` end to end with the file provider: no network, no real model."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from riskrated.cli import EXIT_OK, main
from riskrated.draft.cli import main as draft_main
from riskrated.standards.yamlio import load_strict_yaml

from ..conftest import MakeProject

BILLING = '''\
def charge(user, amount, balance):
    if amount > balance:
        raise ValueError("insufficient funds")
    balance -= amount
    return balance
'''

GOOD = {
    "title": "Charge can be applied without an authorization check",
    "outcome": "financial-loss",
    "domain": "FIN",
    "domain_reason": "money is deducted from a balance",
    "mechanism": "charge deducts the amount for any caller; only the balance is checked.",
    "damage": "A user can be charged by someone who is not that user.",
    "implementation": [{"path": "app/billing.py", "symbol": "charge"}],
    "quotes": [{"path": "app/billing.py", "text": "balance -= amount"}],
    "suggested": {"impact_class": "I3", "likelihood": 3, "rationale": "money moves"},
    "confidence": "low",
    "assumptions": ["the caller is not checked elsewhere"],
}
INVENTED_QUOTE = {**GOOD, "title": "Another risk", "quotes": [
    {"path": "app/billing.py", "text": "refund_everyone(user)  # not in the file"}]}


def _project(make_project: MakeProject) -> Path:
    cfg = make_project()
    (cfg.parent / "app" / "billing.py").write_text(BILLING, encoding="utf-8")
    return cfg.parent


def _responses(root: Path, drafts: list[dict], model: str = "test-model-1") -> Path:
    d = root / "responses"
    d.mkdir()
    (d / "default.json").write_text(
        json.dumps({"_model": model, "drafts": drafts, "open_questions": ["who may charge?"]}),
        encoding="utf-8")
    return d


def _run(root: Path, responses: Path, *extra: str) -> int:
    return draft_main(["run", str(root), "--provider", "file", "--responses", str(responses),
                       "--allow", "app/**", "--component", "app", *extra])


def test_dry_run_sends_nothing_and_lists_files(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _project(make_project)
    assert _run(root, _responses(root, [GOOD]), "--dry-run") == 0
    out = capsys.readouterr().out
    assert "send app/billing.py" in out and "Nothing was sent" in out
    assert not (root / ".riskrated" / "drafts").exists()
    assert not (root / ".riskrated" / "llm-log").exists()


def test_run_writes_proposals_with_null_ratings_and_logs_rejections(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _project(make_project)
    assert _run(root, _responses(root, [GOOD, INVENTED_QUOTE])) == 0
    path = next((root / ".riskrated" / "drafts").glob("*/register-proposals.yaml"))
    doc = load_strict_yaml(path)
    assert doc["schema"] == "rr-draft-proposals" and doc["evidence_status"] == "not-evidence"
    [p] = doc["proposals"]
    assert p["status"] == "proposed" and p["evidence_status"] == "not-evidence"
    assert p["draft_row"]["impact_class"] is None and p["draft_row"]["likelihood"] is None
    assert p["quotes"][0]["line"] == 4  # located by the tool, not claimed by the model
    assert doc["run"]["model_ids"] == ["test-model-1"]
    [rej] = doc["rejected"]
    assert "quote" in " ".join(rej["reasons"])
    capsys.readouterr()
    assert draft_main(["show", str(root / ".riskrated" / "drafts")]) == 0
    hidden = capsys.readouterr().out
    assert "suggested:" not in hidden and "PROPOSED" in hidden
    assert draft_main(["show", str(path.parent), "--reveal"]) == 0
    assert "suggested: impact I3, likelihood 3" in capsys.readouterr().out
    assert list((root / ".riskrated" / "llm-log").glob("*/*.json"))


def test_nothing_is_sent_without_a_grant(make_project: MakeProject) -> None:
    root = _project(make_project)
    assert draft_main(["run", str(root)]) == 2


def test_denied_file_is_never_sent(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _project(make_project)
    (root / "app" / "id_rsa_loader.py").write_text('KEY = "x"\n', encoding="utf-8")
    assert _run(root, _responses(root, [GOOD]), "--dry-run") == 0
    out = capsys.readouterr().out
    assert "send app/billing.py" in out and "send app/id_rsa_loader.py" not in out


def test_model_failure_is_reported_not_swallowed(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _project(make_project)
    empty = root / "responses"
    empty.mkdir()
    assert _run(root, empty) == 2
    assert "FAILED identify:app" in capsys.readouterr().err


def test_drafts_do_not_change_any_gate_result(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _project(make_project)
    cfg = root / "riskrated.toml"
    assert main(["run", "--config", str(cfg)]) == EXIT_OK
    capsys.readouterr()
    before = [main(["check", "coverage", "--config", str(cfg)]), capsys.readouterr().out]
    register_before = (root / "register.yaml").read_bytes()
    assert _run(root, _responses(root, [GOOD])) == 0
    capsys.readouterr()
    after = [main(["check", "coverage", "--config", str(cfg)]), capsys.readouterr().out]
    assert before == after
    assert (root / "register.yaml").read_bytes() == register_before


def test_skill_route_validates_and_records_a_claimed_model(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _project(make_project)
    facts = root / "facts.json"
    assert draft_main(["facts", str(root), "--out", str(facts)]) == 0
    answer = root / "answer.json"
    answer.write_text(json.dumps({"drafts": [GOOD]}), encoding="utf-8")
    args = ["--facts", str(facts), "--root", str(root)]
    assert draft_main(["validate", str(answer), *args]) == 0
    assert draft_main(["import", str(answer), *args, "--model-id", "agent-x"]) == 0
    doc = load_strict_yaml(next((root / ".riskrated" / "drafts").glob("*/register-proposals.yaml")))
    assert doc["run"]["model_claimed_by_host"] is True and doc["run"]["provider"] == "agent-skill"
    bad = root / "bad.json"
    bad.write_text(json.dumps({"drafts": [INVENTED_QUOTE]}), encoding="utf-8")
    assert draft_main(["validate", str(bad), *args]) == 1


def test_eval_refuses_without_thresholds(make_project: MakeProject) -> None:
    root = _project(make_project)
    assert _run(root, _responses(root, [GOOD])) == 0
    runs = next((root / ".riskrated" / "drafts").iterdir())
    assert draft_main(["eval", "--gold", str(root / "register.yaml"), "--drafts", str(runs)]) == 2


def test_languages_lists_each_language_once_with_its_note(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _project(make_project)
    assert draft_main(["languages", str(root)]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].split() == ["language", "files", "lines", "support"]
    assert lines[1].split()[:1] == ["python"] and lines[1].split()[-1] == "decisions"
    assert not any(len(line.strip()) == 1 for line in lines)  # a note is text, not characters


def test_dry_run_and_plan_show_what_was_redacted_per_file_by_kind(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _project(make_project)
    (root / "app" / "patient.py").write_text(
        'PATIENT = {"dob": "1990-01-02", "mrn": "00123456"}\n'
        "CONTACT = 'jane@example.org'\n\n\ndef lookup(pid):\n    return PATIENT\n",
        encoding="utf-8",
    )
    assert _run(root, _responses(root, [GOOD]), "--dry-run") == 0
    out = capsys.readouterr().out
    assert "send app/patient.py lines 1-6  (redacted: dob 1, email 1, mrn 1)" in out
    assert "send app/billing.py lines" in out and "billing.py lines 1-5  (redacted" not in out
    assert "app/patient.py: dob 1, email 1, mrn 1" in out
    assert "1990-01-02" not in out and "00123456" not in out

    assert draft_main(["plan", str(root), "--allow", "app/**", "--component", "app"]) == 0
    plan_out = capsys.readouterr().out
    assert "Redacted before sending: 3 value(s) in 1 file(s):" in plan_out
    assert "app/patient.py: dob 1, email 1, mrn 1" in plan_out
