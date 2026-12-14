"""The optional TypedAsk domain check. Every test talks to a fake Decider written here, on
127.0.0.1, speaking the wire format of the real server (checked live once, by hand). No test needs
a real server."""

from __future__ import annotations

import json
import threading
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from riskrated.draft.cli import main as draft_main
from riskrated.draft.domaincheck import (
    QUESTION_CHOICE,
    CheckSettings,
    check_proposals,
    make_backend,
    question_yesno,
)
from riskrated.draft.evaluate import evaluate
from riskrated.draft.model import DraftError

from ..conftest import MakeProject, good_row
from .test_cli_flow import BILLING, GOOD
from .test_domains import _doc, _run

Reply = tuple[int, bytes]


def _choice(picked: str, options: list[str]) -> dict[str, Any]:
    rest = [o for o in options if o != picked]
    probs = {picked: 0.7, **{o: round(0.3 / len(rest), 4) for o in rest}}
    return {"choice": picked, "confidence": 0.7, "type": "choice", "probabilities": probs}


class FakeDecider:
    """A Decider on loopback. `says` is the domain it believes in; replies follow the wire
    format (decider/serve.py): `{question: {"choice", "confidence", "type", "probabilities"}}` for a
    choice, `{question: {"noul": p, "type": "noul"}}` for a bool."""

    def __init__(self, says: str = "FIN") -> None:
        self.says = says
        self.requests: list[dict[str, Any]] = []
        self.override: Callable[[dict[str, Any]], Reply] | None = None
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))))
                owner.requests.append({"path": self.path, "body": body})
                status, payload = owner.reply(body)
                self.send_response(status)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args: object) -> None:
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def reply(self, body: dict[str, Any]) -> Reply:
        if self.override is not None:
            return self.override(body)
        ((question, spec),) = body["schema"].items()
        if spec["type"] == "choice":
            assert self.says in spec["options"]
            return 200, json.dumps({question: _choice(self.says, spec["options"])}).encode()
        yes = question == question_yesno(self.says)
        p = 0.9 if yes else 0.1
        return 200, json.dumps({question: {"noul": p, "type": "noul"}}).encode()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def decider() -> Iterator[FakeDecider]:
    d = FakeDecider()
    yield d
    d.close()


def _project(make_project: MakeProject) -> Path:
    cfg = make_project([good_row(id="FIN-01"), good_row(id="SEC-01", domain="SEC")])
    (cfg.parent / "app" / "billing.py").write_text(BILLING, encoding="utf-8")
    return cfg.parent


def _checked_run(root: Path, url: str, *extra: str) -> int:
    return _run(root, [GOOD], "--domain-check", *extra, "--typedask-url", url)


# --- off by default, bounded ---------------------------------------------------------------


def test_the_check_is_off_unless_asked_for(
    make_project: MakeProject, decider: FakeDecider
) -> None:
    root = _project(make_project)
    assert _run(root, [GOOD]) == 0
    assert decider.requests == []
    [p] = _doc(root)["proposals"]
    assert "domain_check" not in p and "domain_check" not in _doc(root)


def test_a_non_loopback_url_is_refused_before_any_request(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _project(make_project)
    assert _checked_run(root, "http://10.0.0.5:8700") != 0
    assert "domain check: the Decider URL 'http://10.0.0.5:8700' is refused" in (
        capsys.readouterr().err)
    with pytest.raises(DraftError):
        make_backend(CheckSettings(url="https://127.0.0.1:8700"))
    assert not (root / ".riskrated" / "drafts").exists()  # refused before any model request


# --- choice form: agree, disagree -----------------------------------------------------------


def test_choice_agreement_is_recorded_next_to_the_models_domain(
    make_project: MakeProject, decider: FakeDecider
) -> None:
    root = _project(make_project)
    decider.says = "FIN"
    assert _checked_run(root, decider.url) == 0
    doc = _doc(root)
    [p] = doc["proposals"]
    assert p["domain"] == "FIN"
    check = p["domain_check"]
    assert check["via"] == "typedask" and check["form"] == "choice"
    assert check["answer"] == "FIN" and check["agrees"] is True and check["status"] == "answered"
    assert check["question"] == QUESTION_CHOICE and check["model_domain"] == "FIN"
    assert doc["domain_check"]["advisory"] is True
    assert doc["domain_check"]["wire_format_verified_against_real_server"] is True
    [req] = decider.requests
    assert req["path"] == "/decide"
    ((question, spec),) = req["body"]["schema"].items()
    assert question == QUESTION_CHOICE
    assert spec == {"type": "choice", "options": ["FIN", "SEC"]}  # the closed set, as options
    context = req["body"]["context"]
    assert "- FIN: " in context and "- SEC: " in context  # the definitions go in the context
    assert "Risk: " in context and "billing.py" not in context  # no source file is sent


def test_choice_disagreement_flags_but_never_changes_the_domain(
    make_project: MakeProject, decider: FakeDecider, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _project(make_project)
    decider.says = "SEC"
    assert _checked_run(root, decider.url) == 0  # disagreement is not a failure
    out = capsys.readouterr().out
    assert "1 disagree" in out and "model says FIN, the check says SEC" in out
    doc = _doc(root)
    [p] = doc["proposals"]
    assert p["domain"] == "FIN" and p["draft_row"]["domain"] == "FIN"
    assert p["suggested_id"].startswith("FIN-")  # the id still follows the model's domain
    assert p["domain_check"]["agrees"] is False and p["domain_check"]["answer"] == "SEC"
    assert draft_main(["show", str(root / ".riskrated" / "drafts")]) == 0
    shown = capsys.readouterr().out
    assert "DISAGREES (answered SEC)" in shown and "domain FIN is unchanged" in shown.replace(
        "model's domain FIN", "domain FIN")


# --- yes/no form ---------------------------------------------------------------------------


def test_yesno_form_asks_the_question_naming_the_domain(
    make_project: MakeProject, decider: FakeDecider
) -> None:
    root = _project(make_project)
    decider.says = "FIN"
    assert _checked_run(root, decider.url, "yesno") == 0
    [p] = _doc(root)["proposals"]
    check = p["domain_check"]
    assert check["form"] == "yesno" and check["answer"] is True and check["agrees"] is True
    assert check["question"] == "Is FIN the correct domain for this risk?"
    ((question, spec),) = decider.requests[0]["body"]["schema"].items()
    assert question == "Is FIN the correct domain for this risk?" and spec == {"type": "bool"}


def test_yesno_no_is_a_disagreement(
    make_project: MakeProject, decider: FakeDecider, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _project(make_project)
    decider.says = "SEC"
    assert _checked_run(root, decider.url, "yesno") == 0
    [p] = _doc(root)["proposals"]
    assert p["domain_check"]["answer"] is False and p["domain_check"]["agrees"] is False
    assert p["domain"] == "FIN"
    capsys.readouterr()
    assert draft_main(["show", str(root / ".riskrated" / "drafts")]) == 0
    assert "DISAGREES" in capsys.readouterr().out


# --- unavailable and invalid answers --------------------------------------------------------


def test_an_unreachable_server_is_recorded_not_hidden_and_exits_1(
    make_project: MakeProject, decider: FakeDecider, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _project(make_project)
    url = decider.url
    decider.close()  # nothing listens on this loopback port any more
    assert _checked_run(root, url) == 1
    assert "domain check FAILED" in capsys.readouterr().err
    doc = _doc(root)
    [p] = doc["proposals"]  # the drafts are still written
    assert p["domain"] == "FIN"
    assert p["domain_check"]["status"] == "unavailable" and p["domain_check"]["agrees"] is None
    assert p["domain_check"]["answer"] is None and p["domain_check"]["error"]


def test_after_one_failure_the_rest_are_not_asked() -> None:
    d = FakeDecider()
    d.close()
    doc = _two_proposal_doc()
    summary = check_proposals(doc, make_backend(CheckSettings(url=d.url, timeout_seconds=2)),
                              CheckSettings(url=d.url, timeout_seconds=2))
    assert summary.unavailable == 2 and summary.asked == 0 and summary.aborted
    first, second = (p["domain_check"] for p in doc["proposals"])
    assert first["status"] == second["status"] == "unavailable"
    assert second["error"].startswith("not asked")


def test_an_answer_outside_the_closed_set_is_rejected_not_coerced(
    make_project: MakeProject, decider: FakeDecider
) -> None:
    root = _project(make_project)
    decider.override = lambda body: (
        200, json.dumps({QUESTION_CHOICE: _choice("LEGAL", ["LEGAL"])}).encode())
    assert _checked_run(root, decider.url) == 0
    [p] = _doc(root)["proposals"]
    check = p["domain_check"]
    assert check["status"] == "protocol_error" and check["agrees"] is None
    assert check["answer"] is None and "rejected" in check["error"]
    assert p["domain"] == "FIN"


# --- the standalone command ------------------------------------------------------------------


def test_standalone_check_updates_an_existing_run_and_refuses_to_redo_silently(
    make_project: MakeProject, decider: FakeDecider, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _project(make_project)
    assert _run(root, [GOOD]) == 0
    drafts = root / ".riskrated" / "drafts"
    decider.says = "SEC"
    capsys.readouterr()
    assert draft_main(["domain-check", str(drafts), "--typedask-url", decider.url]) == 1
    assert "1 disagree" in capsys.readouterr().out  # disagreement exits 1 here
    [p] = _doc(root)["proposals"]
    assert p["domain_check"]["agrees"] is False
    assert len(decider.requests) == 1
    assert draft_main(["domain-check", str(drafts), "--typedask-url", decider.url]) == 0
    assert len(decider.requests) == 1  # already checked: skipped, not asked again
    decider.says = "FIN"
    assert draft_main(["domain-check", str(drafts), "--redo", "--typedask-url", decider.url]) == 0
    assert _doc(root)["proposals"][0]["domain_check"]["agrees"] is True


def test_standalone_dry_run_sends_nothing(
    make_project: MakeProject, decider: FakeDecider, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _project(make_project)
    assert _run(root, [GOOD]) == 0
    capsys.readouterr()
    assert draft_main(["domain-check", str(root / ".riskrated" / "drafts"), "--dry-run",
                       "--form", "yesno", "--typedask-url", decider.url]) == 0
    assert "Is FIN the correct domain for this risk?" in capsys.readouterr().out
    assert decider.requests == []


def test_a_file_from_before_domains_cannot_be_checked() -> None:
    doc = _two_proposal_doc()
    del doc["domains"]
    d = FakeDecider()
    try:
        with pytest.raises(DraftError, match="no `domains`"):
            check_proposals(doc, make_backend(CheckSettings(url=d.url)), CheckSettings(url=d.url))
    finally:
        d.close()


# --- eval stats -----------------------------------------------------------------------------


def _two_proposal_doc() -> dict[str, Any]:
    def prop(pid: str, domain: str) -> dict[str, Any]:
        return {
            "id": pid, "domain": domain, "mechanism": "m", "outcome": "o",
            "draft_row": {"description": f"{pid} title. Harm: h"},
        }
    return {
        "domains": {"source": "default", "domains": [
            {"id": "FIN", "definition": "Money."}, {"id": "SEC", "definition": "Access."}]},
        "proposals": [prop("DR-1", "FIN"), prop("DR-2", "SEC")],
    }


def _eval(docs: list[dict[str, Any]], tmp_path: Path) -> Any:
    gold = tmp_path / "gold.yaml"
    gold.write_text(json.dumps([good_row(id="FIN-01", implementation=["a.py"])]), encoding="utf-8")
    return evaluate(docs, gold, thresholds={"agreement_min": 0}, thresholds_sha256="0" * 64,
                    labels={}, raters=1)


def _with_impl(doc: dict[str, Any]) -> dict[str, Any]:
    for p in doc["proposals"]:
        p["draft_row"]["implementation"] = ["x.py"]
    doc["rejected"] = []
    return doc


def test_eval_reports_the_agreement_rate_and_lists_disagreements(
    decider: FakeDecider, tmp_path: Path
) -> None:
    doc = _two_proposal_doc()
    decider.says = "FIN"
    settings = CheckSettings(url=decider.url)
    summary = check_proposals(doc, make_backend(settings), settings)
    assert (summary.asked, summary.agreed, summary.disagreed) == (2, 1, 1)
    assert summary.disagreements == [("DR-2", "SEC", "FIN")]
    report = _eval([_with_impl(doc)], tmp_path)
    dc = report.domain_check
    assert dc is not None
    assert (dc.answered, dc.agreed, dc.disagreed, dc.value) == (2, 1, 1, 0.5)
    assert dc.disagreements[0]["draft"] == "DR-2"
    data = report.to_dict()["domain_check"]
    assert data["value"] == 0.5 and "not that the domain is right" in data["caveat"]
    text = report.render()
    assert "agrees with the model on 1 of 2 answered (0.500" in text
    assert "DR-2: model says SEC; check (choice) answered FIN" in text


def test_eval_without_a_check_has_no_domain_check_block(tmp_path: Path) -> None:
    report = _eval([_with_impl(_two_proposal_doc())], tmp_path)
    assert report.domain_check is None and report.to_dict()["domain_check"] is None
    assert "domain check" not in report.render()


def test_eval_counts_unavailable_and_unchecked_and_never_fails_on_them() -> None:
    doc = _two_proposal_doc()
    doc["proposals"][0]["domain_check"] = {
        "via": "typedask", "form": "choice", "status": "unavailable", "agrees": None,
        "answer": None, "error": "down"}
    from riskrated.draft.evaluate import _domain_check_stats
    stats = _domain_check_stats(doc["proposals"])
    assert stats is not None
    assert (stats.unavailable, stats.unchecked, stats.answered, stats.value) == (1, 1, 0, None)
