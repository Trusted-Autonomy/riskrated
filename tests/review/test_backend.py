"""Backends: loopback-only refusal, and the Decider client against a local server speaking the
documented wire format (no network beyond 127.0.0.1)."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from riskrated.errors import ConfigError
from riskrated.review.backend import (
    MAX_RESPONSE_BYTES,
    BackendProtocolError,
    BackendUnavailable,
    DeciderBackend,
    FixtureBackend,
)
from riskrated.review.questions import QUESTIONS
from riskrated.review.settings import validate_loopback_url

BOOL_Q = QUESTIONS[0]
CHOICE_Q = QUESTIONS[1]

Reply = tuple[int, bytes] | tuple[int, bytes, float]


class Server:
    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.reply: Callable[[dict[str, Any]], Reply] = lambda body: (200, b"{}")
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length))
                owner.requests.append({"path": self.path, "body": body})
                status, payload, *delay = owner.reply(body)
                if delay:
                    time.sleep(delay[0])
                try:
                    self.send_response(status)
                    if status == 302:
                        self.send_header("Location", "http://evil.example/decide")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def log_message(self, *args: object) -> None:
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def server() -> Iterator[Server]:
    s = Server()
    yield s
    s.close()


def decider(server: Server, timeout: float = 5.0) -> DeciderBackend:
    return DeciderBackend(server.url, timeout, "lab-model")


# ---- loopback only

@pytest.mark.parametrize(
    "url", ["http://127.0.0.1:8700", "http://localhost:8700", "http://[::1]:8700/"]
)
def test_loopback_urls_are_accepted(url: str) -> None:
    assert validate_loopback_url(url) == url


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost.evil.com:8700",
        "http://127.0.0.1.evil.com:8700",
        "http://user@evil/",
        "http://user@localhost:8700/",
        "http://evil.com@127.0.0.1:8700/",
        "http://10.0.0.5:8700",
        "http://0.0.0.0:8700",
        "https://127.0.0.1:8700",
        "ftp://127.0.0.1",
        "http://127.0.0.1:notaport",
        "127.0.0.1:8700",
        "",
    ],
)
def test_anything_not_plain_http_to_loopback_is_refused_with_a_reason(url: str) -> None:
    with pytest.raises(ConfigError) as err:
        validate_loopback_url(url)
    assert "[review].url" in str(err.value) and "set [review].url" in str(err.value)


def test_the_decider_backend_refuses_a_remote_url_itself() -> None:
    with pytest.raises(ConfigError):
        DeciderBackend("http://localhost.evil.com:8700", 5.0)


def _choice_cell(choice: str, **override: Any) -> dict[str, Any]:
    """One choice answer as the real server writes it: keyed by the question text, with `type`
    and a probability per option (decider/serve.py `_format_decide`)."""
    cell: dict[str, Any] = {
        "choice": choice, "confidence": 0.6, "type": "choice",
        "probabilities": {"asserts_outcome": 0.3, "asserts_weak": 0.6,
                          "no_meaningful_assertion": 0.1},
    }
    cell.update(override)
    return cell


# ---- wire format

def test_a_bool_question_is_posted_in_the_documented_shape_and_a_high_p_means_yes(
    server: Server,
) -> None:
    server.reply = lambda body: (
        200, json.dumps({BOOL_Q.text: {"noul": 0.8, "type": "noul"}}).encode()
    )
    answer = decider(server).ask(BOOL_Q.text, "ctx text", BOOL_Q.schema)
    sent = server.requests[0]
    assert sent["path"] == "/decide"
    assert sent["body"] == {"context": "ctx text", "schema": {BOOL_Q.text: {"type": "bool"}}}
    assert answer.result is True and answer.confidence == 0.8
    assert answer.model_id == "decider:lab-model" and answer.latency_ms >= 0


@pytest.mark.parametrize(("p", "result", "confidence"), [(0.2, False, 0.8), (0.5, False, 0.5),
                                                          (1.0, True, 1.0), (0.0, False, 1.0)])
def test_bool_confidence_is_p_above_half_else_one_minus_p(
    server: Server, p: float, result: bool, confidence: float
) -> None:
    server.reply = lambda body: (
        200, json.dumps({BOOL_Q.text: {"noul": p, "type": "noul"}}).encode()
    )
    answer = decider(server).ask(BOOL_Q.text, "c", BOOL_Q.schema)
    assert (answer.result, round(answer.confidence, 6)) == (result, confidence)


def test_a_choice_question_posts_its_options_and_returns_the_choice(server: Server) -> None:
    server.reply = lambda body: (
        200, json.dumps({CHOICE_Q.text: _choice_cell("asserts_weak")}).encode()
    )
    answer = decider(server).ask(CHOICE_Q.text, "c", CHOICE_Q.schema)
    assert server.requests[0]["body"]["schema"] == {
        CHOICE_Q.text: {"type": "choice", "options": list(CHOICE_Q.schema.options)}
    }
    assert (answer.result, answer.confidence) == ("asserts_weak", 0.6)
    assert answer.probabilities == {
        "asserts_outcome": 0.3, "asserts_weak": 0.6, "no_meaningful_assertion": 0.1
    }


def test_a_bool_answer_carries_both_probabilities(server: Server) -> None:
    server.reply = lambda body: (
        200, json.dumps({BOOL_Q.text: {"noul": 0.75, "type": "noul"}}).encode()
    )
    answer = decider(server).ask(BOOL_Q.text, "c", BOOL_Q.schema)
    assert answer.probabilities == {"yes": 0.75, "no": 0.25}


# ---- strict validation: an answer that does not match is an error, never coerced

@pytest.mark.parametrize(
    "payload",
    [
        b"not json at all",
        b"[1, 2]",
        b"{}",
        json.dumps({"other question": {"noul": 0.9, "type": "noul"}}).encode(),
        json.dumps({BOOL_Q.text: {"noul": 0.9}}).encode(),
        json.dumps({BOOL_Q.text: {"noul": "0.9", "type": "noul"}}).encode(),
        json.dumps({BOOL_Q.text: {"noul": 1.5, "type": "noul"}}).encode(),
        json.dumps({BOOL_Q.text: {"noul": True, "type": "noul"}}).encode(),
        json.dumps({BOOL_Q.text: {"noul": 0.9, "type": "noul"}, "extra": 1}).encode(),
        json.dumps({BOOL_Q.text: True}).encode(),
    ],
)
def test_malformed_or_wrong_schema_bool_answers_are_rejected(
    server: Server, payload: bytes
) -> None:
    server.reply = lambda body: (200, payload)
    with pytest.raises(BackendProtocolError):
        decider(server).ask(BOOL_Q.text, "c", BOOL_Q.schema)


@pytest.mark.parametrize(
    "doc",
    [
        {CHOICE_Q.text: _choice_cell("great")},                              # not an option
        {CHOICE_Q.text: _choice_cell("asserts_weak", confidence=1.2)},       # out of range
        {CHOICE_Q.text: _choice_cell("asserts_weak", confidence="high")},    # wrong type
        {CHOICE_Q.text: _choice_cell(True)},
        {CHOICE_Q.text: _choice_cell("asserts_weak", type="noul")},
        {CHOICE_Q.text: _choice_cell("asserts_weak", probabilities={"made_up": 1.0})},
        {CHOICE_Q.text: _choice_cell("asserts_weak", probabilities=[0.1])},
        {"another question": _choice_cell("asserts_weak")},                  # wrong key
        {"choice": "asserts_weak", "confidence": 0.6},                       # the old flat shape
        {CHOICE_Q.text: {"choice": "asserts_weak", "confidence": 0.6, "type": "choice"}},
        {BOOL_Q.text: {"noul": 0.9, "type": "noul"}},      # a bool-shaped answer to a choice
    ],
)
def test_wrong_choice_answers_are_rejected(server: Server, doc: dict[str, Any]) -> None:
    server.reply = lambda body: (200, json.dumps(doc).encode())
    with pytest.raises(BackendProtocolError):
        decider(server).ask(CHOICE_Q.text, "c", CHOICE_Q.schema)


def test_an_oversized_response_is_rejected_without_being_parsed(server: Server) -> None:
    server.reply = lambda body: (200, b" " * (MAX_RESPONSE_BYTES + 10))
    with pytest.raises(BackendProtocolError, match="larger than"):
        decider(server).ask(BOOL_Q.text, "c", BOOL_Q.schema)


# ---- failures that mean "nothing was decided"

def test_a_slow_server_is_a_timeout_that_says_what_was_attempted(server: Server) -> None:
    server.reply = lambda body: (200, b"{}", 1.5)
    with pytest.raises(BackendUnavailable) as err:
        decider(server, timeout=0.3).ask(BOOL_Q.text, "c", BOOL_Q.schema)
    text = str(err.value)
    assert "relevance" in text and server.url in text and "timeout 0.3s" in text


def test_a_server_that_is_down_is_unavailable_with_advice() -> None:
    backend = DeciderBackend("http://127.0.0.1:1", 2.0)
    with pytest.raises(BackendUnavailable, match="start the local Decider server"):
        backend.ask(BOOL_Q.text, "c", BOOL_Q.schema)


def test_an_http_error_is_unavailable(server: Server) -> None:
    server.reply = lambda body: (500, b"boom")
    with pytest.raises(BackendUnavailable, match="HTTP 500"):
        decider(server).ask(BOOL_Q.text, "c", BOOL_Q.schema)


def test_a_redirect_is_not_followed_so_context_cannot_leave_the_machine(server: Server) -> None:
    server.reply = lambda body: (302, b"")
    with pytest.raises(BackendUnavailable):
        decider(server).ask(BOOL_Q.text, "c", BOOL_Q.schema)
    assert len(server.requests) == 1  # no second request was made anywhere we can see


def test_there_are_no_retries_that_hide_a_failure(server: Server) -> None:
    server.reply = lambda body: (500, b"boom")
    with pytest.raises(BackendUnavailable):
        decider(server).ask(BOOL_Q.text, "c", BOOL_Q.schema)
    assert len(server.requests) == 1


# ---- fixture backend

def test_the_fixture_backend_is_labelled_as_a_fixture_and_is_deterministic() -> None:
    a = FixtureBackend(model_label="x").ask("q", "c", BOOL_Q.schema)
    b = FixtureBackend(model_label="x").ask("q", "c", BOOL_Q.schema)
    assert a == b and a.model_id.startswith("fixture:")


# ---- several questions about one context in one request (used by `rr draft groom`)

def test_ask_many_sends_one_request_and_maps_each_cell_to_its_question(server: Server) -> None:
    server.reply = lambda body: (200, json.dumps({
        BOOL_Q.text: {"noul": 0.9, "type": "noul"},
        CHOICE_Q.text: _choice_cell("asserts_weak"),
    }).encode())
    out = decider(server).ask_many("ctx", [(BOOL_Q.text, BOOL_Q.schema),
                                           (CHOICE_Q.text, CHOICE_Q.schema)])
    assert len(server.requests) == 1
    assert set(server.requests[0]["body"]["schema"]) == {BOOL_Q.text, CHOICE_Q.text}
    first, second = out
    assert first.result is True and second.result == "asserts_weak"  # type: ignore[union-attr]
    assert first.latency_ms == second.latency_ms  # type: ignore[union-attr]


def test_ask_many_keeps_the_good_answers_when_one_cell_is_wrong(server: Server) -> None:
    server.reply = lambda body: (200, json.dumps({
        BOOL_Q.text: {"noul": 7, "type": "noul"},
        CHOICE_Q.text: _choice_cell("asserts_weak"),
    }).encode())
    bad, good = decider(server).ask_many("ctx", [(BOOL_Q.text, BOOL_Q.schema),
                                                 (CHOICE_Q.text, CHOICE_Q.schema)])
    assert isinstance(bad, BackendProtocolError) and not isinstance(good, BackendProtocolError)


def test_ask_many_reports_a_question_the_server_did_not_answer(server: Server) -> None:
    server.reply = lambda body: (200, json.dumps({
        CHOICE_Q.text: _choice_cell("asserts_weak")}).encode())
    missing, _ = decider(server).ask_many("ctx", [(BOOL_Q.text, BOOL_Q.schema),
                                                  (CHOICE_Q.text, CHOICE_Q.schema)])
    assert isinstance(missing, BackendProtocolError) and "no answer" in str(missing)


def test_ask_many_refuses_a_reply_with_keys_that_were_not_asked(server: Server) -> None:
    server.reply = lambda body: (200, json.dumps({
        BOOL_Q.text: {"noul": 0.9, "type": "noul"}, "something else": {"noul": 1, "type": "noul"},
    }).encode())
    with pytest.raises(BackendProtocolError, match="not asked"):
        decider(server).ask_many("ctx", [(BOOL_Q.text, BOOL_Q.schema)])


def test_ask_many_needs_distinct_question_texts_because_the_reply_is_keyed_by_text(
    server: Server,
) -> None:
    with pytest.raises(BackendProtocolError, match="distinct"):
        decider(server).ask_many("ctx", [(BOOL_Q.text, BOOL_Q.schema)] * 2)
    assert server.requests == []


def test_ask_many_raises_unavailable_for_the_whole_batch_when_the_server_is_down() -> None:
    with pytest.raises(BackendUnavailable):
        DeciderBackend("http://127.0.0.1:9", 1.0).ask_many("c", [(BOOL_Q.text, BOOL_Q.schema)])
