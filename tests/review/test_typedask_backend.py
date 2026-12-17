"""`backend = "typedask"`: the typed-ask library as the decision backend, against a local server
that speaks the Decider wire format (nothing beyond 127.0.0.1). Needs `riskrated[typedask]`."""

from __future__ import annotations

import json
import os
import socket
import stat
import sys
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from riskrated.errors import ConfigError
from riskrated.review.backend import (
    BackendProtocolError,
    BackendUnavailable,
    TypedAskBackend,
    build_backend,
    close_backend,
)
from riskrated.review.questions import QUESTIONS
from riskrated.review.settings import parse_review_settings

typed_ask = pytest.importorskip("typed_ask")

BOOL_Q = QUESTIONS[0]
CHOICE_Q = QUESTIONS[1]


class FakeDecider:
    """POST /decide and GET /health. `noul` answers every bool question; `choice` answers every
    choice question (default: the first option); `raw` replaces the whole reply."""

    def __init__(self, noul: float = 0.9, choice: str | None = None, raw: bytes | None = None):
        self.requests: list[dict[str, Any]] = []
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                self.send_response(200 if self.path == "/health" else 404)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_POST(self) -> None:  # noqa: N802
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                owner.requests.append(body)
                if raw is not None:
                    payload = raw
                else:
                    reply = {}
                    for text, spec in body["schema"].items():
                        if spec["type"] == "bool":
                            reply[text] = {"noul": noul, "type": "noul"}
                        else:
                            pick = choice or spec["options"][0]
                            reply[text] = {
                                "choice": pick, "confidence": 0.8, "type": "choice",
                                "probabilities": {pick: 0.8},
                            }
                    payload = json.dumps(reply).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args: object) -> None:
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def decider() -> Iterator[FakeDecider]:
    s = FakeDecider()
    yield s
    s.close()


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def port_open(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(0.3)
        return s.connect_ex(("127.0.0.1", port)) == 0


# ---- settings

def parse(table: str) -> Any:
    import tomllib

    return parse_review_settings(tomllib.loads(table))


def test_the_backend_defaults_to_decider_and_never_to_the_canned_fixture() -> None:
    s = parse('[review]\nmodel_label = "x"\n')
    assert s.backend == "decider" and s.url == "http://127.0.0.1:8700"


def test_a_serve_script_without_a_backend_is_refused_not_guessed() -> None:
    with pytest.raises(ConfigError, match="only to"):
        parse('[review]\nserve_script = "/opt/serve.sh"\n')


def test_typedask_is_a_backend_with_a_default_model_and_no_script() -> None:
    s = parse('[review]\nbackend = "typedask"\n')
    assert s.backend == "typedask" and s.serve_script is None and s.startup_timeout_seconds == 60


@pytest.mark.parametrize(
    "table, needle",
    [
        ('backend = "typedask"\nserve_script = "serve.sh"\nurl = "http://127.0.0.1:8700"',
         "absolute path"),
        ('backend = "typedask"\nserve_script = "/opt/serve.sh"\nurl = "http://127.0.0.1"',
         "explicit port"),
        ('backend = "typedask"\nserve_script = ""', "non-empty"),
        ('backend = "typedask"\nserve_script = 3', "non-empty"),
        ('backend = "typedask"\nstartup_timeout_seconds = 0', "startup_timeout_seconds"),
        ('backend = "typedask"\nstartup_timeout_seconds = 601', "startup_timeout_seconds"),
        ('backend = "decider"\nserve_script = "/opt/serve.sh"', "only to"),
        ('backend = "fixture"\nstartup_timeout_seconds = 5', "only to"),
    ],
)
def test_bad_serve_settings_are_refused_with_the_reason(table: str, needle: str) -> None:
    with pytest.raises(ConfigError) as err:
        parse("[review]\n" + table + "\n")
    assert needle in str(err.value)


def test_an_absolute_script_and_a_url_with_a_port_are_accepted() -> None:
    s = parse(
        '[review]\nbackend = "typedask"\nserve_script = "/opt/serve.sh"\n'
        'url = "http://127.0.0.1:9100"\nstartup_timeout_seconds = 5\n'
    )
    assert s.serve_script == "/opt/serve.sh" and s.startup_timeout_seconds == 5.0


# ---- connect to a running server

def test_a_yes_and_a_choice_answer_come_back_validated(decider: FakeDecider) -> None:
    b = build_backend("typedask", decider.url, 5, "lab")
    yes = b.ask(BOOL_Q.text, "ctx", BOOL_Q.schema)
    assert yes.result is True and yes.confidence == pytest.approx(0.9)
    assert yes.model_id == "typedask:lab" and dict(yes.probabilities) == {
        "yes": pytest.approx(0.9), "no": pytest.approx(0.1)}
    pick = b.ask(CHOICE_Q.text, "ctx", CHOICE_Q.schema)
    assert pick.result == CHOICE_Q.schema.options[0] and pick.confidence == pytest.approx(0.8)


def test_a_no_answer_reports_the_confidence_of_no() -> None:
    server = FakeDecider(noul=0.2)
    try:
        a = build_backend("typedask", server.url, 5, "").ask(BOOL_Q.text, "c", BOOL_Q.schema)
    finally:
        server.close()
    assert a.result is False and a.confidence == pytest.approx(0.8)
    assert a.model_id == "typedask:decider"


def test_ask_many_asks_each_question_and_one_bad_answer_does_not_sink_the_rest() -> None:
    server = FakeDecider(choice="not-an-option")
    try:
        b = build_backend("typedask", server.url, 5, "lab")
        out = b.ask_many("ctx", [(BOOL_Q.text, BOOL_Q.schema), (CHOICE_Q.text, CHOICE_Q.schema)])
    finally:
        server.close()
    assert out[0].result is True  # type: ignore[union-attr]
    assert isinstance(out[1], BackendProtocolError) and "not-an-option" in str(out[1])
    assert len(server.requests) == 2  # one request per question


def test_garbage_from_the_server_is_a_protocol_error_not_an_answer() -> None:
    server = FakeDecider(raw=b"[]")
    try:
        b = build_backend("typedask", server.url, 5, "lab")
        with pytest.raises(BackendProtocolError):
            b.ask(BOOL_Q.text, "ctx", BOOL_Q.schema)
    finally:
        server.close()


def test_nothing_listening_is_unavailable_and_names_the_url() -> None:
    url = f"http://127.0.0.1:{free_port()}"
    b = build_backend("typedask", url, 5, "lab")
    with pytest.raises(BackendUnavailable) as err:
        b.ask(BOOL_Q.text, "ctx", BOOL_Q.schema)
    assert url in str(err.value) and BOOL_Q.id in str(err.value)


def test_a_non_loopback_url_is_refused_before_anything_is_sent() -> None:
    with pytest.raises(ConfigError):
        TypedAskBackend("http://10.0.0.5:8700", "lab")


def test_a_missing_package_says_how_to_install_it(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "typed_ask", None)
    with pytest.raises(BackendUnavailable) as err:
        TypedAskBackend("http://127.0.0.1:8700", "lab")
    assert "riskrated[typedask]" in str(err.value)


def test_a_closed_backend_refuses_to_ask(decider: FakeDecider) -> None:
    b = build_backend("typedask", decider.url, 5, "lab")
    close_backend(b)
    with pytest.raises(BackendUnavailable):
        b.ask(BOOL_Q.text, "ctx", BOOL_Q.schema)


# ---- start the server from serve_script

@pytest.mark.skipif(os.name == "nt", reason="the serve script here is a POSIX shell script")
class TestSpawn:
    SERVER = """\
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
model, port = sys.argv[1], int(sys.argv[2])
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length", "0"); self.end_headers()
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        out = {t: {"noul": 0.95, "type": "noul"} for t in body["schema"]}
        data = json.dumps(out).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(data)))
        self.end_headers(); self.wfile.write(data)
    def log_message(self, *a): pass
HTTPServer(("127.0.0.1", port), H).serve_forever()
"""

    def script(self, tmp_path: Path, body: str | None = None) -> Path:
        (tmp_path / "server.py").write_text(self.SERVER)
        path = tmp_path / "serve.sh"
        default = f'#!/bin/sh\nexec "{sys.executable}" "{tmp_path}/server.py" "$1" "$2"\n'
        path.write_text(body or default)
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
        return path

    def test_the_script_is_started_asked_and_stopped_on_close(self, tmp_path: Path) -> None:
        port = free_port()
        b = build_backend(
            "typedask", f"http://127.0.0.1:{port}", 5, "lab",
            serve_script=str(self.script(tmp_path)), startup_timeout_seconds=20,
        )
        try:
            assert port_open(port)
            a = b.ask(BOOL_Q.text, "ctx", BOOL_Q.schema)
            assert a.result is True and a.confidence == pytest.approx(0.95)
        finally:
            close_backend(b)
        deadline = time.monotonic() + 5
        while port_open(port) and time.monotonic() < deadline:
            time.sleep(0.1)
        assert not port_open(port), "the server rr started must stop when the backend is closed"

    def test_a_script_that_never_serves_is_unavailable(self, tmp_path: Path) -> None:
        dead = self.script(tmp_path, "#!/bin/sh\necho no model >&2\nexit 3\n")
        with pytest.raises(BackendUnavailable) as err:
            build_backend(
                "typedask", f"http://127.0.0.1:{free_port()}", 5, "lab",
                serve_script=str(dead), startup_timeout_seconds=5,
            )
        assert "start" in str(err.value)

    def test_a_script_that_does_not_exist_is_unavailable(self, tmp_path: Path) -> None:
        with pytest.raises(BackendUnavailable):
            build_backend(
                "typedask", f"http://127.0.0.1:{free_port()}", 5, "lab",
                serve_script=str(tmp_path / "missing.sh"), startup_timeout_seconds=2,
            )


# ---- through the commands

def test_rr_review_runs_end_to_end_through_typed_ask_and_records_the_backend(
    review_project: Any, decider: FakeDecider, capsys: pytest.CaptureFixture[str]
) -> None:
    from riskrated.cli import main

    from .conftest import review_row, tid

    cfg = review_project(
        [review_row(tid("test_x.py::test_alpha"))],
        extra=f'\n[review]\nbackend = "typedask"\nurl = "{decider.url}"\nmodel_label = "lab"\n',
    )
    assert main(["review", "tests", "--config", str(cfg)]) == 0
    assert "backend: typedask" in capsys.readouterr().out
    doc = json.loads((cfg.parent / ".riskrated" / "review.json").read_text())
    assert doc["advisory"] is True and doc["backend"] == {
        "kind": "typedask", "model_label": "lab"}
    questions = doc["rows"]["FIN-01"]["tests"][tid("test_x.py::test_alpha")]["questions"]
    assert [q["model_id"] for q in questions] == ["typedask:lab"] * 3
    assert len(decider.requests) == 3  # one request per question


@pytest.mark.skipif(os.name == "nt", reason="the serve script here is a POSIX shell script")
def test_the_draft_commands_start_a_serve_script_only_when_something_is_asked(
    tmp_path: Path,
) -> None:
    from riskrated.draft.domaincheck import CheckSettings, make_backend

    marker = tmp_path / "started"
    script = tmp_path / "serve.sh"
    script.write_text(f'#!/bin/sh\necho "$1 $2" > "{marker}"\nexit 3\n')
    script.chmod(0o755)
    cs = CheckSettings(
        url=f"http://127.0.0.1:{free_port()}", backend="typedask", serve_script=str(script),
        startup_timeout_seconds=3,
    )
    backend = make_backend(cs)
    assert not marker.exists(), "constructing the backend (a --dry-run does) must start nothing"
    with pytest.raises(BackendUnavailable):
        backend.ask(BOOL_Q.text, "ctx", BOOL_Q.schema)
    assert marker.read_text().startswith("decider ")  # MODEL then PORT
