"""`serve_script = "decider"` and `rr review setup`: rr starts the Decider server of the
decider-ai package itself. The server here is a stand-in script; the real one is not started."""

from __future__ import annotations

import os
import socket
import stat
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

import pytest

from riskrated.errors import ConfigError
from riskrated.review import backend as backend_mod
from riskrated.review import serve_decider, setup
from riskrated.review.backend import BackendUnavailable, build_backend, close_backend
from riskrated.review.cli import main as review_main
from riskrated.review.settings import DEFAULT_DECIDER_MODEL, parse_review_settings

pytest.importorskip("typed_ask")
posix_only = pytest.mark.skipif(os.name == "nt", reason="the launcher is a POSIX shell script")

STAND_IN = """\
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
port = int(sys.argv[2])
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length", "0"); self.end_headers()
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        out = {}
        for text, spec in body["schema"].items():
            if spec["type"] == "bool":
                out[text] = {"noul": 0.95, "type": "noul"}
            else:
                pick = "rust" if "rust" in spec["options"] else spec["options"][0]
                out[text] = {"choice": pick, "confidence": 0.9, "type": "choice",
                             "probabilities": {pick: 0.9}}
        data = json.dumps(out).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(data)))
        self.end_headers(); self.wfile.write(data)
    def log_message(self, *a): pass
HTTPServer(("127.0.0.1", port), H).serve_forever()
"""


def parse(table: str) -> Any:
    return parse_review_settings(tomllib.loads(table))


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture
def stand_in(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    """Pretend the packages and the model are present, and make the launcher start a stand-in
    server. Returns the launcher directories rr created (to check they are removed)."""
    made: list[Path] = []
    server = tmp_path / "server.py"
    server.write_text(STAND_IN)

    def launcher() -> Path:
        directory = tmp_path / f"launcher{len(made)}"
        directory.mkdir()
        script = directory / "serve.sh"
        script.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{server}" "$1" "$2"\n')
        script.chmod(stat.S_IRWXU)
        made.append(directory)
        return script

    monkeypatch.setattr(backend_mod, "check_packages", lambda: None)
    monkeypatch.setattr(backend_mod, "model_is_cached", lambda model: True)
    monkeypatch.setattr(backend_mod, "write_launcher", launcher)
    monkeypatch.setattr(setup, "check_packages", lambda: None)
    monkeypatch.setattr(setup, "model_is_cached", lambda model: True)
    return made


# ---- settings

def test_the_word_decider_selects_the_built_in_server_with_a_default_model() -> None:
    s = parse('[review]\nbackend = "typedask"\nserve_script = "decider"\n')
    assert s.serve_script == "decider"
    assert s.model_label == DEFAULT_DECIDER_MODEL
    assert s.startup_timeout_seconds == 300


def test_an_explicit_wait_and_model_are_kept() -> None:
    s = parse(
        '[review]\nbackend = "typedask"\nserve_script = "decider"\n'
        'model_label = "Mapika/decider-2b"\nstartup_timeout_seconds = 90\n'
    )
    assert s.model_label == "Mapika/decider-2b" and s.startup_timeout_seconds == 90


@pytest.mark.parametrize(
    "extra",
    [
        'model_label = "--help"',
        'model_label = "https://example.com/model"',
        'model_label = "relative/../dir/x y"',
        'model_label = "local-model-v1"',  # not an owner/name id
        'url = "http://127.0.0.1"',  # no port to serve on
    ],
)
def test_a_model_that_is_not_a_hub_id_or_absolute_path_is_refused(extra: str) -> None:
    with pytest.raises(ConfigError):
        parse(f'[review]\nbackend = "typedask"\nserve_script = "decider"\n{extra}\n')


def test_an_absolute_model_directory_is_accepted() -> None:
    s = parse(
        '[review]\nbackend = "typedask"\nserve_script = "decider"\nmodel_label = "/models/d4"\n'
    )
    assert s.model_label == "/models/d4"


# ---- the launcher

@posix_only
def test_the_launcher_is_private_runs_this_interpreter_on_loopback_only(tmp_path: Path) -> None:
    script = serve_decider.write_launcher()
    try:
        assert stat.S_IMODE(script.stat().st_mode) == 0o700
        assert stat.S_IMODE(script.parent.stat().st_mode) == 0o700
        text = script.read_text()
        assert sys.executable in text and "--host 127.0.0.1" in text
        assert "0.0.0.0" not in text
        # run it against a stub interpreter that records what it is told
        stub = tmp_path / "py"
        record = tmp_path / "record"
        stub.write_text(f'#!/bin/sh\necho "$DECIDER_MODEL|$*" > {record}\n')
        stub.chmod(stat.S_IRWXU)
        script.write_text(text.replace(sys.executable, str(stub)))
        subprocess.run([str(script), "Mapika/decider-2b", "8123"], check=True)
        assert record.read_text().strip() == (
            "Mapika/decider-2b|-m uvicorn decider.serve:app --host 127.0.0.1 --port 8123"
        )
    finally:
        script.unlink()
        script.parent.rmdir()


def test_missing_packages_say_how_to_install_them(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(serve_decider.importlib.util, "find_spec", lambda name: None)
    with pytest.raises(serve_decider.ServeSetupError, match=r"riskrated\[decider\]"):
        serve_decider.check_packages()


# ---- the backend

@posix_only
def test_the_backend_starts_the_server_and_removes_its_launcher_on_close(
    stand_in: list[Path],
) -> None:
    port = free_port()
    b = build_backend(
        "typedask", f"http://127.0.0.1:{port}", 5, DEFAULT_DECIDER_MODEL,
        serve_script="decider", startup_timeout_seconds=20,
    )
    try:
        assert b.model_id == f"typedask:{DEFAULT_DECIDER_MODEL}"
        assert stand_in and stand_in[0].exists()
    finally:
        close_backend(b)

    assert not stand_in[0].exists()  # the launcher directory is gone
    with socket.socket() as s:
        s.settimeout(0.3)
        assert s.connect_ex(("127.0.0.1", port)) != 0  # server stopped


def test_a_model_that_is_not_downloaded_is_not_fetched_during_a_review(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(backend_mod, "check_packages", lambda: None)
    monkeypatch.setattr(backend_mod, "model_is_cached", lambda model: False)
    with pytest.raises(BackendUnavailable, match=r"rr review setup"):
        build_backend(
            "typedask", "http://127.0.0.1:8700", 5, DEFAULT_DECIDER_MODEL,
            serve_script="decider", startup_timeout_seconds=5,
        )


def test_missing_packages_make_the_backend_unavailable_with_the_install_hint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(serve_decider.importlib.util, "find_spec", lambda name: None)
    with pytest.raises(BackendUnavailable, match=r"riskrated\[decider\]"):
        build_backend(
            "typedask", "http://127.0.0.1:8700", 5, DEFAULT_DECIDER_MODEL,
            serve_script="decider", startup_timeout_seconds=5,
        )


# ---- rr review setup

@posix_only
def test_setup_starts_asks_two_questions_and_prints_the_table_to_use(
    stand_in: list[Path], capsys: pytest.CaptureFixture[str]
) -> None:
    code = review_main(["setup", "--no-download", "--startup-timeout", "20"])
    out = capsys.readouterr().out
    assert code == 0
    assert "yes/no: True" in out and "choice: 'rust'" in out and out.count("as expected") == 2
    assert 'serve_script = "decider"' in out and f'model_label = "{DEFAULT_DECIDER_MODEL}"' in out


def test_setup_without_the_packages_fails_with_the_install_hint(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(serve_decider.importlib.util, "find_spec", lambda name: None)
    assert review_main(["setup"]) == 2
    assert "riskrated[decider]" in capsys.readouterr().err


def test_setup_refuses_a_model_id_that_could_be_an_option(
    stand_in: list[Path], capsys: pytest.CaptureFixture[str]
) -> None:
    assert review_main(["setup", "--model=--help-me"]) == 2
    assert "Hugging Face model id" in capsys.readouterr().err
