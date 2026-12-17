"""`rr review setup`: get a local model server working, and prove it.

Downloads the model from Hugging Face (the one network action here, and only because you ran this
command), starts the built-in Decider server on a free loopback port, asks it two closed
questions with known answers, stops it, and prints the `[review]` table to put in riskrated.toml.
Needs `pip install "riskrated[decider]"`.
"""

from __future__ import annotations

import socket
import sys
from typing import TextIO

from ..errors import RiskratedError
from .backend import BackendProtocolError, BackendUnavailable, TypedAskBackend, close_backend
from .questions import Schema
from .serve_decider import ServeSetupError, check_packages, fetch_model, model_is_cached
from .settings import (
    BUILTIN_SERVE,
    BUILTIN_STARTUP_TIMEOUT_SECONDS,
    DEFAULT_DECIDER_MODEL,
    check_builtin_model,
)

CHECKS: tuple[tuple[str, str, Schema, str], ...] = (
    (
        "yes/no",
        "Does the test assert on the returned value?",
        Schema("setup_bool", "bool"),
        "def test_add():\n    assert add(2, 3) == 5\n",
    ),
    (
        "choice",
        "Which language is this snippet written in?",
        Schema("setup_choice", "choice", ("python", "rust", "go")),
        "fn main() { println!(\"hello\"); }\n",
    ),
)
EXPECTED = {"setup_bool": True, "setup_choice": "rust"}


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port: int = s.getsockname()[1]
        return port


def run_setup(
    model: str = DEFAULT_DECIDER_MODEL,
    *,
    startup_timeout_seconds: float = BUILTIN_STARTUP_TIMEOUT_SECONDS,
    download: bool = True,
    out: TextIO | None = None,
) -> int:
    """0 when the model loaded and answered; 2 when something is missing or failed."""

    stream = out if out is not None else sys.stdout

    said: list[str] = []

    def say(text: str = "") -> None:
        said.append(text)
        print(text, file=stream, flush=True)

    try:
        say("rr review setup: checking the packages")
        check_packages()
        check_builtin_model(model)
        if download and not model_is_cached(model):
            say(f"downloading {model} from Hugging Face (several gigabytes on first use) ...")
            where = fetch_model(model)
            say(f"  stored in {where}")
        elif model_is_cached(model):
            say(f"model {model}: already on this machine")
        else:
            raise ServeSetupError(f"model {model} is not downloaded; run without --no-download")
        port = _free_port()
        say(f"starting the Decider server on 127.0.0.1:{port} (loading a model takes minutes) ...")
        backend = TypedAskBackend(
            f"http://127.0.0.1:{port}", model, BUILTIN_SERVE, startup_timeout_seconds
        )
    except RiskratedError as exc:
        print(f"rr review setup: {exc}", file=sys.stderr)
        started = any(line.startswith("starting") for line in said)
        if isinstance(exc, BackendUnavailable) and started:
            print(
                "If the server's own error above mentions Metal, MPS or a GPU, run it on the CPU "
                "instead: DECIDER_DEVICE=cpu rr review setup (also needed for the later runs)",
                file=sys.stderr,
            )
        return 2
    problems = 0
    try:
        for label, question, schema, context in CHECKS:
            try:
                answer = backend.ask(question, context, schema)
            except (BackendUnavailable, BackendProtocolError) as exc:
                print(f"rr review setup: {label} question failed: {exc}", file=sys.stderr)
                return 2
            expected = EXPECTED[schema.id]
            verdict = (
                "as expected" if answer.result == expected else f"NOT as expected ({expected!r})"
            )
            say(
                f"  {label}: {answer.result!r} confidence {answer.confidence:.2f} "
                f"in {answer.latency_ms} ms, {verdict}"
            )
            problems += answer.result != expected
    finally:
        close_backend(backend)
    if problems:
        say(
            f"The server answers, but {problems} of {len(CHECKS)} test questions came out other "
            "than expected. A small model can be wrong on a closed question; the review layer "
            "is advisory for that reason."
        )
    say()
    say("Server works. Put this in riskrated.toml to use it for `rr review` and the draft checks:")
    say()
    say("[review]")
    say('backend = "typedask"')
    say(f'serve_script = "{BUILTIN_SERVE}"   # rr starts the server for each run, stops it after')
    say(f'model_label = "{model}"')
    return 0
