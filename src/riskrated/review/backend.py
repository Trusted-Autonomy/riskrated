"""Backends: how a question reaches a model. The core stays dependency-free (stdlib only).

`Backend.ask(question, context, schema) -> Answer`. Two implementations:

* `FixtureBackend`: a deterministic table keyed by question id. For tests and dry runs. Its
  model id starts with `fixture:`; it says nothing about any test.
* `DeciderBackend`: a stdlib `urllib` client for a Decider server the user runs on this machine
  (loopback only, plain http). The same server `typed_ask.DeciderBackend` talks to.

There is no hosted-model backend: sending test source to a hosted model is data egress, and
plan 06's entry gate (O7) is not met. A transport failure raises `BackendUnavailable`; an
answer that does not match its schema raises `BackendProtocolError` and is never coerced.
"""

from __future__ import annotations

import atexit
import gc
import http.client
import json
import shutil
import time
import urllib.error
import urllib.request
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

from ..errors import RiskratedError
from .questions import Schema
from .serve_decider import ServeSetupError, check_packages, model_is_cached, write_launcher
from .settings import BUILTIN_SERVE, validate_loopback_url

MAX_RESPONSE_BYTES = 64 * 1024
FIXTURE_MODEL_PREFIX = "fixture:"


class BackendUnavailable(RiskratedError):
    """The backend could not be reached or did not answer in time: nothing was decided."""


class BackendProtocolError(RiskratedError):
    """The backend answered, but the answer is not valid for the schema it was asked for."""


@dataclass(frozen=True)
class Answer:
    """`confidence` is the server's own number for the answer it chose (a bool answer has none on
    the wire: it is the probability of the chosen side). `probabilities` is the server's
    probability per option: `{"yes": p, "no": 1 - p}` for a bool, the server's own map for a
    choice. It is empty for a backend that gives none (the fixture backend). Neither is shown to
    be calibrated; see docs/groom.md for what a real server did."""

    result: bool | str
    confidence: float
    model_id: str
    latency_ms: int
    probabilities: Mapping[str, float] = field(default_factory=dict)


class Backend(Protocol):
    kind: str

    def ask(self, question: str, context: str, schema: Schema) -> Answer: ...

    def ask_many(
        self, context: str, items: Sequence[tuple[str, Schema]]
    ) -> list[Answer | BackendProtocolError]: ...


@dataclass(frozen=True)
class FixtureAnswer:
    result: bool | str
    confidence: float


DEFAULT_FIXTURE_TABLE: dict[str, FixtureAnswer] = {
    "relevance": FixtureAnswer(True, 0.9),
    "assertion_strength": FixtureAnswer("asserts_outcome", 0.8),
    "would_catch": FixtureAnswer(True, 0.7),
}


class FixtureBackend:
    """Canned answers. `rules` are `(substring_of_context, question_id, answer)` and win over
    the table, so a test can make one crafted test answer differently."""

    kind = "fixture"

    def __init__(
        self,
        table: Mapping[str, FixtureAnswer] | None = None,
        rules: Sequence[tuple[str, str, FixtureAnswer]] = (),
        model_label: str = "",
    ) -> None:
        self.table = dict(DEFAULT_FIXTURE_TABLE if table is None else table)
        self.rules = tuple(rules)
        self.model_id = FIXTURE_MODEL_PREFIX + (model_label or "table-v1")
        self.calls = 0

    def ask(self, question: str, context: str, schema: Schema) -> Answer:
        self.calls += 1
        chosen = next(
            (a for sub, qid, a in self.rules if qid == schema.id and sub in context), None
        )
        if chosen is None:
            chosen = self.table.get(schema.id)
        if chosen is None:
            raise BackendProtocolError(
                f"fixture backend has no canned answer for question {schema.id!r}"
            )
        return Answer(_validated_result(chosen.result, schema), _validated_confidence(
            chosen.confidence), self.model_id, 0)

    def ask_many(
        self, context: str, items: Sequence[tuple[str, Schema]]
    ) -> list[Answer | BackendProtocolError]:
        out: list[Answer | BackendProtocolError] = []
        for question, schema in items:
            try:
                out.append(self.ask(question, context, schema))
            except BackendProtocolError as exc:
                out.append(exc)
        return out


def _validated_result(result: object, schema: Schema) -> bool | str:
    if schema.kind == "bool":
        if not isinstance(result, bool):
            raise BackendProtocolError(f"{schema.id}: expected a bool, got {result!r}")
        return result
    if not isinstance(result, str) or result not in schema.options:
        raise BackendProtocolError(
            f"{schema.id}: expected one of {list(schema.options)}, got {result!r}"
        )
    return result


def _validated_confidence(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise BackendProtocolError(f"confidence must be a number from 0 to 1, got {value!r}")
    if not 0.0 <= float(value) <= 1.0 or float(value) != float(value):
        raise BackendProtocolError(f"confidence must be from 0 to 1, got {value!r}")
    return float(value)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect could carry the context off this machine; refuse every one."""

    def redirect_request(  # type: ignore[no-untyped-def]  # signature fixed by urllib
        self, req, fp, code, msg, headers, newurl
    ):
        raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)


class DeciderBackend:
    """POST `/decide` to a local Decider server. Loopback only; plain http; no retries."""

    kind = "decider"

    def __init__(self, url: str, timeout_seconds: float, model_label: str = "") -> None:
        self.url = validate_loopback_url(url)
        self.timeout = timeout_seconds
        host = urlsplit(self.url)
        self.model_id = "decider:" + (model_label or f"{host.hostname}:{host.port or 80}")
        # no proxies (a proxy is another hop), no redirects
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), _NoRedirect()
        )

    def _endpoint(self) -> str:
        return self.url.rstrip("/") + "/decide"

    def ask(self, question: str, context: str, schema: Schema) -> Answer:
        (outcome,) = self.ask_many(context, [(question, schema)])
        if isinstance(outcome, BackendProtocolError):
            raise outcome
        return outcome

    def ask_many(
        self, context: str, items: Sequence[tuple[str, Schema]]
    ) -> list[Answer | BackendProtocolError]:
        """Several questions about ONE context in one request (the server answers them in one
        pass, so this costs about what one question costs). One outcome per item, in order: the
        `Answer`, or the `BackendProtocolError` for an answer that does not match its schema (the
        others in the batch stand). A transport failure raises `BackendUnavailable` for all.
        Every `latency_ms` is the time of the one request. Question texts must be distinct: the
        server keys its reply by the text."""
        if not items:
            return []
        if len({q for q, _ in items}) != len(items):
            raise BackendProtocolError("question texts in one request must be distinct")
        schema_doc: dict[str, object] = {
            q: ({"type": "bool"} if s.kind == "bool"
                else {"type": "choice", "options": list(s.options)})
            for q, s in items
        }
        body = json.dumps({"context": context, "schema": schema_doc}).encode("utf-8")
        request = urllib.request.Request(
            self._endpoint(), data=body, method="POST",
            headers={"Content-Type": "application/json"},
        )
        label = ", ".join(s.id for _, s in items)
        started = time.monotonic()
        raw = self._send(request, label)
        latency = int((time.monotonic() - started) * 1000)
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise BackendProtocolError(f"{label}: response is not valid JSON ({exc})") from exc
        if not isinstance(doc, dict):
            raise BackendProtocolError(f"{label}: response is not a JSON object")
        extra = set(doc) - {q for q, _ in items}
        if extra:
            raise BackendProtocolError(
                f"{label}: the reply has keys that were not asked: {sorted(extra)}"
            )
        out: list[Answer | BackendProtocolError] = []
        for question, schema in items:
            try:
                if question not in doc:
                    raise BackendProtocolError(f"{schema.id}: no answer for this question")
                parsed = self._parse(doc[question], schema, latency)
                out.append(replace(parsed, model_id=self.model_id))
            except BackendProtocolError as exc:
                out.append(exc)
        return out

    def _send(self, request: urllib.request.Request, label: str) -> bytes:
        attempted = (
            f"asking question(s) {label!r} of the Decider at {self._endpoint()} "
            f"(timeout {self.timeout:g}s)"
        )
        hint = "start the local Decider server, or check [review].url and timeout_seconds"
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                data: bytes = response.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            raise BackendUnavailable(
                f"{attempted}: the server answered HTTP {exc.code} ({exc.reason}); {hint}"
            ) from exc
        except (urllib.error.URLError, TimeoutError, ConnectionError, http.client.HTTPException,
                OSError) as exc:
            raise BackendUnavailable(f"{attempted}: {exc}; {hint}") from exc
        if len(data) > MAX_RESPONSE_BYTES:
            raise BackendProtocolError(
                f"{attempted}: response larger than {MAX_RESPONSE_BYTES} bytes, not read further"
            )
        return data

    @staticmethod
    def _parse(cell: object, schema: Schema, latency_ms: int) -> Answer:
        if not isinstance(cell, dict):
            raise BackendProtocolError(
                f"{schema.id}: expected an object per question, got {cell!r}"
            )
        if schema.kind == "bool":
            if set(cell) != {"noul", "type"} or cell.get("type") != "noul":
                raise BackendProtocolError(
                    f"{schema.id}: expected {{'noul': p, 'type': 'noul'}}, got {cell!r}"
                )
            p = _validated_confidence(cell["noul"])
            return Answer(
                p > 0.5, p if p > 0.5 else 1 - p, "", latency_ms, {"yes": p, "no": 1 - p}
            )
        if set(cell) != {"choice", "confidence", "type", "probabilities"} \
                or cell.get("type") != "choice":
            raise BackendProtocolError(
                f"{schema.id}: expected {{'choice', 'confidence', 'type': 'choice', "
                f"'probabilities'}}, got keys {sorted(cell)}"
            )
        probs = cell["probabilities"]
        if not isinstance(probs, dict) or not set(probs) <= set(schema.options):
            raise BackendProtocolError(
                f"{schema.id}: probabilities must map options to numbers, got {probs!r}"
            )
        return Answer(
            _validated_result(cell["choice"], schema), _validated_confidence(cell["confidence"]),
            "", latency_ms, {k: _validated_confidence(v) for k, v in probs.items()},
        )


DEFAULT_TYPEDASK_MODEL_ID = "decider"
TYPEDASK_INSTALL_HINT = 'install it with: pip install "riskrated[typedask]"'


class TypedAskBackend:
    """The `typed-ask` library (`riskrated[typedask]`) as the decision backend: reaches a running
    Decider server (`connect`), or starts one from `serve_script` and stops it when rr exits
    (`spawn`). Loopback only, like `DeciderBackend`.

    One request per question: `ask_many` loops, where `DeciderBackend` sends a batch in one
    request, and a choice answer carries no probability map (typed-ask returns only the chosen
    option and its confidence; a yes/no map is derived from that confidence). typed-ask's own
    30 s request timeout applies;
    `[review].timeout_seconds` does not. Use `backend = "decider"` for batching and the maps."""

    kind = "typedask"

    def __init__(
        self,
        url: str,
        model_label: str = "",
        serve_script: str | None = None,
        startup_timeout_seconds: float = 60.0,
    ) -> None:
        self.url = validate_loopback_url(url)
        self._ta = _import_typed_ask()
        self._model_id = model_label or DEFAULT_TYPEDASK_MODEL_ID
        self.model_id = "typedask:" + self._model_id
        self._launcher_dir: Path | None = None
        ta = self._ta
        try:
            if serve_script is None:
                self._inner: object | None = ta.DeciderBackend.connect(self.url, self._model_id)
            else:
                port = urlsplit(self.url).port
                if port is None:
                    raise BackendUnavailable(
                        f"cannot start {serve_script}: {self.url} has no port to serve on"
                    )
                if serve_script == BUILTIN_SERVE:
                    serve_script = self._builtin_launcher()
                self._inner = ta.DeciderBackend.spawn(
                    serve_script, self._model_id, port, None, startup_timeout_seconds
                )
                # the child dies when the Python object is dropped; make sure that happens
                atexit.register(self.close)
        except ta.DecisionError as exc:
            self._remove_launcher()
            raise BackendUnavailable(
                f"typed-ask could not {'reach' if serve_script is None else 'start'} the "
                f"Decider ({exc}); check [review].url, serve_script and startup_timeout_seconds"
            ) from exc
        except BackendUnavailable:
            self._remove_launcher()
            raise

    def _builtin_launcher(self) -> str:
        """The script that starts the decider-ai server (`serve_script = "decider"`). A model
        that is not on this machine yet is not downloaded here: that is a multi-gigabyte network
        fetch, which `rr review setup` does when asked."""
        try:
            check_packages()
            if not model_is_cached(self._model_id):
                raise ServeSetupError(
                    f"the model {self._model_id!r} is not downloaded yet; run `rr review setup` "
                    "once (it downloads the model from Hugging Face and tests the server)"
                )
        except ServeSetupError as exc:
            raise BackendUnavailable(str(exc)) from exc
        script = write_launcher()
        self._launcher_dir = script.parent
        return str(script)

    def _remove_launcher(self) -> None:
        if self._launcher_dir is not None:
            shutil.rmtree(self._launcher_dir, ignore_errors=True)
            self._launcher_dir = None

    def close(self) -> None:
        """Stop a server this backend started. Idempotent; a connected server is left running."""
        self._inner = None
        gc.collect()
        self._remove_launcher()

    def ask(self, question: str, context: str, schema: Schema) -> Answer:
        if self._inner is None:
            raise BackendUnavailable("the typed-ask backend was closed")
        ta = self._ta
        wire = ta.DecisionSchema.yes_no() if schema.kind == "bool" \
            else ta.DecisionSchema.choice(list(schema.options))
        try:
            reply = ta.ask(self._inner, question, context, wire)
        except (ta.MalformedResponseError, ta.UnsupportedSchemaError) as exc:
            raise BackendProtocolError(f"{schema.id}: {exc}") from exc
        except ta.DecisionError as exc:
            raise BackendUnavailable(
                f"asking question {schema.id!r} through typed-ask at {self.url}: {exc}; start the "
                "local Decider server, or check [review].url and serve_script"
            ) from exc
        result = _validated_result(reply.result, schema)
        confidence = _validated_confidence(reply.confidence)
        probabilities: dict[str, float] = {}
        if schema.kind == "bool":
            yes = confidence if result else 1 - confidence
            probabilities = {"yes": yes, "no": 1 - yes}
        return Answer(result, confidence, self.model_id, int(reply.latency_ms), probabilities)

    def ask_many(
        self, context: str, items: Sequence[tuple[str, Schema]]
    ) -> list[Answer | BackendProtocolError]:
        out: list[Answer | BackendProtocolError] = []
        for question, schema in items:
            try:
                out.append(self.ask(question, context, schema))
            except BackendProtocolError as exc:
                out.append(exc)
        return out


def _import_typed_ask() -> Any:
    try:
        import typed_ask
    except ImportError as exc:
        raise BackendUnavailable(
            f'backend = "typedask" needs the typed-ask package; {TYPEDASK_INSTALL_HINT}'
        ) from exc
    if not typed_ask.HAS_DECIDER:
        raise BackendUnavailable(
            "the installed typed-ask was built without its Decider client (HAS_DECIDER is false); "
            f"{TYPEDASK_INSTALL_HINT}"
        )
    return typed_ask


def close_backend(backend: Backend) -> None:
    """Stop a server the backend started, if it has one."""
    close = getattr(backend, "close", None)
    if callable(close):
        close()


def build_backend(
    kind: str,
    url: str,
    timeout_seconds: float,
    model_label: str,
    *,
    serve_script: str | None = None,
    startup_timeout_seconds: float = 60.0,
) -> Backend:
    if kind == "fixture":
        return FixtureBackend(model_label=model_label)
    if kind == "decider":
        return DeciderBackend(url, timeout_seconds, model_label)
    if kind == "typedask":
        return TypedAskBackend(url, model_label, serve_script, startup_timeout_seconds)
    raise BackendProtocolError(f"unknown backend {kind!r}")
