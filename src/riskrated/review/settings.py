"""`[review]` table of riskrated.toml. A leaf module: `config` imports it, it imports only errors.

    [review]
    backend = "decider"                # default "decider" | "typedask" (the typed-ask library;
                                       # `riskrated[typedask]`) | "fixture" (canned, for dry runs)
    url = "http://127.0.0.1:8700"      # loopback only; plain http only
    model_label = "local-model-v1"     # free text, recorded with every answer; for "typedask"
                                       # it is also the model id (default "decider")
    serve_script = "/opt/decider/scripts/serve.sh"   # "typedask" only: absolute path to a script
                                       # that serves the model; started as `script MODEL PORT`
                                       # (PORT is the port of `url`) and stopped when rr exits;
                                       # or "decider": start the server of the installed
                                       # decider-ai package (`pip install "riskrated[decider]"`),
                                       # model = model_label (default Mapika/decider-4b)
    startup_timeout_seconds = 60       # "typedask" with serve_script: wait for /health this long
                                       # (default 300 for serve_script = "decider")
    max_context_chars = 6000           # upper bound of what is sent per question
    timeout_seconds = 30
    sidecar = ".riskrated/review.json"
    min_row_score = 12                 # default: [gate].min_score

An absent `[review]` table means the feature is off. Strict like the rest of the config.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any
from urllib.parse import urlsplit

from ..errors import ConfigError

BACKENDS = ("fixture", "decider", "typedask")
DEFAULT_BACKEND = "decider"  # never "fixture": its canned answers look like a real review
DEFAULT_URL = "http://127.0.0.1:8700"
DEFAULT_SIDECAR = ".riskrated/review.json"
DEFAULT_MAX_CONTEXT_CHARS = 6000
MIN_MAX_CONTEXT_CHARS = 500
MAX_MAX_CONTEXT_CHARS = 100_000
DEFAULT_TIMEOUT_SECONDS = 30.0
MAX_TIMEOUT_SECONDS = 600.0
DEFAULT_STARTUP_TIMEOUT_SECONDS = 60.0
BUILTIN_STARTUP_TIMEOUT_SECONDS = 300.0  # loading a model can take minutes
BUILTIN_SERVE = "decider"  # serve_script value: the Decider server of the decider-ai package
DEFAULT_DECIDER_MODEL = "Mapika/decider-4b"
_HF_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,95}/[A-Za-z0-9][A-Za-z0-9._-]{0,95}\Z")
MAX_STARTUP_TIMEOUT_SECONDS = 600.0
LOOPBACK_HOSTS = ("127.0.0.1", "::1", "localhost")
_KEYS = {
    "backend", "url", "model_label", "max_context_chars", "timeout_seconds", "sidecar",
    "min_row_score", "serve_script", "startup_timeout_seconds",
}


@dataclass(frozen=True)
class ReviewSettings:
    backend: str
    url: str = DEFAULT_URL
    model_label: str = ""
    max_context_chars: int = DEFAULT_MAX_CONTEXT_CHARS
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    sidecar: str = DEFAULT_SIDECAR
    min_row_score: int | None = None  # None: use the gate's min_score
    serve_script: str | None = None  # "typedask" only: absolute path, started by rr
    startup_timeout_seconds: float = DEFAULT_STARTUP_TIMEOUT_SECONDS


def validate_loopback_url(url: str) -> str:
    """Return `url` if it is plain http to a loopback host with no credentials, else raise.

    The host is compared exactly (`localhost.evil.com` and `127.0.0.1.evil.com` are different
    hosts), and userinfo is refused (`http://user@evil/` has host `evil`; `http://x@localhost/`
    is refused too, since a Decider needs no credentials)."""
    what = (
        "the Decider backend only talks to a server on this machine (127.0.0.1, ::1 or "
        "localhost) so that nothing leaves it; set [review].url to such an address"
    )
    try:
        parts = urlsplit(url)
        host = parts.hostname
        parts.port  # noqa: B018  (raises ValueError on a malformed port)
    except ValueError as exc:
        raise ConfigError(f"[review].url {url!r} is not a valid URL ({exc}); {what}") from exc
    if parts.scheme != "http":
        raise ConfigError(
            f"[review].url {url!r}: only plain http is supported (scheme {parts.scheme!r}); {what}"
        )
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ConfigError(f"[review].url {url!r} must not contain credentials; {what}")
    if host is None or not _is_loopback_host(host):
        raise ConfigError(f"[review].url {url!r}: host {host!r} is not loopback; {what}")
    return url


def _is_loopback_host(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host) in (
            ipaddress.ip_address("127.0.0.1"), ipaddress.ip_address("::1"),
        )
    except ValueError:
        return False


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _safe_rel(value: object, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{where} must be a non-empty string path")
    posix = PurePosixPath(value.replace("\\", "/"))
    if posix.is_absolute() or (len(value) > 1 and value[1] == ":") or ".." in posix.parts:
        raise ConfigError(f"{where} must be a relative path inside the project, got {value!r}")
    return value


def parse_review_settings(raw: dict[str, Any]) -> ReviewSettings | None:
    """None when the config has no `[review]` table (`rr review` then refuses to run)."""
    if "review" not in raw:
        return None
    table = raw["review"]
    if not isinstance(table, dict):
        raise ConfigError("[review] must be a table")
    unknown = sorted(set(table) - _KEYS)
    if unknown:
        raise ConfigError(
            f"[review]: unknown key(s): {', '.join(unknown)} (allowed: {', '.join(sorted(_KEYS))})"
        )
    backend = table.get("backend", DEFAULT_BACKEND)
    if backend not in BACKENDS:
        raise ConfigError(f"[review].backend must be one of {', '.join(BACKENDS)}, got {backend!r}")
    url = table.get("url", DEFAULT_URL)
    if not isinstance(url, str):
        raise ConfigError(f"[review].url must be a string, got {url!r}")
    validate_loopback_url(url)
    label = table.get("model_label", "")
    if not isinstance(label, str) or len(label) > 200:
        raise ConfigError("[review].model_label must be a string of at most 200 characters")
    max_chars = table.get("max_context_chars", DEFAULT_MAX_CONTEXT_CHARS)
    if not _is_int(max_chars) or not MIN_MAX_CONTEXT_CHARS <= max_chars <= MAX_MAX_CONTEXT_CHARS:
        raise ConfigError(
            f"[review].max_context_chars must be an integer from {MIN_MAX_CONTEXT_CHARS} to "
            f"{MAX_MAX_CONTEXT_CHARS}, got {max_chars!r}"
        )
    timeout = table.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS)
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not 0 < timeout <= MAX_TIMEOUT_SECONDS
    ):
        raise ConfigError(
            f"[review].timeout_seconds must be a number above 0 and at most "
            f"{MAX_TIMEOUT_SECONDS:g}, got {timeout!r}"
        )
    sidecar = _safe_rel(table.get("sidecar", DEFAULT_SIDECAR), "[review].sidecar")
    min_row = table.get("min_row_score")
    if min_row is not None and (not _is_int(min_row) or min_row < 0):
        raise ConfigError(f"[review].min_row_score must be a non-negative integer, got {min_row!r}")
    serve_script, startup = _parse_serve(table, backend, url)
    if serve_script == BUILTIN_SERVE:
        label = label or DEFAULT_DECIDER_MODEL
        check_builtin_model(label)
    return ReviewSettings(
        backend=backend, url=url, model_label=label, max_context_chars=max_chars,
        timeout_seconds=float(timeout), sidecar=sidecar, min_row_score=min_row,
        serve_script=serve_script, startup_timeout_seconds=startup,
    )


def check_builtin_model(model: str) -> None:
    """The model rr tells the built-in Decider server to load: a Hugging Face repo id (the server
    downloads it on first use) or an absolute path to a local model directory. Never a URL, and
    never anything that could read as an option."""
    absolute = PurePosixPath(model.replace("\\", "/")).is_absolute() \
        or PureWindowsPath(model).is_absolute()
    if not absolute and not _HF_ID_RE.match(model):
        raise ConfigError(
            "[review].model_label must be a Hugging Face model id such as "
            f'"{DEFAULT_DECIDER_MODEL}" or an absolute path to a model directory when '
            f'serve_script = "decider", got {model!r}'
        )


def _parse_serve(table: dict[str, Any], backend: str, url: str) -> tuple[str | None, float]:
    """`serve_script` and `startup_timeout_seconds`: only for `backend = "typedask"`. The script is
    run with the privileges of whoever runs `rr`, and riskrated.toml is project content: a change
    to this key is a change to what runs on the reviewer's machine, so treat it like code. The
    path must be absolute (never resolved against the working directory), and `url` must carry
    a port (it is the port the script is told to serve on). The one exception is the word
    "decider": rr starts the Decider server of the installed decider-ai package itself, so no
    project-chosen file runs."""
    script = table.get("serve_script")
    startup = table.get("startup_timeout_seconds", DEFAULT_STARTUP_TIMEOUT_SECONDS)
    if backend != "typedask":
        if script is not None or "startup_timeout_seconds" in table:
            raise ConfigError(
                "[review].serve_script and startup_timeout_seconds apply only to "
                'backend = "typedask"'
            )
        return None, DEFAULT_STARTUP_TIMEOUT_SECONDS
    if (
        isinstance(startup, bool)
        or not isinstance(startup, (int, float))
        or not 0 < startup <= MAX_STARTUP_TIMEOUT_SECONDS
    ):
        raise ConfigError(
            f"[review].startup_timeout_seconds must be a number above 0 and at most "
            f"{MAX_STARTUP_TIMEOUT_SECONDS:g}, got {startup!r}"
        )
    if script is None:
        return None, float(startup)
    if not isinstance(script, str) or not script.strip():
        raise ConfigError("[review].serve_script must be a non-empty string path")
    if script == BUILTIN_SERVE:
        if urlsplit(url).port is None:
            raise ConfigError(
                "[review].url needs an explicit port (for example http://127.0.0.1:8700) when "
                'serve_script = "decider": rr tells the server which port to serve on'
            )
        given = "startup_timeout_seconds" in table
        return script, float(startup) if given else BUILTIN_STARTUP_TIMEOUT_SECONDS
    absolute = PurePosixPath(script.replace("\\", "/")).is_absolute() \
        or PureWindowsPath(script).is_absolute()
    if not absolute:
        raise ConfigError(
            f"[review].serve_script must be an absolute path, got {script!r}: rr starts this "
            "file with your privileges, so it is never looked up relative to the project"
        )
    if urlsplit(url).port is None:
        raise ConfigError(
            "[review].url needs an explicit port (for example http://127.0.0.1:8700) when "
            "serve_script is set: rr tells the script which port to serve on"
        )
    return script, float(startup)
