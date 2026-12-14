"""`[review]` table of riskrated.toml. A leaf module: `config` imports it, it imports only errors.

    [review]
    backend = "decider"                # required: "fixture" (canned, for dry runs) | "decider"
    url = "http://127.0.0.1:8700"      # loopback only; plain http only
    model_label = "local-model-v1"     # free text, recorded with every answer
    max_context_chars = 6000           # upper bound of what is sent per question
    timeout_seconds = 30
    sidecar = ".riskrated/review.json"
    min_row_score = 12                 # default: [gate].min_score

An absent `[review]` table means the feature is off. Strict like the rest of the config.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import urlsplit

from ..errors import ConfigError

BACKENDS = ("fixture", "decider")
DEFAULT_URL = "http://127.0.0.1:8700"
DEFAULT_SIDECAR = ".riskrated/review.json"
DEFAULT_MAX_CONTEXT_CHARS = 6000
MIN_MAX_CONTEXT_CHARS = 500
MAX_MAX_CONTEXT_CHARS = 100_000
DEFAULT_TIMEOUT_SECONDS = 30.0
MAX_TIMEOUT_SECONDS = 600.0
LOOPBACK_HOSTS = ("127.0.0.1", "::1", "localhost")
_KEYS = {
    "backend", "url", "model_label", "max_context_chars", "timeout_seconds", "sidecar",
    "min_row_score",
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
    backend = table.get("backend")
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
    return ReviewSettings(
        backend=backend, url=url, model_label=label, max_context_chars=max_chars,
        timeout_seconds=float(timeout), sidecar=sidecar, min_row_score=min_row,
    )
