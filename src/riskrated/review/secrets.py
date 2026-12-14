"""Best-effort scan of text about to be sent to a backend. Conservative: it prefers to withhold.

It looks for common credential shapes and for long high-entropy tokens. It cannot find every
secret and it knows nothing about customer data; `docs/data-map.md` governs what may leave the
project. Rule names are returned, never the matched text, so a finding cannot echo a secret.
"""

from __future__ import annotations

import math
import re

_SHAPES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}")),
    ("github-fine-grained-token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}")),
    ("aws-access-key-id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{12,}")),
    ("api-key-sk", re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}")),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}")),
    ("private-key-header", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("bearer-token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{20,}")),
    ("quoted-credential", re.compile(
        r"(?i)\b(?:password|passwd|secret|api[_-]?key|token)\b\s*[:=]\s*[\"'][^\"'\s]{8,}[\"']"
    )),
    ("long-base64-run", re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")),
    ("long-hex-run", re.compile(r"\b[0-9a-fA-F]{32,}\b")),
)
_TOKEN = re.compile(r"[A-Za-z0-9_\-+/=]{24,}")
_ENTROPY_BITS = 4.0


def _entropy(token: str) -> float:
    counts: dict[str, int] = {}
    for ch in token:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(token)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def scan_for_secrets(text: str) -> list[str]:
    """Sorted rule names that matched; empty when nothing suspicious was found."""
    found = {name for name, pattern in _SHAPES if pattern.search(text)}
    for token in _TOKEN.findall(text):
        if (
            _entropy(token) >= _ENTROPY_BITS
            and any(c.isdigit() for c in token)
            and any(c.isalpha() for c in token)
        ):
            found.add("high-entropy-token")
            break
    return sorted(found)
