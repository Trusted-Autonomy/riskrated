"""The run limits in the `[draft]` table of riskrated.toml. A leaf module (like `domain_settings`):
`config` imports it, and `config` may not import `riskrated.draft`.

    [draft]
    max_input_chars = 60000   # characters of source in one request (about 15,000 tokens)
    max_requests = 1000       # safety cap: a run that plans more refuses to start
    max_total_chars = 1200000 # the budget for the whole run; what does not fit is listed, not sent
    max_chunks = 3            # most requests for one component
    usd_per_mtok_in = 3.0     # your model's price per million input tokens (no default)
    usd_per_mtok_out = 15.0   # and per million output tokens (no default)

Every key is optional. An absent key means "use the command-line flag or the built-in default";
`docs/how-it-drafts.md` gives each default and the reason for it. No price is built in: a cost is
printed only when you give both prices. Strict like the rest of the config.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .errors import ConfigError
from .settings_util import positive_int

LIMIT_KEYS = frozenset({
    "max_input_chars", "max_requests", "max_total_chars", "max_chunks",
    "usd_per_mtok_in", "usd_per_mtok_out",
})


@dataclass(frozen=True)
class DraftLimits:
    """What `[draft]` says about run limits. None means the table says nothing about it."""

    max_input_chars: int | None = None
    max_requests: int | None = None
    max_total_chars: int | None = None
    max_chunks: int | None = None
    usd_per_mtok_in: float | None = None
    usd_per_mtok_out: float | None = None


def _price(value: object, where: str) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float) or value < 0:
        raise ConfigError(f"{where} must be a number of dollars per million tokens, got {value!r}")
    return float(value)


def parse_draft_limits(section: Mapping[str, Any] | None) -> DraftLimits:
    """The limits from an already key-checked `[draft]` table (or None when it is absent)."""
    if section is None:
        return DraftLimits()
    values: dict[str, Any] = {}
    for key in ("max_input_chars", "max_requests", "max_total_chars", "max_chunks"):
        if key in section:
            values[key] = positive_int(section[key], f"[draft].{key}")
    for key in ("usd_per_mtok_in", "usd_per_mtok_out"):
        if key in section:
            values[key] = _price(section[key], f"[draft].{key}")
    return DraftLimits(**values)
