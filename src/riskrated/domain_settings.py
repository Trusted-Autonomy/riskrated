"""`[domains]` definitions and the `[draft]` table of riskrated.toml. A leaf module: `config`
imports it (config may not import `riskrated.draft`), so the domain constants live here and the
drafting code imports them from here.

    [domains]
    AVL = "Uptime"                      # a plain label: the report's section title (as before)

    [domains.FIN]                       # a definition: shown to the drafting model
    definition = "Money, credits ..."   # one line, at most 600 characters
    label = "Money"                     # optional report title, like the plain form

    [draft]
    domains = ["FIN", "SEC", "PRIV"]    # optional: ONLY these domains may be used
    max_total_chars = 1200000           # optional run limits: see `draft_limits.py`

A definition replaces the shipped or register-derived text for that code, and a code that has
one is added to the set when it is not already there. A plain label never adds a domain.
`docs/domains.md` explains the precedence. Strict like the rest of the config.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from .draft_limits import LIMIT_KEYS, DraftLimits, parse_draft_limits
from .errors import ConfigError
from .settings_util import check_keys, table

# A domain already in a register is kept verbatim if it can be an id prefix and a prompt token.
REGISTER_DOMAIN_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,23}$")
# A domain a person adds (in the brief or riskrated.toml) is capital letters and digits.
BRIEF_DOMAIN_RE = re.compile(r"^[A-Z][A-Z0-9]{1,9}$")
MAX_DOMAIN_DEFINITION = 600  # one line
MAX_DOMAINS = 16
_DOMAIN_KEYS = {"definition", "label"}
_DRAFT_KEYS = {"domains"} | set(LIMIT_KEYS)


@dataclass(frozen=True)
class DraftSettings:
    """What `riskrated.toml` says about drafting. Empty means it says nothing."""

    definitions: Mapping[str, str] = field(default_factory=dict)  # code -> definition, in order
    only: tuple[str, ...] = ()  # `[draft].domains`: the whole allowed set, when given
    limits: DraftLimits = field(default_factory=DraftLimits)  # `[draft]` run limits and prices


def _code(value: object, where: str) -> str:
    if not isinstance(value, str) or not REGISTER_DOMAIN_RE.match(value):
        raise ConfigError(
            f"{where}: {value!r} is not a domain code (letters, digits and underscore, starting "
            "with a letter, at most 24 characters)"
        )
    return value


def _definition(value: object, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{where} must be a non-empty string")
    text = value.strip()
    if "\n" in text or len(text) > MAX_DOMAIN_DEFINITION:
        raise ConfigError(
            f"{where} must be one line of at most {MAX_DOMAIN_DEFINITION} characters"
        )
    return text


def parse_domains_table(raw: Mapping[str, Any]) -> tuple[dict[str, str], dict[str, str]]:
    """`(labels, definitions)` from `[domains]`. A string value is a label (the old form); a
    sub-table may carry `definition` and `label`."""
    section = raw.get("domains", {})
    if not isinstance(section, dict) or not all(isinstance(k, str) for k in section):
        raise ConfigError(
            "[domains] must map domain codes to a label string or to a table with "
            "`definition` and/or `label`"
        )
    labels: dict[str, str] = {}
    definitions: dict[str, str] = {}
    for code, value in section.items():
        if isinstance(value, str):
            labels[code] = value
            continue
        where = f"[domains.{code}]"
        if not isinstance(value, dict):
            raise ConfigError(
                f"[domains].{code} must be a label string or a table with `definition` and/or "
                f"`label`, got {value!r}"
            )
        check_keys(value, _DOMAIN_KEYS, where)
        if not value:
            raise ConfigError(f"{where} needs `definition` and/or `label`")
        if "label" in value:
            if not isinstance(value["label"], str):
                raise ConfigError(f"{where}.label must be a string")
            labels[code] = value["label"]
        if "definition" in value:
            definitions[_code(code, where)] = _definition(
                value["definition"], f"{where}.definition"
            )
    return labels, definitions


def parse_draft_settings(raw: Mapping[str, Any], definitions: Mapping[str, str]) -> DraftSettings:
    """The drafting settings: `[domains.CODE] definition` entries, `[draft].domains` and the run
    limits (`draft_limits.py`)."""
    section = table(raw, "draft", _DRAFT_KEYS)
    only: tuple[str, ...] = ()
    if section is not None and "domains" in section:
        value = section["domains"]
        if not isinstance(value, list) or not value:
            raise ConfigError("[draft].domains must be a non-empty list of domain codes")
        only = tuple(_code(item, "[draft].domains") for item in value)
        if len(set(only)) != len(only):
            raise ConfigError("[draft].domains lists a domain code twice")
        if len(only) > MAX_DOMAINS:
            raise ConfigError(f"[draft].domains has {len(only)} codes; at most {MAX_DOMAINS}")
        outside = sorted(set(definitions) - set(only))
        if outside:
            raise ConfigError(
                f"[domains] gives a definition for {', '.join(outside)}, which [draft].domains "
                "leaves out; add the code to [draft].domains or remove its definition"
            )
    if len(definitions) > MAX_DOMAINS:
        raise ConfigError(
            f"[domains] defines {len(definitions)} domains; at most {MAX_DOMAINS} are allowed"
        )
    return DraftSettings(
        definitions=dict(definitions), only=only, limits=parse_draft_limits(section)
    )
