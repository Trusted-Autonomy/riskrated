"""The context brief a person writes, and the outcome profiles that ship with riskrated.

A model cannot know what a system is for or what a bad day looks like. The brief is where a person
says so. An empty or unconfirmed brief is allowed, and every draft made without one says so.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from riskrated.domain_settings import BRIEF_DOMAIN_RE, MAX_DOMAIN_DEFINITION, MAX_DOMAINS
from riskrated.standards.yamlio import YamlError, load_strict_yaml

from .model import (
    IMPACT_CLASSES,
    ContextBrief,
    Domain,
    DraftError,
    OutcomeClass,
)

CONTEXT_FILE = "riskrated.context.yaml"
DEFAULT_PROFILE = "generic-software"
PROFILE_SCHEMA = "rr-draft-profile"
PROFILE_SCHEMA_VERSION = 1
PROFILES_DIR = Path(__file__).resolve().parent / "profiles"

MAX_BRIEF_TEXT = 2000
MAX_EXTRA_OUTCOMES = 12
OUTCOME_ID_RE = re.compile(r"^[a-z][a-z0-9-]{1,39}$")

_BRIEF_TEXT_KEYS = ("purpose", "users", "assets", "regulated", "bad_day")
_BRIEF_KEYS = {*_BRIEF_TEXT_KEYS, "extra_outcomes", "domains", "confirmed_by"}
_OUTCOME_KEYS = {"id", "label", "description", "typical_impact_class"}
_DOMAIN_KEYS = {"id", "definition"}
_PROFILE_KEYS = {"schema", "schema_version", "id", "status", "note", "outcomes"}

_TEMPLATE = """\
# riskrated context brief. A person fills this in; a model never does.
# riskrated shows it to the model that drafts risk rows, so the drafts reflect what this system is
# for and what going wrong would cost. Keep each answer short and plain (at most 2000 characters).
# Anything left empty is simply unknown, and drafts made without it are marked lower confidence.

# What the system does, in a sentence or two, for someone who has never seen it.
purpose: ""

# Who uses it, and who is affected by it without using it.
users: ""

# What is worth protecting: data, money, uptime, physical safety, reputation.
assets: ""

# Laws, regulations, contracts or standards that apply to it. Write "none known" if so.
regulated: ""

# Describe the worst realistic day this system could have, in your own words.
bad_day: ""

# Outcomes (kinds of harm) specific to this system that the shipped profile does not have.
# At most 12. Each needs an id (lowercase letters, digits and hyphens, 2 to 40 characters,
# starting with a letter), a label, a description, and optionally typical_impact_class
# (I1 least severe to I4 most severe). Example:
#
# extra_outcomes:
#   - id: duplicate-shipment
#     label: "Duplicate shipment"
#     description: "An order is dispatched twice, costing goods and goodwill."
#     typical_impact_class: I2
extra_outcomes: []

# The register domains a risk may be filed under. Leave this empty to use riskrated.toml's
# `[domains.CODE] definition` entries, else your existing register's domains (when you pass
# --register), else these eight: FIN (money), SEC (who may do what), AUD (audit trail), OPS
# (running the system), PROC (how software is changed), AVAIL (does the service answer), COMP
# (legal and regulatory duties), ENV (dev and CI environments). `rr draft domains` prints each
# definition. Listing domains here replaces all of that for this run. Each needs an id (capital
# letters and digits, 2 to 10 characters, starting with a letter; it is also the prefix of
# register ids, like SEC-38) and a one-line definition of at most 600 characters. At most 16.
# Example:
#
# domains:
#   - id: SEC
#     definition: "Who may do what: authentication, authorization, tenancy, secrets."
#   - id: FIN
#     definition: "Money, credits, billing and pricing."
domains: []

# Your name, once you have read this brief and agree it describes the system correctly.
# Empty means unconfirmed.
confirmed_by: ""
"""


def write_template(path: Path, *, force: bool = False) -> None:
    """Write the commented brief template. Refuses to overwrite a file unless `force`."""
    if path.exists() and not force:
        raise DraftError(f"{path} already exists; pass --force to overwrite it")
    try:
        path.write_text(_TEMPLATE, encoding="utf-8")
    except OSError as exc:
        raise DraftError(f"{path}: cannot write the context brief template: {exc}") from exc


def _load_yaml(path: Path) -> Any:
    try:
        return load_strict_yaml(path)
    except YamlError as exc:
        raise DraftError(str(exc)) from exc


def _check_keys(value: Mapping[str, Any], allowed: set[str], where: str) -> None:
    unknown = sorted(str(k) for k in set(value) - allowed)
    if unknown:
        raise DraftError(
            f"{where}: unknown key(s) {', '.join(unknown)} (allowed: {', '.join(sorted(allowed))})"
        )


def _text(value: object, where: str, *, required: bool = False) -> str:
    if value is None and not required:
        return ""
    if not isinstance(value, str):
        raise DraftError(f"{where} must be a string")
    if len(value) > MAX_BRIEF_TEXT:
        raise DraftError(f"{where} is {len(value)} characters; the limit is {MAX_BRIEF_TEXT}")
    if required and not value.strip():
        raise DraftError(f"{where} must not be empty")
    return value


def _outcome(raw: object, where: str) -> OutcomeClass:
    if not isinstance(raw, dict):
        raise DraftError(f"{where} must be a mapping with id, label, description")
    _check_keys(raw, _OUTCOME_KEYS, where)
    oid = raw.get("id")
    if not isinstance(oid, str) or not OUTCOME_ID_RE.match(oid):
        raise DraftError(
            f"{where}.id must match {OUTCOME_ID_RE.pattern} "
            f"(lowercase letters, digits, hyphens), got {oid!r}"
        )
    impact = raw.get("typical_impact_class")
    if impact is not None and impact not in IMPACT_CLASSES:
        raise DraftError(
            f"{where}.typical_impact_class must be one of {', '.join(IMPACT_CLASSES)} "
            f"or absent, got {impact!r}"
        )
    return OutcomeClass(
        id=oid,
        label=_text(raw.get("label"), f"{where}.label", required=True),
        description=_text(raw.get("description"), f"{where}.description", required=True),
        typical_impact_class=impact,
    )


def _domain(raw: object, where: str) -> Domain:
    if not isinstance(raw, dict):
        raise DraftError(f"{where} must be a mapping with id and definition")
    _check_keys(raw, _DOMAIN_KEYS, where)
    did = raw.get("id")
    if not isinstance(did, str) or not BRIEF_DOMAIN_RE.match(did):
        raise DraftError(
            f"{where}.id must match {BRIEF_DOMAIN_RE.pattern} (capital letters and digits, "
            f"2 to 10 characters, starting with a letter), got {did!r}"
        )
    definition = _text(raw.get("definition"), f"{where}.definition", required=True).strip()
    if len(definition) > MAX_DOMAIN_DEFINITION or "\n" in definition:
        raise DraftError(
            f"{where}.definition must be one line of at most {MAX_DOMAIN_DEFINITION} characters"
        )
    return Domain(id=did, definition=definition, source="brief")


def merge_outcomes(
    profile: tuple[OutcomeClass, ...], extras: tuple[OutcomeClass, ...]
) -> tuple[OutcomeClass, ...]:
    """The profile's outcomes followed by the brief's extras. A repeated id is an error."""
    seen: set[str] = set()
    for item in (*profile, *extras):
        if item.id in seen:
            raise DraftError(
                f"outcome id {item.id!r} is defined twice (a brief extra_outcomes entry may not "
                "reuse an id from the profile or from another extra)"
            )
        seen.add(item.id)
    return (*profile, *extras)


def load_brief(path: Path) -> ContextBrief:
    """Read a brief. A missing file is an empty brief; anything malformed is an error."""
    if not path.exists():
        return ContextBrief()
    doc = _load_yaml(path)
    if doc is None:
        return ContextBrief()
    where = str(path)
    if not isinstance(doc, dict):
        raise DraftError(f"{where}: the brief must be a mapping of keys")
    _check_keys(doc, _BRIEF_KEYS, where)
    texts = {k: _text(doc.get(k), f"{where}: {k}") for k in _BRIEF_TEXT_KEYS}
    raw_extras = doc.get("extra_outcomes")
    if raw_extras is None:
        raw_extras = []
    if not isinstance(raw_extras, list):
        raise DraftError(f"{where}: extra_outcomes must be a list")
    if len(raw_extras) > MAX_EXTRA_OUTCOMES:
        raise DraftError(
            f"{where}: {len(raw_extras)} extra_outcomes; at most {MAX_EXTRA_OUTCOMES} are allowed"
        )
    extras = tuple(
        _outcome(item, f"{where}: extra_outcomes[{i}]") for i, item in enumerate(raw_extras)
    )
    merge_outcomes((), extras)  # duplicate ids among the extras
    raw_domains = doc.get("domains")
    if raw_domains is None:
        raw_domains = []
    if not isinstance(raw_domains, list):
        raise DraftError(f"{where}: domains must be a list")
    if len(raw_domains) > MAX_DOMAINS:
        raise DraftError(f"{where}: {len(raw_domains)} domains; at most {MAX_DOMAINS} are allowed")
    domains = tuple(_domain(item, f"{where}: domains[{i}]") for i, item in enumerate(raw_domains))
    if len({d.id for d in domains}) != len(domains):
        raise DraftError(f"{where}: a domain id is listed twice in domains")
    confirmed = _text(doc.get("confirmed_by"), f"{where}: confirmed_by").strip()
    return ContextBrief(
        extra_outcomes=extras, domains=domains, confirmed_by=confirmed or None, **texts
    )


def shipped_profiles() -> list[str]:
    if not PROFILES_DIR.is_dir():
        return []
    return sorted(p.stem for p in PROFILES_DIR.glob("*.yaml"))


def load_profile(profile_id: str) -> tuple[str, str, tuple[OutcomeClass, ...]]:
    """(id, status, outcomes) of a shipped profile. Strict: a malformed profile is an error."""
    if profile_id not in shipped_profiles():
        raise DraftError(
            f"no outcome profile {profile_id!r}; shipped profiles: "
            f"{', '.join(shipped_profiles()) or 'none'}"
        )
    path = PROFILES_DIR / f"{profile_id}.yaml"
    doc = _load_yaml(path)
    where = str(path)
    if not isinstance(doc, dict):
        raise DraftError(f"{where}: a profile must be a mapping of keys")
    _check_keys(doc, _PROFILE_KEYS, where)
    if doc.get("schema") != PROFILE_SCHEMA or doc.get("schema_version") != PROFILE_SCHEMA_VERSION:
        raise DraftError(f"{where}: not an {PROFILE_SCHEMA} v{PROFILE_SCHEMA_VERSION} document")
    if doc.get("id") != profile_id:
        raise DraftError(f"{where}: id {doc.get('id')!r} does not match the file name")
    status = _text(doc.get("status"), f"{where}: status", required=True)
    _text(doc.get("note"), f"{where}: note", required=True)
    raw = doc.get("outcomes")
    if not isinstance(raw, list) or not raw:
        raise DraftError(f"{where}: outcomes must be a non-empty list")
    outcomes = merge_outcomes(
        tuple(_outcome(item, f"{where}: outcomes[{i}]") for i, item in enumerate(raw)), ()
    )
    return profile_id, status, outcomes


def profile_note(profile_id: str) -> str:
    """The `note` of a shipped profile (the caveat shown alongside its status)."""
    doc = _load_yaml(PROFILES_DIR / f"{profile_id}.yaml")
    return str(doc["note"])
