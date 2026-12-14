"""Regime profiles: data files (`rr-privacy-regime` v1) saying which concepts a law has.

    schema: rr-privacy-regime
    schema_version: 1
    id: gdpr
    title: ...
    jurisdiction: ...
    status: unreviewed-draft        # anything not practitioner-reviewed
    standard_pack: gdpr             # optional id of a standards pack
    non_claims: ["..."]
    concepts:
      legal_basis: {refs: ["Art. 6"], paraphrase: "..."}
      rights: {refs: [...], paraphrase: "...", rights: [access, erasure]}
      special_categories: {refs: [...], paraphrase: "...", categories: [health]}
      impact_assessment: {refs: [...], paraphrase: "...", required_for: [special_categories]}
      breach_notification: {refs: [...], paraphrase: "...", hours: 72}

A concept absent from a profile is not applicable under that regime and its checks are skipped.
Loading is strict: duplicate keys, anchors, unknown keys, unknown concepts and wrong types are
errors (exit 2). Built-in profiles ship in `regimes/*.yaml`; a project adds its own through
`privacy.regime_files` in the data map, same schema.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from ..errors import RegisterError, RiskratedError
from ..register import _reject_duplicate_keys
from .concepts import CONCEPTS

SCHEMA = "rr-privacy-regime"
SCHEMA_VERSION = 1
SHIPPED_ROOT = Path(__file__).resolve().parent / "regimes"
MAX_PARAPHRASE = 300
_MAX_BYTES = 256 * 1024
_SLUG = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
_TOP = {
    "schema", "schema_version", "id", "title", "jurisdiction", "status", "standard_pack",
    "non_claims", "concepts",
}
_COMMON = {"refs", "paraphrase"}
# concept id -> its extra parameter keys; every other concept takes none
_PARAMS: dict[str, set[str]] = {
    "special_categories": {"categories"},
    "impact_assessment": {"required_for"},
    "rights": {"rights"},
    "breach_notification": {"hours"},
}
# values `impact_assessment.required_for` may hold (what the checks can evaluate)
REQUIRED_FOR_VALUES = ("special_categories",)


class RegimeError(RiskratedError):
    """A regime profile cannot be loaded or found. Exit code 2."""

    def __init__(self, where: str, message: str) -> None:
        super().__init__(f"regime {where}: {message}")


@dataclass(frozen=True)
class Concept:
    id: str
    refs: tuple[str, ...]
    paraphrase: str
    categories: tuple[str, ...] = ()      # special_categories
    required_for: tuple[str, ...] = ()    # impact_assessment
    rights: tuple[str, ...] = ()          # rights
    hours: int | None = None              # breach_notification


@dataclass(frozen=True)
class Regime:
    id: str
    title: str
    jurisdiction: str
    status: str
    standard_pack: str | None
    non_claims: tuple[str, ...]
    concepts: tuple[Concept, ...]
    source: str  # "built-in" or the file path

    def concept(self, concept_id: str) -> Concept | None:
        return next((c for c in self.concepts if c.id == concept_id), None)


def _fail(where: str, message: str) -> RegimeError:
    return RegimeError(where, message)


def _text(raw: dict[str, Any], key: str, where: str) -> str:
    value = raw.get(key)
    if not isinstance(value, str) or not value.strip():
        raise _fail(where, f"`{key}` must be a non-empty string")
    return value


def _strings(
    value: object, key: str, where: str, *, slug: bool, non_empty: bool
) -> tuple[str, ...]:
    if not isinstance(value, list) or (non_empty and not value):
        raise _fail(where, f"`{key}` must be a {'non-empty ' if non_empty else ''}list")
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise _fail(where, f"`{key}` entries must be non-empty strings, got {item!r}")
        if slug and not _SLUG.match(item):
            raise _fail(where, f"`{key}` entry {item!r} must be a lowercase slug")
    if len(set(value)) != len(value):
        raise _fail(where, f"`{key}` has a duplicate entry")
    return tuple(value)


def _mapping(raw: object, where: str, allowed: set[str]) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise _fail(where, f"must be a mapping, got {type(raw).__name__}")
    for key in raw:
        if not isinstance(key, str):
            raise _fail(where, f"key {key!r} is not a string")
    unknown = sorted(set(raw) - allowed)
    if unknown:
        raise _fail(
            where, f"unknown key(s): {', '.join(unknown)} (allowed: {', '.join(sorted(allowed))})"
        )
    return raw


def _concept(concept_id: str, raw: object, where: str) -> Concept:
    here = f"{where} concept {concept_id!r}"
    entry = _mapping(raw, here, _COMMON | _PARAMS.get(concept_id, set()))
    paraphrase = _text(entry, "paraphrase", here)
    if len(paraphrase) > MAX_PARAPHRASE:
        raise _fail(here, f"`paraphrase` is {len(paraphrase)} characters; the limit is "
                    f"{MAX_PARAPHRASE} (paraphrase, do not copy the text)")
    if "refs" not in entry:
        raise _fail(here, "`refs` is required (clause ids; a list, possibly of one)")
    kwargs: dict[str, Any] = {}
    if concept_id == "special_categories":
        kwargs["categories"] = _strings(
            entry.get("categories"), "categories", here, slug=True, non_empty=True
        )
    elif concept_id == "rights":
        kwargs["rights"] = _strings(
            entry.get("rights"), "rights", here, slug=True, non_empty=True
        )
    elif concept_id == "impact_assessment":
        required_for = _strings(
            entry.get("required_for", []), "required_for", here, slug=True, non_empty=False
        )
        bad = [v for v in required_for if v not in REQUIRED_FOR_VALUES]
        if bad:
            raise _fail(here, f"`required_for` entries {bad} are not supported "
                        f"(supported: {list(REQUIRED_FOR_VALUES)})")
        kwargs["required_for"] = required_for
    elif concept_id == "breach_notification":
        hours = entry.get("hours")
        if isinstance(hours, bool) or not isinstance(hours, int) or hours <= 0:
            raise _fail(here, "`hours` must be a positive integer")
        kwargs["hours"] = hours
    return Concept(
        id=concept_id,
        refs=_strings(entry["refs"], "refs", here, slug=False, non_empty=True),
        paraphrase=paraphrase, **kwargs,
    )


def parse_regime(data: object, source: str) -> Regime:
    top = _mapping(data, source, _TOP)
    if top.get("schema") != SCHEMA:
        raise _fail(source, f"`schema` must be {SCHEMA!r}")
    version = top.get("schema_version")
    if isinstance(version, bool) or version != SCHEMA_VERSION:
        raise _fail(source, f"`schema_version` must be {SCHEMA_VERSION}, got {version!r}")
    regime_id = _text(top, "id", source)
    if not _SLUG.match(regime_id):
        raise _fail(source, f"`id` {regime_id!r} must be a lowercase slug")
    where = regime_id
    pack = top.get("standard_pack")
    if pack is not None and (not isinstance(pack, str) or not _SLUG.match(pack)):
        raise _fail(where, "`standard_pack` must be a standards pack id (slug)")
    concepts_raw = _mapping(top.get("concepts"), f"{where} concepts", set(CONCEPTS))
    if not concepts_raw:
        raise _fail(where, "`concepts` must name at least one concept")
    return Regime(
        id=regime_id, title=_text(top, "title", where),
        jurisdiction=_text(top, "jurisdiction", where), status=_text(top, "status", where),
        standard_pack=pack,
        non_claims=_strings(top.get("non_claims"), "non_claims", where, slug=False, non_empty=True),
        concepts=tuple(_concept(cid, concepts_raw[cid], where) for cid in sorted(concepts_raw)),
        source=source,
    )


def load_regime_file(path: Path, *, source: str | None = None) -> Regime:
    if not path.is_file():
        raise _fail(str(path), "profile file not found")
    raw = path.read_bytes()
    if len(raw) > _MAX_BYTES:
        raise _fail(str(path), f"profile larger than {_MAX_BYTES} bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise _fail(str(path), f"not valid UTF-8: {exc}") from exc
    loader = yaml.SafeLoader(text)
    try:
        node = loader.get_single_node()
        if node is None:
            raise _fail(str(path), "profile is empty")
        try:
            _reject_duplicate_keys(path, node)
        except RegisterError as exc:
            raise _fail(str(path), exc.message) from exc
        data = loader.construct_document(node)
    except yaml.YAMLError as exc:
        problem = getattr(exc, "problem", None) or exc
        raise _fail(str(path), f"invalid YAML: {problem}") from exc
    finally:
        loader.dispose()
    return parse_regime(data, source or str(path))


def builtin_regimes() -> dict[str, Regime]:
    out: dict[str, Regime] = {}
    for path in sorted(SHIPPED_ROOT.glob("*.yaml")):
        regime = load_regime_file(path, source="built-in")
        if regime.id != path.stem:
            raise _fail(str(path), f"`id` {regime.id!r} must equal the file name {path.stem!r}")
        out[regime.id] = regime
    return out


def resolve_regimes(
    ids: Iterable[str], regime_files: Iterable[str], root: Path
) -> tuple[Regime, ...]:
    """The regimes a data map selects: built-ins by id, project files by relative path.

    An id that is neither a built-in nor the id of a listed file is an error, never skipped. A
    project file may not reuse a built-in id (it would silently change what a name means).
    """
    shipped = builtin_regimes()
    resolved_root = root.resolve()
    project: dict[str, Regime] = {}
    for name in regime_files:
        path = (root / name).resolve()
        if not path.is_relative_to(resolved_root):
            raise _fail(name, "file resolves outside the project")
        regime = load_regime_file(path, source=name)
        if regime.id in shipped:
            raise _fail(name, f"`id` {regime.id!r} is a built-in regime id; choose another")
        if regime.id in project:
            raise _fail(name, f"duplicate regime id {regime.id!r} across regime_files")
        project[regime.id] = regime
    chosen: list[Regime] = []
    for regime_id in ids:
        found = project.get(regime_id) or shipped.get(regime_id)
        if found is None:
            known = sorted({*shipped, *project})
            raise _fail(regime_id, f"unknown regime (known: {', '.join(known) or 'none'})")
        chosen.append(found)
    return tuple(chosen)
