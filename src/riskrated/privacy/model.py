"""The optional `privacy:` section of the data map (see docs/privacy.md).

    privacy:
      regimes: [gdpr]                 # built-in regime profiles
      regime_files: [rel/path.yaml]   # project-supplied profiles, relative, inside the project
      allowed_regions: [eu, eea]      # compared exactly with vendor terms.region and system region
      systems:
        - system: crm
          personal_data: "yes"        # yes | no | unknown (YAML true/false are read as yes/no)
          subjects: [customers]
          special_categories: [health]
          purposes: ["order fulfilment"]
          legal_basis_ref: "DPO-2026-03"
          retention_days: 730
          region: eu
          transfer_ref: "..."
          assessment_ref: "..."
          rights: {erasure: RR-ERASE-1, objection: {not_applicable: "DPO-2026-04"}}
      vendors:
        - {vendor: example-llm, processor_agreement_ref: "DPA-2026-02"}

This module only reads the shape (strict: unknown keys, wrong types, unknown ids are errors, exit
2). Whether the declaration satisfies a regime is `check.py`. `ref` fields point at a human
decision (a memo, a ticket) and are never interpreted. It imports nothing from `datamap` so that
`datamap.model` can call it without an import cycle: the caller passes a `fail` factory.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Collection
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

from .concepts import LOCATION_KINDS, PERSONAL_DATA_VALUES

Fail = Callable[[str, str], Exception]

_SLUG = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
_PRIVACY = {"regimes", "regime_files", "allowed_regions", "systems", "vendors"}
_SYSTEM = {
    "system", "personal_data", "subjects", "special_categories", "purposes", "legal_basis_ref",
    "retention_days", "region", "transfer_ref", "assessment_ref", "rights", "locations",
}
_LOCATION = {"id", "kind", "ref", "fields", "paths", "retention_days", "region", "erasure"}
_VENDOR = {"vendor", "processor_agreement_ref"}
_NOT_APPLICABLE = {"not_applicable"}


@dataclass(frozen=True)
class RightDecl:
    """How a system meets one right: a register row id, or a recorded reason it does not apply."""

    right: str
    row_id: str | None
    not_applicable_ref: str | None


@dataclass(frozen=True)
class PrivacyLocation:
    """One place personal data lands inside a system: a table, a log stream, a cache, a backup.

    `ref` says where in the system's own words (`users.email`, `app log, event magic_link`).
    `erasure` is how an erasure request reaches this place: a register row id, or a reason it
    does not apply (for example a log that expires on its own)."""

    id: str
    kind: str
    ref: str
    fields: tuple[str, ...]
    paths: tuple[str, ...]
    retention_days: int | None
    region: str | None
    erasure: RightDecl | None


@dataclass(frozen=True)
class PrivacySystem:
    system: str
    personal_data: str  # yes | no | unknown
    subjects: tuple[str, ...]
    special_categories: tuple[str, ...]
    purposes: tuple[str, ...]
    legal_basis_ref: str | None
    retention_days: int | None
    region: str | None
    transfer_ref: str | None
    assessment_ref: str | None
    rights: tuple[RightDecl, ...]
    locations: tuple[PrivacyLocation, ...] = ()

    def right(self, name: str) -> RightDecl | None:
        return next((r for r in self.rights if r.right == name), None)


@dataclass(frozen=True)
class PrivacyVendor:
    vendor: str
    processor_agreement_ref: str | None


@dataclass(frozen=True)
class Privacy:
    regimes: tuple[str, ...]
    regime_files: tuple[str, ...]
    allowed_regions: tuple[str, ...] | None
    systems: tuple[PrivacySystem, ...]
    vendors: tuple[PrivacyVendor, ...]


def _mapping(raw: object, where: str, allowed: Collection[str], fail: Fail) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise fail(where, f"must be a mapping, got {type(raw).__name__}")
    for key in raw:
        if not isinstance(key, str):
            raise fail(where, f"key {key!r} is not a string")
    unknown = sorted(set(raw) - set(allowed))
    if unknown:
        raise fail(
            where, f"unknown key(s): {', '.join(unknown)} (allowed: {', '.join(sorted(allowed))})"
        )
    return raw


def _text(raw: dict[str, Any], key: str, where: str, fail: Fail) -> str:
    value = raw.get(key)
    if not isinstance(value, str) or not value.strip():
        raise fail(where, f"`{key}` must be a non-empty string")
    return value


def _opt_text(raw: dict[str, Any], key: str, where: str, fail: Fail) -> str | None:
    return _text(raw, key, where, fail) if key in raw else None


def _list(
    raw: dict[str, Any], key: str, where: str, fail: Fail, *,
    required: bool = False, slug: bool = False,
) -> tuple[str, ...]:
    if key not in raw:
        if required:
            raise fail(where, f"`{key}` is required")
        return ()
    value = raw[key]
    if not isinstance(value, list) or (required and not value):
        raise fail(where, f"`{key}` must be a {'non-empty ' if required else ''}list")
    out: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise fail(where, f"`{key}` entries must be non-empty strings, got {item!r}")
        if slug and not _SLUG.match(item):
            raise fail(where, f"`{key}` entry {item!r} must be a lowercase slug ([a-z0-9._-])")
        out.append(item)
    if len(set(out)) != len(out):
        raise fail(where, f"`{key}` has a duplicate entry")
    return tuple(out)


def _personal_data(raw: dict[str, Any], where: str, fail: Fail) -> str:
    if "personal_data" not in raw:
        raise fail(where, "`personal_data` is required (yes, no or unknown)")
    value = raw["personal_data"]
    if value is True:
        return "yes"
    if value is False:
        return "no"
    if isinstance(value, str) and value in PERSONAL_DATA_VALUES:
        return value
    raise fail(where, f"`personal_data` must be one of {list(PERSONAL_DATA_VALUES)}, got {value!r}")


def _rights(raw: dict[str, Any], where: str, fail: Fail) -> tuple[RightDecl, ...]:
    if "rights" not in raw:
        return ()
    value = _mapping_any(raw["rights"], f"{where} rights", fail)
    out: list[RightDecl] = []
    for name in sorted(value):
        if not _SLUG.match(name):
            raise fail(f"{where} rights", f"right {name!r} must be a lowercase slug")
        item = value[name]
        if isinstance(item, str) and item.strip():
            out.append(RightDecl(name, item, None))
        elif isinstance(item, dict):
            na = _mapping(item, f"{where} rights.{name}", _NOT_APPLICABLE, fail)
            out.append(RightDecl(
                name, None, _text(na, "not_applicable", f"{where} rights.{name}", fail)
            ))
        else:
            raise fail(
                f"{where} rights",
                f"right {name!r} must be a register row id or {{not_applicable: <ref>}}, "
                f"got {item!r}",
            )
    return tuple(out)


def _decl(name: str, item: object, where: str, fail: Fail) -> RightDecl:
    """A register row id, or {not_applicable: <ref>}."""
    if isinstance(item, str) and item.strip():
        return RightDecl(name, item, None)
    if isinstance(item, dict):
        na = _mapping(item, where, _NOT_APPLICABLE, fail)
        return RightDecl(name, None, _text(na, "not_applicable", where, fail))
    raise fail(where, f"must be a register row id or {{not_applicable: <ref>}}, got {item!r}")


def _locations(raw: dict[str, Any], where: str, fail: Fail) -> tuple[PrivacyLocation, ...]:
    if "locations" not in raw:
        return ()
    items = raw["locations"]
    if not isinstance(items, list):
        raise fail(where, "`locations` must be a list")
    out: list[PrivacyLocation] = []
    for index, item in enumerate(items):
        here = f"{where} locations[{index}]"
        entry = _mapping(item, here, _LOCATION, fail)
        lid = _text(entry, "id", here, fail)
        if not _SLUG.match(lid):
            raise fail(here, f"`id` {lid!r} must be a lowercase slug ([a-z0-9._-])")
        here = f"{where} location {lid!r}"
        kind = _text(entry, "kind", here, fail)
        if kind not in LOCATION_KINDS:
            raise fail(here, f"`kind` must be one of {list(LOCATION_KINDS)}, got {kind!r}")
        retention = entry.get("retention_days")
        if "retention_days" in entry and (
            isinstance(retention, bool) or not isinstance(retention, int) or retention < 0
        ):
            raise fail(here, "`retention_days` must be a non-negative integer")
        paths = _list(entry, "paths", here, fail)
        for path in paths:
            posix = PurePosixPath(path)
            if posix.is_absolute() or ".." in posix.parts or "\\" in path:
                raise fail(here, f"`paths` entry {path!r} must be a relative posix path "
                           "inside the project")
        out.append(PrivacyLocation(
            id=lid, kind=kind, ref=_text(entry, "ref", here, fail),
            fields=_list(entry, "fields", here, fail, required=True),
            paths=paths,
            retention_days=retention if "retention_days" in entry else None,
            region=_opt_text(entry, "region", here, fail),
            erasure=_decl("erasure", entry["erasure"], f"{here} erasure", fail)
            if "erasure" in entry else None,
        ))
    _unique([loc.id for loc in out], f"{where} location", fail)
    return tuple(out)


def _mapping_any(raw: object, where: str, fail: Fail) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise fail(where, f"must be a mapping, got {type(raw).__name__}")
    for key in raw:
        if not isinstance(key, str):
            raise fail(where, f"key {key!r} is not a string")
    return raw


def parse_privacy(
    raw: object, fail: Fail, *, system_ids: Collection[str], vendor_ids: Collection[str]
) -> Privacy:
    top = _mapping(raw, "privacy", _PRIVACY, fail)
    regimes = _list(top, "regimes", "privacy", fail, required=True, slug=True)
    files = _list(top, "regime_files", "privacy", fail)
    for name in files:
        posix = PurePosixPath(name)
        if posix.is_absolute() or ".." in posix.parts or "\\" in name:
            raise fail(
                "privacy", f"`regime_files` entry {name!r} must be a relative posix path "
                "inside the project"
            )
    allowed = _list(top, "allowed_regions", "privacy", fail) if "allowed_regions" in top else None

    systems: list[PrivacySystem] = []
    raw_systems = top.get("systems", [])
    if not isinstance(raw_systems, list):
        raise fail("privacy", "`systems` must be a list")
    for index, item in enumerate(raw_systems):
        where = f"privacy.systems[{index}]"
        entry = _mapping(item, where, _SYSTEM, fail)
        sid = _text(entry, "system", where, fail)
        where = f"privacy system {sid!r}"
        if sid not in system_ids:
            raise fail(where, "is not a system in the data map")
        retention = entry.get("retention_days")
        if "retention_days" in entry and (
            isinstance(retention, bool) or not isinstance(retention, int) or retention < 0
        ):
            raise fail(where, "`retention_days` must be a non-negative integer")
        systems.append(PrivacySystem(
            system=sid, personal_data=_personal_data(entry, where, fail),
            subjects=_list(entry, "subjects", where, fail),
            special_categories=_list(entry, "special_categories", where, fail, slug=True),
            purposes=_list(entry, "purposes", where, fail),
            legal_basis_ref=_opt_text(entry, "legal_basis_ref", where, fail),
            retention_days=retention if "retention_days" in entry else None,
            region=_opt_text(entry, "region", where, fail),
            transfer_ref=_opt_text(entry, "transfer_ref", where, fail),
            assessment_ref=_opt_text(entry, "assessment_ref", where, fail),
            rights=_rights(entry, where, fail),
            locations=_locations(entry, where, fail),
        ))
    _unique([s.system for s in systems], "privacy system", fail)

    vendors: list[PrivacyVendor] = []
    raw_vendors = top.get("vendors", [])
    if not isinstance(raw_vendors, list):
        raise fail("privacy", "`vendors` must be a list")
    for index, item in enumerate(raw_vendors):
        where = f"privacy.vendors[{index}]"
        entry = _mapping(item, where, _VENDOR, fail)
        vid = _text(entry, "vendor", where, fail)
        where = f"privacy vendor {vid!r}"
        if vid not in vendor_ids:
            raise fail(where, "is not a vendor in the data map")
        vendors.append(PrivacyVendor(vid, _opt_text(entry, "processor_agreement_ref", where, fail)))
    _unique([v.vendor for v in vendors], "privacy vendor", fail)

    return Privacy(
        regimes=regimes, regime_files=files, allowed_regions=allowed,
        systems=tuple(systems), vendors=tuple(vendors),
    )


def _unique(ids: list[str], what: str, fail: Fail) -> None:
    seen: set[str] = set()
    for value in ids:
        if value in seen:
            raise fail("privacy", f"duplicate {what} {value!r}")
        seen.add(value)
