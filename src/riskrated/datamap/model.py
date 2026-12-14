"""The data map file (`rr-data-map`, schema_version 1, provisional).

    schema: rr-data-map
    schema_version: 1
    classes: [public, internal, confidential, restricted]   # lowest to highest, 2 or more
    exclude_paths: ["**/tests/**"]       # optional; every exclusion is counted in the report
    systems:
      - id: ledger
        description: fund ledger service
        class: restricted
        mnpi: true                       # optional overlay; requires the top class
        owner: head of operations        # role accountable for the data, never a personal email
        paths: ["src/ledger/**"]         # source files this system owns
        external_processing: {permitted: false}   # or {permitted: true, ref: "COUNSEL-2026-07"}
    vendors:
      - id: example-llm
        description: hosted model API
        max_class: internal              # highest class it may receive
        mnpi_allowed: false
        modules: [example_llm]           # Python imports and hosts the egress scan attributes to it
        hosts: [api.example-llm.com]
        terms: {retention_days: 0, training_use: false, subprocessors_reviewed: true, region: us}
        approval: {ref: "CCO-2026-014", approved_by: chief compliance officer, date: 2026-09-01}
    flows:
      - {system: support-bot, vendor: example-llm, purpose: "summarise support tickets"}
    privacy: {...}                       # optional personal-data labels; see privacy/model.py

Strict like the register: duplicate YAML keys, anchors and aliases, unknown keys and wrong types
are errors (exit 2). Whether the declaration is *consistent* is `check.py`'s job (exit 1).
A class, a flow or an approval is a human decision; `ref` fields point at where it was made
(counsel memo, CCO approval) and are never interpreted here.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

from ..errors import RiskratedError
from ..privacy.model import Privacy, parse_privacy
from ..register import _reject_duplicate_keys

SCHEMA = "rr-data-map"
SCHEMA_VERSION = 1
_MAX_BYTES = 2 * 1024 * 1024

_SLUG = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
_MODULE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$")
_HOST = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")
_TOP = {
    "schema", "schema_version", "schema_status", "classes", "systems", "vendors", "flows",
    "exclude_paths", "privacy",
}
_SYSTEM = {"id", "description", "class", "mnpi", "owner", "paths", "external_processing"}
_VENDOR = {
    "id", "description", "max_class", "mnpi_allowed", "modules", "hosts", "terms", "approval",
}
_TERMS = {"retention_days", "training_use", "subprocessors_reviewed", "region"}
_APPROVAL = {"ref", "approved_by", "date"}
_FLOW = {"system", "vendor", "purpose"}
_EXTERNAL = {"permitted", "ref"}


class DataMapError(RiskratedError):
    """The data map cannot be loaded (malformed, not merely inconsistent). Exit code 2."""

    def __init__(self, path: Path, message: str) -> None:
        super().__init__(f"{path}: {message}")


@dataclass(frozen=True)
class System:
    id: str
    description: str
    klass: str
    rank: int
    mnpi: bool
    owner: str
    paths: tuple[str, ...]
    external_permitted: bool
    external_ref: str | None


@dataclass(frozen=True)
class Terms:
    retention_days: int
    training_use: bool
    subprocessors_reviewed: bool
    region: str


@dataclass(frozen=True)
class Approval:
    ref: str
    approved_by: str
    date: date


@dataclass(frozen=True)
class Vendor:
    id: str
    description: str
    max_class: str
    max_rank: int
    mnpi_allowed: bool
    modules: tuple[str, ...]
    hosts: tuple[str, ...]
    terms: Terms
    approval: Approval | None


@dataclass(frozen=True)
class Flow:
    system: str
    vendor: str
    purpose: str


@dataclass(frozen=True)
class DataMap:
    path: Path
    sha256: str
    classes: tuple[str, ...]
    systems: tuple[System, ...]
    vendors: tuple[Vendor, ...]
    flows: tuple[Flow, ...]
    exclude_paths: tuple[str, ...]
    privacy: Privacy | None = None  # the optional `privacy:` section (docs/privacy.md)

    @property
    def top_class(self) -> str:
        return self.classes[-1]

    def rank(self, klass: str) -> int:
        return self.classes.index(klass)


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


class _Parser:
    def __init__(self, path: Path) -> None:
        self.path = path

    def fail(self, where: str, message: str) -> DataMapError:
        return DataMapError(self.path, f"{where}: {message}")

    def mapping(self, raw: object, where: str, allowed: set[str]) -> dict[str, Any]:
        if not isinstance(raw, dict):
            raise self.fail(where, f"must be a mapping, got {type(raw).__name__}")
        for key in raw:
            if not isinstance(key, str):
                raise self.fail(where, f"key {key!r} is not a string")
        unknown = sorted(set(raw) - allowed)
        if unknown:
            raise self.fail(
                where,
                f"unknown key(s): {', '.join(unknown)} (allowed: {', '.join(sorted(allowed))})",
            )
        return raw

    def text(self, raw: dict[str, Any], key: str, where: str) -> str:
        value = raw.get(key)
        if not isinstance(value, str) or not value.strip():
            raise self.fail(where, f"`{key}` must be a non-empty string")
        return value

    def boolean(self, raw: dict[str, Any], key: str, where: str, *, default: bool | None) -> bool:
        if key not in raw:
            if default is None:
                raise self.fail(where, f"`{key}` is required (true or false)")
            return default
        value = raw[key]
        if not isinstance(value, bool):
            raise self.fail(where, f"`{key}` must be true or false, got {value!r}")
        return value

    def slug(self, raw: dict[str, Any], key: str, where: str) -> str:
        value = self.text(raw, key, where)
        if not _SLUG.match(value):
            raise self.fail(where, f"`{key}` {value!r} must be a lowercase slug ([a-z0-9._-])")
        return value

    def string_list(
        self, raw: dict[str, Any], key: str, where: str, pattern: re.Pattern[str] | None,
        *, required: bool,
    ) -> tuple[str, ...]:
        if key not in raw:
            if required:
                raise self.fail(where, f"`{key}` is required")
            return ()
        value = raw[key]
        if not isinstance(value, list) or (required and not value):
            raise self.fail(where, f"`{key}` must be a {'non-empty ' if required else ''}list")
        out: list[str] = []
        for item in value:
            if not isinstance(item, str) or not item.strip():
                raise self.fail(where, f"`{key}` entries must be non-empty strings, got {item!r}")
            if pattern is not None and not pattern.match(item):
                raise self.fail(where, f"`{key}` entry {item!r} is not a valid value")
            out.append(item)
        if len(set(out)) != len(out):
            raise self.fail(where, f"`{key}` has a duplicate entry")
        return tuple(out)

    def globs(
        self, raw: dict[str, Any], key: str, where: str, *, required: bool
    ) -> tuple[str, ...]:
        values = self.string_list(raw, key, where, None, required=required)
        for value in values:
            posix = PurePosixPath(value)
            if posix.is_absolute() or ".." in posix.parts or "\\" in value:
                raise self.fail(
                    where,
                    f"`{key}` entry {value!r} must be a relative posix glob inside the project",
                )
        return values

    def when(self, raw: dict[str, Any], key: str, where: str) -> date:
        value = raw.get(key)
        if isinstance(value, datetime):
            raise self.fail(where, f"`{key}` must be a date (YYYY-MM-DD), not a timestamp")
        if isinstance(value, date):
            return value
        if isinstance(value, str):
            try:
                return date.fromisoformat(value)
            except ValueError:
                pass
        raise self.fail(where, f"`{key}` must be a date (YYYY-MM-DD), got {value!r}")


def load_data_map(path: Path) -> DataMap:
    if not path.is_file():
        raise DataMapError(path, "data map not found")
    raw_bytes = path.read_bytes()
    if len(raw_bytes) > _MAX_BYTES:
        raise DataMapError(path, f"data map larger than {_MAX_BYTES} bytes")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DataMapError(path, f"not valid UTF-8: {exc}") from exc
    loader = yaml.SafeLoader(text)
    try:
        node = loader.get_single_node()
        if node is None:
            raise DataMapError(path, "data map is empty")
        _reject_duplicate_keys(path, node)
        data = loader.construct_document(node)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        line = f"line {mark.line + 1}: " if mark is not None else ""
        problem = getattr(exc, "problem", None) or exc
        raise DataMapError(path, f"invalid YAML: {line}{problem}") from exc
    finally:
        loader.dispose()
    return _build(path, hashlib.sha256(raw_bytes).hexdigest(), data)


def _build(path: Path, digest: str, data: object) -> DataMap:
    p = _Parser(path)
    top = p.mapping(data, "top level", _TOP)
    if top.get("schema") != SCHEMA:
        raise p.fail("top level", f"`schema` must be {SCHEMA!r}")
    version = top.get("schema_version")
    if not _is_int(version) or version != SCHEMA_VERSION:
        raise p.fail("top level", f"`schema_version` must be {SCHEMA_VERSION}, got {version!r}")

    classes = p.string_list(top, "classes", "top level", _SLUG, required=True)
    if len(classes) < 2:
        raise p.fail("top level", "`classes` needs at least two entries, lowest to highest")

    raw_systems = top.get("systems")
    if not isinstance(raw_systems, list) or not raw_systems:
        raise p.fail("top level", "`systems` must be a non-empty list")
    systems: list[System] = []
    for index, item in enumerate(raw_systems):
        where = f"systems[{index}]"
        raw = p.mapping(item, where, _SYSTEM)
        sid = p.slug(raw, "id", where)
        where = f"system {sid!r}"
        klass = p.text(raw, "class", where)
        if klass not in classes:
            raise p.fail(where, f"`class` {klass!r} is not one of {list(classes)}")
        external = p.mapping(raw.get("external_processing", {"permitted": False}),
                             f"{where} external_processing", _EXTERNAL)
        permitted = p.boolean(external, "permitted", f"{where} external_processing", default=None)
        ref = external.get("ref")
        if permitted and (not isinstance(ref, str) or not ref.strip()):
            raise p.fail(
                where, "external_processing.permitted is true, so `ref` (the counsel or CCO "
                "determination it rests on) is required"
            )
        if ref is not None and not isinstance(ref, str):
            raise p.fail(where, "external_processing.ref must be a string")
        systems.append(System(
            id=sid, description=p.text(raw, "description", where), klass=klass,
            rank=classes.index(klass), mnpi=p.boolean(raw, "mnpi", where, default=False),
            owner=p.text(raw, "owner", where), paths=p.globs(raw, "paths", where, required=True),
            external_permitted=permitted, external_ref=ref,
        ))
    _unique([s.id for s in systems], "system", p)

    vendors: list[Vendor] = []
    raw_vendors = top.get("vendors", [])
    if not isinstance(raw_vendors, list):
        raise p.fail("top level", "`vendors` must be a list")
    for index, item in enumerate(raw_vendors):
        where = f"vendors[{index}]"
        raw = p.mapping(item, where, _VENDOR)
        vid = p.slug(raw, "id", where)
        where = f"vendor {vid!r}"
        max_class = p.text(raw, "max_class", where)
        if max_class not in classes:
            raise p.fail(where, f"`max_class` {max_class!r} is not one of {list(classes)}")
        terms_raw = p.mapping(raw.get("terms"), f"{where} terms", _TERMS)
        for key in _TERMS:
            if key not in terms_raw:
                raise p.fail(f"{where} terms", f"`{key}` is required (an unknown term is a gap)")
        retention = terms_raw["retention_days"]
        if not _is_int(retention) or retention < 0:
            raise p.fail(f"{where} terms", "`retention_days` must be a non-negative integer")
        terms = Terms(
            retention_days=int(retention),
            training_use=p.boolean(terms_raw, "training_use", f"{where} terms", default=None),
            subprocessors_reviewed=p.boolean(
                terms_raw, "subprocessors_reviewed", f"{where} terms", default=None
            ),
            region=p.text(terms_raw, "region", f"{where} terms"),
        )
        approval = None
        if raw.get("approval") is not None:
            ap = p.mapping(raw["approval"], f"{where} approval", _APPROVAL)
            approval = Approval(
                ref=p.text(ap, "ref", f"{where} approval"),
                approved_by=p.text(ap, "approved_by", f"{where} approval"),
                date=p.when(ap, "date", f"{where} approval"),
            )
        vendors.append(Vendor(
            id=vid, description=p.text(raw, "description", where), max_class=max_class,
            max_rank=classes.index(max_class),
            mnpi_allowed=p.boolean(raw, "mnpi_allowed", where, default=False),
            modules=p.string_list(raw, "modules", where, _MODULE, required=False),
            hosts=p.string_list(raw, "hosts", where, _HOST, required=False),
            terms=terms, approval=approval,
        ))
    _unique([v.id for v in vendors], "vendor", p)

    flows: list[Flow] = []
    raw_flows = top.get("flows", [])
    if not isinstance(raw_flows, list):
        raise p.fail("top level", "`flows` must be a list")
    for index, item in enumerate(raw_flows):
        where = f"flows[{index}]"
        raw = p.mapping(item, where, _FLOW)
        flows.append(Flow(
            system=p.text(raw, "system", where), vendor=p.text(raw, "vendor", where),
            purpose=p.text(raw, "purpose", where),
        ))
    _unique([f"{f.system}->{f.vendor}" for f in flows], "flow", p)

    privacy = None
    if "privacy" in top:
        privacy = parse_privacy(
            top["privacy"], lambda where, message: p.fail(where, message),
            system_ids={s.id for s in systems}, vendor_ids={v.id for v in vendors},
        )

    return DataMap(
        path=path, sha256=digest, classes=classes, systems=tuple(systems),
        vendors=tuple(vendors), flows=tuple(flows),
        exclude_paths=p.globs(top, "exclude_paths", "top level", required=False),
        privacy=privacy,
    )


def _unique(ids: list[str], what: str, p: _Parser) -> None:
    seen: set[str] = set()
    for value in ids:
        if value in seen:
            raise p.fail(what + "s", f"duplicate {what} {value!r}")
        seen.add(value)
