"""Load and validate a pattern pack directory.

A pattern pack is a versioned, data-driven generator of test scaffolds for one recurring security
pattern. It is separate from a standard pack (`riskrated.standards`): a standard pack says what a
clause asks for; a pattern pack says how to scaffold tests for one pattern. Layout::

    <pack>/pack.yaml        identity, status, spec schema, derived values, outputs, non-claims
    <pack>/templates/*      the template files `outputs` and `spec_example` name

`load_pattern_pack` is fail closed: every problem in the pack (a bad schema, a missing or
malformed template, an example spec that does not validate, an example that does not render) is
reported together in one `PatternError`.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from riskrated.standards.yamlio import canonical_json, load_strict_yaml

from .render import parse
from .schema import Field, PatternError, parse_fields

PACK_FILE = "pack.yaml"
PACK_SCHEMA = "rr-pattern-pack"
SPEC_SCHEMA = "rr-pattern-spec"
SCHEMA_VERSION = 1
STATUS_DRAFT = "unreviewed-draft"
STATUS_REVIEWED = "practitioner-reviewed"
STATUSES = (STATUS_DRAFT, STATUS_REVIEWED)
ROLE_GENERATED = "generated"
ROLE_STUB = "stub"
ROLES = (ROLE_GENERATED, ROLE_STUB)
PACK_ID_RE = re.compile(r"[a-z0-9][a-z0-9-]*\Z")
OUTPUT_NAME_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*\Z")
MAX_TEMPLATE_BYTES = 256 * 1024
TESTS_OUTPUT = "tests"

_PACK_KEYS = {
    "schema", "schema_version", "id", "version", "title", "status", "summary", "standards",
    "non_claims", "spec_fields", "derived", "outputs", "spec_example",
}  # fmt: skip
_OUTPUT_KEYS = {"path", "template", "role", "kind"}
_DERIVED_KEYS = {"collect", "where"}
_KINDS = ("tests", "other")


@dataclass(frozen=True)
class Output:
    path: str
    template: str
    role: str
    kind: str


@dataclass(frozen=True)
class Derived:
    name: str
    collect: tuple[str, ...]
    where: dict[str, Any]


@dataclass(frozen=True)
class PatternPack:
    directory: Path
    id: str
    version: str
    title: str
    status: str
    summary: str
    standards: tuple[str, ...]
    non_claims: tuple[str, ...]
    fields: tuple[Field, ...]
    derived: tuple[Derived, ...]
    outputs: tuple[Output, ...]
    spec_example: str
    templates: dict[str, str]
    sha256: str

    @property
    def tests_output(self) -> Output:
        return next(o for o in self.outputs if o.kind == "tests")


def _text(raw: dict[str, Any], key: str, where: str, problems: list[str]) -> str:
    value = raw.get(key)
    if isinstance(value, str) and value.strip():
        return value
    problems.append(f"{where}: {key!r} is required and must be a non-blank string")
    return ""


def _text_list(raw: dict[str, Any], key: str, where: str, problems: list[str]) -> tuple[str, ...]:
    value = raw.get(key)
    if (
        not isinstance(value, list)
        or not value
        or not all(isinstance(v, str) and v.strip() for v in value)
    ):
        problems.append(f"{where}: {key!r} must be a non-empty list of non-blank strings")
        return ()
    return tuple(value)


def _read_template(directory: Path, rel: str, where: str, problems: list[str]) -> str:
    if not isinstance(rel, str) or not rel or Path(rel).is_absolute() or ".." in Path(rel).parts:
        problems.append(f"{where}: template path {rel!r} must be relative and stay in the pack")
        return ""
    path = directory / rel
    if not path.is_file():
        problems.append(f"{where}: template {rel!r} not found in {directory}")
        return ""
    raw = path.read_bytes()
    if len(raw) > MAX_TEMPLATE_BYTES:
        problems.append(f"{where}: template {rel!r} is larger than {MAX_TEMPLATE_BYTES} bytes")
        return ""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        problems.append(f"{where}: template {rel!r} is not UTF-8")
        return ""
    try:
        parse(text, f"{directory.name}/{rel}")
    except PatternError as exc:
        problems.append(str(exc))
    return text


def parse_pattern_pack(directory: Path) -> PatternPack:
    raw = load_strict_yaml(directory / PACK_FILE)
    if not isinstance(raw, dict):
        raise PatternError(f"{directory / PACK_FILE}: must be a mapping")
    problems: list[str] = []
    for key in sorted(set(raw) - _PACK_KEYS):
        problems.append(f"{PACK_FILE}: unknown key {key!r}")
    if raw.get("schema") != PACK_SCHEMA:
        problems.append(f"{PACK_FILE}: schema must be {PACK_SCHEMA!r}")
    version_field = raw.get("schema_version")
    if isinstance(version_field, bool) or version_field != SCHEMA_VERSION:
        problems.append(
            f"{PACK_FILE}: unsupported schema_version {version_field!r}; this reader supports "
            f"{SCHEMA_VERSION} only (fail closed)"
        )
    pack_id = _text(raw, "id", PACK_FILE, problems)
    if pack_id and not PACK_ID_RE.match(pack_id):
        problems.append(f"{PACK_FILE}: id {pack_id!r} must be a slug (lowercase, digits, -)")
    status = raw.get("status")
    if status not in STATUSES:
        problems.append(f"{PACK_FILE}: status must be one of {', '.join(STATUSES)}")
        status = STATUS_DRAFT
    standards = raw.get("standards", [])
    if not isinstance(standards, list) or not all(isinstance(s, str) for s in standards):
        problems.append(f"{PACK_FILE}: standards must be a list of strings")
        standards = []
    fields = parse_fields(raw.get("spec_fields"), "spec_fields", problems)

    derived: list[Derived] = []
    raw_derived = raw.get("derived") or {}
    if not isinstance(raw_derived, dict):
        problems.append(f"{PACK_FILE}: derived must be a mapping")
        raw_derived = {}
    for name, item in raw_derived.items():
        where = f"derived {name}"
        if not isinstance(item, dict) or set(item) - _DERIVED_KEYS or "collect" not in item:
            problems.append(f"{where}: needs `collect` (and optionally `where`) only")
            continue
        collect = item["collect"]
        paths = [collect] if isinstance(collect, str) else collect
        if not isinstance(paths, list) or not all(isinstance(p, str) for p in paths):
            problems.append(f"{where}: collect must be a path or a list of paths")
            continue
        cond = item.get("where") or {}
        if not isinstance(cond, dict):
            problems.append(f"{where}: where must be a mapping")
            cond = {}
        derived.append(Derived(str(name), tuple(paths), dict(cond)))

    templates: dict[str, str] = {}
    outputs: list[Output] = []
    raw_outputs = raw.get("outputs")
    if not isinstance(raw_outputs, list) or not raw_outputs:
        problems.append(f"{PACK_FILE}: outputs must be a non-empty list")
        raw_outputs = []
    for i, item in enumerate(raw_outputs):
        where = f"outputs[{i}]"
        if not isinstance(item, dict):
            problems.append(f"{where}: must be a mapping")
            continue
        for key in sorted(set(item) - _OUTPUT_KEYS):
            problems.append(f"{where}: unknown key {key!r}")
        path = _text(item, "path", where, problems)
        if path and not OUTPUT_NAME_RE.match(path):
            problems.append(f"{where}: path {path!r} must be a plain file name (no directories)")
        role = item.get("role")
        if role not in ROLES:
            problems.append(f"{where}: role must be one of {', '.join(ROLES)}")
        kind = item.get("kind", "other")
        if kind not in _KINDS:
            problems.append(f"{where}: kind must be one of {', '.join(_KINDS)}")
        if kind == "tests" and role != ROLE_GENERATED:
            problems.append(f"{where}: the tests output must have role {ROLE_GENERATED}")
        template = str(item.get("template", ""))
        templates[template] = _read_template(directory, template, where, problems)
        outputs.append(Output(path, template, str(role), str(kind)))
    names = [o.path for o in outputs]
    if len(set(names)) != len(names):
        problems.append(f"{PACK_FILE}: two outputs write the same file name")
    if sum(1 for o in outputs if o.kind == "tests") != 1:
        problems.append(f"{PACK_FILE}: exactly one output must have `kind: tests`")

    version = _text(raw, "version", PACK_FILE, problems)
    title = _text(raw, "title", PACK_FILE, problems)
    summary = _text(raw, "summary", PACK_FILE, problems)
    non_claims = _text_list(raw, "non_claims", PACK_FILE, problems)
    example = _text(raw, "spec_example", PACK_FILE, problems)
    if example:
        templates[example] = _read_template(directory, example, "spec_example", problems)
    if problems:
        raise PatternError(
            f"pattern pack {directory} is invalid ({len(problems)} problem(s)):\n"
            + "\n".join(f"  - {p}" for p in problems)
        )
    sha = hashlib.sha256(
        canonical_json(
            {"pack": raw, "templates": {k: templates[k] for k in sorted(templates)}}
        ).encode("utf-8")
    ).hexdigest()
    return PatternPack(
        directory=directory, id=pack_id, version=version, title=title, status=str(status),
        summary=summary, standards=tuple(standards), non_claims=non_claims, fields=fields,
        derived=tuple(derived), outputs=tuple(outputs), spec_example=example,
        templates=templates, sha256=sha,
    )  # fmt: skip


def load_pattern_pack(directory: Path) -> PatternPack:
    """Load a pack and prove it works: its own example spec must validate and render."""
    from .apply import build_files, load_spec  # local: apply needs this module

    pack = parse_pattern_pack(directory)
    example = directory / pack.spec_example
    try:
        spec = load_spec(pack, example)
        build_files(pack, spec, out_label="example-out")
    except PatternError as exc:
        raise PatternError(
            f"pattern pack {directory} is inconsistent: its spec_example {pack.spec_example!r} "
            f"does not validate and render:\n{exc}"
        ) from exc
    return pack
