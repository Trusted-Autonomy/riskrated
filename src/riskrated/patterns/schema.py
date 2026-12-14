"""The declarative spec schema a pattern pack carries in `pack.yaml` (`spec_fields`).

A pack describes the shape of the spec file a person writes for it; riskrated validates the spec
against that description, so the pack stays data and riskrated runs no pack code. Problems are
collected, not raised one at a time, and every message names the field path
(`resources[1].routes[0].method`).

Field keys: `name`, `type` (str, int, bool, list, object, any), `required`, `default`, `choices`,
`pattern` (a regex the whole string must match), `min` / `max` (int value, or list length via
`min_items`), `fields` (object), `items` (list element field), `unique_key` (list of objects: the
keys whose combined value must be unique), `description`.
"""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from typing import Any

from riskrated.errors import RiskratedError

TYPES = ("str", "int", "bool", "list", "object", "any")
FIELD_KEYS = {
    "name", "type", "required", "default", "choices", "pattern", "min", "max", "min_items",
    "fields", "items", "unique_key", "description",
}  # fmt: skip
MAX_TEXT = 300
_ANY_DEPTH = 8


class PatternError(RiskratedError):
    """A pattern pack or spec cannot be used (exit 2: riskrated cannot give a result)."""


@dataclass(frozen=True)
class Field:
    name: str
    type: str
    required: bool = False
    has_default: bool = False
    default: Any = None
    choices: tuple[Any, ...] = ()
    pattern: re.Pattern[str] | None = None
    minimum: int | None = None
    maximum: int | None = None
    min_items: int = 0
    fields: tuple[Field, ...] = ()
    items: Field | None = None
    unique_key: tuple[str, ...] = ()
    description: str = ""
    sub: dict[str, Field] = field(default_factory=dict, compare=False, hash=False)


def _bounded(value: object) -> str:
    text = repr(value)
    return text if len(text) <= 60 else text[:59] + "…"


def parse_fields(raw: Any, where: str, problems: list[str]) -> tuple[Field, ...]:
    """Parse a list of field declarations (a pack's `spec_fields`)."""
    if not isinstance(raw, list) or not raw:
        problems.append(f"{where}: must be a non-empty list of field declarations")
        return ()
    out: list[Field] = []
    seen: set[str] = set()
    for i, item in enumerate(raw):
        parsed = _parse_field(item, f"{where}[{i}]", problems, need_name=True)
        if parsed is None:
            continue
        if parsed.name in seen:
            problems.append(f"{where}[{i}]: field name {parsed.name!r} is declared twice")
        seen.add(parsed.name)
        out.append(parsed)
    return tuple(out)


def _parse_field(raw: Any, where: str, problems: list[str], *, need_name: bool) -> Field | None:
    if not isinstance(raw, dict):
        problems.append(f"{where}: a field declaration must be a mapping")
        return None
    for key in sorted(set(raw) - FIELD_KEYS):
        problems.append(f"{where}: unknown key {key!r}")
    name = raw.get("name", "[]")
    if need_name and (not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9_]*", name)):
        problems.append(f"{where}: name must match [a-z][a-z0-9_]*, got {_bounded(name)}")
        name = "?"
    where = f"{where} ({name})" if need_name else where
    ftype = raw.get("type")
    if ftype not in TYPES:
        problems.append(f"{where}: type must be one of {', '.join(TYPES)}, got {_bounded(ftype)}")
        return None
    pattern = None
    if "pattern" in raw:
        if ftype != "str" or not isinstance(raw["pattern"], str):
            problems.append(f"{where}: pattern is a string regex and applies to type str only")
        else:
            try:
                pattern = re.compile(raw["pattern"])
            except re.error as exc:
                problems.append(f"{where}: pattern is not a regular expression: {exc}")
    choices = raw.get("choices", [])
    if not isinstance(choices, list):
        problems.append(f"{where}: choices must be a list")
        choices = []
    for key in ("min", "max"):
        if key in raw and (isinstance(raw[key], bool) or not isinstance(raw[key], int)):
            problems.append(f"{where}: {key} must be an integer")
    min_items = raw.get("min_items", 0)
    if isinstance(min_items, bool) or not isinstance(min_items, int) or min_items < 0:
        problems.append(f"{where}: min_items must be a non-negative integer")
        min_items = 0
    subfields: tuple[Field, ...] = ()
    items: Field | None = None
    if ftype == "object":
        if "fields" not in raw:
            problems.append(f"{where}: an object field needs `fields`")
        else:
            subfields = parse_fields(raw["fields"], f"{where} fields", problems)
    elif "fields" in raw:
        problems.append(f"{where}: `fields` applies to type object only")
    if ftype == "list":
        if "items" not in raw:
            problems.append(f"{where}: a list field needs `items`")
        else:
            items = _parse_field(raw["items"], f"{where} items", problems, need_name=False)
    elif "items" in raw:
        problems.append(f"{where}: `items` applies to type list only")
    unique_key = raw.get("unique_key", [])
    if not isinstance(unique_key, list) or not all(isinstance(k, str) for k in unique_key):
        problems.append(f"{where}: unique_key must be a list of field names")
        unique_key = []
    if unique_key and (items is None or items.type != "object"):
        problems.append(f"{where}: unique_key needs a list of objects")
    elif items is not None:
        known = {f.name for f in items.fields}
        for key in unique_key:
            if key not in known:
                problems.append(f"{where}: unique_key {key!r} is not a field of the items")
    required = raw.get("required", False)
    if not isinstance(required, bool):
        problems.append(f"{where}: required must be true or false")
        required = False
    parsed = Field(
        name=str(name), type=str(ftype), required=required, has_default="default" in raw,
        default=copy.deepcopy(raw.get("default")), choices=tuple(choices), pattern=pattern,
        minimum=raw.get("min") if isinstance(raw.get("min"), int) else None,
        maximum=raw.get("max") if isinstance(raw.get("max"), int) else None,
        min_items=min_items, fields=subfields, items=items, unique_key=tuple(unique_key),
        description=str(raw.get("description", "")),
        sub={f.name: f for f in subfields},
    )  # fmt: skip
    if parsed.required and parsed.has_default:
        problems.append(f"{where}: a required field cannot have a default")
    if parsed.has_default and parsed.default is not None:
        inner: list[str] = []
        validate(parsed, parsed.default, f"{where} default", inner)
        problems.extend(f"declaration: {p}" for p in inner)
    return parsed


def _json_like(value: Any, path: str, problems: list[str], depth: int = 0) -> None:
    if depth > _ANY_DEPTH:
        problems.append(f"{path}: nested deeper than {_ANY_DEPTH} levels")
    elif isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                problems.append(f"{path}: keys must be strings")
            _json_like(v, f"{path}.{k}", problems, depth + 1)
    elif isinstance(value, list):
        for i, v in enumerate(value):
            _json_like(v, f"{path}[{i}]", problems, depth + 1)
    elif value is not None and not isinstance(value, str | int | float | bool):
        problems.append(f"{path}: unsupported value {_bounded(value)}")


def validate(spec: Field, value: Any, path: str, problems: list[str]) -> Any:
    """Check `value` against `spec` and return it normalised (defaults filled, order fixed)."""
    t = spec.type
    if t == "any":
        _json_like(value, path, problems)
        return copy.deepcopy(value)
    if t == "str":
        if not isinstance(value, str) or not value.strip():
            problems.append(f"{path}: must be a non-blank string, got {_bounded(value)}")
            return None
        if len(value) > MAX_TEXT:
            problems.append(f"{path}: longer than {MAX_TEXT} characters")
        if spec.pattern is not None and not spec.pattern.fullmatch(value):
            hint = f" ({spec.description})" if spec.description else ""
            problems.append(
                f"{path}: {_bounded(value)} does not match the required form "
                f"{spec.pattern.pattern!r}{hint}"
            )
    elif t == "int":
        if isinstance(value, bool) or not isinstance(value, int):
            problems.append(f"{path}: must be an integer, got {_bounded(value)}")
            return None
        if spec.minimum is not None and value < spec.minimum:
            problems.append(f"{path}: {value} is below the minimum {spec.minimum}")
        if spec.maximum is not None and value > spec.maximum:
            problems.append(f"{path}: {value} is above the maximum {spec.maximum}")
    elif t == "bool":
        if not isinstance(value, bool):
            problems.append(f"{path}: must be true or false, got {_bounded(value)}")
            return None
    elif t == "list":
        return _validate_list(spec, value, path, problems)
    elif t == "object":
        return _validate_object(spec, value, path, problems)
    if spec.choices and value not in spec.choices:
        problems.append(
            f"{path}: must be one of {', '.join(map(str, spec.choices))}, got {_bounded(value)}"
        )
    return value


def _validate_list(spec: Field, value: Any, path: str, problems: list[str]) -> Any:
    if not isinstance(value, list):
        problems.append(f"{path}: must be a list, got {_bounded(value)}")
        return None
    if len(value) < spec.min_items:
        noun = "entry" if spec.min_items == 1 else "entries"
        problems.append(f"{path}: needs at least {spec.min_items} {noun}")
    assert spec.items is not None
    out = [validate(spec.items, v, f"{path}[{i}]", problems) for i, v in enumerate(value)]
    if spec.unique_key:
        seen: dict[tuple[Any, ...], int] = {}
        for i, item in enumerate(out):
            if not isinstance(item, dict):
                continue
            key = tuple(item.get(k) for k in spec.unique_key)
            if key in seen:
                problems.append(
                    f"{path}[{i}]: duplicates entry {seen[key]} "
                    f"({', '.join(f'{k}={item.get(k)!r}' for k in spec.unique_key)})"
                )
            seen.setdefault(key, i)
    elif spec.items.type in ("str", "int") and len(set(map(repr, out))) != len(out):
        problems.append(f"{path}: has duplicate entries")
    return out


def _validate_object(spec: Field, value: Any, path: str, problems: list[str]) -> Any:
    if not isinstance(value, dict):
        problems.append(f"{path}: must be a mapping, got {_bounded(value)}")
        return None
    for key in sorted(set(map(str, value)) - set(spec.sub)):
        problems.append(f"{path}: unknown key {key!r} (known: {', '.join(sorted(spec.sub))})")
    out: dict[str, Any] = {}
    for sub in spec.fields:
        out[sub.name] = validate_field(sub, value, f"{path}.{sub.name}", problems)
    return out


def validate_field(sub: Field, container: dict[str, Any], path: str, problems: list[str]) -> Any:
    """Validate one named field of a mapping: required, default, or None when absent."""
    if sub.name in container:
        if container[sub.name] is None and not sub.required:
            return validate(sub, sub.default, path, problems) if sub.has_default else None
        return validate(sub, container[sub.name], path, problems)
    if sub.required:
        problems.append(f"{path}: is required")
        return None
    if sub.has_default:
        if sub.default is None:
            return None
        return validate(sub, copy.deepcopy(sub.default), path, [])
    return None
