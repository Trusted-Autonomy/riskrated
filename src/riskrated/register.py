"""Risk register loading: the `legacy-v0` adapter.

legacy-v0 is the format of the first adopter's risk register file: a YAML list of
mappings with `id`, `score`, `covering_tests: ["pytest:...", "functional:..."]` and a number
of optional descriptive fields. Provisional: the v1 schema is frozen only at milestone 1.2
(plan 01, 1b-T1), which needs two human raters.

Unlike the old loader this one is strict about structure and tells you the line:

- a missing or non-integer `score` is an error (the old code read a missing score as 0, which
  silently exempted the row from the gate);
- duplicate ids and duplicate YAML keys are errors (YAML keeps the last duplicate silently);
- `covering_tests` must be a list of non-empty strings.

A row with `status: provisional` is a model-drafted row (`rr draft apply`). It may omit `score`
(read as 0, which for a provisional row means "no score": see `has_own_score`)
and it never lands in `Register.rows`: it goes to `Register.provisional`, so no gate, report or
command that reads `rows` can count it. A register of only provisional rows loads with no rows.

Optional fields keep the old tolerance (a row may lack `domain`, `status`, `architecture`),
because the first adopter's register has such a row.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import yaml

from .errors import RegisterError
from .starter import ROW_SNIPPET, indent

LEGACY_V0 = "legacy-v0"
PROVISIONAL = "provisional"
SUPPORTED_FORMATS = (LEGACY_V0,)

_MAX_REGISTER_BYTES = 8 * 1024 * 1024


FINDING_STATES = ("open", "fixed-unverified", "fixed-verified", "accepted-risk", "false-positive")
_FINDING_KEYS = ("id", "finding_id", "source_report", "state", "note", "fixed_in")
_FINDING_ID_MAX = 64
_FINDING_TEXT_MAX = 300


@dataclass(frozen=True)
class FindingRef:
    """A register row's claim to answer one external-review finding (optional `finding:` key).

    `state` is what the register SAYS; whether a fix is verified is decided by
    `riskrated.findings` from the `rr verify-fix` records, never by this field alone."""

    id: str
    state: str = "open"
    source_report: str | None = None
    note: str | None = None
    fixed_in: str | None = None
    line: int = 0
    state_line: int | None = None  # line of the `state:` key; None when the key is absent


@dataclass(frozen=True)
class Row:
    """One register row. Optional fields are None when absent so renderers can tell."""

    id: str
    score: int
    line: int
    domain: str | None
    architecture: str | None
    description: str
    likelihood: int | None
    impact: int | None
    status: str | None
    implementation: tuple[str, ...]
    mitigations: tuple[str, ...]
    covering_tests: tuple[str, ...]
    findings: tuple[FindingRef, ...] = ()
    data_systems: tuple[str, ...] = ()
    data_locations: tuple[str, ...] = ()  # "<system>/<location id>" entries of the privacy map
    provisional_source: str | None = None  # "<run id>/<draft id>" on a row `rr draft apply` wrote


@dataclass(frozen=True)
class TrialInfo:
    """Set on a register that `trial_register` converted (`rr --provisional ...`): the flat trial
    score the unscored model-drafted rows were given, where that score came from, and which rows
    were counted. `ids` is every counted row; `own_score_ids` are those that kept a score a
    person had written; `overridden_ids` are rows whose own score `--provisional-override-scored`
    replaced with the trial score."""

    score: int
    score_source: str
    ids: tuple[str, ...]
    own_score_ids: tuple[str, ...] = ()
    overridden_ids: tuple[str, ...] = ()

    @property
    def override_scored(self) -> bool:
        return bool(self.overridden_ids)


@dataclass(frozen=True)
class Register:
    path: Path
    format: str
    rows: tuple[Row, ...]
    sha256: str
    provisional: tuple[Row, ...] = ()
    trial: TrialInfo | None = None  # None unless `trial_register` converted the provisional rows


def has_own_score(row: Row) -> bool:
    """Did a person write a score on this row? A missing score is read as 0, so 0 means none."""
    return row.score > 0


def trial_register(
    register: Register, score: int, score_source: str, *, override_scored: bool = False
) -> Register:
    """The register as `rr --provisional` sees it: every provisional row joins `rows`, in file
    order, so the gates and reports treat it as an ordinary row. A row with no score of its own
    gets the one flat trial `score`; a row a person scored keeps that score, unless
    `override_scored` (a what-if) gives it the trial score too. Nothing is written; the file and
    its hash are unchanged. A register with no provisional rows is returned as it is."""
    if not register.provisional:
        return register
    converted = tuple(
        r if has_own_score(r) and not override_scored else replace(r, score=score)
        for r in register.provisional
    )
    kept = tuple(r.id for r in register.provisional if has_own_score(r) and not override_scored)
    overridden = tuple(
        r.id for r in register.provisional if has_own_score(r) and override_scored
    )
    rows = tuple(sorted((*register.rows, *converted), key=lambda r: r.line))
    return replace(
        register, rows=rows, provisional=(),
        trial=TrialInfo(
            score, score_source, tuple(r.id for r in converted),
            own_score_ids=kept, overridden_ids=overridden,
        ),
    )


def _show(value: object, limit: int = 80) -> str:
    """repr() of a value from the file, bounded so an error message cannot balloon."""
    text = repr(value)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def load_register(path: Path, fmt: str) -> Register:
    if fmt not in SUPPORTED_FORMATS:
        raise RegisterError(path, None, f"unsupported register format {fmt!r}")
    if not path.is_file():
        raise RegisterError(
            path, None,
            "risk register not found; create it with at least one row, for example:\n"
            f"{indent(ROW_SNIPPET)}\n(or run `rr init` in a new project)",
        )
    raw = path.read_bytes()
    if len(raw) > _MAX_REGISTER_BYTES:
        raise RegisterError(path, None, f"register larger than {_MAX_REGISTER_BYTES} bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RegisterError(path, None, f"not valid UTF-8: {exc}") from exc
    parsed = _parse_legacy_v0(path, text)
    return Register(
        path=path,
        format=fmt,
        rows=tuple(r for r in parsed if r.status != PROVISIONAL),
        sha256=hashlib.sha256(raw).hexdigest(),
        provisional=tuple(r for r in parsed if r.status == PROVISIONAL),
    )


def _compose(path: Path, text: str) -> tuple[yaml.Node, Any]:
    loader = yaml.SafeLoader(text)
    try:
        node = loader.get_single_node()
        if node is None:
            raise RegisterError(path, None, "register is empty")
        _reject_duplicate_keys(path, node)
        data = loader.construct_document(node)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        line = mark.line + 1 if mark is not None else None
        problem = getattr(exc, "problem", None) or str(exc)
        raise RegisterError(path, line, f"invalid YAML: {problem}") from exc
    finally:
        loader.dispose()
    return node, data


def _reject_duplicate_keys(path: Path, root: yaml.Node) -> None:
    seen_nodes: set[int] = set()
    stack: list[yaml.Node] = [root]
    while stack:
        node = stack.pop()
        if id(node) in seen_nodes:
            # an alias resolves to a node already seen; a tree has none, and aliases let a
            # tiny file expand into gigabytes when a value is printed or walked
            raise RegisterError(
                path, node.start_mark.line + 1,
                "YAML anchors and aliases are not supported (a register is plain data)",
            )
        seen_nodes.add(id(node))
        if isinstance(node, yaml.MappingNode):
            keys: set[Any] = set()
            for key_node, value_node in node.value:
                if isinstance(key_node, yaml.ScalarNode):
                    marker = (key_node.tag, key_node.value)
                    if marker in keys:
                        raise RegisterError(
                            path,
                            key_node.start_mark.line + 1,
                            f"duplicate key {key_node.value!r} (YAML would silently keep the last)",
                        )
                    keys.add(marker)
                stack.append(value_node)
        elif isinstance(node, yaml.SequenceNode):
            stack.extend(node.value)


def _row_lines(node: yaml.Node) -> list[tuple[int, dict[str, int]]]:
    """Per row: its first line and a map of key -> line, in document order."""
    out: list[tuple[int, dict[str, int]]] = []
    if not isinstance(node, yaml.SequenceNode):
        return out
    for item in node.value:
        keys: dict[str, int] = {}
        if isinstance(item, yaml.MappingNode):
            for key_node, _ in item.value:
                if isinstance(key_node, yaml.ScalarNode):
                    keys[str(key_node.value)] = key_node.start_mark.line + 1
        out.append((item.start_mark.line + 1, keys))
    return out


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _parse_legacy_v0(path: Path, text: str) -> tuple[Row, ...]:
    node, data = _compose(path, text)
    if not isinstance(data, list):
        raise RegisterError(
            path, node.start_mark.line + 1, "top level must be a list of risk rows"
        )
    if not data:
        raise RegisterError(
            path, node.start_mark.line + 1,
            "register has no rows; add at least one, for example:\n" + indent(ROW_SNIPPET),
        )
    lines = _row_lines(node)
    items = node.value if isinstance(node, yaml.SequenceNode) else []
    rows: list[Row] = []
    seen_ids: dict[str, int] = {}
    for index, raw in enumerate(data):
        row_line, key_lines = lines[index]
        rows.append(_parse_row(path, raw, row_line, key_lines, seen_ids, items[index]))
    return tuple(rows)


def _finding_key_lines(item: yaml.Node | None) -> list[tuple[int, dict[str, int]]]:
    """Per entry of a row's `finding:` value: its first line and a key -> line map."""
    if not isinstance(item, yaml.MappingNode):
        return []
    for key_node, value_node in item.value:
        if isinstance(key_node, yaml.ScalarNode) and key_node.value == "finding":
            entries = (
                value_node.value if isinstance(value_node, yaml.SequenceNode) else [value_node]
            )
            out: list[tuple[int, dict[str, int]]] = []
            for entry in entries:
                keys: dict[str, int] = {}
                if isinstance(entry, yaml.MappingNode):
                    for k, _ in entry.value:
                        if isinstance(k, yaml.ScalarNode):
                            keys[str(k.value)] = k.start_mark.line + 1
                out.append((entry.start_mark.line + 1, keys))
            return out
    return []


def _parse_row(
    path: Path,
    raw: object,
    row_line: int,
    key_lines: dict[str, int],
    seen_ids: dict[str, int],
    item_node: yaml.Node | None = None,
) -> Row:
    def fail(key: str | None, message: str) -> RegisterError:
        return RegisterError(path, key_lines.get(key, row_line) if key else row_line, message)

    if not isinstance(raw, dict):
        raise fail(None, f"row must be a mapping, got {type(raw).__name__}")
    for key in raw:
        if not isinstance(key, str):
            raise fail(None, f"row key {_show(key)} is not a string")

    rid = raw.get("id")
    if not isinstance(rid, str) or not rid.strip():
        raise fail("id" if "id" in raw else None, "row needs a non-empty string `id`")
    if rid in seen_ids:
        raise fail("id", f"duplicate id {rid!r} (first used at line {seen_ids[rid]})")
    seen_ids[rid] = row_line

    provisional = raw.get("status") == PROVISIONAL
    if "score" not in raw and not provisional:
        raise fail(
            None, f"{rid}: missing `score` (a missing score would exempt the row from gates)"
        )
    score = raw.get("score", 0)
    if not _is_int(score) or score < 0:
        raise fail("score", f"{rid}: `score` must be a non-negative integer, got {_show(score)}")

    def opt_int(key: str) -> int | None:
        value = raw.get(key)
        if value is None:
            return None
        if not _is_int(value):
            raise fail(key, f"{rid}: `{key}` must be an integer, got {_show(value)}")
        return int(value)

    def opt_str(key: str) -> str | None:
        value = raw.get(key)
        if value is None:
            return None
        if not isinstance(value, str):
            raise fail(key, f"{rid}: `{key}` must be a string, got {type(value).__name__}")
        return value

    def str_list(key: str, *, non_empty_items: bool) -> tuple[str, ...]:
        value = raw.get(key)
        if value is None:
            return ()
        if not isinstance(value, list):
            raise fail(key, f"{rid}: `{key}` must be a list, got {type(value).__name__}")
        for item in value:
            if not isinstance(item, str):
                raise fail(key, f"{rid}: `{key}` entries must be strings, got {_show(item)}")
            if non_empty_items and not item.strip():
                raise fail(key, f"{rid}: `{key}` has an empty entry")
        return tuple(value)

    def parse_findings() -> tuple[FindingRef, ...]:
        if "finding" not in raw:
            return ()
        value = raw["finding"]
        entries = [value] if isinstance(value, dict) else value
        if not isinstance(entries, list) or not entries:
            raise fail(
                "finding",
                f"{rid}: `finding` must be a mapping or a non-empty list of mappings "
                f"(id, source_report, state), got {_show(value)}",
            )
        nested = _finding_key_lines(item_node)
        refs: list[FindingRef] = []
        for position, entry in enumerate(entries):
            entry_line, entry_keys = (
                nested[position] if position < len(nested) else (key_lines["finding"], {})
            )

            def bad(key: str | None, message: str, _l: int = entry_line,
                    _k: dict[str, int] = entry_keys) -> RegisterError:
                return RegisterError(path, _k.get(key, _l) if key else _l, f"{rid}: {message}")

            if not isinstance(entry, dict):
                raise bad(None, f"`finding` entries must be mappings, got {_show(entry)}")
            unknown = sorted(str(k) for k in entry if k not in _FINDING_KEYS)
            if unknown:
                raise bad(
                    unknown[0] if unknown[0] in entry_keys else None,
                    f"unknown key(s) in `finding`: {', '.join(unknown)} "
                    f"(allowed: {', '.join(_FINDING_KEYS)})",
                )
            if "id" in entry and "finding_id" in entry:
                raise bad("finding_id", "`finding` has both `id` and `finding_id`; use one")
            id_key = "id" if "id" in entry else "finding_id"
            fid = entry.get(id_key)
            if (
                not isinstance(fid, str)
                or not fid.strip()
                or len(fid) > _FINDING_ID_MAX
                or any(ch.isspace() for ch in fid)
            ):
                raise bad(
                    id_key if id_key in entry else None,
                    f"`finding` needs `id` (or `finding_id`): a non-empty string without "
                    f"spaces, at most {_FINDING_ID_MAX} characters, got {_show(fid)}",
                )
            state = entry.get("state", "open")
            if not isinstance(state, str) or state not in FINDING_STATES:
                raise bad(
                    "state",
                    f"finding {fid}: `state` must be one of {', '.join(FINDING_STATES)}, "
                    f"got {_show(state)}",
                )

            def text(key: str, _e: dict[Any, Any] = entry, _f: str = fid) -> str | None:
                v = _e.get(key)
                if v is None:
                    return None
                if not isinstance(v, str) or not v.strip() or len(v) > _FINDING_TEXT_MAX:
                    raise bad(
                        key,
                        f"finding {_f}: `{key}` must be a non-empty string of at most "
                        f"{_FINDING_TEXT_MAX} characters, got {_show(v)}",
                    )
                return v

            if any(ref.id == fid and ref.source_report == text("source_report") for ref in refs):
                raise bad(id_key, f"finding {fid} is listed twice on this row")
            refs.append(
                FindingRef(
                    id=fid,
                    state=state,
                    source_report=text("source_report"),
                    note=text("note"),
                    fixed_in=text("fixed_in"),
                    line=entry_line,
                    state_line=entry_keys.get("state"),
                )
            )
        return tuple(refs)

    return Row(
        id=rid,
        score=int(score),
        line=row_line,
        domain=opt_str("domain"),
        architecture=opt_str("architecture"),
        description=opt_str("description") or "",
        likelihood=opt_int("likelihood"),
        impact=opt_int("impact"),
        status=opt_str("status"),
        implementation=str_list("implementation", non_empty_items=False),
        mitigations=str_list("mitigations", non_empty_items=False),
        covering_tests=str_list("covering_tests", non_empty_items=True),
        findings=parse_findings(),
        data_systems=str_list("data_systems", non_empty_items=True),
        data_locations=str_list("data_locations", non_empty_items=True),
        provisional_source=opt_str("provisional_source"),
    )


def iter_entries(rows: tuple[Row, ...]) -> Iterator[tuple[Row, str]]:
    for row in rows:
        for entry in row.covering_tests:
            yield row, entry
