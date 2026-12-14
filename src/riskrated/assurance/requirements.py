"""Requirements layer and its forward/backward trace gate (plan 01, 5.5, task 1b-T7).

`requirements.yaml` (path in `[requirements].path`) is a list of mappings, provisional v1:

    - id: REQ-AUTH-001
      text: A suspended license must never validate.
      rows: [SEC-04]                      # risk rows this requirement mitigates
      tests: ["pytest:tests/test_x.py::test_y"]   # evidence refs, same syntax as covering_tests
      decisions: ["src/app/auth.py::check:1"]     # decision ids from the decisions lockfile

Tests may also be linked from the test side with `@pytest.mark.req("REQ-AUTH-001")` (the marker
`rr scan scaffold` emits). The linked tests of a requirement are the union of both directions.

Forward trace (requirement -> evidence), each a finding:
  * a requirement with no linked test;
  * a linked test that does not resolve (renamed, deleted, not collectible);
  * a requirement none of whose linked tests sits in a layer whose recorded run passed.
Backward trace (evidence/rows -> requirement):
  * a requirement linked to no risk row and no decision ("orphan requirement");
  * a requirement naming a row id that does not exist in the register;
  * a test tagged `req:` with an id no requirement has ("orphan test");
  * a requirement naming a decision id that is not in the decisions lockfile.

Limit, stated in every report: "passing" is the *layer's* recorded run status, not a per-test
result. The run record keeps one status per layer; a skipped or xfailed test cannot be told
apart from a passing one here. Per-test results need the phase 4 tracer. A manifest layer is
listed, not executed, so its requirements are traced for existence only.
"""

from __future__ import annotations

import ast
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from ..config import Config, Layer
from ..errors import RegisterError
from ..register import _compose, _row_lines
from ..resolvers import Dead, EvidenceResolver
from .scoring import GateResult

_SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "site-packages", ".tox"}
REQ_PREFIX = "req:"


@dataclass(frozen=True)
class Requirement:
    id: str
    text: str
    rows: tuple[str, ...]
    tests: tuple[str, ...]
    decisions: tuple[str, ...]
    line: int


def normalize_requirement_id(value: str) -> str:
    """Accept the `req:` tag spelling: `req:REQ-1` and `REQ-1` name the same requirement."""
    return value.removeprefix(REQ_PREFIX).strip()


def _parse_requirement(
    path: Path, raw: object, line: int, key_lines: dict[str, int], seen: dict[str, int]
) -> Requirement:
    def err(message: str, key: str | None = None) -> RegisterError:
        return RegisterError(path, key_lines.get(key, line) if key else line, message)

    if not isinstance(raw, dict):
        raise err("requirement must be a mapping")
    rid = raw.get("id")
    if not isinstance(rid, str) or not rid.strip():
        raise err("requirement needs a non-empty string `id`")
    if rid in seen:
        raise err(f"duplicate requirement id {rid!r} (first at line {seen[rid]})", "id")
    seen[rid] = line
    unknown = sorted(set(raw) - {"id", "text", "rows", "tests", "decisions"})
    if unknown:
        raise err(f"{rid}: unknown key(s): {', '.join(unknown)}")
    text_value = raw.get("text", "")
    if not isinstance(text_value, str):
        raise err(f"{rid}: `text` must be a string", "text")

    def names(key: str) -> tuple[str, ...]:
        value = raw.get(key, [])
        if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
            raise err(f"{rid}: `{key}` must be a list of non-empty strings", key)
        return tuple(value)

    return Requirement(rid, text_value, names("rows"), names("tests"), names("decisions"), line)


def load_requirements(path: Path) -> tuple[Requirement, ...]:
    if not path.is_file():
        raise RegisterError(path, None, "requirements file not found")
    try:
        text = path.read_bytes().decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RegisterError(path, None, f"not valid UTF-8: {exc}") from exc
    node, data = _compose(path, text)
    if not isinstance(data, list):
        raise RegisterError(path, node.start_mark.line + 1, "top level must be a list")
    lines = _row_lines(node)
    out: list[Requirement] = []
    seen: dict[str, int] = {}
    for raw, (line, key_lines) in zip(data, lines, strict=True):
        out.append(_parse_requirement(path, raw, line, key_lines, seen))
    return tuple(out)


def scan_requirement_tags(config: Config, layer: Layer) -> dict[str, list[str]]:
    """`pytest:<ref>` -> requirement ids from `@pytest.mark.req("ID")`, read with `ast` (the
    target is never imported). Class-level markers apply to every test method in the class."""
    root = config.layer_cwd(layer)
    found: dict[str, list[str]] = {}
    if not root.is_dir():
        return found
    for file in sorted(root.rglob("*.py")):
        rel = file.relative_to(root)
        if _SKIP_DIRS & set(rel.parts):
            continue
        if not (file.name.startswith("test_") or file.name.endswith("_test.py")):
            continue
        try:
            tree = ast.parse(file.read_text(encoding="utf-8"), filename=str(file))
        except (OSError, UnicodeDecodeError, SyntaxError):
            continue  # an unparseable test file is not collectible either; the trace gate says so
        _collect_tags(tree.body, rel.as_posix(), (), (), layer, found)
    return found


def _req_ids(decorators: Sequence[ast.expr]) -> tuple[str, ...]:
    ids: list[str] = []
    for deco in decorators:
        if not isinstance(deco, ast.Call):
            continue
        func = deco.func
        if (
            isinstance(func, ast.Attribute)
            and func.attr == "req"
            and isinstance(func.value, ast.Attribute)
            and func.value.attr == "mark"
        ):
            ids.extend(
                a.value
                for a in deco.args
                if isinstance(a, ast.Constant) and isinstance(a.value, str)
            )
    return tuple(ids)


def _collect_tags(
    body: Sequence[ast.stmt],
    rel: str,
    scope: tuple[str, ...],
    inherited: tuple[str, ...],
    layer: Layer,
    found: dict[str, list[str]],
) -> None:
    for node in body:
        if isinstance(node, ast.ClassDef):
            _collect_tags(
                node.body, rel, (*scope, node.name),
                (*inherited, *_req_ids(node.decorator_list)), layer, found,
            )
        elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name.startswith(
            "test"
        ):
            ids = (*inherited, *_req_ids(node.decorator_list))
            if ids:
                ref = f"{layer.prefix}{rel}::{'::'.join((*scope, node.name))}"
                found.setdefault(ref, []).extend(normalize_requirement_id(i) for i in ids)


@dataclass(frozen=True)
class RequirementInputs:
    requirements: tuple[Requirement, ...]
    tags: Mapping[str, list[str]]
    row_ids: frozenset[str]
    decision_ids: frozenset[str] | None
    layer_status: Mapping[str, str]


def linked_tests(req: Requirement, tags: Mapping[str, list[str]]) -> tuple[str, ...]:
    tagged = sorted(ref for ref, ids in tags.items() if req.id in ids)
    return tuple(dict.fromkeys((*req.tests, *tagged)))


def check_requirements(
    config: Config,
    inputs: RequirementInputs,
    resolvers: Mapping[str, EvidenceResolver],
) -> GateResult:
    problems: list[str] = []
    notes: list[str] = []
    known_ids = {r.id for r in inputs.requirements}
    layers = config.layers
    for req in inputs.requirements:
        if not req.rows and not req.decisions:
            problems.append(
                f"{req.id}: orphan requirement -- linked to no risk row and no decision"
            )
        for row_id in req.rows:
            if row_id not in inputs.row_ids:
                problems.append(f"{req.id}: names row {row_id!r}, which is not in the register")
        if inputs.decision_ids is not None:
            for decision_id in req.decisions:
                if decision_id not in inputs.decision_ids:
                    problems.append(
                        f"{req.id}: names decision {decision_id!r}, which is not in the "
                        f"decisions lockfile"
                    )
        tests = linked_tests(req, inputs.tags)
        if not tests:
            problems.append(
                f"{req.id}: no linked test (forward trace: every requirement needs one)"
            )
            continue
        resolved_layers: list[str] = []
        for entry in tests:
            layer = next((lay for lay in layers if entry.startswith(lay.prefix)), None)
            if layer is None:
                problems.append(
                    f"{req.id}: test {entry!r} starts with no configured layer prefix -- "
                    f"can't validate it"
                )
                continue
            outcome = resolvers[layer.name].resolve(entry)
            if isinstance(outcome, Dead):
                problems.append(f"{req.id}: {outcome.reason}")
            else:
                resolved_layers.append(layer.name)
        if not resolved_layers:
            continue  # every link was reported above
        status = {name: inputs.layer_status.get(name, "unknown") for name in resolved_layers}
        if "passed" in status.values():
            continue
        if all(s == "not-run" for s in status.values()):
            notes.append(
                f"{req.id}: all linked tests are in manifest layers (listed, not executed); "
                f"traced for existence only"
            )
        else:
            shown = ", ".join(f"{k}={v}" for k, v in sorted(status.items()))
            problems.append(
                f"{req.id}: none of its linked tests is in a layer whose recorded run "
                f"passed (layer status: {shown})"
            )
    for ref, ids in sorted(inputs.tags.items()):
        for rid in dict.fromkeys(ids):
            if rid not in known_ids:
                problems.append(
                    f"{ref}: orphan test -- tagged req:{rid} but no such requirement exists"
                )
    return GateResult("requirements", tuple(problems), tuple(notes))
