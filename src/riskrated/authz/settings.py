"""The `[authz]` table of riskrated.toml, parsed here (the core loader only reserves the key).

.. code-block:: toml

    [authz]
    source_root = "src/app"              # decision ids are relative to this (default ".")
    tests = ["tests"]                    # where vv tags / mcdc markers / docstring tables live
    # How an authorization decision is identified. A decision is one if ANY rule matches:
    decisions = ["access.py::require_member._dependency::3"]   # exact decision ids
    functions = ["routes/platform.py::_allowed_return_url"]         # PATH::QUALIFIED_FUNCTION
    decision_globs = ["*/access.py:require_member*"]           # PATH_GLOB:FUNCTION_GLOB
    name_regex = "(^|[._])(authz|allowed|permit|can_)"              # re.search over decision id
    marker = true                        # `# rr: authz` on / above / just inside the def
    criterion = "masking"                # masking | unique-cause
    model = "short-circuit"              # short-circuit | full-evaluation
    dispositions = "riskrated.dispositions.json"
    test_layer = "unit"                  # optional: resolve test names with this [[layers]] entry

`[mode] stage = "report-only"` is read from the same file. Unknown keys are errors.
"""

from __future__ import annotations

import re
import subprocess
import tomllib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from riskrated.assurance.settings import STAGES
from riskrated.decisions.solver import Criterion, EvalModel
from riskrated.errors import ConfigError

CRITERIA = {"masking": Criterion.MASKING, "unique-cause": Criterion.UNIQUE_CAUSE}
MODELS = {"short-circuit": EvalModel.SHORT_CIRCUIT, "full-evaluation": EvalModel.FULL_EVALUATION}

_KEYS = {
    "source_root",
    "tests",
    "decisions",
    "functions",
    "decision_globs",
    "name_regex",
    "marker",
    "criterion",
    "model",
    "dispositions",
    "test_layer",
}


@dataclass(frozen=True)
class AuthzSettings:
    source_root: str = "."
    tests: tuple[str, ...] = ("tests",)
    decisions: tuple[str, ...] = ()
    functions: tuple[tuple[str, str], ...] = ()  # (path, qualified function)
    decision_globs: tuple[tuple[str, str], ...] = ()  # (path glob, function glob)
    name_regex: str | None = None
    marker: bool = True
    criterion: Criterion = Criterion.MASKING
    model: EvalModel = EvalModel.SHORT_CIRCUIT
    dispositions: str | None = None
    test_layer: str | None = None
    stage: str = "enforce"


def read_toml(config_path: Path) -> dict[str, Any]:
    try:
        data = tomllib.loads(config_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigError(f"{config_path}: cannot read the config file: {exc}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{config_path}: invalid TOML: {exc}") from exc
    return data


def table(
    raw: dict[str, Any], key: str, allowed: set[str], config_path: Path
) -> dict[str, Any] | None:
    """`[key]` as a dict (None when absent); unknown keys are errors naming the file."""
    if key not in raw:
        return None
    value = raw[key]
    if not isinstance(value, dict):
        raise ConfigError(f"{config_path}: [{key}] must be a table")
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise ConfigError(
            f"{config_path}: unknown key(s) in [{key}]: {', '.join(unknown)} "
            f"(allowed: {', '.join(sorted(allowed))})"
        )
    return value


def rel_path(value: object, where: str, config_path: Path) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{config_path}: {where} must be a non-empty relative path string")
    posix = PurePosixPath(value.replace("\\", "/"))
    if posix.is_absolute() or (len(value) > 1 and value[1] == ":") or ".." in posix.parts:
        raise ConfigError(
            f"{config_path}: {where} must be relative and stay inside the project, got {value!r}"
        )
    return value


def str_list(value: object, where: str, config_path: Path) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        raise ConfigError(f"{config_path}: {where} must be a list of non-empty strings")
    return tuple(value)


def choice(value: object, allowed: dict[str, Any] | tuple[str, ...], where: str, path: Path) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise ConfigError(f"{path}: {where} must be one of {', '.join(allowed)}, got {value!r}")
    return value


def stage_of(raw: dict[str, Any], config_path: Path) -> str:
    mode = raw.get("mode", {})
    if not isinstance(mode, dict):
        raise ConfigError(f"{config_path}: [mode] must be a table")
    return choice(mode.get("stage", "enforce"), STAGES, "[mode].stage", config_path)


def split_glob_spec(spec: str, where: str, config_path: Path) -> tuple[str, str]:
    """`PATH_GLOB:FUNCTION_GLOB` (or `PATH_GLOB::FUNCTION_GLOB`) -> its two halves."""
    if "::" in spec:
        left, _, right = spec.partition("::")
    else:
        left, _, right = spec.rpartition(":")
    if not left.strip() or not right.strip():
        raise ConfigError(
            f"{config_path}: {where} entry {spec!r} must look like PATH_GLOB:FUNCTION_GLOB "
            f'(for example "*/access.py:require_member*")'
        )
    return left.strip(), right.strip()


def parse_authz(raw: dict[str, Any], config_path: Path) -> AuthzSettings | None:
    """The `[authz]` settings, or None when the table is absent (the gate is then off)."""
    t = table(raw, "authz", _KEYS, config_path)
    if t is None:
        return None
    functions: list[tuple[str, str]] = []
    for spec in str_list(t.get("functions", []), "[authz].functions", config_path):
        path, sep, func = spec.partition("::")
        if not sep or not path.strip() or not func.strip() or "::" in func:
            raise ConfigError(
                f"{config_path}: [authz].functions entry {spec!r} must look like "
                f'PATH::QUALIFIED_FUNCTION (for example "session.py::issue_token")'
            )
        functions.append((path.strip(), func.strip()))
    globs = tuple(
        split_glob_spec(s, "[authz].decision_globs", config_path)
        for s in str_list(t.get("decision_globs", []), "[authz].decision_globs", config_path)
    )
    name_regex = t.get("name_regex")
    if name_regex is not None:
        if not isinstance(name_regex, str) or not name_regex:
            raise ConfigError(f"{config_path}: [authz].name_regex must be a non-empty string")
        try:
            re.compile(name_regex)
        except re.error as exc:
            raise ConfigError(
                f"{config_path}: [authz].name_regex is not a valid regex: {exc}"
            ) from exc
    marker = t.get("marker", True)
    if not isinstance(marker, bool):
        raise ConfigError(f"{config_path}: [authz].marker must be true or false")
    layer = t.get("test_layer")
    if layer is not None and (not isinstance(layer, str) or not layer):
        raise ConfigError(f"{config_path}: [authz].test_layer must be a layer name")
    return AuthzSettings(
        source_root=rel_path(t.get("source_root", "."), "[authz].source_root", config_path),
        tests=tuple(
            rel_path(p, "[authz].tests entry", config_path)
            for p in str_list(t.get("tests", ["tests"]), "[authz].tests", config_path)
        ),
        decisions=str_list(t.get("decisions", []), "[authz].decisions", config_path),
        functions=tuple(functions),
        decision_globs=globs,
        name_regex=name_regex,
        marker=marker,
        criterion=CRITERIA[
            choice(t.get("criterion", "masking"), CRITERIA, "[authz].criterion", config_path)
        ],
        model=MODELS[choice(t.get("model", "short-circuit"), MODELS, "[authz].model", config_path)],
        dispositions=(
            rel_path(t["dispositions"], "[authz].dispositions", config_path)
            if "dispositions" in t
            else None
        ),
        test_layer=layer,
        stage=stage_of(raw, config_path),
    )


def repo_root(project: Path) -> Path:
    """The git top level of `project` (register implementation[] paths are relative to it)."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(project), "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:  # git is not installed (a slim container): the project folder is the root
        return project
    return Path(proc.stdout.strip()).resolve() if proc.returncode == 0 else project
