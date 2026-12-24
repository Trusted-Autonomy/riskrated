"""``[tracing]`` settings (plan 04 section 4). Schema is **provisional v1**.

Read from the ``[tracing]`` table of ``riskrated.toml`` (the core loader only needs to tolerate the
table; its contents are parsed here). Every key can be overridden on the command line. The effective
settings are hashed into the run record, so changing one after a run makes the record stale.

    [tracing]
    language = "python"                      # which language's tracer runs (one language per run)
    lock = "riskrated.decisions.lock.json"   # decisions lockfile, relative to the project root
    test_args = ["tests"]                    # arguments after `python -m pytest`
    python = ".venv/bin/python"              # interpreter that runs the target's tests
    pythonpath = ["src"]                     # sandbox-relative entries put on PYTHONPATH
    copy_exclude = ["docs"]                  # extra directory names not copied to the sandbox
    copy_git = false                         # true: copy `.git` into the sandbox
    flake_reruns = 3
    require_req_tag = true                   # pair tests must carry @pytest.mark.req(<requirement>)
    mutation = "off"                         # "off" | "all" | "listed"
    mutation_decisions = []                  # decision ids, with mutation = "listed"
    timeout_seconds = 3600
    dispositions = ""                        # optional gap-disposition file (provisional v1)
    allowed_sitecustomize = []               # sitecustomize paths accepted by the isolation check
    evidence_dir = ".riskrated/evidence"
    force_terminated = []                    # tests/processes that are killed on purpose, see below

    [tracing.options.rust]                   # free-form table read only by that language's tracer
    cargo = "cargo"

`python`, `pythonpath` and `allowed_sitecustomize` belong to the Python tracer; `test_args` is
passed to whichever tracer runs. `language`, `options`, `copy_git` and `force_terminated` are
written to the run record only when they differ from the defaults, so a Python run's record is the
same bytes it always was (a record without them is a Python record).

`force_terminated` lists processes that a test starts and kills on purpose. A killed process cannot
write the closing line of its trace file, and by default that fails the gate ("no end line"). A
listed process turns that one finding into a note. Each entry has a `reason` and exactly one of
`test` or `process` (both are `fnmatch` patterns):

    force_terminated = [
      { process = "poller_daemon", reason = "the restart test kills the daemon it started" },
      { test = "tests::kill_*",    reason = "these tests SIGKILL a child" },
    ]

`process` is matched against the worker name in the trace file name
(`process-<role>-<worker>-<pid>.jsonl`); `test` is matched against the test ids the file's own
lines name, and every one of them must match. Only the missing end line and a half-written last
line are covered; see docs/how-it-traces.md.
"""

from __future__ import annotations

import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from riskrated.errors import ConfigError

DEFAULT_LANGUAGE = "python"
DEFAULT_LOCK = "riskrated.decisions.lock.json"
DEFAULT_EVIDENCE_DIR = ".riskrated/evidence"
MUTATION_MODES = ("off", "all", "listed")
_KEYS = {
    "language",
    "options",
    "lock",
    "test_args",
    "python",
    "pythonpath",
    "copy_exclude",
    "copy_git",
    "flake_reruns",
    "require_req_tag",
    "mutation",
    "mutation_decisions",
    "timeout_seconds",
    "dispositions",
    "allowed_sitecustomize",
    "evidence_dir",
    "force_terminated",
}
_FORCE_KEYS = {"test", "process", "reason"}


@dataclass(frozen=True, slots=True)
class ForceTerminated:
    """One `[tracing] force_terminated` entry: a pattern and the reason it is allowed.

    Exactly one of `test` and `process` is set (the config loader refuses anything else)."""

    reason: str
    test: str = ""
    process: str = ""

    def describe(self) -> str:
        return f"test `{self.test}`" if self.test else f"process `{self.process}`"

    def to_json(self) -> dict[str, str]:
        key, pattern = ("test", self.test) if self.test else ("process", self.process)
        return {key: pattern, "reason": self.reason}

    @staticmethod
    def from_table(entry: object, where: str) -> ForceTerminated:
        """Validate one TOML table; raises `ConfigError` naming `where`."""
        if not isinstance(entry, Mapping):
            raise ConfigError(
                f"{where} must be a table such as "
                '{ process = "worker_name", reason = "why this process is killed" }'
            )
        unknown = sorted(set(entry) - _FORCE_KEYS)
        if unknown:
            raise ConfigError(
                f"unknown key(s) in {where}: {', '.join(unknown)} "
                f"(allowed: {', '.join(sorted(_FORCE_KEYS))})"
            )
        given = [k for k in ("test", "process") if k in entry]
        if len(given) != 1:
            raise ConfigError(
                f"{where} needs exactly one of `test` (a test id pattern) and `process` "
                "(a trace-file worker name pattern)"
            )
        for key in (given[0], "reason"):
            value = entry.get(key)
            if not isinstance(value, str) or not value.strip():
                raise ConfigError(f"{where}.{key} must be a non-empty string")
        return ForceTerminated(
            reason=entry["reason"].strip(),
            test=entry["test"] if "test" in entry else "",
            process=entry["process"] if "process" in entry else "",
        )


@dataclass(frozen=True, slots=True)
class TraceSettings:
    language: str = DEFAULT_LANGUAGE
    options: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    lock: str = DEFAULT_LOCK
    test_args: tuple[str, ...] = ()
    python: str = ""
    pythonpath: tuple[str, ...] = ()
    copy_exclude: tuple[str, ...] = ()
    copy_git: bool = False
    flake_reruns: int = 3
    require_req_tag: bool = True
    mutation: str = "off"
    mutation_decisions: tuple[str, ...] = ()
    timeout_seconds: int = 3600
    dispositions: str = ""
    allowed_sitecustomize: tuple[str, ...] = ()
    evidence_dir: str = DEFAULT_EVIDENCE_DIR
    force_terminated: tuple[ForceTerminated, ...] = ()

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "lock": self.lock,
            "test_args": list(self.test_args),
            "python": self.python,
            "pythonpath": list(self.pythonpath),
            "copy_exclude": list(self.copy_exclude),
            "flake_reruns": self.flake_reruns,
            "require_req_tag": self.require_req_tag,
            "mutation": self.mutation,
            "mutation_decisions": list(self.mutation_decisions),
            "timeout_seconds": self.timeout_seconds,
            "dispositions": self.dispositions,
            "allowed_sitecustomize": list(self.allowed_sitecustomize),
            "evidence_dir": self.evidence_dir,
        }
        if self.copy_git:
            out["copy_git"] = True
        if self.force_terminated:
            out["force_terminated"] = [f.to_json() for f in self.force_terminated]
        if self.language != DEFAULT_LANGUAGE:
            out["language"] = self.language
        if self.options:
            out["options"] = {k: dict(v) for k, v in self.options.items()}
        return out

    @staticmethod
    def from_json(data: Mapping[str, Any]) -> TraceSettings:
        fixed: dict[str, Any] = {
            key: tuple(value) if isinstance(value, list) else value
            for key, value in data.items()
            if key in _KEYS and key != "force_terminated"
        }
        fixed["force_terminated"] = tuple(
            ForceTerminated.from_table(e, "force_terminated")
            for e in data.get("force_terminated", ())
        )
        return replace(TraceSettings(), **fixed)

    def with_overrides(self, **overrides: Any) -> TraceSettings:
        clean = {k: v for k, v in overrides.items() if v is not None}
        return replace(self, **clean)

    def validate(self) -> None:
        if self.mutation not in MUTATION_MODES:
            raise ConfigError(
                f"[tracing].mutation must be one of {MUTATION_MODES}, got {self.mutation!r}"
            )
        if not self.language:
            raise ConfigError("[tracing].language must not be empty")
        if self.flake_reruns < 0:
            raise ConfigError("[tracing].flake_reruns must be >= 0")
        if self.timeout_seconds <= 0:
            raise ConfigError("[tracing].timeout_seconds must be positive")
        if self.mutation == "listed" and not self.mutation_decisions:
            raise ConfigError('[tracing].mutation = "listed" needs mutation_decisions')


def _strs(table: Mapping[str, Any], key: str) -> tuple[str, ...]:
    value = table.get(key, [])
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        raise ConfigError(f"[tracing].{key} must be a list of strings")
    return tuple(value)


def load_settings(config_path: Path | None) -> TraceSettings:
    """Settings from `[tracing]` in `config_path`; defaults when the file or table is absent."""
    if config_path is None or not config_path.is_file():
        return TraceSettings()
    try:
        raw = tomllib.loads(config_path.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise ConfigError(f"{config_path}: invalid TOML: {exc}") from exc
    table = raw.get("tracing", {})
    if not isinstance(table, dict):
        raise ConfigError("[tracing] must be a table")
    unknown = sorted(set(table) - _KEYS)
    if unknown:
        raise ConfigError(
            f"unknown key(s) in [tracing]: {', '.join(unknown)} "
            f"(allowed: {', '.join(sorted(_KEYS))})"
        )

    def text(key: str, default: str) -> str:
        value = table.get(key, default)
        if not isinstance(value, str):
            raise ConfigError(f"[tracing].{key} must be a string")
        return value

    def integer(key: str, default: int) -> int:
        value = table.get(key, default)
        if isinstance(value, bool) or not isinstance(value, int):
            raise ConfigError(f"[tracing].{key} must be an integer")
        return value

    require = table.get("require_req_tag", True)
    if not isinstance(require, bool):
        raise ConfigError("[tracing].require_req_tag must be true or false")
    copy_git = table.get("copy_git", False)
    if not isinstance(copy_git, bool):
        raise ConfigError("[tracing].copy_git must be true or false")
    forced_raw = table.get("force_terminated", [])
    if not isinstance(forced_raw, list):
        raise ConfigError("[tracing].force_terminated must be a list of tables")
    forced = tuple(
        ForceTerminated.from_table(e, f"[tracing].force_terminated[{i}]")
        for i, e in enumerate(forced_raw, start=1)
    )
    options_raw = table.get("options", {})
    if not isinstance(options_raw, dict) or not all(
        isinstance(k, str) and isinstance(v, dict) for k, v in options_raw.items()
    ):
        raise ConfigError("[tracing].options must be a table of tables, one per language")
    settings = TraceSettings(
        language=text("language", DEFAULT_LANGUAGE),
        options=options_raw,
        lock=text("lock", DEFAULT_LOCK),
        test_args=_strs(table, "test_args"),
        python=text("python", ""),
        pythonpath=_strs(table, "pythonpath"),
        copy_exclude=_strs(table, "copy_exclude"),
        copy_git=copy_git,
        flake_reruns=integer("flake_reruns", 3),
        require_req_tag=require,
        mutation=text("mutation", "off"),
        mutation_decisions=_strs(table, "mutation_decisions"),
        timeout_seconds=integer("timeout_seconds", 3600),
        dispositions=text("dispositions", ""),
        allowed_sitecustomize=_strs(table, "allowed_sitecustomize"),
        evidence_dir=text("evidence_dir", DEFAULT_EVIDENCE_DIR),
        force_terminated=forced,
    )
    settings.validate()
    return settings
