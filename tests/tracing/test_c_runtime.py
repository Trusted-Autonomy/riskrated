"""The pinned C runtime, the tracer's option checks and its refusal of a modified runtime."""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from riskrated.errors import ConfigError
from riskrated.tracing import tracers
from riskrated.tracing.config import TraceSettings
from riskrated.tracing.hookpin import HookPinError
from riskrated.tracing.langs import _cfamily
from riskrated.tracing.proc import RunnerError

from .c_fixture import C_OPTIONS, NO_COMPILER, NO_COMPILER_REASON, c_project, trace

RUNTIME = _cfamily.RUNTIME


def test_pinned_digest_matches_the_shipped_runtime() -> None:
    actual = RUNTIME.digest(RUNTIME.source_dir)
    assert actual == RUNTIME.pinned_digest, (
        f"a C runtime file changed: set PINNED_RUNTIME_DIGEST in langs/_cfamily.py to {actual}"
    )


def test_runtime_files_ship_as_package_data() -> None:
    for name in RUNTIME.files:
        assert (RUNTIME.source_dir / name).is_file()
    pyproject = (Path(__file__).resolve().parents[2] / "pyproject.toml").read_text(encoding="utf-8")
    assert 'packages = ["src/riskrated"]' in pyproject  # hatch ships every file under it


def test_install_copies_the_runtime_and_refuses_a_modified_one(tmp_path: Path) -> None:
    assert RUNTIME.install(tmp_path / "ok") == RUNTIME.pinned_digest
    copy = tmp_path / "src"
    shutil.copytree(RUNTIME.source_dir, copy)
    (copy / "riskrated_trace.c").write_text("/* tampered */\n", encoding="utf-8")
    with pytest.raises(HookPinError, match="pinned digest"):
        replace(RUNTIME, source_dir=copy).install(tmp_path / "bad")


@pytest.mark.skipif(NO_COMPILER, reason=NO_COMPILER_REASON)
def test_launcher_checks_the_runtime_copy_before_building(tmp_path: Path) -> None:
    tracer = tracers.get("c")
    assert isinstance(tracer, _cfamily.CFamilyTracer)
    good = tmp_path / "good"
    RUNTIME.install(good)
    assert tracer._check_runtime(good) == RUNTIME.pinned_digest
    (good / "riskrated_probe.h").write_text("/* tampered */\n", encoding="utf-8")
    with pytest.raises(HookPinError, match="refusing to build"):
        tracer._check_runtime(good)


@pytest.mark.skipif(NO_COMPILER, reason=NO_COMPILER_REASON)
def test_a_run_with_a_modified_shipped_runtime_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pytest.importorskip("tree_sitter_c", reason="the tree-sitter C grammar is not installed")
    tracer = tracers.get("c")
    assert tracer is not None
    copy = tmp_path / "runtime"
    shutil.copytree(RUNTIME.source_dir, copy)
    (copy / "riskrated_trace.c").write_text(
        (copy / "riskrated_trace.c").read_text(encoding="utf-8") + "\n/* extra */\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(tracer, "runtime", replace(RUNTIME, source_dir=copy))
    project = tmp_path / "project"
    c_project(project)
    with pytest.raises((HookPinError, RunnerError), match="pinned digest|hook"):
        trace(project, "c", C_OPTIONS)


@pytest.mark.skipif(NO_COMPILER, reason=NO_COMPILER_REASON)
@pytest.mark.parametrize(
    ("compiler", "flags"),
    [
        ("cc", ["-std=c11", "-x", "c"]),
        ("c++", ["-std=c++11", "-x", "c++"]),
        ("c++", ["-std=c++20", "-x", "c++"]),
    ],
)
def test_runtime_compiles_warning_free_as_c_and_cpp(
    tmp_path: Path, compiler: str, flags: list[str]
) -> None:
    done = subprocess.run(
        [
            compiler,
            *flags,
            "-Wall",
            "-Wextra",
            "-pedantic",
            "-Werror",
            "-c",
            "-I",
            str(RUNTIME.source_dir),
            str(RUNTIME.source_dir / "riskrated_trace.c"),
            "-o",
            str(tmp_path / "rt.o"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr


# --------------------------------------------------------------------------------------------
# options
# --------------------------------------------------------------------------------------------


def settings_with(table: dict[str, Any], language: str = "c") -> TraceSettings:
    return TraceSettings(language=language, options={language: table})


@pytest.mark.parametrize(
    ("table", "needle"),
    [
        ({}, "`build` is required"),
        ({"build": ["cc"]}, "exactly one of"),
        ({"build": ["cc"], "test": ["./t"], "executables": ["t"]}, "exactly one of"),
        ({"build": "cc -o t", "test": ["./t"]}, "non-empty list"),
        ({"build": [], "test": ["./t"]}, "non-empty list"),
        ({"build": ["cc"], "test": ["/usr/bin/t"]}, "no absolute path"),
        ({"build": ["cc"], "executables": ["../t"]}, "no absolute path"),
        ({"build": ["cc"], "executables": ["a", "a"]}, "twice"),
        (
            {"build": ["cc"], "executables": ["a"], "requirements": {"b": ["R"]}},
            "not an executable",
        ),
        ({"build": ["cc"], "test": ["./t"], "buld": ["x"]}, "unknown key"),
    ],
)
def test_bad_options_are_rejected(table: dict[str, Any], needle: str) -> None:
    tracer = tracers.get("c")
    assert tracer is not None
    with pytest.raises(ConfigError, match=needle):
        tracer.validate_settings(settings_with(table))


def test_good_options_are_accepted_in_both_forms() -> None:
    tracer = tracers.get("cpp")
    assert tracer is not None
    tracer.validate_settings(settings_with({"build": ["make"], "test": ["./t"]}, "cpp"))
    tracer.validate_settings(
        settings_with(
            {
                "build": [["cc", "-c", "x.c"], ["cc", "x.o"]],
                "executables": ["build/a"],
                "requirements": {"build/a": ["REQ-1"]},
                "test_files": ["tests/data.h"],
            },
            "cpp",
        )
    )
