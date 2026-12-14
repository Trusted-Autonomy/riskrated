"""Fail-closed behaviour of the child runs, and what may (not) appear in a report."""

from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

from riskrated.mapping import dynamic as dyn
from riskrated.mapping.sandbox import HOOK_DIR, MappingError, copy_project
from riskrated.mapping.sanitize import clean

from .conftest import run_map
from .fixture_project import write_project

SECRET = "tok-4f9c1e07-DO-NOT-LEAK"


def _everything(run_out: Path) -> str:
    return "".join(p.read_text(encoding="utf-8") for p in sorted(run_out.iterdir()) if p.is_file())


def _assert_clean(text: str, tmp_path: Path) -> None:
    assert SECRET not in text
    assert str(tmp_path) not in text
    assert str(tmp_path.resolve()) not in text
    assert "rr-map-" not in text  # the temp sandbox directory
    assert sys.executable not in text
    assert str(Path(sys.prefix)) not in text


# ------------------------------------------------------------------ incomplete dynamic runs


def test_dynamic_run_stopped_by_x_fails_closed(tmp_path: Path) -> None:
    root = tmp_path / "p"
    write_project(root, {"tests/test_a_first.py": "def test_fails_first():\n    assert False\n"})
    run = run_map(root, tmp_path / "out", "--dynamic", "--", "-x")
    assert run.rc == 1
    assert any("no recorded setup or call outcome" in m for m in run.doc["failures"]["dynamic"])


def test_dynamic_run_stopped_by_maxfail_in_addopts_fails_closed(tmp_path: Path) -> None:
    root = tmp_path / "p"
    write_project(root, {"tests/test_a_first.py": "def test_fails_first():\n    assert False\n"})
    (root / "pytest.ini").write_text("[pytest]\naddopts = --maxfail=1\n", encoding="utf-8")
    run = run_map(root, tmp_path / "out", "--dynamic")
    assert run.rc == 1
    assert run.doc["failures"]["dynamic"]


def test_complete_dynamic_run_with_failing_tests_is_not_incomplete(tmp_path: Path) -> None:
    root = tmp_path / "p"
    write_project(root, {"tests/test_a_first.py": "def test_fails_first():\n    assert False\n"})
    run = run_map(root, tmp_path / "out", "--dynamic")
    assert run.doc["failures"]["dynamic"] == []
    assert run.doc["summary"]["tests_dynamic_state"]["failed"] == 1


@pytest.mark.parametrize("status", [2, 3, 4, 5])
def test_pytest_exit_status_other_than_0_or_1_is_incomplete(status: int) -> None:
    doc = {"exitstatus": status, "items": [], "outcomes": {}}
    assert any("exited with status" in r for r in dyn.incomplete_reasons(doc))


def test_exit_status_0_and_1_with_every_outcome_recorded_is_complete() -> None:
    items = [{"nodeid": "t::a"}, {"nodeid": "t::b"}]
    outcomes = {"t::a": {"setup": "passed", "call": "passed"}, "t::b": {"setup": "skipped"}}
    for status in (0, 1):
        assert (
            dyn.incomplete_reasons({"exitstatus": status, "items": items, "outcomes": outcomes})
            == []
        )


def _load_plugin() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "rr_map_plugin_under_test", HOOK_DIR / "rr_map_plugin.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_xdist_is_detected_and_reported_as_unsupported(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("RR_MAP_COVERAGE", raising=False)
    plugin = _load_plugin()
    plugin.pytest_configure(SimpleNamespace(option=SimpleNamespace(numprocesses=2)))
    assert plugin._STATE["unsupported"]
    assert any(
        "xdist" in r for r in dyn.unusable_reasons({"unsupported": plugin._STATE["unsupported"]})
    )
    quiet = _load_plugin()
    quiet.pytest_configure(SimpleNamespace(option=SimpleNamespace(numprocesses=None)))
    assert quiet._STATE["unsupported"] == []


# ------------------------------------------------------------------ no leaks into reports


def test_collection_error_does_not_leak_env_values_or_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RR_MAP_TEST_SECRET", SECRET)
    root = tmp_path / "p"
    write_project(
        root,
        {
            "tests/test_boom.py": (
                "import os\n"
                "raise RuntimeError(os.environ['RR_MAP_TEST_SECRET'] + ' at ' + __file__)\n"
            )
        },
    )
    run = run_map(root, tmp_path / "out")
    assert run.rc == 1
    messages = [c["message"] for c in run.doc["failures"]["collection"]]
    assert any(m.startswith("RuntimeError") for m in messages)
    _assert_clean(_everything(tmp_path / "out"), tmp_path)


def test_timed_out_dynamic_run_does_not_leak_what_the_test_printed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RR_MAP_TEST_SECRET", SECRET)
    root = tmp_path / "p"
    write_project(
        root,
        {
            "tests/test_slow.py": (
                "import os, time\n"
                "def test_slow():\n"
                "    print(os.environ['RR_MAP_TEST_SECRET'], __file__, flush=True)\n"
                "    time.sleep(120)\n"
            )
        },
    )
    run = run_map(root, tmp_path / "out", "--dynamic", "--timeout", "15")
    assert run.rc == 1
    assert any("timed out" in m for m in run.doc["failures"]["dynamic"])
    _assert_clean(_everything(tmp_path / "out"), tmp_path)


def test_unreadable_source_file_message_has_no_absolute_path(tmp_path: Path) -> None:
    root = tmp_path / "p"
    write_project(root, {"src/shop/bad_bytes.py": ""})
    (root / "src/shop/bad_bytes.py").write_bytes(b"x = '\xff\xfe'\n")
    run = run_map(root, tmp_path / "out")
    assert run.rc == 1
    assert [f["file"] for f in run.doc["failures"]["parse"]] == ["src/shop/bad_bytes.py"]
    _assert_clean(_everything(tmp_path / "out"), tmp_path)


def test_clean_keeps_one_line_and_replaces_paths_and_env_values(tmp_path: Path) -> None:
    text = f"boom {tmp_path}/sub/file.py and /usr/lib/python3/x.py {SECRET}\nsecond line"
    out = clean(text, {"root": tmp_path}, {"TOKEN": SECRET})
    assert "\n" not in out
    assert out == "boom <root>/sub/file.py and <path> <env>"


# ------------------------------------------------------------------ copy and imports stay inside


def test_absolute_file_symlink_is_copied_as_a_regular_file_and_original_is_untouched(
    tmp_path: Path,
) -> None:
    root = tmp_path / "p"
    write_project(root)
    outside = tmp_path / "elsewhere.txt"
    outside.write_text("x", encoding="utf-8")
    os.symlink(outside, root / "src/shop/link.txt")
    copy_project(root, tmp_path / "copy")
    copied = tmp_path / "copy/src/shop/link.txt"
    assert not copied.is_symlink()
    copied.write_text("changed", encoding="utf-8")
    assert outside.read_text(encoding="utf-8") == "x"


def test_symlinked_directory_outside_the_project_is_refused(tmp_path: Path) -> None:
    root = tmp_path / "p"
    write_project(root)
    (tmp_path / "elsewhere").mkdir()
    os.symlink(tmp_path / "elsewhere", root / "src/shop/data")
    with pytest.raises(MappingError, match="outside the project"):
        copy_project(root, tmp_path / "copy")
    assert run_map(root, tmp_path / "out").rc == 2


def test_symlinks_inside_excluded_directories_are_ignored(tmp_path: Path) -> None:
    root = tmp_path / "p"
    write_project(root)
    (root / ".venv").mkdir()
    os.symlink("/usr/bin/env", root / ".venv/python")
    copy_project(root, tmp_path / "copy")
    assert not (tmp_path / "copy/.venv").exists()


def test_target_module_imported_from_outside_the_copy_fails_closed(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    (outside / "shop").mkdir(parents=True)
    (outside / "shop/__init__.py").write_text("", encoding="utf-8")
    root = tmp_path / "p"
    write_project(
        root,
        {
            "tests/test_0_shadow.py": (
                "import sys\n"
                f"sys.path.insert(0, {str(outside)!r})\n"
                "for name in [n for n in sys.modules if n == 'shop' or n.startswith('shop.')]:\n"
                "    del sys.modules[name]\n"
                "import shop\n"
                "def test_shadow():\n"
                "    pass\n"
            )
        },
    )
    run = run_map(root, tmp_path / "out")
    assert run.rc == 1
    assert any("imported from outside" in c["message"] for c in run.doc["failures"]["collection"])
    assert str(outside) not in _everything(tmp_path / "out")
