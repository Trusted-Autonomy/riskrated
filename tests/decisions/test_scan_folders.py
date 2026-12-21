"""`rr scan` and the folder policy: auto-loaded `riskrated.toml`, include/exclude, the notice."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from riskrated.cli import main as rr_main

GATE = "def gate(a, b):\n    if a and b:\n        raise ValueError\n"


def put(root: Path, rel: str, text: str = GATE) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def ids(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str]:
    code = rr_main(["scan", "decisions", *argv])
    return code, capsys.readouterr().out


def test_rust_target_and_riskrated_are_skipped_a_plain_target_is_scanned(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    put(tmp_path, "crate/Cargo.toml", "[package]\n")
    put(tmp_path, "crate/target/gen.py")
    put(tmp_path, ".riskrated/run.py")
    put(tmp_path, "plain/target/real.py")
    code, out = ids(capsys, str(tmp_path))
    assert code == 0
    assert "plain/target/real.py" in out
    assert "crate/target" not in out and ".riskrated/run.py" not in out
    assert "skipped by default: " in out
    assert "target (Cargo.toml beside it)" in out and ".riskrated" in out


def test_scan_loads_riskrated_toml_from_the_scanned_root(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    put(tmp_path, "src/a.py")
    put(tmp_path, "gen/b.py")
    (tmp_path / "riskrated.toml").write_text(
        '[scan]\ninclude = ["src", "gen"]\nexclude = ["gen"]\n', encoding="utf-8"
    )
    code, out = ids(capsys, str(tmp_path))
    assert code == 0 and "src/a.py" in out and "gen/b.py" not in out
    assert "skipped by [scan] exclude: gen" in out


def test_a_missing_config_is_fine_and_flags_beat_config(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    put(tmp_path, "a.py")
    put(tmp_path, "b.rs", "fn f(a: bool, b: bool) { if a && b {} }\n")
    code, out = ids(capsys, str(tmp_path))
    assert code == 0 and "a.py" in out and "1 compound decisions in 1 files" in out
    (tmp_path / "riskrated.toml").write_text('[scan]\nlanguages = ["python"]\n', encoding="utf-8")
    # --languages overrides the table (an unknown language here would be a config error)
    code, _ = ids(capsys, str(tmp_path), "--languages", "python")
    assert code == 0


def test_a_bad_scan_table_is_a_config_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    put(tmp_path, "a.py")
    (tmp_path / "riskrated.toml").write_text('[scan]\nexclude = ["../x"]\n', encoding="utf-8")
    assert rr_main(["scan", "decisions", str(tmp_path)]) == 2
    assert "[scan].exclude" in capsys.readouterr().err


def test_summary_json_carries_the_skipped_line(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    put(tmp_path, "a.py")
    put(tmp_path, "node_modules/n.py")
    code, out = ids(capsys, str(tmp_path), "--summary")
    assert code == 0 and json.loads(out)["skipped_folders"] == "skipped by default: node_modules"


# --- `[scan] exclude` with file globs --------------------------------------------------------


def _write_config(root: Path, body: str) -> None:
    (root / "riskrated.toml").write_text(f"[scan]\n{body}\n", encoding="utf-8")


def test_a_file_glob_removes_one_generated_file_and_the_summary_counts_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    put(tmp_path, "src/gen/schema.py")
    put(tmp_path, "src/gen/keep.txt", "not python\n")
    put(tmp_path, "src/real.py")
    _write_config(tmp_path, 'exclude = ["src/gen/*.py"]')
    code, out = ids(capsys, str(tmp_path))
    assert code == 0
    assert "src/real.py" in out and "src/gen/schema.py" not in out
    assert "skipped by [scan] exclude: src/gen/*.py (1 file)" in out
    assert "matched no files" not in out


def test_a_typo_prints_one_note_in_text_and_in_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    put(tmp_path, "src/real.py")
    _write_config(tmp_path, 'exclude = ["src/gne/*.py"]')
    code, out = ids(capsys, str(tmp_path))
    assert code == 0 and "note: exclude src/gne/*.py matched no files" in out
    assert out.count("matched no files") == 1
    code, out = ids(capsys, str(tmp_path), "--summary")
    assert json.loads(out)["exclude_notes"] == ["note: exclude src/gne/*.py matched no files"]


def test_include_limits_what_exclude_can_remove_and_exclude_wins_inside_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    put(tmp_path, "src/a.py")
    put(tmp_path, "src/gen/b.py")
    put(tmp_path, "other/c.py")
    _write_config(tmp_path, 'include = ["src"]\nexclude = ["src/gen/*.py", "other/*.py"]')
    code, out = ids(capsys, str(tmp_path))
    assert code == 0
    assert "src/a.py" in out and "src/gen/b.py" not in out and "other/c.py" not in out
    assert "src/gen/*.py (1 file)" in out
    # `other/c.py` was never in the allow-list, so that entry removed nothing (the note says so)
    assert "note: exclude other/*.py matched no files" in out


def test_update_and_check_use_the_same_exclude(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    put(tmp_path, "src/real.py")
    put(tmp_path, "src/gen/schema.py")
    _write_config(tmp_path, 'exclude = ["src/gen/*.py"]')
    assert rr_main(["scan", "--update", str(tmp_path), "--reviewer", "tester"]) == 0
    lock = (tmp_path / "riskrated.decisions.lock.json").read_text(encoding="utf-8")
    assert "src/real.py" in lock and "src/gen/schema.py" not in lock
    capsys.readouterr()
    assert rr_main(["scan", "--check", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "skipped by [scan] exclude: src/gen/*.py (1 file)" in out
    # Without the exclude the generated file is a new decision: the check must see it.
    _write_config(tmp_path, 'exclude = ["nothing/*.py"]')
    assert rr_main(["scan", "--check", str(tmp_path)]) == 1
    assert "src/gen/schema.py" in capsys.readouterr().out
