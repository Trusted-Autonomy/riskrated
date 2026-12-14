"""`rr scan` says which source files it did not read, and `--check` fails on unenabled languages.

A tree whose files are in a language that is off (or has no analyzer) used to print
`0 compound decisions in 0 files` and exit 0, which reads as a clean result.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from riskrated.decisions.cli import main

PY = "def f(a, b):\n    if a and b:\n        return 1\n    return 0\n"
C = "int f(int a, int b) { if (a && b) return 1; return 0; }\n"
GO = "package main\nfunc f(a, b bool) bool { if a && b { return true }; return false }\n"


def _write(root: Path, files: dict[str, str]) -> None:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def test_decisions_names_unenabled_and_unsupported_languages(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write(tmp_path, {"a.py": PY, "x.c": C, "y.c": C, "z.h": C, "s/a.go": GO, "s/b.go": GO,
                      "README.md": "# hi\n"})
    assert main(["decisions", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "1 compound decisions in 1 files" in out
    assert "3 source files not analysed: c (3): language not enabled (add to --languages)" in out
    assert "2 source files not analysed: go (2): no analyzer exists" in out


def test_only_a_tree_of_an_unenabled_language_no_longer_looks_clean(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write(tmp_path, {"svc/a.go": GO, "svc/vendor/b.go": GO})
    assert main(["decisions", str(tmp_path / "svc")]) == 0
    out = capsys.readouterr().out
    assert "0 compound decisions in 0 files" in out
    assert "2 source files not analysed: go (2): no analyzer exists" in out


def test_enabled_language_is_not_reported_and_skipped_dirs_are_not_counted(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write(tmp_path, {"a.py": PY, "x.c": C, "node_modules/p/q.go": GO, "build/r.go": GO})
    assert main(["decisions", str(tmp_path), "--languages", "python,c"]) == 0
    out = capsys.readouterr().out
    assert "2 compound decisions in 2 files" in out
    assert "not analysed" not in out


def test_no_notice_when_nothing_is_skipped(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write(tmp_path, {"a.py": PY, "notes.txt": "x\n", "data.json": "{}\n"})
    assert main(["decisions", str(tmp_path)]) == 0
    assert "not analysed" not in capsys.readouterr().out


def test_json_summary_lists_files_not_analysed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write(tmp_path, {"a.py": PY, "x.c": C, "s/a.go": GO})
    assert main(["decisions", str(tmp_path), "--summary"]) == 0
    import json

    summary = json.loads(capsys.readouterr().out)
    assert summary["files_not_analysed"] == [
        {"language": "c", "files": 1, "reason": "language not enabled (add to --languages)"},
        {"language": "go", "files": 1, "reason": "no analyzer exists"},
    ]


def _locked(root: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--update", str(root), "--reviewer", "t"]) == 0
    capsys.readouterr()


def test_check_blocks_on_a_language_with_an_analyzer_that_is_not_enabled(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write(tmp_path, {"a.py": PY, "x.c": C, "y.c": C, "s/a.go": GO})
    _locked(tmp_path, capsys)
    assert main(["--check", str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert "[language-not-enabled] -: 2 c source files not analysed" in out
    assert "go (1): no analyzer exists" in out
    # a language with no analyzer is a note, not a finding
    assert "[language-not-enabled] -: 1 go" not in out


def test_check_with_the_language_enabled_has_no_such_finding(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write(tmp_path, {"a.py": PY, "x.c": C})
    assert main(["--update", str(tmp_path), "--reviewer", "t", "--languages", "python,c"]) == 0
    capsys.readouterr()
    assert main(["--check", str(tmp_path), "--languages", "python,c"]) == 0
    assert "language-not-enabled" not in capsys.readouterr().out


def test_check_prints_only_a_note_for_a_language_with_no_analyzer(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write(tmp_path, {"a.py": PY, "s/a.go": GO})
    _locked(tmp_path, capsys)
    assert main(["--check", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "1 source files not analysed: go (1): no analyzer exists" in out
    assert "language-not-enabled" not in out
