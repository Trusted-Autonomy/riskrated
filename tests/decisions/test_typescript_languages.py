"""TypeScript on the language registry: registration, CLI enabling, scope notes, and a
three-language lock that round-trips."""

from __future__ import annotations

import importlib
import json
from pathlib import Path
from typing import Any

import pytest

from riskrated.cli import main as rr_main
from riskrated.decisions import analyzer_rust, analyzer_typescript
from riskrated.decisions import languages as langs
from riskrated.decisions.lockfile import LOCK_FILENAME
from riskrated.tracing import tracers

PY_SRC = "def gate(a, b):\n    if a and b:\n        return 1\n    return 0\n"
RS_SRC = "pub fn gate(a: bool, b: bool) -> bool {\n    a && b\n}\n"
TS_SRC = "export function gate(a: boolean, b: boolean): boolean {\n  return a && b;\n}\n"

ts = pytest.mark.skipif(
    analyzer_typescript.grammar_version() is None,
    reason="install the typescript extra: uv sync --extra typescript",
)
three = pytest.mark.skipif(
    analyzer_typescript.grammar_version() is None or analyzer_rust.grammar_version() is None,
    reason="install the rust and typescript extras: uv sync --extra rust --extra typescript",
)


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    (tmp_path / "a.py").write_text(PY_SRC, encoding="utf-8")
    (tmp_path / "b.rs").write_text(RS_SRC, encoding="utf-8")
    (tmp_path / "c.ts").write_text(TS_SRC, encoding="utf-8")
    (tmp_path / "d.js").write_text("export const x = (a, b) => a && b;\n", encoding="utf-8")
    (tmp_path / "e.d.ts").write_text("export declare const e: boolean;\n", encoding="utf-8")
    return tmp_path


def _decisions(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str, str]:
    code = rr_main(["scan", "decisions", *argv])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_typescript_is_registered_with_its_analyzer_id_and_a_tracer() -> None:
    support = langs.get("typescript")
    assert support.analyzer_id == "typescript-ts-v1"
    assert support.extensions == (".ts", ".mts", ".cts", ".tsx")
    tracer = tracers.get("typescript")
    assert tracer is not None and tracer.language == "typescript"
    assert support.separator == "."
    assert langs.get_by_path("src/app.tsx") is support
    assert "typescript" in langs.known()


@ts
def test_grammar_provenance_comes_from_installed_metadata() -> None:
    from importlib import metadata

    support = langs.get("typescript")
    assert support.grammar == f"tree-sitter-typescript {metadata.version('tree-sitter-typescript')}"


@ts
def test_default_scan_ignores_typescript_and_flag_enables_it(
    tree: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = _decisions(capsys, str(tree))
    assert code == 0 and "a.py::gate::1" in out and "c.ts" not in out
    code, out, _ = _decisions(capsys, str(tree), "--languages", "typescript")
    assert code == 0 and "c.ts::gate::1" in out and "a.py" not in out and "d.js" not in out


@ts
def test_declaration_file_is_noted_on_stderr_and_in_json_and_never_a_failure(
    tree: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, err = _decisions(capsys, str(tree), "--languages", "typescript")
    assert code == 0
    assert "NOTE:" in err and "e.d.ts" in err and "declaration" in err
    code, out, _ = _decisions(
        capsys, str(tree), "--languages", "typescript", "--format", "json"
    )
    payload = json.loads(out)
    assert any("e.d.ts" in n for n in payload["scope_notes"])
    assert payload["parse_failures"] == []


@ts
def test_scope_notes_key_is_absent_when_there_are_none(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "c.ts").write_text(TS_SRC, encoding="utf-8")
    _, out, err = _decisions(capsys, str(tmp_path), "--languages", "typescript", "--format", "json")
    assert "scope_notes" not in json.loads(out) and "NOTE:" not in err


@ts
def test_a_syntax_error_is_a_parse_failure_with_exit_1(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "bad.ts").write_text("export const x = (a: boolean) => a && ;\n", encoding="utf-8")
    code, _, err = _decisions(capsys, str(tmp_path), "--languages", "typescript")
    assert code == 1 and "PARSE FAILURE" in err and "bad.ts" in err


@three
def test_cli_update_then_check_round_trips_a_three_language_lock(
    tree: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = str(tree)
    common = ["--languages", "python,rust,typescript"]
    assert rr_main(["scan", "--update", root, "--reviewer", "t", *common]) == 0
    lock = json.loads((tree / LOCK_FILENAME).read_text(encoding="utf-8"))
    assert lock["config"]["analyzers"] == {
        "python": "python-ast-v3",
        "rust": "rust-ts-v1",
        "typescript": "typescript-ts-v1",
    }
    assert lock["config"]["grammars"]["typescript"].startswith("tree-sitter-typescript ")
    assert {e["language"] for e in lock["decisions"]} == {"python", "rust", "typescript"}
    capsys.readouterr()
    assert rr_main(["scan", "--check", root, *common]) == 0
    # the same lock checked without typescript is a finding, not a pass
    assert rr_main(["scan", "--check", root, "--languages", "python,rust"]) == 1
    assert "language typescript" in capsys.readouterr().out


@ts
def test_editing_a_typescript_condition_is_drift(
    tree: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = str(tree)
    common = ["--languages", "python,typescript"]
    assert rr_main(["scan", "--update", root, "--reviewer", "t", *common]) == 0
    capsys.readouterr()
    (tree / "c.ts").write_text(TS_SRC.replace("a && b", "a || b"), encoding="utf-8")
    assert rr_main(["scan", "--check", root, *common]) == 1
    assert "c.ts::gate::1" in capsys.readouterr().out


def test_missing_typescript_grammar_fails_closed_with_exit_2(
    tree: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    real = importlib.import_module

    def no_ts(name: str, *a: Any, **k: Any) -> Any:
        if name.startswith("tree_sitter"):
            raise ImportError(name)
        return real(name, *a, **k)

    monkeypatch.setattr(analyzer_typescript, "_PARSERS", {})
    monkeypatch.setattr(analyzer_typescript.importlib, "import_module", no_ts)
    code, _, err = _decisions(capsys, str(tree), "--languages", "python,typescript")
    assert code == 2 and "riskrated[typescript]" in err
