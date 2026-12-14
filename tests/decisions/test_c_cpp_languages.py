"""C and C++ in the language registry: dispatch, enabling, lock round trip, missing grammar."""

from __future__ import annotations

import importlib
import json
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("tree_sitter_c", reason="install the c extra: uv sync --extra c")
pytest.importorskip("tree_sitter_cpp", reason="install the cpp extra: uv sync --extra cpp")

from riskrated.cli import main as rr_main  # noqa: E402
from riskrated.decisions import analyzer_c, analyzer_cpp  # noqa: E402
from riskrated.decisions import languages as langs  # noqa: E402
from riskrated.decisions.lockfile import LOCK_FILENAME  # noqa: E402
from riskrated.decisions.register_scope import build_register_scope  # noqa: E402
from riskrated.register import Row  # noqa: E402

C_SRC = "int gate(int a, int b) {\n    if (a && b) {\n        return 1;\n    }\n    return 0;\n}\n"
CPP_SRC = (
    "namespace ns {\nstruct K {\n    bool gate(bool a, bool b) { return a || b; }\n};\n}\n"
)


@pytest.fixture
def project(tmp_path: Path) -> Path:
    (tmp_path / "a.c").write_text(C_SRC, encoding="utf-8")
    (tmp_path / "util.h").write_text(
        "static inline int both(int a, int b) { return a && b; }\n", encoding="utf-8"
    )
    (tmp_path / "b.cpp").write_text(CPP_SRC, encoding="utf-8")
    (tmp_path / "c.hpp").write_text(
        "inline bool either(bool a, bool b) { return a || b; }\n", encoding="utf-8"
    )
    return tmp_path


def _scan(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str]:
    code = rr_main(["scan", "decisions", *argv])
    return code, capsys.readouterr().out


def test_c_and_cpp_are_registered_with_their_analyzer_ids_and_owned_suffixes() -> None:
    assert langs.get("c").analyzer_id == "c-ts-v1"
    assert langs.get("cpp").analyzer_id == "cpp-ts-v1"
    for path, owner in [
        ("a.c", "c"),
        ("a.h", "c"),
        ("a.cc", "cpp"),
        ("a.cpp", "cpp"),
        ("a.cxx", "cpp"),
        ("a.hpp", "cpp"),
        ("a.hh", "cpp"),
        ("a.hxx", "cpp"),
    ]:
        support = langs.get_by_path(path)
        assert support is not None and support.language == owner, path
    assert langs.get("c").grammar.startswith("tree-sitter-c ")  # type: ignore[union-attr]
    assert langs.get("cpp").grammar.startswith("tree-sitter-cpp ")  # type: ignore[union-attr]


def test_c_and_cpp_have_their_own_tracers() -> None:
    from riskrated.tracing import tracers

    assert tracers.get("c") is not None and tracers.get("c").language == "c"  # type: ignore[union-attr]
    assert tracers.get("cpp") is not None and tracers.get("cpp").language == "cpp"  # type: ignore[union-attr]


def test_default_scan_ignores_c_and_cpp_and_the_flag_enables_them(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out = _scan(capsys, str(project))
    assert code == 0 and "a.c" not in out and "b.cpp" not in out
    code, out = _scan(capsys, str(project), "--languages", "c")
    assert "a.c::gate::1" in out and "util.h::both::1" in out and "b.cpp" not in out
    code, out = _scan(capsys, str(project), "--languages", "cpp")
    assert "b.cpp::ns::K::gate::1" in out and "c.hpp::either::1" in out and "a.c" not in out


def test_config_table_enables_both(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cfg = project / "riskrated.toml"
    cfg.write_text('[scan]\nlanguages = ["c", "cpp"]\n', encoding="utf-8")
    code, out = _scan(capsys, str(project), "--config", str(cfg))
    assert code == 0 and "a.c::gate::1" in out and "b.cpp::ns::K::gate::1" in out


def test_update_then_check_round_trips_a_c_and_cpp_lock(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = str(project)
    common = ["--languages", "c,cpp"]
    assert rr_main(["scan", "--update", root, "--reviewer", "t", *common]) == 0
    lock = json.loads((project / LOCK_FILENAME).read_text(encoding="utf-8"))
    assert set(lock["config"]["analyzers"]) == {"c", "cpp"}
    assert lock["config"]["analyzers"]["c"] == "c-ts-v1"
    assert lock["config"]["grammars"]["cpp"].startswith("tree-sitter-cpp ")
    capsys.readouterr()
    assert rr_main(["scan", "--check", root, *common]) == 0
    # editing a condition is drift, not a pass
    (project / "a.c").write_text(C_SRC.replace("a && b", "a || b"), encoding="utf-8")
    assert rr_main(["scan", "--check", root, *common]) == 1


@pytest.mark.parametrize(
    ("module", "extra", "language", "name"),
    [(analyzer_c, "c", "c", "a.c"), (analyzer_cpp, "cpp", "cpp", "b.cpp")],
    ids=["c", "cpp"],
)
def test_missing_grammar_fails_closed_with_exit_2(
    project: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    module: Any,
    extra: str,
    language: str,
    name: str,
) -> None:
    real = importlib.import_module

    def no_ts(n: str, *a: Any, **k: Any) -> Any:
        if n.startswith("tree_sitter"):
            raise ImportError(n)
        return real(n, *a, **k)

    monkeypatch.setattr(module, "_PARSER", None)
    monkeypatch.setattr(module.importlib, "import_module", no_ts)
    code = rr_main(["scan", "decisions", str(project), "--languages", language])
    err = capsys.readouterr().err
    assert code == 2 and f"riskrated[{extra}]" in err


def test_a_cpp_header_named_dot_h_is_a_failure_not_a_skip(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "x.h").write_text("class A { public: int f() { return 1 && 2; } };\n", "utf-8")
    code = rr_main(["scan", "decisions", str(tmp_path), "--languages", "c,cpp"])
    out = capsys.readouterr()
    assert code != 0
    assert "x.h" in out.out + out.err


def test_register_function_reference_resolves_qualified_cpp_names(tmp_path: Path) -> None:
    (tmp_path / "b.cpp").write_text(CPP_SRC, encoding="utf-8")

    def row(ref: str) -> Row:
        return Row("R1", 90, 1, None, None, "d", 3, 3, None, (ref,), (), ())

    scope = build_register_scope(
        [row("b.cpp::K::gate")], tmp_path, tmp_path, min_score=1, languages=["cpp"]
    )
    assert scope.unresolved == ()
    assert {e["path"] for e in scope.entries} == {"b.cpp"}
