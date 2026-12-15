"""Language registry: dispatch, enabling, two-language locks, per-language drift, tracing."""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from riskrated.cli import main as rr_main
from riskrated.decisions import analyzer_python, analyzer_rust
from riskrated.decisions import languages as langs
from riskrated.decisions.engine import Config, analyze_decision
from riskrated.decisions.ir import Decision, split_decision_id
from riskrated.decisions.lockfile import LOCK_FILENAME, build_lock, dumps, loads
from riskrated.decisions.scan import compute_drift, scan_path
from riskrated.errors import ConfigError
from riskrated.scan_settings import parse_scan_settings

PY_SRC = "def gate(a, b):\n    if a and b:\n        return 1\n    return 0\n"
FAKE_SRC = "def fk(a, b):\n    if a or b:\n        return 1\n    return 0\n"
RS_SRC = "pub fn gate(a: bool, b: bool) -> bool {\n    a && b\n}\n"
rust = pytest.mark.skipif(
    analyzer_rust.grammar_version() is None, reason="install the rust extra: uv sync --extra rust"
)


class FakeFailure(Exception):
    pass


def _fake_extract(source: str, path: str, *, condition_cap: int = 12) -> list[Decision]:
    if "BOOM" in source:
        raise FakeFailure(f"{path}: fake parse failure")
    found = analyzer_python.extract(source, path, condition_cap=condition_cap)
    return [replace(d, language="fake") for d in found]


@pytest.fixture
def fake_language() -> Iterator[langs.LanguageSupport]:
    support = langs.LanguageSupport(
        language="fake",
        extensions=(".fk",),
        analyzer_id="fake-v1",
        semantics=analyzer_python.SEMANTICS,
        extract=_fake_extract,
        parse_failure=FakeFailure,
        grammar="fake-grammar 1.0",
    )
    langs.register(support)
    try:
        yield support
    finally:
        langs.unregister("fake")


@pytest.fixture
def mixed(tmp_path: Path) -> Path:
    (tmp_path / "a.py").write_text(PY_SRC, encoding="utf-8")
    (tmp_path / "b.fk").write_text(FAKE_SRC, encoding="utf-8")
    return tmp_path


def lock_for(root: Path, languages: list[str] | None) -> Any:
    scan = scan_path(root, languages=languages)
    cfg = Config()
    analyses = [analyze_decision(d, cfg) for d in scan.decisions]
    return scan, cfg, build_lock(analyses, cfg, [{"path": "**"}], languages=languages)


# --- registry basics --------------------------------------------------------------------------


def test_python_and_rust_are_registered_with_their_analyzer_ids() -> None:
    assert langs.get("python").analyzer_id == analyzer_python.ANALYZER_ID == "python-ast-v3"
    assert langs.get("rust").analyzer_id == "rust-ts-v1"
    assert langs.get_by_path("pkg/x.PY").language == "python"
    assert langs.get_by_path("src/lib.rs").language == "rust"
    assert langs.get_by_path("pkg/x.go").language == "go"
    assert langs.get_by_path("README.md") is None
    assert langs.get_by_path("Makefile") is None


def test_default_enabled_language_is_python_only() -> None:
    assert [s.language for s in langs.enabled(None)] == ["python"]


def test_unknown_language_is_a_config_error_naming_the_known_ones() -> None:
    with pytest.raises(ConfigError) as err:
        langs.get("cobol")
    assert "python" in str(err.value) and "rust" in str(err.value)


def test_empty_language_list_is_rejected() -> None:
    with pytest.raises(ConfigError):
        langs.enabled([])


@pytest.mark.parametrize("raw", ["python,", ",rust", "python,,rust", ""])
def test_language_list_with_an_empty_item_is_rejected(raw: str) -> None:
    with pytest.raises(ConfigError):
        langs.parse_language_list(raw)


def test_duplicate_language_or_extension_cannot_be_registered(
    fake_language: langs.LanguageSupport,
) -> None:
    with pytest.raises(ValueError, match="already registered"):
        langs.register(fake_language)
    with pytest.raises(ValueError, match="already owned"):
        langs.register(replace(fake_language, language="fake2", extensions=(".py",)))
    with pytest.raises(ValueError, match="lower-case"):
        langs.register(replace(fake_language, language="fake3", extensions=("FK",)))


# --- dispatch through a fake second language -------------------------------------------------


def test_scan_reads_only_enabled_languages(mixed: Path, fake_language: Any) -> None:
    py_only = scan_path(mixed)
    assert [d.path for d in py_only.decisions] == ["a.py"]
    assert py_only.files == ["a.py"]

    both = scan_path(mixed, languages=["python", "fake"])
    assert sorted(d.path for d in both.decisions) == ["a.py", "b.fk"]
    assert {d.language for d in both.decisions} == {"python", "fake"}
    assert both.languages == ["fake", "python"]


def test_fake_language_parse_failure_is_a_per_file_failure(mixed: Path, fake_language: Any) -> None:
    (mixed / "c.fk").write_text("BOOM", encoding="utf-8")
    scan = scan_path(mixed, languages=["python", "fake"])
    assert [p for p, _ in scan.failures] == ["c.fk"]
    assert "a.py" in scan.files and len(scan.decisions) == 2


def test_an_explicitly_named_file_in_a_disabled_language_is_never_analyzed(
    mixed: Path, fake_language: Any
) -> None:
    scan = scan_path(mixed / "b.fk")
    assert scan.decisions == []
    assert scan.skipped == [("b.fk", "fake")]


# --- lock bytes and round trips ----------------------------------------------------------------


def test_python_only_lock_keeps_the_single_analyzer_key(mixed: Path, fake_language: Any) -> None:
    _, _, lock = lock_for(mixed, None)
    assert lock.config["analyzer"] == "python-ast-v3"
    assert "analyzers" not in lock.config and "grammars" not in lock.config
    _, _, explicit = lock_for(mixed, ["python"])
    assert dumps(lock) == dumps(explicit)


def test_two_language_lock_records_analyzers_and_grammars_and_round_trips(
    mixed: Path, fake_language: Any
) -> None:
    _, _, lock = lock_for(mixed, ["python", "fake"])
    assert "analyzer" not in lock.config
    assert lock.config["analyzers"] == {"fake": "fake-v1", "python": "python-ast-v3"}
    assert lock.config["grammars"] == {"fake": "fake-grammar 1.0"}
    text = dumps(lock)
    assert dumps(loads(text)) == text
    assert {e["language"] for e in lock.decisions} == {"python", "fake"}


def test_old_lock_with_single_analyzer_key_reads_as_python_only(mixed: Path) -> None:
    scan, cfg, lock = lock_for(mixed, None)
    old = loads(dumps(lock))
    assert old.config["analyzer"] == "python-ast-v3"
    findings, _ = compute_drift(old, cfg, scan, [{"path": "**"}])
    assert findings == []


# --- per-language drift ------------------------------------------------------------------------


def _config_changed(findings: list[Any]) -> list[str]:
    return [f.message for f in findings if f.kind == "config-changed"]


def test_no_drift_when_two_language_scan_matches_its_lock(mixed: Path, fake_language: Any) -> None:
    scan, cfg, lock = lock_for(mixed, ["python", "fake"])
    findings, _ = compute_drift(lock, cfg, scan, [{"path": "**"}])
    assert findings == []


def test_changed_analyzer_id_of_one_language_is_config_changed(
    mixed: Path, fake_language: Any
) -> None:
    scan, cfg, lock = lock_for(mixed, ["python", "fake"])
    langs.unregister("fake")
    langs.register(replace(fake_language, analyzer_id="fake-v2"))
    findings, _ = compute_drift(lock, cfg, scan_path(mixed, languages=["python", "fake"]), [{}])
    msgs = _config_changed(findings)
    assert len(msgs) == 1 and "fake analyzer fake-v1" in msgs[0] and "fake-v2" in msgs[0]


def test_changed_grammar_version_is_config_changed(mixed: Path, fake_language: Any) -> None:
    scan, cfg, lock = lock_for(mixed, ["python", "fake"])
    langs.unregister("fake")
    langs.register(replace(fake_language, grammar="fake-grammar 2.0"))
    findings, _ = compute_drift(lock, cfg, scan_path(mixed, languages=["python", "fake"]), [{}])
    msgs = _config_changed(findings)
    assert len(msgs) == 1 and "fake-grammar 1.0" in msgs[0] and "fake-grammar 2.0" in msgs[0]


def test_enabling_a_language_the_lock_lacks_is_config_changed(
    mixed: Path, fake_language: Any
) -> None:
    _, cfg, lock = lock_for(mixed, None)
    scan = scan_path(mixed, languages=["python", "fake"])
    msgs = _config_changed(compute_drift(lock, cfg, scan, [{"path": "**"}])[0])
    assert any("language fake is enabled" in m and "--update" in m for m in msgs)


def test_dropping_a_locked_language_is_config_changed(mixed: Path, fake_language: Any) -> None:
    _, cfg, lock = lock_for(mixed, ["python", "fake"])
    scan = scan_path(mixed)
    msgs = _config_changed(compute_drift(lock, cfg, scan, [{"path": "**"}])[0])
    assert any("language fake" in m and "not enabled" in m for m in msgs)


# --- tracing fails closed for a language without a tracer ------------------------------------


def test_tracing_a_language_without_a_tracer_is_a_distinct_problem_not_a_pass(
    mixed: Path, fake_language: Any
) -> None:
    from riskrated.tracing.runner import resolve_targets

    _, _, lock = lock_for(mixed, ["python", "fake"])
    lock_path = mixed / LOCK_FILENAME
    lock_path.write_text(dumps(lock), encoding="utf-8")
    resolved = resolve_targets(lock_path)
    by_path = {t.entry["path"]: t for t in resolved.targets}
    fk = by_path["b.fk"]
    assert fk.decision is None
    assert fk.problem == (
        "no tracer for fake: structural coverage evidence cannot be produced; this is not a pass"
    )
    assert by_path["a.py"].problem is None and by_path["a.py"].decision is not None


# --- [scan] settings ---------------------------------------------------------------------------


def test_scan_table_is_optional_and_strict() -> None:
    assert parse_scan_settings({}) is None
    ok = parse_scan_settings({"scan": {"languages": ["rust", "python"]}})
    assert ok is not None and ok.languages == ("python", "rust")
    only_folders = parse_scan_settings({"scan": {"exclude": ["gen"]}})
    assert only_folders is not None and only_folders.languages is None
    for bad in (
        {"scan": {"languages": ["python"], "extra": 1}},
        {"scan": {"languages": []}},
        {"scan": {"languages": "python"}},
        {"scan": {"languages": ["python", "python"]}},
        {"scan": {"languages": ["klingon"]}},
        {"scan": ["python"]},
    ):
        with pytest.raises(ConfigError):
            parse_scan_settings(bad)


# --- CLI wiring: --languages, --config, exit codes -------------------------------------------


@pytest.fixture
def py_and_rs(tmp_path: Path) -> Path:
    (tmp_path / "a.py").write_text(PY_SRC, encoding="utf-8")
    (tmp_path / "b.rs").write_text(RS_SRC, encoding="utf-8")
    return tmp_path


def _ids(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str]:
    code = rr_main(["scan", "decisions", *argv])
    return code, capsys.readouterr().out


@rust
def test_cli_default_ignores_rust_and_flag_enables_it(
    py_and_rs: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out = _ids(capsys, str(py_and_rs))
    assert code == 0 and "a.py::gate::1" in out and "b.rs" not in out
    code, out = _ids(capsys, str(py_and_rs), "--languages", "python,rust")
    assert code == 0 and "a.py::gate::1" in out and "b.rs::gate::1" in out


@rust
def test_cli_config_table_enables_rust_and_flag_overrides_it(
    py_and_rs: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = py_and_rs / "riskrated.toml"
    cfg.write_text('[scan]\nlanguages = ["python", "rust"]\n', encoding="utf-8")
    _, out = _ids(capsys, str(py_and_rs), "--config", str(cfg))
    assert "b.rs::gate::1" in out
    _, out = _ids(capsys, str(py_and_rs), "--config", str(cfg), "--languages", "python")
    assert "b.rs" not in out


def test_cli_bad_language_and_bad_config_exit_2(
    py_and_rs: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert rr_main(["scan", "decisions", str(py_and_rs), "--languages", "klingon"]) == 2
    assert "known: " in capsys.readouterr().err
    cfg = py_and_rs / "riskrated.toml"
    cfg.write_text('[scan]\nlanguage = ["python"]\n', encoding="utf-8")
    assert rr_main(["scan", "decisions", str(py_and_rs), "--config", str(cfg)]) == 2
    assert "unknown key" in capsys.readouterr().err


@rust
def test_cli_update_then_check_round_trips_a_two_language_lock(
    py_and_rs: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = str(py_and_rs)
    common = ["--languages", "python,rust"]
    assert rr_main(["scan", "--update", root, "--reviewer", "t", *common]) == 0
    lock = json.loads((py_and_rs / LOCK_FILENAME).read_text(encoding="utf-8"))
    assert set(lock["config"]["analyzers"]) == {"python", "rust"}
    assert lock["config"]["grammars"]["rust"].startswith("tree-sitter-rust ")
    capsys.readouterr()
    assert rr_main(["scan", "--check", root, *common]) == 0
    # the same lock checked as Python-only is a finding, not a pass
    assert rr_main(["scan", "--check", root]) == 1
    assert "language rust" in capsys.readouterr().out


def test_missing_rust_grammar_fails_closed_with_exit_2(
    py_and_rs: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    import importlib

    real = importlib.import_module

    def no_ts(name: str, *a: Any, **k: Any) -> Any:
        if name.startswith("tree_sitter"):
            raise ImportError(name)
        return real(name, *a, **k)

    monkeypatch.setattr(analyzer_rust, "_PARSER", None)
    monkeypatch.setattr(analyzer_rust.importlib, "import_module", no_ts)
    code = rr_main(["scan", "decisions", str(py_and_rs), "--languages", "python,rust"])
    err = capsys.readouterr().err
    assert code == 2 and "riskrated[rust]" in err


# --- register scope: a row pointing at a disabled language is a finding -----------------------


@rust
def test_register_row_in_a_language_that_is_not_enabled_is_unresolved_not_a_pass(
    py_and_rs: Path,
) -> None:
    from riskrated.decisions.register_scope import build_register_scope
    from riskrated.register import Row

    def row(rid: str, ref: str) -> Row:
        return Row(rid, 90, 1, None, None, "d", 3, 3, None, (ref,), (), ())

    rows = [row("R1", "b.rs"), row("R2", "a.py")]
    off = build_register_scope(rows, py_and_rs, py_and_rs, min_score=1)
    assert [(u.row_id, u.reference) for u in off.unresolved] == [("R1", "b.rs")]
    assert "language-not-enabled" in off.unresolved[0].reason
    assert "--languages python,rust" in off.unresolved[0].reason
    on = build_register_scope(rows, py_and_rs, py_and_rs, min_score=1, languages=["python", "rust"])
    assert on.unresolved == ()
    assert {e["path"] for e in on.entries} == {"a.py", "b.rs"}


@rust
def test_register_function_reference_resolves_rust_qualified_names(tmp_path: Path) -> None:
    from riskrated.decisions.register_scope import build_register_scope
    from riskrated.register import Row

    (tmp_path / "g.rs").write_text(
        "pub struct G;\nimpl G {\n    pub fn ok(&self, a: bool, b: bool) -> bool { a && b }\n}\n",
        encoding="utf-8",
    )
    row = Row("R1", 90, 1, None, None, "d", 3, 3, None, ("g.rs::ok",), (), ())
    scope = build_register_scope([row], tmp_path, tmp_path, min_score=1, languages=["rust"])
    assert scope.unresolved == ()
    assert {e["function"] for e in scope.entries} == {"G::ok", "G::ok::*"}


# --- decision id splitting -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("decision_id", "parts"),
    [
        ("a/b.py::Cls.meth::3", ("a/b.py", "Cls.meth", "3")),
        ("src/x.rs::Type::Trait::name::closure2", ("src/x.rs", "Type::Trait::name", "closure2")),
        ("src/x.rs::<module>::1", ("src/x.rs", "<module>", "1")),
        ("no-separators", None),
        ("only::one", None),
    ],
)
def test_split_decision_id_handles_rust_function_names(
    decision_id: str, parts: tuple[str, str, str] | None
) -> None:
    assert split_decision_id(decision_id) == parts
