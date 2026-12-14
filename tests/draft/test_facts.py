"""The deterministic facts a drafting model is shown."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from riskrated.draft.context import CONTEXT_FILE
from riskrated.draft.facts import build_facts, component_of
from riskrated.draft.model import DraftError, Facts
from riskrated.errors import RegisterError

GUARDED = '''\
def check_limit(amount, user):
    if amount > 100 or not user.verified:
        raise PermissionError("denied")
    return amount


def pick(a, b):
    if a and b:
        return 1
    return 0
'''


def _put(root: Path, rel: str, content: str | bytes = "x = 1\n") -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")


def _project(root: Path) -> Path:
    _put(root, "src/billing/charge.py", GUARDED)
    _put(root, "src/billing/__init__.py", "")
    _put(root, "src/auth/login.py", "def f():\n    return 1\n")
    _put(root, "tests/test_charge.py", GUARDED)  # a test file with a guard-shaped decision
    _put(root, "tools/helper.py", "y = 2\n")
    _put(root, "setup.py", "z = 3\n")
    _put(root, "web/app.ts", "export const a = 1;\n")
    _put(root, "web/app.test.ts", "test('a', () => {});\n")
    _put(root, "docs/notes.md", "# notes\n")
    return root


def test_component_grouping_rules() -> None:
    assert component_of("src/billing/a.py") == "billing"
    assert component_of("lib/x/y/z.py") == "x"
    assert component_of("packages/web/a.ts") == "web"
    assert component_of("crates/ta-policy/src/lib.rs") == "ta-policy"
    assert component_of("apps/web/main.ts") == "web"
    assert component_of("tools/a.py") == "tools"
    assert component_of("setup.py") == "(root)"
    assert component_of("src/main.py") == "(root)"
    assert component_of("src/src/a.py") == "src"  # only one leading container is stripped


def test_facts_for_a_mixed_project(tmp_path: Path) -> None:
    facts = build_facts(_project(tmp_path))
    assert facts.root == str(tmp_path.resolve())
    assert [c.name for c in facts.components] == ["(root)", "auth", "billing", "tools", "web"]
    billing = facts.component("billing")
    assert billing is not None
    assert billing.files == ("src/billing/__init__.py", "src/billing/charge.py")
    for comp in facts.components:  # tests belong to no component
        assert not any("test" in f for f in comp.files)
    assert facts.tests == ("tests/test_charge.py", "web/app.test.ts")
    assert facts.file("docs/notes.md") is None  # not source
    charge = facts.file("src/billing/charge.py")
    assert charge is not None
    assert charge.language == "python" and not charge.is_test
    assert charge.decisions == 2 and charge.lines == 10 and len(charge.sha256) == 64
    assert charge.size == len(GUARDED.encode())
    ts = facts.file("web/app.ts")
    assert ts is not None and ts.decisions == 0 and ts.language == "typescript"
    assert [lang.name for lang in facts.languages][0] == "python"


def test_guards_are_found_in_source_and_not_in_tests(tmp_path: Path) -> None:
    facts = build_facts(_project(tmp_path))
    assert len(facts.guards) == 1  # `pick` is a decision but not guard-shaped
    (guard,) = facts.guards
    assert guard.file == "src/billing/charge.py"
    assert guard.function == "check_limit"
    assert guard.kind == "deny-raise"
    assert facts.file("tests/test_charge.py") is not None
    assert facts.file("tests/test_charge.py").decisions == 2  # type: ignore[union-attr]


def test_facts_are_deterministic_and_round_trip(tmp_path: Path) -> None:
    root = _project(tmp_path)
    first = build_facts(root, standards=["nist-ssdf"])
    second = build_facts(root, standards=["nist-ssdf"])
    assert first.to_dict() == second.to_dict()
    assert json.dumps(first.to_dict(), sort_keys=True) == json.dumps(
        second.to_dict(), sort_keys=True
    )
    assert first.sha256 == second.sha256
    assert Facts.from_dict(first.to_dict()).to_dict() == first.to_dict()
    assert first.to_dict()["files"] == sorted(first.to_dict()["files"], key=lambda f: f["path"])


def test_a_changed_file_changes_the_facts(tmp_path: Path) -> None:
    root = _project(tmp_path)
    before = build_facts(root)
    _put(root, "tools/helper.py", "y = 3\n")
    after = build_facts(root)
    assert before.sha256 != after.sha256
    assert before.file("tools/helper.py").sha256 != after.file("tools/helper.py").sha256  # type: ignore[union-attr]


def test_existing_rows_from_a_legacy_register(tmp_path: Path) -> None:
    root = _project(tmp_path)
    register = tmp_path / "register.yaml"
    register.write_text(
        json.dumps(
            [
                {"id": "Z-02", "score": 3, "description": "later",
                 "implementation": ["src/auth/login.py::f"]},
                {"id": "A-01", "score": 25, "description": "money moves twice"},
            ]
        ),
        encoding="utf-8",
    )
    facts = build_facts(root, register_path=register)
    assert [r.id for r in facts.existing_rows] == ["A-01", "Z-02"]
    assert facts.existing_rows[0].score == 25
    assert facts.existing_rows[0].description == "money moves twice"
    assert facts.existing_rows[1].implementation == ("src/auth/login.py::f",)


def test_an_unreadable_register_raises(tmp_path: Path) -> None:
    root = _project(tmp_path / "p")
    with pytest.raises(RegisterError):
        build_facts(root, register_path=tmp_path / "missing.yaml")
    bad = tmp_path / "bad.yaml"
    bad.write_text("- id: [unclosed\n", encoding="utf-8")
    with pytest.raises(RegisterError):
        build_facts(root, register_path=bad)


def test_shipped_standard_gives_clauses_with_paraphrases(tmp_path: Path) -> None:
    facts = build_facts(_project(tmp_path), standards=["nist-ssdf", "nist-ssdf"])
    assert facts.clauses
    keys = [(c.standard, c.id) for c in facts.clauses]
    assert keys == sorted(keys) and len(keys) == len(set(keys))
    assert all(c.standard == "nist-ssdf" and c.title and c.summary for c in facts.clauses)
    assert "nist-ssdf:PO.1.1" in facts.clause_keys()
    po11 = next(c for c in facts.clauses if c.id == "PO.1.1")
    assert po11.summary.startswith("Write down what security")
    assert build_facts(tmp_path).clauses == ()


def test_unknown_standard_fails_closed(tmp_path: Path) -> None:
    with pytest.raises(Exception, match="no standard pack"):
        build_facts(_project(tmp_path), standards=["not-a-pack"])


def test_outcomes_profile_and_brief_merge(tmp_path: Path) -> None:
    root = _project(tmp_path)
    plain = build_facts(root)
    assert plain.profile_id == "generic-software"
    assert plain.profile_status == "unaudited-estimate"
    assert len(plain.outcomes) >= 8
    web = build_facts(root, profile="web-service")
    assert "cross-tenant-access" in web.outcome_ids()

    _put(
        root,
        CONTEXT_FILE,
        "purpose: Bills customers.\nextra_outcomes:\n  - id: double-bill\n    label: L\n"
        "    description: Billed twice.\nconfirmed_by: Ada\n",
    )
    with_brief = build_facts(root)  # found by default at <root>/riskrated.context.yaml
    assert with_brief.brief.purpose == "Bills customers."
    assert with_brief.outcomes[-1].id == "double-bill"
    assert len(with_brief.outcomes) == len(plain.outcomes) + 1


def test_brief_extra_outcome_may_not_reuse_a_profile_id(tmp_path: Path) -> None:
    root = _project(tmp_path)
    _put(
        root,
        CONTEXT_FILE,
        "purpose: x\nextra_outcomes:\n  - id: wrong-result\n    label: L\n    description: D\n",
    )
    with pytest.raises(DraftError, match="wrong-result"):
        build_facts(root)


def test_explicit_missing_brief_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(DraftError, match="not found"):
        build_facts(_project(tmp_path), brief_path=tmp_path / "nope.yaml")


def test_notes_say_when_the_brief_is_missing_or_unconfirmed(tmp_path: Path) -> None:
    root = _project(tmp_path)
    empty = " ".join(build_facts(root).notes)
    assert "brief is empty" in empty and "lower confidence" in empty
    assert "unaudited estimate" in empty

    _put(root, CONTEXT_FILE, "purpose: Bills customers.\n")
    unconfirmed = " ".join(build_facts(root).notes)
    assert "not confirmed by a person" in unconfirmed
    assert "brief is empty" not in unconfirmed

    _put(root, CONTEXT_FILE, "purpose: Bills customers.\nconfirmed_by: Ada\n")
    confirmed = " ".join(build_facts(root).notes)
    assert "lower confidence" not in confirmed
    assert "unaudited estimate" in confirmed


def test_every_component_is_kept_however_many_there_are(tmp_path: Path) -> None:
    for i in range(60):
        _put(tmp_path, f"pkg{i:02d}/a.py", "x = 1\n" * (i + 1))
    facts = build_facts(tmp_path)
    assert len(facts.components) == 60  # no cap: what a run reads is the planner's decision
    assert not any("largest" in n for n in facts.notes)


def test_a_python_file_the_scan_cannot_parse_is_a_note_not_a_crash(tmp_path: Path) -> None:
    _put(tmp_path, "pkg/ok.py", GUARDED)
    _put(tmp_path, "pkg/broken.py", "def f(:\n    pass\n")
    facts = build_facts(tmp_path)
    broken = facts.file("pkg/broken.py")
    assert broken is not None and broken.decisions == 0
    ok = facts.file("pkg/ok.py")
    assert ok is not None and ok.decisions == 2
    assert any("pkg/broken.py" in n for n in facts.notes)
    assert len(facts.guards) == 1


def test_non_utf8_source_is_noted_and_left_out(tmp_path: Path) -> None:
    _put(tmp_path, "pkg/latin.py", b"x = '\xe9'\n")
    _put(tmp_path, "pkg/ok.py")
    facts = build_facts(tmp_path)
    assert facts.file("pkg/latin.py") is None
    assert any("pkg/latin.py" in n for n in facts.notes)


def test_nothing_outside_the_root_is_read(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    outside = tmp_path / "outside"
    _put(outside, "secret.py", GUARDED)
    _put(root, "ok.py")
    (root / "link.py").symlink_to(outside / "secret.py")
    (root / "linkdir").symlink_to(outside, target_is_directory=True)
    facts = build_facts(root)
    assert [f.path for f in facts.files] == ["ok.py"]
    assert facts.guards == ()
    assert "secret.py" not in json.dumps(facts.to_dict())  # the word appears in a domain definition


def test_decisions_are_counted_in_every_language_the_engine_analyzes(tmp_path: Path) -> None:
    pytest.importorskip("tree_sitter_rust")
    _put(
        tmp_path,
        "src/pay/guard.rs",
        "pub fn allow(a: bool, b: bool) -> bool {\n    if a && b { return true; }\n    false\n}\n",
    )
    _put(tmp_path, "src/pay/guard.py", GUARDED)
    _put(tmp_path, "src/pay/legacy.rb", "def f(a, b)\n  a && b\nend\n")
    facts = build_facts(tmp_path)
    assert facts.file("src/pay/guard.rs").decisions >= 1  # type: ignore[union-attr]
    assert facts.file("src/pay/guard.py").decisions >= 1  # type: ignore[union-attr]
    assert facts.file("src/pay/legacy.rb").decisions == 0  # type: ignore[union-attr]


def test_an_analyzer_without_its_grammar_is_reported_as_outline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from riskrated.decisions import analyzer_rust
    from riskrated.draft.languages import decisions_ready, detect
    from riskrated.errors import GrammarMissingError

    def missing() -> None:
        raise GrammarMissingError("no grammar")

    monkeypatch.setattr(analyzer_rust, "_parser", missing)
    decisions_ready.cache_clear()
    try:
        _put(tmp_path, "src/a.rs", "pub fn f(a: bool, b: bool) -> bool { a && b }\n")
        (lang,) = detect(tmp_path, ["src/a.rs"])
        assert lang.support == "outline"
        assert "riskrated[rust]" in lang.notes
        assert build_facts(tmp_path).file("src/a.rs").decisions == 0  # type: ignore[union-attr]
    finally:
        decisions_ready.cache_clear()


def test_c_and_cpp_files_are_counted_and_a_cpp_projects_dot_h_goes_to_the_c_analyzer(
    tmp_path: Path,
) -> None:
    pytest.importorskip("tree_sitter_c")
    pytest.importorskip("tree_sitter_cpp")
    _put(tmp_path, "src/a.c", "int f(int a, int b) { return a && b; }\n")
    _put(tmp_path, "src/b.cpp", "bool g(bool a, bool b) { return a || b; }\n")
    _put(tmp_path, "src/util.h", "static inline int h(int a, int b) { return a && b; }\n")
    facts = build_facts(tmp_path)
    assert facts.file("src/a.c").decisions == 1  # type: ignore[union-attr]
    assert facts.file("src/b.cpp").decisions == 1  # type: ignore[union-attr]
    header = facts.file("src/util.h")
    assert header is not None and header.language == "cpp" and header.decisions == 1


def test_a_cpp_header_named_dot_h_is_reported_as_unreadable_not_as_zero_decisions(
    tmp_path: Path,
) -> None:
    pytest.importorskip("tree_sitter_c")
    pytest.importorskip("tree_sitter_cpp")
    _put(tmp_path, "src/b.cpp", "bool g(bool a, bool b) { return a || b; }\n")
    _put(
        tmp_path,
        "src/cls.h",
        "class K { public: bool f(bool a) { return a; } };\ntemplate <class T> T id(T v);\n",
    )
    facts = build_facts(tmp_path)
    assert any("src/cls.h" in n for n in facts.notes)


def test_c_and_cpp_without_their_grammars_are_reported_as_outline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from riskrated.decisions import analyzer_c, analyzer_cpp
    from riskrated.draft.languages import decisions_ready, detect
    from riskrated.errors import GrammarMissingError

    def missing() -> None:
        raise GrammarMissingError("no grammar")

    monkeypatch.setattr(analyzer_c, "_parser", missing)
    monkeypatch.setattr(analyzer_cpp, "_parser", missing)
    decisions_ready.cache_clear()
    try:
        _put(tmp_path, "a.c", "int f(int a, int b) { return a && b; }\n")
        _put(tmp_path, "b.cpp", "bool g(bool a, bool b) { return a && b; }\n")
        langs = {lang.name: lang for lang in detect(tmp_path, ["a.c", "b.cpp"])}
        assert langs["c"].support == "outline" and "riskrated[c]" in langs["c"].notes
        assert langs["cpp"].support == "outline" and "riskrated[cpp]" in langs["cpp"].notes
        assert build_facts(tmp_path).file("a.c").decisions == 0  # type: ignore[union-attr]
    finally:
        decisions_ready.cache_clear()


def test_c_and_cpp_with_their_grammars_are_reported_as_decisions(tmp_path: Path) -> None:
    pytest.importorskip("tree_sitter_c")
    pytest.importorskip("tree_sitter_cpp")
    from riskrated.draft.languages import detect

    _put(tmp_path, "a.c", "int f(int a, int b) { return a && b; }\n")
    _put(tmp_path, "b.cpp", "bool g(bool a, bool b) { return a && b; }\n")
    langs = {lang.name: lang for lang in detect(tmp_path, ["a.c", "b.cpp"])}
    assert langs["c"].support == "decisions" and "preprocessor" in langs["c"].notes
    assert langs["cpp"].support == "decisions" and ".hpp" in langs["cpp"].notes
    assert "Run-time tracing (MC/DC measurement) exists" in langs["c"].notes
