"""Literal operands folded out of decisions: what is folded, what is not, and what that costs.

Every snippet is invented. A *literal* is a string, number, boolean, null / None / undefined, a
literal-only array / object / dict / tuple, or a template / f-string with no interpolation.
Identifiers (even constants), calls, member access and anything interpolated are never folded.
"""

from __future__ import annotations

import importlib
import itertools
import json
import shutil
import subprocess
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from riskrated.cli import main as rr_main
from riskrated.decisions import analyzer_python as ap
from riskrated.decisions.engine import Config, analyze_decision
from riskrated.decisions.ir import And, Cond, Condition, Decision, Expr, Not, Or, render
from riskrated.decisions.lockfile import LOCK_FILENAME, LockError, loads
from riskrated.decisions.scan import scan_notes

_MODULES = {
    "ts": ("analyzer_typescript", "tree_sitter_typescript", "t.ts"),
    "rust": ("analyzer_rust", "tree_sitter_rust", "t.rs"),
    "go": ("analyzer_go", "tree_sitter_go", "t.go"),
    "java": ("analyzer_java", "tree_sitter_java", "T.java"),
    "kotlin": ("analyzer_kotlin", "tree_sitter_kotlin", "t.kt"),
    "c": ("analyzer_c", "tree_sitter_c", "t.c"),
}


def only(lang: str, code: str) -> Decision:
    if lang == "py":
        found = ap.extract(code, "t.py")
    else:
        module, grammar, name = _MODULES[lang]
        pytest.importorskip(grammar)
        mod: Any = importlib.import_module(f"riskrated.decisions.{module}")
        found = list(mod.extract(code, name))
    assert len(found) == 1, [d.id for d in found]
    return found[0]


def vectors(d: Decision) -> int:
    a = analyze_decision(d, Config())
    assert a.result is not None, a.skipped_reason
    return len(a.result.selected)


PY_IF = "def f(a, b, c):\n    if {}:\n        pass\n"
PY_VAL = "def f(a, b, c):\n    x = {}\n"
TS_IF = "export function f(a: any, b: any, c: any) { if (%s) { return 1; } return 0; }"
TS_VAL = "export function f(a: any, b: any, c: any) { return %s; }"
RUST = "fn f(a: bool, b: bool, c: bool) -> bool { %s }"
GO = "package p\nfunc f(a, b, c bool) bool { return %s }"
JAVA = "class T { boolean f(boolean a, boolean b, boolean c) { return %s; } }"
KT = "fun f(a: Boolean, b: Boolean, c: Boolean): Boolean { return %s }"
C = "int f(int a, int b, int c) { return %s; }"

# (language, source, expression shape, condition texts, folded descriptors)
FOLDED = [
    # Python: truthiness is Python's: 0 '' [] {} () None False are falsy
    ("py", PY_IF.format("a and True"), "A", ("a",), ("True = true",)),
    ("py", PY_IF.format("a or False"), "A", ("a",), ("False = false",)),
    ("py", PY_IF.format("a or 0"), "A", ("a",), ("0 = false",)),
    ("py", PY_IF.format("a or ''"), "A", ("a",), ("'' = false",)),
    ("py", PY_IF.format("a or []"), "A", ("a",), ("[] = false",)),
    ("py", PY_IF.format("a or {}"), "A", ("a",), ("{} = false",)),
    ("py", PY_IF.format("a or None"), "A", ("a",), ("None = false",)),
    ("py", PY_IF.format("a and 'x'"), "A", ("a",), ("'x' = true",)),
    ("py", PY_IF.format("a and -1"), "A", ("a",), ("-1 = true",)),
    ("py", PY_IF.format("a and f'plain'"), "A", ("a",), ("f'plain' = true",)),
    ("py", PY_IF.format("a and 'x' and b"), "A and B", ("a", "b"), ("'x' = true",)),
    (
        "py",
        PY_IF.format("a and (b or True) and c"),
        "A and B",
        ("a", "c"),
        ("True = true", "b = swallowed"),
    ),
    # Python value-select: a literal default is always the value when nothing else is selected
    ("py", PY_VAL.format("a or 'd'"), "A", ("a",), ("'d' = true",)),
    ("py", PY_VAL.format("a or b or 'd'"), "A or B", ("a", "b"), ("'d' = true",)),
    # TypeScript / JavaScript: [] and {} are truthy; ?? tests null / undefined only
    ("ts", TS_IF % "a && true", "A", ("a",), ("true = true",)),
    ("ts", TS_IF % "a || false", "A", ("a",), ("false = false",)),
    ("ts", TS_IF % "a && []", "A", ("a",), ("[ ] = true",)),
    ("ts", TS_IF % "a && {}", "A", ("a",), ("{ } = true",)),
    ("ts", TS_IF % "a || ''", "A", ("a",), ("'' = false",)),
    ("ts", TS_IF % "a || 0", "A", ("a",), ("0 = false",)),
    ("ts", TS_IF % "a || null", "A", ("a",), ("null = false",)),
    ("ts", TS_IF % "a || undefined", "A", ("a",), ("undefined = false",)),
    ("ts", TS_IF % "a && `plain`", "A", ("a",), ("`plain` = true",)),
    ("ts", TS_IF % "a || '' || b", "A or B", ("a", "b"), ("'' = false",)),
    ("ts", TS_VAL % "a ?? ''", "A", ("a",), ("'' != null = true",)),
    ("ts", TS_VAL % "a ?? 0", "A", ("a",), ("0 != null = true",)),
    ("ts", TS_VAL % "a ?? false", "A", ("a",), ("false != null = true",)),
    ("ts", TS_VAL % "a ?? null", "A", ("a",), ("null != null = false",)),
    ("ts", TS_VAL % "a ?? b ?? 'z'", "A or B", ("a", "b"), ("'z' != null = true",)),
    ("ts", TS_VAL % "a || 'd'", "A", ("a",), ("'d' = true",)),
    ("ts", TS_VAL % "(a && b) || 'x'", "A and B", ("a", "b"), ("'x' = true",)),
    # Rust / Go / Java / Kotlin: boolean literals
    ("rust", RUST % "a && true", "A", ("a",), ("true = true",)),
    ("rust", RUST % "a || false", "A", ("a",), ("false = false",)),
    ("rust", RUST % "!false && a", "A", ("a",), ("false = false",)),
    ("go", GO % "a && true", "A", ("a",), ("true = true",)),
    ("go", GO % "a || false", "A", ("a",), ("false = false",)),
    ("java", JAVA % "a && true", "A", ("a",), ("true = true",)),
    ("java", JAVA % "a || false", "A", ("a",), ("false = false",)),
    ("kotlin", KT % "a && true", "A", ("a",), ("true = true",)),
    ("kotlin", KT % "a || false", "A", ("a",), ("false = false",)),
    # C: integer literals and true / false
    ("c", C % "a && 1", "A", ("a",), ("1 = true",)),
    ("c", C % "a || 0", "A", ("a",), ("0 = false",)),
    ("c", C % "a || 0x0", "A", ("a",), ("0x0 = false",)),
    ("c", C % "a && true", "A", ("a",), ("true = true",)),
]


@pytest.mark.parametrize(("lang", "code", "shape", "texts", "folded"), FOLDED)
def test_literal_operands_are_folded_out(
    lang: str, code: str, shape: str, texts: tuple[str, ...], folded: tuple[str, ...]
) -> None:
    d = only(lang, code)
    assert d.folded == folded
    assert render(d.expression) == shape
    assert tuple(c.text for c in d.conditions) == texts
    assert d.analyzable, d.unanalyzable_reason
    assert any("constant folded" in n for n in d.semantic_notes)


@pytest.mark.parametrize(
    ("lang", "code"),
    [
        (lang, code)
        for lang, code, shape, texts, folded in FOLDED
        if len(texts) == 1 and shape == "A"
    ],
)
def test_a_decision_left_with_one_condition_stays_a_decision_with_both_vectors(
    lang: str, code: str
) -> None:
    d = only(lang, code)
    a = analyze_decision(d, Config())
    assert a.result is not None
    assert [tuple(i.vector.values) for i in a.result.universe] == [("T",), ("F",)]
    assert len(a.result.pairs) == 1 and a.result.pairs[0].condition == "A"


# --------------------------------------------------------------------------------------------
# What is NOT folded: the operand stays a condition and keeps its vectors
# --------------------------------------------------------------------------------------------

# (language, source, shape, condition texts). Each is two operands that stay: 3 short-circuit
# vectors, exactly as for `a && b`.
KEPT = [
    ("py", PY_IF.format("a and DEBUG"), "A and B", ("a", "DEBUG")),
    ("py", PY_IF.format("a and f()"), "A and B", ("a", "f()")),
    ("py", PY_IF.format("a and b.c"), "A and B", ("a", "b.c")),
    ("py", PY_IF.format("a and f'{b}'"), "A and B", ("a", "f'{b}'")),
    ("py", PY_IF.format("a and [b]"), "A and B", ("a", "[b]")),
    ("py", PY_IF.format("a and 1 == 1"), "A and B", ("a", "1 == 1")),
    ("py", PY_IF.format("a and not b"), "A and not B", ("a", "b")),
    ("ts", TS_IF % "a && DEBUG", "A and B", ("a", "DEBUG")),
    ("ts", TS_IF % "a && `${b}`", "A and B", ("a", "`${b}`")),
    ("ts", TS_IF % "a && f()", "A and B", ("a", "f()")),
    ("ts", TS_IF % "a && b.c", "A and B", ("a", "b.c")),
    ("ts", TS_IF % "a && [b]", "A and B", ("a", "[b]")),
    ("ts", TS_IF % "a && NaN", "A and B", ("a", "NaN")),
    ("ts", TS_IF % "a && void 0", "A and B", ("a", "void 0")),
    ("ts", TS_IF % "a && 1 === 1", "A and B", ("a", "1 === 1")),
    ("ts", TS_IF % "a ?? b", "A or B", ("a", "b")),
    ("rust", RUST % "a && DEBUG", "A and B", ("a", "DEBUG")),
    ("rust", RUST % "a && f()", "A and B", ("a", "f()")),
    ("rust", RUST % "a && (1 == 1)", "A and B", ("a", "1 == 1")),
    ("go", GO % "a && debug", "A and B", ("a", "debug")),
    ("go", GO % "a && f()", "A and B", ("a", "f()")),
    ("java", JAVA % "a && DEBUG", "A and B", ("a", "DEBUG")),
    ("java", JAVA % "a && g()", "A and B", ("a", "g()")),
    ("kotlin", KT % "a && DEBUG", "A and B", ("a", "DEBUG")),
    ("kotlin", KT % "a && g()", "A and B", ("a", "g()")),
    ("c", C % "a && DEBUG", "A and B", ("a", "DEBUG")),
    ("c", C % "a && NULL", "A and B", ("a", "NULL")),
    ("c", C % "a && 'c'", "A and B", ("a", "'c'")),
    ("c", C % "a || 1.0", "A or B", ("a", "1.0")),
]


@pytest.mark.parametrize(("lang", "code", "shape", "texts"), KEPT)
def test_a_name_call_member_or_interpolation_is_never_folded(
    lang: str, code: str, shape: str, texts: tuple[str, ...]
) -> None:
    d = only(lang, code)
    assert d.folded == ()
    assert render(d.expression) == shape
    assert tuple(c.text for c in d.conditions) == texts
    assert not any("constant folded" in n for n in d.semantic_notes)
    assert vectors(d) == 3


def _universe(d: Decision) -> list[tuple[str, ...]]:
    a = analyze_decision(d, Config())
    assert a.result is not None
    return [tuple(i.vector.values) for i in a.result.universe]


def test_not_folded_decisions_keep_the_vectors_of_the_plain_two_operand_decision() -> None:
    kept = only("ts", TS_IF % "a && DEBUG")
    plain = only("ts", TS_IF % "a && b")
    assert _universe(kept) == _universe(plain) == [("T", "T"), ("T", "F"), ("F", "U")]


def test_truthiness_differs_by_language_so_empty_containers_fold_differently() -> None:
    # `a and []`: [] is falsy in Python (the outcome is always false) and truthy in JavaScript
    # (a literal that does not change the outcome, so it is folded away).
    py = only("py", PY_IF.format("a and []"))
    assert not py.analyzable and "constant after folding" in (py.unanalyzable_reason or "")
    assert [c.text for c in py.conditions] == ["a", "[]"]  # the original operands stay visible
    ts = only("ts", TS_IF % "a && []")
    assert ts.analyzable and ts.folded == ("[ ] = true",)


def test_nullish_tests_only_null_and_undefined() -> None:
    # `0`, `''` and `false` are not nullish: `a ?? 0` always has a non-null fallback ...
    assert only("ts", TS_VAL % "a ?? 0").folded == ("0 != null = true",)
    # ... while `null` / `undefined` are nullish: the fallback is never a non-null value.
    assert only("ts", TS_VAL % "a ?? undefined").folded == ("undefined != null = false",)
    # a name is not a literal even if it holds one
    kept = only("ts", TS_VAL % "a ?? DEFAULT")
    assert kept.folded == () and [c.text for c in kept.conditions] == ["a", "DEFAULT"]


def test_an_array_with_a_name_inside_is_not_a_literal_but_a_literal_only_one_is() -> None:
    assert only("ts", TS_IF % "a && [1, 'x']").folded == ("[ 1 , 'x' ] = true",)
    assert only("ts", TS_IF % "a && {k: 1}").folded == ("{ k : 1 } = true",)
    assert only("ts", TS_IF % "a && {k: b}").folded == ()
    assert only("ts", TS_IF % "a && {[b]: 1}").folded == ()
    assert only("py", PY_IF.format("a or (1, 2) and b")).folded == ("(1, 2) = true",)
    assert only("py", PY_IF.format("a and (1, b)")).folded == ()


# --------------------------------------------------------------------------------------------
# The literals decide the whole decision: reported as unanalyzable, never hidden
# --------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("lang", "code"),
    [
        ("py", PY_IF.format("a and 0")),
        ("py", PY_IF.format("a or b or 'x'")),
        ("ts", TS_IF % "a || true"),
        ("ts", TS_IF % "a && null"),
        ("ts", TS_IF % "a && undefined"),
        ("ts", TS_IF % "a && 0n"),
        ("rust", RUST % "a || true"),
        ("rust", RUST % "a && false"),
        ("go", GO % "a || true"),
        ("java", JAVA % "a || true"),
        ("kotlin", KT % "a || true"),
        ("c", C % "a || 1"),
        ("c", C % "a && 0"),
    ],
)
def test_literals_that_decide_the_outcome_make_the_decision_unanalyzable(
    lang: str, code: str
) -> None:
    d = only(lang, code)
    assert not d.analyzable
    assert "constant after folding literal operand" in (d.unanalyzable_reason or "")
    assert len(d.conditions) >= 2 and d.folded == ()  # the original reading is kept for review


# --------------------------------------------------------------------------------------------
# The hash and the note
# --------------------------------------------------------------------------------------------


def test_editing_a_folded_literal_changes_the_hash() -> None:
    a = only("py", PY_VAL.format("a or 'd'"))
    b = only("py", PY_VAL.format("a or 'e'"))
    plain = only("py", PY_VAL.format("a or b"))
    assert a.source_hash != b.source_hash
    assert a.source_hash != plain.source_hash
    # the ts nullish default as well
    assert only("ts", TS_VAL % "a ?? ''").source_hash != only("ts", TS_VAL % "a ?? 0").source_hash


def test_a_decision_with_no_literal_operand_keeps_its_hash_inputs() -> None:
    d = only("py", PY_IF.format("a and b"))
    assert d.folded == ()
    assert [c.id for c in d.conditions] == ["A", "B"]


# --------------------------------------------------------------------------------------------
# False negatives: folding never removes a vector a program can produce
# --------------------------------------------------------------------------------------------


def _eval(expr: Expr, env: dict[str, bool]) -> bool:
    if isinstance(expr, Cond):
        return env[expr.id]
    if isinstance(expr, Not):
        return not _eval(expr.child, env)
    values = (_eval(c, env) for c in expr.children)
    return all(values) if isinstance(expr, And) else any(values)


def _py_truth(source_expr: str, names: dict[str, bool]) -> bool:
    return bool(eval(source_expr, {}, dict(names)))  # noqa: S307 - invented literal snippets


PY_EQUIV = [
    "a and True",
    "a or False",
    "a or 0",
    "a or ''",
    "a or []",
    "a or {}",
    "a or None",
    "a and 'x'",
    "a and -1",
    "a and f'plain'",
    "a and 'x' and b",
    "a and (b or True) and c",
    "(a or b) and (c or ())",
    "a and not None or b",
    "not (a and True)",
]


@pytest.mark.parametrize("snippet", PY_EQUIV)
def test_python_folded_decision_equals_the_original_on_every_input(snippet: str) -> None:
    d = only("py", PY_IF.format(snippet))
    assert d.analyzable
    ids = [c.id for c in d.conditions]
    names = [c.text for c in d.conditions]
    assert all(n.isidentifier() for n in names)
    for combo in itertools.product([False, True], repeat=len(names)):
        given = dict(zip(names, combo, strict=True))
        names_for_eval = {"a": False, "b": False, "c": False, **given}
        original = _py_truth(snippet, names_for_eval)
        folded = _eval(d.expression, dict(zip(ids, combo, strict=True)))
        assert original == folded, (snippet, given)


JS_EQUIV = [
    "a && true",
    "a || false",
    "a && []",
    "a && {}",
    "a || ''",
    "a || 0",
    "a || null",
    "a || undefined",
    "a && `plain`",
    "a || '' || b",
    "a && !0 && b",
]


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not on PATH")
@pytest.mark.parametrize("snippet", JS_EQUIV)
def test_javascript_folded_decision_equals_the_original_in_node(snippet: str) -> None:
    pytest.importorskip("tree_sitter_typescript")
    found = importlib.import_module("riskrated.decisions.analyzer_typescript").extract(
        TS_IF % snippet, "t.ts"
    )
    (d,) = found
    assert d.analyzable
    ids = [c.id for c in d.conditions]
    names = [c.text for c in d.conditions]
    assert all(n.isidentifier() for n in names)
    combos = list(itertools.product([False, True], repeat=len(names)))
    script = (
        "const out=[];"
        f"for (const combo of {json.dumps(combos)}) {{"
        "const [" + ",".join(names) + "]=combo;"
        f"out.push(Boolean({snippet}));}}"
        "console.log(JSON.stringify(out));"
    )
    # names not among the survivors (an operand folded away) still need a binding
    pre = "".join(f"var {n}=false;" for n in ("a", "b", "c") if n not in names)
    run = subprocess.run(
        ["node", "-e", pre + script], capture_output=True, text=True, check=True, timeout=30
    )
    original = json.loads(run.stdout)
    for combo, got in zip(combos, original, strict=True):
        folded = _eval(d.expression, dict(zip(ids, combo, strict=True)))
        assert folded == got, (snippet, combo)


def test_the_unfolded_model_required_a_vector_no_program_can_run() -> None:
    """The reason for folding: `a ?? ''` was `A or B` with `B = '' != null`, and the pair for B
    needed B false, which no input can produce. After folding there is nothing to cover for it."""
    d = only("ts", TS_VAL % "a ?? ''")
    old = replace(
        d,
        expression=Or((Cond("A"), Cond("B"))),
        conditions=(Condition("A", "a", "a != null"), Condition("B", "''", "'' != null")),
        folded=(),
    )
    before = analyze_decision(old, Config())
    after = analyze_decision(d, Config())
    assert before.result is not None and after.result is not None
    needed = {tuple(before.result.universe[i].vector.values) for i in before.result.selected}
    assert ("F", "F") in needed  # B false: impossible, yet it was listed as a feasible vector
    assert len(before.result.selected) == 3 and len(after.result.selected) == 2
    assert after.result.uncovered == ()


def test_a_shadowed_undefined_is_the_one_known_way_to_lose_a_vector() -> None:
    """`undefined` can be shadowed in sloppy JavaScript (`function f(undefined) { ... }`); the
    grammar gives no scope information, so it is folded as the literal it almost always is. Any
    decision that is folded this way says so in its note and in the lock (`folded_operands`)."""
    shadowed = only("ts", TS_IF % "a || undefined")
    assert shadowed.folded == ("undefined = false",)
    assert any("undefined = false" in n for n in shadowed.semantic_notes)


# --------------------------------------------------------------------------------------------
# Output: scan lines, lock entry, schema version
# --------------------------------------------------------------------------------------------


def test_scan_notes_count_folded_operands_and_decisions_and_list_ids_when_verbose() -> None:
    one = only("py", PY_IF.format("a and True and 'x'"))  # two operands, one decision
    other = only("py", PY_VAL.format("a or 'd'"))
    clean = only("py", PY_IF.format("a and b"))
    assert one.folded and len(one.folded) == 2
    lines = scan_notes([one, other, clean])
    assert lines == ["3 constant operands folded in 2 decisions"]
    verbose = scan_notes([one, other, clean], verbose=True)
    assert verbose[0] == lines[0]
    assert sum(1 for ln in verbose if ln.startswith("  folded: ")) == 2
    assert scan_notes([clean]) == []


def test_lock_entry_lists_folded_operands_and_the_schema_is_version_2(tmp_path: Path) -> None:
    (tmp_path / "m.py").write_text(
        "def f(a, b):\n    if a and True:\n        pass\n    if a and b:\n        pass\n",
        encoding="utf-8",
    )
    assert rr_main(["scan", "--update", str(tmp_path), "--reviewer", "R"]) == 0
    data = json.loads((tmp_path / LOCK_FILENAME).read_text(encoding="utf-8"))
    assert data["schema_version"] == 2
    entries = {e["id"]: e for e in data["decisions"]}
    assert entries["m.py::f::1"]["folded_operands"] == ["True = true"]
    assert "folded_operands" not in entries["m.py::f::2"]
    assert rr_main(["scan", "--check", str(tmp_path)]) == 0


def test_an_old_lock_is_refused_with_the_command_that_regenerates_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "m.py").write_text(
        "def f(a, b):\n    if a and b:\n        pass\n", encoding="utf-8"
    )
    assert rr_main(["scan", "--update", str(tmp_path), "--reviewer", "R"]) == 0
    path = tmp_path / LOCK_FILENAME
    data = json.loads(path.read_text(encoding="utf-8"))
    data["schema_version"] = 1
    old = json.dumps(data)
    path.write_text(old, encoding="utf-8")
    with pytest.raises(LockError, match=r"rr scan --update"):
        loads(old)
    capsys.readouterr()
    assert rr_main(["scan", "--check", str(tmp_path)]) == 2
    assert "rr scan --update" in capsys.readouterr().err
    # and --update replaces it instead of refusing
    assert rr_main(["scan", "--update", str(tmp_path), "--reviewer", "R"]) == 0
    assert "lock-schema-upgrade" in capsys.readouterr().out
    assert json.loads(path.read_text(encoding="utf-8"))["schema_version"] == 2
    assert rr_main(["scan", "--check", str(tmp_path)]) == 0


def test_decisions_listing_prints_folded_and_unknown_counts_and_ids_with_verbose(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "m.py").write_text(
        "def f(a, b):\n    if a and True:\n        pass\n    if a and b:\n        pass\n",
        encoding="utf-8",
    )
    assert rr_main(["scan", "decisions", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "1 constant operands folded in 1 decisions" in out
    assert "folded literal operands: True = true" in out
    assert "m.py::f::1" not in out.split("constant operands folded")[1]
    assert rr_main(["scan", "decisions", str(tmp_path), "--verbose"]) == 0
    assert "  folded: m.py::f::1  (True = true)" in capsys.readouterr().out
    assert rr_main(["scan", "decisions", str(tmp_path), "--summary", "--verbose"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["constant_operands_folded"] == 1
    assert summary["decisions_with_folded_operands"] == 1
    assert summary["folded_operand_decision_ids"] == ["m.py::f::1"]
    assert summary["unknown_coupling_decisions"] == 0


# ---------------------------------------------------------------- swallowed operands (red team L1)


@pytest.mark.parametrize("lang, code", [
    ("py", PY_IF.format("a and (@ or True)")),
    ("ts", TS_IF % "a && (@ || true)"),
    ("rust", RUST % "if a && (@ || true) { return true; } false"),
])
def test_editing_an_operand_a_literal_swallows_changes_the_hash(lang: str, code: str) -> None:
    """`a and (b or True)` is modelled as `a`: `b` is in no condition. Its text is still hashed,
    so a pull request cannot swap it for another expression without drift being reported."""
    first = only(lang, code.replace("@", "token"))
    second = only(lang, code.replace("@", "is_admin(user)"))
    assert first.folded[-1] == "token = swallowed" and len(first.folded) == 2
    assert [c.text for c in first.conditions] == [c.text for c in second.conditions] == ["a"]
    assert first.source_hash != second.source_hash
    assert only(lang, code.replace("@", "token")).source_hash == first.source_hash


def test_a_swallowed_operand_is_recorded_in_the_lock_but_is_not_a_folded_literal(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "m.py").write_text(PY_IF.format("a and (token or True)"), encoding="utf-8")
    assert rr_main(["scan", "--update", str(tmp_path), "--reviewer", "Ada"]) == 0
    lock = loads((tmp_path / LOCK_FILENAME).read_text(encoding="utf-8"))
    (entry,) = lock.decisions
    assert entry["folded_operands"] == ["True = true", "token = swallowed"]
    assert any("token" in note and "removed together" in note for note in entry["notes"])
    capsys.readouterr()
    assert rr_main(["scan", "--check", str(tmp_path)]) == 0

    (tmp_path / "m.py").write_text(PY_IF.format("a and (is_admin(user) or True)"), encoding="utf-8")
    capsys.readouterr()
    assert rr_main(["scan", "--check", str(tmp_path)]) == 1
    assert "[changed-hash]" in capsys.readouterr().out
