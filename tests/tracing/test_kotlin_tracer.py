"""The Kotlin tracer: the rewriter on its own (no toolchain), then end to end on invented Gradle +
JUnit 5 projects (a real `gradle test`, the real extension, the real gate). End-to-end tests skip,
with Gradle's own words, when it cannot build the tiny warm-up project here. The shared pieces
(runtime, build tool, reports) are tested in `test_jvm_runtime.py` and, through Maven, in
`test_java_tracer.py`.
"""

from __future__ import annotations

import dataclasses
import json
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from riskrated.decisions.analyzer_kotlin import extract
from riskrated.tracing import evidence as ev
from riskrated.tracing.gate import DecisionResult, GateResult
from riskrated.tracing.langs import _jvm
from riskrated.tracing.langs import kotlin as kt
from riskrated.tracing.langs._jvm import JVM_RUNTIME
from riskrated.tracing.plan import RewriteResult, Untraceable
from riskrated.tracing.proc import RunnerError

from .jvm_fixture import _java_home_bin
from .kotlin_fixture import (
    ALLOW_CASES,
    ALLOW_ID,
    PICK_CASES,
    PICK_ID,
    SHAPE_CASES,
    SHAPE_IDS,
    gradle_ready,  # noqa: F401  (a fixture, found by name)
    requires_gradle,
    rules_tests,
    trace,
    write_project,
)

pytest.importorskip("tree_sitter_kotlin", reason="install the kotlin extra: uv sync --extra kotlin")

CORPUS = Path(__file__).parent.parent / "decisions" / "kotlin_corpus"
CORPUS_FILES = sorted(CORPUS.glob("*.kt"))


def rewrite(source: str, path: str = "src/main/kotlin/demo/T.kt") -> tuple[str, RewriteResult]:
    decisions = extract(source, path)
    result = kt.rewrite_source(source, decisions, {d.id: i for i, d in enumerate(decisions)})
    return result.source, result


def by_id(gate: GateResult, did: str) -> DecisionResult:
    return next(d for d in gate.decisions if d.decision_id == did)


def missing(gate: GateResult, did: str) -> list[str]:
    t = by_id(gate, did).trace
    assert t is not None
    return [c.condition for c in t.conditions if c.status == "MISSING"]


def why(gate: GateResult, did: str) -> str:
    return " | ".join(by_id(gate, did).reasons) + " | " + " | ".join(gate.findings)


def trace_kt(root: Path, lock: Path, **overrides: object) -> tuple[Path, GateResult]:
    return trace(root, lock, "kotlin", **overrides)


# --------------------------------------------------------------------------------------------
# Rewrite: shapes, plan, self-check
# --------------------------------------------------------------------------------------------


@pytest.mark.parametrize("path", CORPUS_FILES, ids=lambda p: p.name)
def test_every_corpus_file_rewrites_and_self_checks(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    decisions = extract(source, f"src/main/kotlin/{path.name}")
    new, result = rewrite(source, f"src/main/kotlin/{path.name}")  # a failed self-check raises
    planned = {p.decision_id for p in result.plans}
    assert planned | set(result.untraceable) == {d.id for d in decisions}
    assert not planned & set(result.untraceable)
    assert all(reason for reason in result.untraceable.values())
    assert new.count("\n") == source.count("\n")  # no line moves
    if planned:
        assert kt.PROBE in new
    else:
        assert new == source


def test_the_corpus_is_mostly_traceable() -> None:
    planned = untraceable = 0
    for path in CORPUS_FILES:
        _, result = rewrite(path.read_text(encoding="utf-8"), f"src/main/kotlin/{path.name}")
        planned += len(result.plans)
        untraceable += len(result.untraceable)
    assert planned >= 55 and untraceable >= 10


def test_shapes_and_the_plan() -> None:
    source = (
        "package demo\n\n"
        "fun f(a: Boolean, b: Boolean, c: Boolean): String =\n"
        '    if (a && !b) (if (c || a) "x" else "y") else "z"\n'
    )
    new, result = rewrite(source)
    assert result.untraceable == {}
    assert len(result.plans) == 2
    outer = next(p for p in result.plans if p.leaves[1].text == "b")
    inner = next(p for p in result.plans if p.leaves[0].text == "c")
    assert outer.tree[0] == "and" and outer.tree[1][1][0] == "not"
    assert inner.tree[0] == "or" and len(inner.leaves) == 2
    assert new.count("rrtrace.Rr.s(") == 2 and new.count("rrtrace.Rr.c(") == 4
    # `!rrtrace..` would be read by the grammar as the negation of a package name
    assert "!(rrtrace.Rr.c(" in new and ", 1, b))" in new
    for plan in outer, inner:
        assert plan.line_start == plan.line_end == 4


def test_a_negated_call_is_one_leaf_and_the_not_goes_inside_the_probe() -> None:
    source = "package demo\n\nfun f(l: List<Int>, ok: Boolean) = ok && !l.isEmpty()\n"
    new, result = rewrite(source)
    (plan,) = result.plans
    assert [leaf.text for leaf in plan.leaves] == ["ok", "!l.isEmpty()"]
    assert "rrtrace.Rr.c(0, 1, !l.isEmpty())" in new


def test_the_line_range_of_a_multi_line_decision_is_the_decision_not_the_statement() -> None:
    source = (
        "package demo\n\n"
        "fun f(\n    a: Int,\n    b: Int,\n): Boolean =\n"
        "    a > 0\n        && b > 0\n"
    )
    _, result = rewrite(source)
    (plan,) = result.plans
    assert (plan.line_start, plan.line_end) == (7, 8)


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        ("fun f(x: Any?): Boolean = x is String && x.length > 1", "smart-cast"),
        ("fun f(s: String?): Int = if (s != null && s.length > 2) s.length else 0", "smart-cast"),
        (
            "fun f(s: String?): Int { if (!s.isNullOrEmpty() && s.length > 2) return 1; return 0 }",
            "smart-cast",
        ),
        ("class C {\n    fun f(a: Boolean) = this is C && a\n}", "this is T"),
        ("inline fun f(a: Boolean, b: Boolean): Boolean = a && b", "`inline` function"),
        (
            "class C {\n    inline val p: Boolean get() = Math.random() > 2 && true\n}",
            "inside an `inline`",
        ),
        ("suspend fun f(a: Boolean, b: Boolean): Boolean = a && b", "`suspend` function"),
        (
            "tailrec fun f(n: Int, a: Boolean): Boolean = if (n <= 0 && a) a else f(n - 1, a)",
            "`tailrec` function",
        ),
        ("fun f(a: Int, b: Int): Boolean = (a > 0) and (b > 0)", "infix `and` / `or`"),
        ("fun f(a: Int, b: Int): Boolean = (a > 0) xor (b > 0)", "xor"),
        (
            "fun f(a: Int, b: Int, c: Boolean): Boolean { val x = a > 0 && b > 0; val y = x && c; return y }",  # noqa: E501
            "joins booleans assigned earlier",
        ),
        (
            "fun f(a: Int, b: Int): Boolean { val x = a > 0 && b > 0; println(x); return x }",
            "read 2 times",
        ),
        (
            "fun f(a: Int, b: Int): Int { val x = a > 0 && b > 0; var k = 0;"
            " do { k++ } while (x); return k }",
            "do-while",
        ),
        (
            "fun f(a: Int, b: Int): Int { val x = a > 0 && b > 0;"
            " return when { x -> 1; else -> 0 } }",
            "`when` branch",
        ),
        (
            "fun f(a: Int, b: Int, c: Boolean): String { val x = a > 0 && b > 0;"
            ' if (c) { return "c" } else if (x) { return "x" }; return "n" }',
            "neither a statement",
        ),
    ],
)
def test_untraceable_decisions_carry_reasons(body: str, reason: str) -> None:
    source = f"package demo\n\n{body}\n"
    _, result = rewrite(source)
    assert result.untraceable, body
    assert any(reason in r for r in result.untraceable.values()), (reason, result.untraceable)


def test_a_leaf_that_smart_casts_nothing_used_again_is_traced() -> None:
    # `s` is not mentioned again, so a call around the leaf cannot take a smart cast from anything
    source = "package demo\n\nfun f(s: String?, f: Boolean): Boolean = s?.isEmpty() == false && f\n"
    _, result = rewrite(source)
    assert result.untraceable == {} and len(result.plans) == 1


def test_a_boolean_assigned_then_tested_is_traced_at_its_declaration() -> None:
    source = (
        "package demo\n\n"
        "fun f(a: Int, flag: Boolean): String {\n"
        "    val big = a > 10 && !flag\n"
        "    val n = 3\n"
        "    if (!big) {\n"
        '        return "small"\n'
        "    }\n"
        '    return "big$n"\n'
        "}\n"
    )
    new, result = rewrite(source)
    assert result.untraceable == {} and len(result.plans) == 1
    assert "val big = rrtrace.Rr.n(rrtrace.Rr.s(0), " in new  # read as !big: outcome negated
    assert "if (!big)" in new


def test_a_non_inert_statement_between_declaration_and_read_is_refused() -> None:
    source = (
        "package demo\n\n"
        "fun g() = 1\n\n"
        "fun f(a: Int, flag: Boolean): String {\n"
        "    val big = a > 10 && !flag\n"
        "    val n = g()\n"
        '    if (big) { return "big" }\n'
        '    return "small$n"\n'
        "}\n"
    )
    _, result = rewrite(source)
    assert result.plans == []
    (reason,) = result.untraceable.values()
    assert "between" in reason


def test_source_that_mentions_the_reserved_name_is_refused() -> None:
    source = 'package demo\n\nfun f(a: Boolean, b: Boolean): Boolean { val rrtrace = ""; return a && b }\n'  # noqa: E501
    with pytest.raises(Untraceable, match="reserved name"):
        rewrite(source)


def test_a_decision_the_rewriter_cannot_read_identically_fails_closed() -> None:
    source = "package demo\n\nfun f(a: Boolean, b: Boolean): Boolean = a && b\n"
    (decision,) = extract(source, "src/main/kotlin/demo/T.kt")
    forged = dataclasses.replace(decision, source_hash="0" * len(decision.source_hash))
    result = kt.rewrite_source(source, [forged], {forged.id: 0})
    assert "source_hash" in result.untraceable[forged.id]
    assert result.plans == [] and result.source == source


def test_bom_and_crlf_survive() -> None:
    source = (
        "\ufeffpackage demo\r\n\r\nfun f(a: Boolean, b: Boolean): Boolean {\r\n"
        "    return a && b\r\n}\r\n"
    )
    new, result = rewrite(source)
    assert result.plans and new.startswith("\ufeffpackage") and new.count("\r\n") == 5


def test_unicode_and_raw_strings_do_not_move_the_probes() -> None:
    source = (
        "package demo\n\n"
        "fun f(a: Boolean, b: Boolean): String {\n"
        '    val s = """\n'
        "        h\u00e9llo \u4e16\u754c\n"
        '        """\n'
        '    return if (a && b) s + "\u00fc" else "\U0001f600"\n'
        "}\n"
    )
    new, result = rewrite(source)
    assert result.untraceable == {} and result.plans
    assert "h\u00e9llo \u4e16\u754c" in new and "\U0001f600" in new


def test_mutant_negates_exactly_one_condition_and_carries_no_probes() -> None:
    source = "package demo\n\nfun f(a: Boolean, b: Boolean): Boolean = a && b\n"
    (d,) = extract(source, "src/main/kotlin/demo/T.kt")
    mutant = kt.TRACER.mutate(source, d, d.conditions[0].id)
    assert "rrtrace" not in mutant
    assert mutant == source.replace("= a && b", "= (!(a)) && b")


def test_a_mutant_of_a_negated_name_does_not_make_a_double_bang_token() -> None:
    source = "package demo\n\nfun f(a: Boolean, b: Boolean): Boolean = a && !b\n"
    (d,) = extract(source, "src/main/kotlin/demo/T.kt")
    cond = next(c.id for c in d.conditions if c.text == "b")
    assert kt.TRACER.mutate(source, d, cond) == source.replace("!b", "!(!(b))")


def test_mutating_an_untraceable_decision_raises() -> None:
    source = "package demo\n\nfun f(x: Any?): Boolean = x is String && x.length > 1\n"
    decisions = extract(source, "src/main/kotlin/demo/T.kt")
    assert decisions
    with pytest.raises(Untraceable, match="smart-cast"):
        kt.TRACER.mutate(source, decisions[0], decisions[0].conditions[0].id)


# --------------------------------------------------------------------------------------------
# The self-check catches a rewriter that does something other than what it planned
# --------------------------------------------------------------------------------------------

SELF_CHECK_SOURCE = "package demo\n\nfun f(a: Boolean, b: Boolean, c: Boolean) = a && (b || !c)\n"


def test_the_self_check_catches_a_changed_operator(monkeypatch: pytest.MonkeyPatch) -> None:
    real = _jvm.apply_wraps
    monkeypatch.setattr(
        _jvm, "apply_wraps", lambda data, wraps: real(data, wraps).replace(b"&&", b"||", 1)
    )
    with pytest.raises(Untraceable, match="structural check failed"):
        rewrite(SELF_CHECK_SOURCE)


def test_the_self_check_catches_a_dropped_condition_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    real = _jvm.apply_wraps
    monkeypatch.setattr(
        _jvm,
        "apply_wraps",
        lambda data, wraps: real(
            data, [w for w in wraps if not w.open.startswith(f"{kt.PROBE}.c(0, 1")]
        ),
    )
    with pytest.raises(Untraceable, match="structural check failed"):
        rewrite(SELF_CHECK_SOURCE)


def test_the_self_check_catches_a_flipped_negation(monkeypatch: pytest.MonkeyPatch) -> None:
    real = _jvm.apply_wraps
    monkeypatch.setattr(
        _jvm,
        "apply_wraps",
        lambda data, wraps: real(data, wraps).replace(
            b"rrtrace.Rr.c(0, 1, b)", b"!(rrtrace.Rr.c(0, 1, b))", 1
        ),
    )
    with pytest.raises(Untraceable, match="structural check failed"):
        rewrite(SELF_CHECK_SOURCE)


def test_the_self_check_catches_a_dropped_negation(monkeypatch: pytest.MonkeyPatch) -> None:
    real = _jvm.apply_wraps
    monkeypatch.setattr(
        _jvm,
        "apply_wraps",
        lambda data, wraps: real(data, wraps).replace(
            b"!(rrtrace.Rr.c(0, 2, c))", b"(rrtrace.Rr.c(0, 2, c))", 1
        ),
    )
    with pytest.raises(Untraceable, match="structural check failed"):
        rewrite(SELF_CHECK_SOURCE)


def test_the_self_check_catches_a_probe_that_is_not_the_planned_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real = _jvm.apply_wraps
    monkeypatch.setattr(
        _jvm,
        "apply_wraps",
        lambda data, wraps: real(data, wraps).replace(
            b"rrtrace.Rr.c(0, 2,", b"rrtrace.Rr.c(0, 1,", 1
        ),
    )
    with pytest.raises(Untraceable, match="structural check failed"):
        rewrite(SELF_CHECK_SOURCE)


# --------------------------------------------------------------------------------------------
# Every rewritten file is valid Kotlin (compiled with the real compiler, against the real runtime)
# --------------------------------------------------------------------------------------------

COMPILED = (
    "01_if_basic.kt",
    "02_else_if.kt",
    "03_while.kt",
    "04_do_while.kt",
    "05_when_no_subject.kt",
    "24_repeated_operand.kt",
    "31_object_decl.kt",
)


def test_rewritten_and_mutated_corpus_files_compile(tmp_path: Path) -> None:
    kotlinc, javac = shutil.which("kotlinc"), shutil.which("javac")
    if kotlinc is None or javac is None or _java_home_bin() is None:
        pytest.skip("kotlinc and a JDK (javac) are needed to compile the rewritten files")
    classes = tmp_path / "rt"
    classes.mkdir()
    done = subprocess.run(
        [
            javac,
            "-proc:none",
            "--release",
            "17",
            "-d",
            str(classes),
            str(_jvm.HOOK_SOURCE_DIR / "Rr.java"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    jobs: list[tuple[str, Path]] = []
    for name in COMPILED:
        source = (CORPUS / name).read_text(encoding="utf-8")
        path = f"src/main/kotlin/{name}"
        decisions = extract(source, path)
        new, result = rewrite(source, path)
        jobs.append((name, tmp_path / name))
        (tmp_path / name).write_text(new, encoding="utf-8")
        for plan in result.plans[:1]:
            d = next(x for x in decisions if x.id == plan.decision_id)
            mutant = kt.TRACER.mutate(source, d, plan.leaves[0].cond)
            jobs.append((f"mutant-{name}", tmp_path / f"m_{name}"))
            (tmp_path / f"m_{name}").write_text(mutant, encoding="utf-8")

    def compile_one(job: tuple[str, Path]) -> tuple[str, str]:
        label, file = job
        out = tmp_path / f"out-{file.name}"
        run = subprocess.run(
            [kotlinc, "-nowarn", "-cp", str(classes), "-d", str(out), str(file)],
            capture_output=True,
            text=True,
            check=False,
        )
        return label, "" if run.returncode == 0 else run.stdout + run.stderr

    with ThreadPoolExecutor(max_workers=4) as pool:
        failures = [(label, err) for label, err in pool.map(compile_one, jobs) if err]
    assert not failures, failures


# --------------------------------------------------------------------------------------------
# End to end: a real Gradle + JUnit 5 + Kotlin project through the real gate
# --------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def green(
    tmp_path_factory: pytest.TempPathFactory,
    gradle_ready: None,  # noqa: F811
) -> tuple[Path, Path, GateResult]:
    root = tmp_path_factory.mktemp("green")
    lock = write_project(root, shapes=True)
    run_dir, gate = trace_kt(root, lock)
    return root, run_dir, gate


@requires_gradle
def test_every_shape_passes_with_real_pairs(green: tuple[Path, Path, GateResult]) -> None:
    _, _, gate = green
    assert gate.findings == []
    assert gate.passed
    assert {d.decision_id for d in gate.decisions} == {ALLOW_ID, PICK_ID, *SHAPE_IDS.values()}
    assert all(d.status == "PASS" for d in gate.decisions)
    allow = by_id(gate, ALLOW_ID)
    assert allow.trace is not None
    assert all(c.status == "PAIR" for c in allow.trace.conditions)
    witnesses = {t for c in allow.trace.conditions for t in c.true_tests + c.false_tests}
    assert "demo.RulesTest::allowBoth()" in witnesses
    assert all(r.covered for r in allow.trace.required)


@requires_gradle
def test_recursion_lambdas_and_inlined_stdlib_calls_keep_their_evaluations_apart(
    green: tuple[Path, Path, GateResult],
) -> None:
    _, _, gate = green
    for name in (
        "down",
        "between",
        "sideEffect",
        "multiline",
        "box",
        "merged",
        "template",
        "elvis",
    ):
        t = by_id(gate, SHAPE_IDS[name]).trace
        assert t is not None and all(c.status == "PAIR" for c in t.conditions), name
    down = by_id(gate, SHAPE_IDS["down"]).trace
    assert down is not None
    tests = {x for c in down.conditions for x in c.true_tests + c.false_tests}
    assert "demo.ShapesTest::downThree()" in tests


@requires_gradle
def test_target_tree_untouched(green: tuple[Path, Path, GateResult]) -> None:
    root, _, _ = green
    for rel in ("src/main/kotlin/demo/Rules.kt", "src/main/kotlin/demo/Shapes.kt"):
        assert "rrtrace" not in (root / rel).read_text(encoding="utf-8")
    assert not (root / "src" / "main" / "java").exists()
    assert not (root / "src" / "test" / "resources").exists()


@requires_gradle
def test_instrumented_equals_plain(green: tuple[Path, Path, GateResult]) -> None:
    _, run_dir, _ = green
    record = ev.load_record(run_dir)
    plain, p1 = kt.TRACER.collect(run_dir, record, "plain")
    traced, p2 = kt.TRACER.collect(run_dir, record, "traced")
    assert not p1 and not p2 and plain is not None and traced is not None
    assert {n: (r.phases, r.xfail) for n, r in plain.results.items()} == {
        n: (r.phases, r.xfail) for n, r in traced.results.items()
    }
    assert len(plain.results) == len(ALLOW_CASES) + len(PICK_CASES) + len(SHAPE_CASES)
    assert plain.trace == {}  # the plain run recorded no probe data at all
    assert set(plain.exit_statuses) == set(traced.exit_statuses) == {0}
    assert not traced.anomalies


@requires_gradle
def test_the_evidence_names_the_runtime_and_has_no_local_paths(
    green: tuple[Path, Path, GateResult],
) -> None:
    _, run_dir, _ = green
    record = ev.load_record(run_dir)
    assert record["tracer"] == {"language": "kotlin", "id": kt.TRACER_ID}
    assert record["hook_version"] == JVM_RUNTIME.pinned_digest
    text = (run_dir / ev.RECORD_FILE).read_text(encoding="utf-8")
    assert str(run_dir) not in text
    instrumented = (run_dir / ev.INSTRUMENTED_DIR / "src/main/kotlin/demo/Rules.kt").read_text(
        encoding="utf-8"
    )
    assert "rrtrace.Rr.s(" in instrumented
    names = sorted(p.name for p in (run_dir / ev.TRACE_DIR).iterdir())
    assert any(n.startswith("process-traced-jvm") and n.endswith(".jsonl") for n in names)
    first = (
        (run_dir / ev.TRACE_DIR / next(n for n in names if "traced-jvm" in n))
        .read_text()
        .splitlines()[0]
    )
    assert json.loads(first)["schema"] == "rr-trace-jsonl-v1"


@requires_gradle
def test_deleted_test_turns_gate_red_and_names_vector(tmp_path: Path) -> None:
    lock = write_project(tmp_path, tests=rules_tests(drop=("allowNotAdmin",)))
    _, gate = trace_kt(tmp_path, lock, flake_reruns=0)
    assert not gate.passed
    assert by_id(gate, ALLOW_ID).status == "FAIL" and by_id(gate, PICK_ID).status == "PASS"
    assert missing(gate, ALLOW_ID) == ["B"]
    assert "no independence pair" in why(gate, ALLOW_ID)


@requires_gradle
def test_a_test_that_behaves_differently_instrumented_is_caught(tmp_path: Path) -> None:
    probe = (
        "    // vv: req:REQ-1\n"
        "    @Test\n"
        "    fun sourceIsUntouched() {\n"
        '        val text = java.io.File("src/main/kotlin/demo/Rules.kt").readText()\n'
        '        assertFalse(text.contains("rrtrace"))\n'
        "    }\n"
    )
    lock = write_project(tmp_path, tests=rules_tests(extra=probe))
    _, gate = trace_kt(tmp_path, lock, flake_reruns=0)
    assert not gate.passed
    assert any("sourceIsUntouched" in f for f in gate.findings)


@requires_gradle
def test_untraceable_decisions_fail_closed_with_their_reason(tmp_path: Path) -> None:
    lock = write_project(tmp_path, refused=True)
    _, gate = trace_kt(tmp_path, lock, flake_reruns=0)
    assert not gate.passed
    assert by_id(gate, ALLOW_ID).status == "PASS"
    reasons = {
        d.decision_id.split("::")[1]: why(gate, d.decision_id)
        for d in gate.decisions
        if "Refused" in d.decision_id
    }
    assert "smart-cast" in reasons["Refused.smart"] and "smart-cast" in reasons["Refused.nonNull"]
    assert "`inline` function" in reasons["Refused.inl"]
    assert "`suspend` function" in reasons["Refused.susp"]
    assert "`tailrec` function" in reasons["Refused.tail"]
    assert "infix `and` / `or`" in reasons["Refused.bits"]
    assert "joins booleans" in reasons["Refused.chained"]
    assert "between the assignment" in reasons["Refused.late"]
    assert all("not traceable" in r for r in reasons.values())


@requires_gradle
def test_mutation_kills_when_tests_assert_and_survives_when_they_do_not(tmp_path: Path) -> None:
    lock = write_project(tmp_path / "asserted", shapes=True)
    listed = (ALLOW_ID, SHAPE_IDS["merged"], SHAPE_IDS["between"])
    _, ok = trace_kt(
        tmp_path / "asserted",
        lock,
        flake_reruns=0,
        mutation="listed",
        mutation_decisions=listed,
    )
    assert ok.passed, ok.findings + [r for d in ok.decisions for r in d.reasons]
    for did in listed:
        m = by_id(ok, did).mutation
        assert m is not None and {v["status"] for v in m["conditions"].values()} == {"killed"}, did

    unchecked = rules_tests(
        replace={
            "allowBoth": "Rules.allow(true, true)",
            "allowInactive": "Rules.allow(false, true)",
            "allowNotAdmin": "Rules.allow(true, false)",
        }
    )
    lock2 = write_project(tmp_path / "unchecked", tests=unchecked)
    _, bad = trace_kt(
        tmp_path / "unchecked",
        lock2,
        flake_reruns=0,
        mutation="listed",
        mutation_decisions=(ALLOW_ID,),
    )
    assert not bad.passed
    assert "executed but not asserted" in why(bad, ALLOW_ID)
    assert by_id(bad, PICK_ID).status == "PASS"  # not listed, so not mandatory


@requires_gradle
def test_a_junit4_test_class_is_refused_by_name(tmp_path: Path) -> None:
    old = "package demo\nimport org.junit.Test\nclass OldTest { @Test fun t() {} }\n"
    lock = write_project(tmp_path, extra={"src/test/kotlin/demo/OldTest.kt": old})
    with pytest.raises(RunnerError, match="OldTest.kt uses JUnit 4"):
        trace_kt(tmp_path, lock, flake_reruns=0)


@requires_gradle
def test_a_compile_error_in_the_project_is_a_runner_error_with_the_build_output(
    tmp_path: Path,
) -> None:
    broken = 'package demo\nval x: Int = "not an int"\n'
    lock = write_project(tmp_path, extra={"src/main/kotlin/demo/Broken.kt": broken})
    with pytest.raises(RunnerError, match="without running a test"):
        trace_kt(tmp_path, lock, flake_reruns=0)


@requires_gradle
def test_a_smart_cast_the_tracer_does_not_know_stops_the_run_it_does_not_pass(
    tmp_path: Path,
) -> None:
    """A user-defined contract is a smart-cast source the tracer cannot see: the instrumented copy
    does not compile, and that is an error with the compiler's words, never a pass."""
    contract = (
        "package demo\n\n"
        "import kotlin.contracts.*\n\n"
        "@OptIn(ExperimentalContracts::class)\n"
        "fun isText(x: Any?): Boolean {\n"
        "    contract { returns(true) implies (x is String) }\n"
        "    return x is String\n"
        "}\n\n"
        "fun long(x: Any?, flag: Boolean): Boolean = flag && isText(x) && x.length > 1\n"
    )
    test = (
        "    @Test\n    fun long() {\n"
        '        assertTrue(long("ab", true)); assertFalse(long("a", true)); assertFalse(long(1, true))\n'  # noqa: E501
        '        assertFalse(long("ab", false))\n    }\n'
    )
    lock = write_project(
        tmp_path,
        tests=rules_tests(extra=test),
        extra={"src/main/kotlin/demo/Contract.kt": contract},
    )
    with pytest.raises(RunnerError, match="without running a test"):
        trace_kt(tmp_path, lock, flake_reruns=0)
