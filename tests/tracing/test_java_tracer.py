"""The Java tracer: rewrite, self-check, behavior identity, and end to end with real `mvn test`
subprocesses, the real JUnit 5 extension and the real gate.

Rewrite tests need the `java` extra (tree-sitter grammar); behavior identity needs `javac`/`java`;
runs need a JDK, Maven and a reachable Maven repository (or a warm local cache). Each skips with a
visible reason when its prerequisite is absent.
"""

from __future__ import annotations

import dataclasses
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from riskrated.tracing import evidence as ev
from riskrated.tracing.gate import DecisionResult, GateResult
from riskrated.tracing.langs._jvm import JVM_RUNTIME
from riskrated.tracing.plan import RewriteResult, Untraceable

from .jvm_fixture import (
    ALLOW_ID,
    PICK_ID,
    SHAPE_IDS,
    maven_ready,  # noqa: F401  (a fixture, found by name)
    requires_maven,
    rules_tests,
    trace,
    write_project,
)

pytest.importorskip("tree_sitter_java", reason="install the java extra: uv sync --extra java")

from riskrated.decisions.analyzer_java import extract  # noqa: E402
from riskrated.tracing.langs import _jvm  # noqa: E402
from riskrated.tracing.langs import java as jt  # noqa: E402

CORPUS = Path(__file__).parent.parent / "decisions" / "java_corpus"
CORPUS_FILES = sorted(CORPUS.glob("*.java"))


def rewrite(source: str, path: str = "src/main/java/demo/T.java") -> tuple[str, RewriteResult]:
    decisions = extract(source, path)
    result = jt.rewrite_source(source, decisions, {d.id: i for i, d in enumerate(decisions)})
    return result.source, result


def by_id(gate: GateResult, did: str) -> DecisionResult:
    return next(d for d in gate.decisions if d.decision_id == did)


def missing(gate: GateResult, did: str) -> list[str]:
    t = by_id(gate, did).trace
    assert t is not None
    return [c.condition for c in t.conditions if c.status == "MISSING"]


def why(gate: GateResult, did: str) -> str:
    return " | ".join(by_id(gate, did).reasons) + " | " + " | ".join(gate.findings)


def disqualified(gate: GateResult, did: str) -> str:
    t = by_id(gate, did).trace
    assert t is not None
    return " | ".join(r for o in t.observed for _, rs in o.disqualified for r in rs)


def wrap(body: str) -> str:
    return f"package demo;\n\npublic class T {{\n{body}\n}}\n"


# --------------------------------------------------------------------------------------------
# Rewrite: shapes, plan, self-check
# --------------------------------------------------------------------------------------------


@pytest.mark.parametrize("path", CORPUS_FILES, ids=lambda p: p.name)
def test_every_corpus_file_rewrites_and_self_checks(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    decisions = extract(source, f"src/main/java/{path.name}")
    new, result = rewrite(source, f"src/main/java/{path.name}")  # a failed self-check raises
    planned = {p.decision_id for p in result.plans}
    assert planned | set(result.untraceable) == {d.id for d in decisions}
    assert not planned & set(result.untraceable)
    assert all(reason for reason in result.untraceable.values())
    assert new.count("\n") == source.count("\n")  # no line moves
    if planned:
        assert jt.PROBE in new
    else:
        assert new == source


def test_the_corpus_is_mostly_traceable() -> None:
    planned = untraceable = 0
    for path in CORPUS_FILES:
        _, result = rewrite(path.read_text(encoding="utf-8"), f"src/main/java/{path.name}")
        planned += len(result.plans)
        untraceable += len(result.untraceable)
    assert planned >= 70 and untraceable >= 15


def test_shapes_and_the_plan() -> None:
    source = wrap(
        "    static String f(boolean a, boolean b, Boolean c) {\n"
        '        return a && !b ? (c || a ? "x" : "y") : "z";\n'
        "    }"
    )
    new, result = rewrite(source)
    assert result.untraceable == {}
    assert len(result.plans) == 2
    outer = next(p for p in result.plans if p.leaves[1].text == "b")
    inner = next(p for p in result.plans if p.leaves[0].text == "c")
    assert outer.tree[0] == "and" and outer.tree[1][1][0] == "not"
    assert inner.tree[0] == "or" and len(inner.leaves) == 2
    assert new.count("rrtrace.Rr.s(") == 2 and new.count("rrtrace.Rr.c(") == 4
    assert "!rrtrace.Rr.c(" in new and ", 1, b)" in new
    for plan in result.plans:
        assert plan.line_start == plan.line_end == 5


def test_the_line_range_of_a_multi_line_decision_is_the_decision_not_the_statement() -> None:
    source = wrap(
        "    static boolean f(int a,\n"
        "                     int b) {\n"
        "        return a > 0\n"
        "            && b > 0;\n"
        "    }"
    )
    _, result = rewrite(source)
    (plan,) = result.plans
    assert (plan.line_start, plan.line_end) == (6, 7)


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        (
            "static boolean f(Object o, boolean b) { return o instanceof String s && b; }",
            "declares a pattern variable",
        ),
        (
            'static final boolean K = Boolean.parseBoolean("x") && Boolean.getBoolean("y");',
            "assigned to a field, constant or enum argument",
        ),
        (
            "static int f(int a, int b) { if ((a > 0) ^ (b > 0)) { return 1; } return 0; }",
            "xor",
        ),
        (
            "static boolean f(int a, int b) { return a > 0 & b > 0; }",
            "non-short-circuit",
        ),
        (
            "static boolean f(int a, int b, boolean c) { boolean x = a > 0 && b > 0;"
            " boolean y = x && c; return y; }",
            "joins booleans assigned earlier",
        ),
        (
            "static boolean f(int a, int b) { boolean x = a > 0 && b > 0; log(x); return x; }",
            "read 2 times",
        ),
        (
            "static int f(int a, int b) { boolean x = a > 0 && b > 0;"
            " int k = 0; do { k++; } while (x); return k; }",
            "do-while",
        ),
    ],
)
def test_untraceable_decisions_carry_reasons(body: str, reason: str) -> None:
    _, result = rewrite(wrap("    " + body))
    assert result.untraceable, body
    assert any(reason in r for r in result.untraceable.values()), (reason, result.untraceable)


def test_a_boolean_assigned_then_tested_is_traced_at_its_declaration() -> None:
    source = wrap(
        "    static String f(int a, boolean flag) {\n"
        "        boolean big = a > 10 && !flag;\n"
        "        int n = 3;\n"
        "        if (!big) {\n"
        '            return "small";\n'
        "        }\n"
        '        return "big";\n'
        "    }"
    )
    new, result = rewrite(source)
    assert result.untraceable == {} and len(result.plans) == 1
    assert "boolean big = rrtrace.Rr.n(rrtrace.Rr.s(0), " in new  # read as !big: outcome negated
    assert "if (!big)" in new


def test_a_non_inert_statement_between_declaration_and_read_is_refused() -> None:
    source = wrap(
        "    static int g() { return 1; }\n"
        "    static String f(int a, boolean flag) {\n"
        "        boolean big = a > 10 && !flag;\n"
        "        int n = g();\n"
        "        if (big) {\n"
        '            return "big";\n'
        "        }\n"
        '        return "small" + n;\n'
        "    }"
    )
    _, result = rewrite(source)
    assert result.plans == []
    (reason,) = result.untraceable.values()
    assert "not directly" in reason or "between" in reason


def test_source_that_mentions_the_reserved_name_is_refused() -> None:
    source = wrap(
        '    static boolean f(boolean a, boolean b) { String rrtrace = ""; return a && b; }'
    )
    with pytest.raises(Untraceable, match="reserved name"):
        rewrite(source)


def test_a_decision_the_rewriter_cannot_read_identically_fails_closed() -> None:
    source = wrap("    static boolean f(boolean a, boolean b) { return a && b; }")
    (decision,) = extract(source, "src/main/java/demo/T.java")
    forged = dataclasses.replace(decision, source_hash="0" * len(decision.source_hash))
    result = jt.rewrite_source(source, [forged], {forged.id: 0})
    assert "source_hash" in result.untraceable[forged.id]
    assert result.plans == [] and result.source == source


def test_bom_and_crlf_survive() -> None:
    source = (
        "\ufeffpackage demo;\r\npublic class T {\r\n    static boolean f(boolean a, boolean b) {\r\n"  # noqa: E501
        "        return a && b;\r\n    }\r\n}\r\n"
    )
    new, result = rewrite(source)
    assert result.plans and new.startswith("\ufeffpackage") and new.count("\r\n") == 6


def test_unicode_and_text_blocks_do_not_move_the_probes() -> None:
    source = wrap(
        "    static String f(boolean a, boolean b) {\n"
        '        String s = """\n'
        "            h\u00e9llo \u4e16\u754c\n"
        '            """;\n'
        '        return a && b ? s + "\u00fc" : "\U0001f600";\n'
        "    }"
    )
    new, result = rewrite(source)
    assert result.untraceable == {} and result.plans
    assert "h\u00e9llo \u4e16\u754c" in new and "\U0001f600" in new


def test_mutant_negates_exactly_one_condition_and_carries_no_probes() -> None:
    source = wrap("    static boolean f(boolean a, boolean b) { return a && b; }")
    (d,) = extract(source, "src/main/java/demo/T.java")
    mutant = jt.TRACER.mutate(source, d, d.conditions[0].id)
    assert "rrtrace" not in mutant
    assert mutant == source.replace("return a && b;", "return !(a) && b;")


def test_mutating_an_untraceable_decision_raises() -> None:
    source = wrap(
        "    static int f(int a, int b) { if ((a > 0) ^ (b > 0)) { return 1; } return 0; }"
    )
    decisions = extract(source, "src/main/java/demo/T.java")
    assert decisions
    with pytest.raises(Untraceable):
        jt.TRACER.mutate(source, decisions[0], decisions[0].conditions[0].id)


# --------------------------------------------------------------------------------------------
# The self-check catches a rewriter that does something other than what it planned
# --------------------------------------------------------------------------------------------

SELF_CHECK_SOURCE = wrap(
    "    static boolean f(boolean a, boolean b, boolean c) { return a && (b || c); }"
)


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
            data, [w for w in wraps if not w.open.startswith(f"{jt.PROBE}.c(0, 1")]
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
            b"rrtrace.Rr.c(0, 1, b)", b"!rrtrace.Rr.c(0, 1, b)", 1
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
# Behavior identity with and without probes (probes are identity functions here)
# --------------------------------------------------------------------------------------------

STUB = """\
package rrtrace;

public final class Rr {
    private Rr() {}
    public static int s(int k) { return k; }
    public static boolean c(int k, int pos, boolean v) { return v; }
    public static boolean e(int k, boolean v) { return v; }
    public static boolean n(int k, boolean v) { return v; }
}
"""

BEHAVIOR_SOURCE = """\
package bh;

import java.util.List;
import java.util.function.BooleanSupplier;

public final class Mod {
    private Mod() {}

    public static boolean both(boolean a, boolean b) { return a && b; }
    public static boolean either(boolean a, boolean b) { return a || b; }
    public static boolean neg(boolean a, boolean b) { return !(a && !b) || !a; }
    public static boolean boxed(Boolean a, boolean b) { return a && b; }
    public static String tern(boolean a, boolean b) { return a && b ? "y" : "n"; }
    public static int mixed(int a, boolean c) { return (a > 0 && c) || a < -5 ? 1 : (c ? 2 : 3); }
    public static boolean order(StringBuilder log) {
        return t(log, "a", false) || t(log, "b", true) && t(log, "c", false) || t(log, "d", true);
    }
    static boolean t(StringBuilder log, String name, boolean v) { log.append(name); return v; }
    public static int loop(int n) {
        int i = 0;
        int hits = 0;
        while (i < n && hits < 3) {
            i++;
            if (i % 2 == 0 || i == 3) {
                hits++;
            }
        }
        return i * 10 + hits;
    }
    public static int doLoop(int n, boolean stop) {
        int i = 0;
        do { i++; } while (i < n && !stop);
        return i;
    }
    public static int forLoop(int n, boolean skip) {
        int s = 0;
        for (int i = 0; i < n && !skip; i++) { s += i; }
        return s;
    }
    public static String merged(int a, boolean flag) {
        boolean big = a > 10 && !flag;
        if (!big) {
            return "small";
        }
        return "big";
    }
    public static long between(List<Integer> xs, int lo, int hi) {
        return xs.stream().filter(x -> x > lo && x < hi).count();
    }
    public static boolean sideEffect(BooleanSupplier s, boolean o) { return s.getAsBoolean() && o; }
    public static int sw(int k, boolean f) {
        return switch (k) {
            case 1 -> f && k > 0 ? 10 : 11;
            default -> f || k < 0 ? 20 : 21;
        };
    }
    public static final class Box {
        public final int v;
        public Box(int v) { this.v = v; }
        public Box(int a, int b) { this(a > 0 && b > 0 ? 1 : 0); }
    }
    public static boolean npe(Boolean a, boolean b) { return a && b; }
}
"""

BEHAVIOR_DRIVER = """\
package bh;

import java.util.List;

public final class Main {
    public static void main(String[] args) {
        StringBuilder out = new StringBuilder();
        boolean[] bs = {false, true};
        Boolean[] boxes = {Boolean.FALSE, Boolean.TRUE};
        for (boolean a : bs) {
            for (boolean b : bs) {
                out.append(Mod.both(a, b)).append(Mod.either(a, b)).append(Mod.neg(a, b));
                out.append(Mod.tern(a, b)).append(Mod.sw(1, a)).append(Mod.sw(2, b));
                out.append(new Mod.Box(a ? 1 : 0, b ? 1 : 0).v);
                for (int n : new int[] {-9, 0, 5, 20}) {
                    out.append(Mod.mixed(n, a)).append(Mod.merged(n, b)).append(Mod.doLoop(n, a));
                    out.append(Mod.forLoop(n, b));
                }
            }
        }
        for (Boolean a : boxes) {
            out.append(Mod.boxed(a, true)).append(Mod.boxed(a, false));
        }
        for (int n : new int[] {0, 1, 5, 20}) {
            out.append(Mod.loop(n));
        }
        StringBuilder log = new StringBuilder();
        out.append(Mod.order(log)).append(log);
        int[] calls = {0};
        out.append(Mod.sideEffect(() -> { calls[0]++; return true; }, true)).append(calls[0]);
        out.append(Mod.sideEffect(() -> { calls[0]++; return false; }, true)).append(calls[0]);
        out.append(Mod.between(List.of(1, 5, 9), 3, 8));
        try {
            Mod.npe(null, true);
        } catch (NullPointerException e) {
            out.append("NPE");
        }
        try {
            Mod.sideEffect(() -> { throw new IllegalStateException("boom"); }, true);
        } catch (IllegalStateException e) {
            out.append(e.getMessage());
        }
        System.out.println(out);
        System.err.println("done");
    }
}
"""


def _java_tool(name: str) -> str | None:
    home = os.environ.get("JAVA_HOME")
    if home and (Path(home) / "bin" / name).is_file():
        return str(Path(home) / "bin" / name)
    return shutil.which(name)


def test_rewritten_program_behaves_identically(tmp_path: Path) -> None:
    javac, java = _java_tool("javac"), _java_tool("java")
    if javac is None or java is None:
        pytest.skip("no JDK (javac and java) on JAVA_HOME or PATH")
    new, result = rewrite(BEHAVIOR_SOURCE, "src/main/java/bh/Mod.java")
    assert result.untraceable == {} and len(result.plans) >= 15
    runs = []
    for name, mod in (("plain", BEHAVIOR_SOURCE), ("probed", new)):
        root = tmp_path / name
        (root / "src" / "bh").mkdir(parents=True)
        (root / "src" / "rrtrace").mkdir()
        (root / "src" / "bh" / "Mod.java").write_text(mod, encoding="utf-8")
        (root / "src" / "bh" / "Main.java").write_text(BEHAVIOR_DRIVER, encoding="utf-8")
        (root / "src" / "rrtrace" / "Rr.java").write_text(STUB, encoding="utf-8")
        sources = sorted(str(p) for p in (root / "src").rglob("*.java"))
        built = subprocess.run(
            [javac, "--release", "17", "-proc:none", "-d", str(root / "out"), *sources],
            capture_output=True,
            text=True,
            check=False,
        )
        assert built.returncode == 0, built.stderr
        done = subprocess.run(
            [java, "-cp", str(root / "out"), "bh.Main"], capture_output=True, text=True, check=False
        )
        runs.append((done.returncode, done.stdout, done.stderr))
    assert runs[0][0] == 0, runs[0][2]
    assert runs[0] == runs[1]  # same exit status, same stdout, same stderr
    assert "NPE" in runs[0][1] and "boom" in runs[0][1] and len(runs[0][1]) > 200


def test_every_rewritten_corpus_file_compiles(tmp_path: Path) -> None:
    javac = _java_tool("javac")
    if javac is None:
        pytest.skip("no javac on JAVA_HOME or PATH")
    stub = tmp_path / "rr" / "rrtrace"
    stub.mkdir(parents=True)
    (stub / "Rr.java").write_text(STUB, encoding="utf-8")
    bad: list[str] = []
    for path in CORPUS_FILES:
        new, _ = rewrite(path.read_text(encoding="utf-8"), f"src/main/java/{path.name}")
        work = tmp_path / path.stem
        work.mkdir()
        (work / path.name).write_text(new, encoding="utf-8")
        done = subprocess.run(
            [
                javac,
                "--release",
                "21",
                "-proc:none",
                "-d",
                str(work / "out"),
                str(stub / "Rr.java"),
                str(work / path.name),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if done.returncode != 0:
            bad.append(f"{path.name}: {done.stderr[:200]}")
    assert bad == []


# --------------------------------------------------------------------------------------------
# End to end: mvn test, the real runtime, the real gate
# --------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def green(
    tmp_path_factory: pytest.TempPathFactory,
    maven_ready: None,  # noqa: F811
) -> tuple[Path, Path, GateResult]:
    root = tmp_path_factory.mktemp("green")
    lock = write_project(root, shapes=True)
    run_dir, gate = trace(root, lock)
    return root, run_dir, gate


@requires_maven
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


@requires_maven
def test_recursion_and_lambdas_keep_their_evaluations_apart(
    green: tuple[Path, Path, GateResult],
) -> None:
    _, _, gate = green
    for name in ("down", "between", "sideEffect", "multiline", "box", "merged"):
        t = by_id(gate, SHAPE_IDS[name]).trace
        assert t is not None and all(c.status == "PAIR" for c in t.conditions), name
    down = by_id(gate, SHAPE_IDS["down"]).trace
    assert down is not None
    tests = {x for c in down.conditions for x in c.true_tests + c.false_tests}
    assert "demo.ShapesTest::downThree()" in tests


@requires_maven
def test_target_tree_untouched(green: tuple[Path, Path, GateResult]) -> None:
    root, _, _ = green
    for rel in ("src/main/java/demo/Rules.java", "src/main/java/demo/Shapes.java"):
        assert "rrtrace" not in (root / rel).read_text(encoding="utf-8")
    assert not (root / "src" / "main" / "java" / "rrtrace").exists()
    assert not (root / "src" / "test" / "resources").exists()


@requires_maven
def test_instrumented_equals_plain(green: tuple[Path, Path, GateResult]) -> None:
    _, run_dir, _ = green
    record = ev.load_record(run_dir)
    plain, p1 = jt.TRACER.collect(run_dir, record, "plain")
    traced, p2 = jt.TRACER.collect(run_dir, record, "traced")
    assert not p1 and not p2 and plain is not None and traced is not None
    assert {n: (r.phases, r.xfail) for n, r in plain.results.items()} == {
        n: (r.phases, r.xfail) for n, r in traced.results.items()
    }
    assert len(plain.results) == 7 + 33
    assert plain.trace == {}  # the plain run recorded no probe data at all
    assert set(plain.exit_statuses) == set(traced.exit_statuses) == {0}
    assert not traced.anomalies


@requires_maven
def test_the_evidence_names_the_runtime_and_has_no_local_paths(
    green: tuple[Path, Path, GateResult],
) -> None:
    _, run_dir, _ = green
    record = ev.load_record(run_dir)
    assert record["tracer"] == {"language": "java", "id": jt.TRACER_ID}
    assert record["hook_version"] == JVM_RUNTIME.pinned_digest
    text = (run_dir / ev.RECORD_FILE).read_text(encoding="utf-8")
    assert str(run_dir) not in text
    instrumented = (run_dir / ev.INSTRUMENTED_DIR / "src/main/java/demo/Rules.java").read_text(
        encoding="utf-8"
    )
    assert "rrtrace.Rr.s(" in instrumented
    names = sorted(p.name for p in (run_dir / ev.TRACE_DIR).iterdir())
    assert any(n.startswith("process-traced-jvm") and n.endswith(".jsonl") for n in names)
    assert any(n.startswith("process-traced-build") for n in names)
    first = (
        (run_dir / ev.TRACE_DIR / next(n for n in names if "traced-jvm" in n))
        .read_text()
        .splitlines()[0]
    )
    assert json.loads(first)["schema"] == "rr-trace-jsonl-v1"


@requires_maven
def test_deleted_test_turns_gate_red_and_names_vector(tmp_path: Path) -> None:
    lock = write_project(tmp_path, tests=rules_tests(drop=("allowNotAdmin",)))
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed
    assert by_id(gate, ALLOW_ID).status == "FAIL" and by_id(gate, PICK_ID).status == "PASS"
    assert missing(gate, ALLOW_ID) == ["B"]
    assert "no independence pair" in why(gate, ALLOW_ID)


@requires_maven
def test_a_failing_test_never_supplies_a_vector(tmp_path: Path) -> None:
    tests = rules_tests(replace={"allowNotAdmin": 'assertEquals("yes", Rules.allow(true, false));'})
    lock = write_project(tmp_path, tests=tests)
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed
    assert missing(gate, ALLOW_ID) == ["B"]
    assert any("does not pass uninstrumented" in f for f in gate.findings)


@requires_maven
def test_scaffold_marker_and_sentinel_never_satisfy(tmp_path: Path) -> None:
    tests = rules_tests().replace(
        "// vv: req:REQ-1\n    @Test\n    void allowNotAdmin",
        "// vv: req:REQ-1\n    // riskrated_scaffold\n    @Test\n    void allowNotAdmin",
    )
    assert "riskrated_scaffold" in tests
    lock = write_project(tmp_path / "m", tests=tests)
    _, gate = trace(tmp_path / "m", lock, flake_reruns=0)
    assert not gate.passed and missing(gate, ALLOW_ID) == ["B"]
    assert "scaffold" in disqualified(gate, ALLOW_ID)

    sentinel = rules_tests(
        replace={
            "allowNotAdmin": '// riskrated scaffold: not satisfying\n        assertEquals("no", Rules.allow(true, false));'  # noqa: E501
        }
    )
    lock = write_project(tmp_path / "s", tests=sentinel)
    _, gate = trace(tmp_path / "s", lock, flake_reruns=0)
    assert not gate.passed and missing(gate, ALLOW_ID) == ["B"]
    assert "scaffold" in disqualified(gate, ALLOW_ID)


@requires_maven
def test_requirement_tag_must_match_the_lock(tmp_path: Path) -> None:
    lock = write_project(tmp_path, tests=rules_tests(req={"allowNotAdmin": "REQ-9"}))
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed and missing(gate, ALLOW_ID) == ["B"]
    assert "no req tag" in disqualified(gate, ALLOW_ID)


@requires_maven
def test_flaky_test_never_supplies_a_pair(tmp_path: Path) -> None:
    counter = tmp_path / "counter.txt"
    body = (
        "java.nio.file.Path p = java.nio.file.Path.of(" + json.dumps(str(counter)) + "); "
        "int n = 0; "
        "try { n = Integer.parseInt(java.nio.file.Files.readString(p).trim()); } catch (Exception e) {} "  # noqa: E501
        "try { java.nio.file.Files.writeString(p, String.valueOf(n + 1)); } catch (Exception e) { throw new RuntimeException(e); } "  # noqa: E501
        'if (n >= 2) { assertEquals("yes", Rules.allow(true, true)); } '
        'else { assertEquals("no", Rules.allow(true, false)); }'
    )
    lock = write_project(tmp_path / "p", tests=rules_tests(replace={"allowNotAdmin": body}))
    _, gate = trace(tmp_path / "p", lock, flake_reruns=1)
    assert not gate.passed and missing(gate, ALLOW_ID) == ["B"]
    assert "not reproduced in every rerun" in disqualified(gate, ALLOW_ID)


@requires_maven
def test_a_test_that_behaves_differently_instrumented_is_caught(tmp_path: Path) -> None:
    probe = (
        "    // vv: req:REQ-1\n"
        "    @Test\n"
        "    void sourceIsUntouched() throws Exception {\n"
        '        String text = java.nio.file.Files.readString(java.nio.file.Path.of("src/main/java/demo/Rules.java"));\n'  # noqa: E501
        '        assertFalse(text.contains("rrtrace"));\n'
        "    }\n"
    )
    lock = write_project(tmp_path, tests=rules_tests(extra=probe))
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed
    assert any("sourceIsUntouched" in f for f in gate.findings)


@requires_maven
def test_failing_uninstrumented_suite_fails_the_gate(tmp_path: Path) -> None:
    broken = '    @Test\n    void alwaysFails() { fail("no"); }\n'
    lock = write_project(tmp_path, tests=rules_tests(extra=broken))
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed
    assert any("does not pass uninstrumented" in f for f in gate.findings)


@requires_maven
def test_untraceable_decisions_fail_closed_with_their_reason(tmp_path: Path) -> None:
    risky = (
        "package demo;\n\npublic final class Risky {\n"
        "    public static boolean pattern(Object o, boolean b) { return o instanceof String s && b; }\n"  # noqa: E501
        "    public static int xor(int a, int b) { if ((a > 0) ^ (b > 0)) { return 1; } return 0; }\n"  # noqa: E501
        "    public static boolean eager(int a, int b) { return a > 0 & b > 0; }\n"
        '    public static final boolean FLAG = Boolean.getBoolean("x") || Boolean.getBoolean("y");\n'  # noqa: E501
        "}\n"
    )
    tests = rules_tests(
        extra=(
            "    @Test\n    void risky() {\n"
            '        assertTrue(Risky.pattern("s", true)); assertEquals(1, Risky.xor(1, 0));\n'
            "        assertTrue(Risky.eager(1, 1));\n    }\n"
        )
    )
    lock = write_project(tmp_path, tests=tests, extra={"src/main/java/demo/Risky.java": risky})
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed
    assert by_id(gate, ALLOW_ID).status == "PASS"
    reasons = {
        d.decision_id.split("::")[1]: why(gate, d.decision_id)
        for d in gate.decisions
        if "Risky" in d.decision_id
    }
    assert "pattern variable" in reasons["Risky.pattern"]
    assert "xor" in reasons["Risky.xor"]
    assert "non-short-circuit" in reasons["Risky.eager"]
    assert "not traceable" in reasons["Risky.pattern"]
    flag = next(
        r for k, r in reasons.items() if "pattern" not in k and "xor" not in k and "eager" not in k
    )
    assert "field, constant or enum argument" in flag


@requires_maven
def test_mutation_kills_when_tests_assert_and_survives_when_they_do_not(tmp_path: Path) -> None:
    lock = write_project(tmp_path / "asserted")
    _, ok = trace(
        tmp_path / "asserted",
        lock,
        flake_reruns=0,
        mutation="listed",
        mutation_decisions=(ALLOW_ID,),
    )
    assert ok.passed, ok.findings
    m = by_id(ok, ALLOW_ID).mutation
    assert m is not None and {v["status"] for v in m["conditions"].values()} == {"killed"}

    unchecked = rules_tests(
        replace={
            "allowBoth": "Rules.allow(true, true);",
            "allowInactive": "Rules.allow(false, true);",
            "allowNotAdmin": "Rules.allow(true, false);",
        }
    )
    lock2 = write_project(tmp_path / "unchecked", tests=unchecked)
    _, bad = trace(
        tmp_path / "unchecked",
        lock2,
        flake_reruns=0,
        mutation="listed",
        mutation_decisions=(ALLOW_ID,),
    )
    assert not bad.passed
    assert "executed but not asserted" in why(bad, ALLOW_ID)
    assert by_id(bad, PICK_ID).status == "PASS"  # not listed, so not mandatory


@requires_maven
def test_every_traceable_decision_mutates_and_is_killed_by_the_fixture(tmp_path: Path) -> None:
    lock = write_project(tmp_path, shapes=True)
    _, gate = trace(tmp_path, lock, flake_reruns=0, mutation="all", timeout_seconds=120)
    assert gate.passed, gate.findings + [r for d in gate.decisions for r in d.reasons]
    for d in gate.decisions:
        assert d.mutation is not None, d.decision_id
        statuses = {v["status"] for v in d.mutation["conditions"].values()}
        assert statuses <= {"killed"}, (d.decision_id, statuses)


@requires_maven
def test_evaluations_outside_any_test_and_on_other_threads_are_not_attributed(
    tmp_path: Path,
) -> None:
    on_thread = (
        "    @Test\n"
        "    void notAdminOnAnotherThread() throws Exception {\n"
        "        Thread t = new Thread(() -> Rules.allow(true, false));\n"
        "        t.start();\n"
        "        t.join();\n"
        "    }\n"
    )
    tests = rules_tests(drop=("allowNotAdmin",), extra=on_thread)
    lock = write_project(tmp_path, tests=tests)
    run_dir, gate = trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed and missing(gate, ALLOW_ID) == ["B"]
    record = ev.load_record(run_dir)
    traced, problems = jt.TRACER.collect(run_dir, record, "traced")
    assert traced is not None and not problems
    assert "<outside-test>" in traced.trace


@requires_maven
def test_a_before_all_evaluation_is_not_attributed_to_a_test(tmp_path: Path) -> None:
    setup = (
        "    @org.junit.jupiter.api.BeforeAll\n"
        "    static void warm() { Rules.allow(true, false); }\n"
    )
    tests = rules_tests(drop=("allowNotAdmin",), extra=setup)
    lock = write_project(tmp_path, tests=tests)
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed and missing(gate, ALLOW_ID) == ["B"]


@requires_maven
def test_a_junit4_test_class_is_refused_by_name(tmp_path: Path) -> None:
    from riskrated.tracing.proc import RunnerError

    old = (
        "package demo;\nimport org.junit.Test;\npublic class OldTest { @Test public void t() {} }\n"
    )
    lock = write_project(tmp_path, extra={"src/test/java/demo/OldTest.java": old})
    with pytest.raises(RunnerError, match="OldTest.java uses JUnit 4"):
        trace(tmp_path, lock, flake_reruns=0)


@requires_maven
def test_a_compile_error_in_the_project_is_a_runner_error_with_the_build_output(
    tmp_path: Path,
) -> None:
    from riskrated.tracing.proc import RunnerError

    broken = 'package demo;\npublic final class Broken { int x = "not an int"; }\n'
    lock = write_project(tmp_path, extra={"src/main/java/demo/Broken.java": broken})
    with pytest.raises(RunnerError, match="without running a test"):
        trace(tmp_path, lock, flake_reruns=0)


@requires_maven
def test_a_dynamic_test_the_extension_cannot_attribute_is_refused(tmp_path: Path) -> None:
    from riskrated.tracing.proc import RunnerError

    factory = (
        "    @org.junit.jupiter.api.TestFactory\n"
        "    java.util.stream.Stream<org.junit.jupiter.api.DynamicTest> dyn() {\n"
        '        return java.util.stream.Stream.of(org.junit.jupiter.api.DynamicTest.dynamicTest("one", () -> assertEquals("no", Rules.allow(false, true))));\n'  # noqa: E501
        "    }\n"
    )
    lock = write_project(tmp_path, tests=rules_tests(extra=factory))
    with pytest.raises(RunnerError, match="cannot attribute"):
        trace(tmp_path, lock, flake_reruns=0)


def test_a_source_tree_without_a_build_file_is_named(tmp_path: Path) -> None:
    from riskrated.tracing.proc import RunnerError

    if _java_tool("java") is None:
        pytest.skip("no JDK on JAVA_HOME or PATH")

    lock = write_project(tmp_path)
    (tmp_path / "pom.xml").unlink()
    with pytest.raises(RunnerError, match="no pom.xml"):
        trace(tmp_path, lock, flake_reruns=0)


# --------------------------------------------------------------------------------------------
# Several modules; tests that run in parallel
# --------------------------------------------------------------------------------------------

_MODULE_POM = """\
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent><groupId>demo</groupId><artifactId>parent</artifactId><version>1.0</version></parent>
  <artifactId>{name}</artifactId>
  <dependencies>
{deps}    <dependency>
      <groupId>org.junit.jupiter</groupId>
      <artifactId>junit-jupiter</artifactId>
      <version>{jupiter}</version>
      <scope>test</scope>
    </dependency>
  </dependencies>
</project>
"""

_PARENT_POM = """\
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>demo</groupId><artifactId>parent</artifactId><version>1.0</version>
  <packaging>pom</packaging>
  <modules><module>core</module><module>app</module></modules>
  <properties>
    <maven.compiler.release>17</maven.compiler.release>
    <project.build.sourceEncoding>UTF-8</project.build.sourceEncoding>
  </properties>
  <build><plugins><plugin>
    <groupId>org.apache.maven.plugins</groupId><artifactId>maven-surefire-plugin</artifactId>
    <version>{surefire}</version>
  </plugin></plugins></build>
</project>
"""


def write_multi_module(root: Path, *, drop_app_test: bool = False) -> Path:
    from .jvm_fixture import (
        ALLOW_CASES,
        JUPITER,
        PICK_CASES,
        RULES,
        SUREFIRE,
        make_test_class,
        write_lock,
    )

    (root / "pom.xml").write_text(_PARENT_POM.format(surefire=SUREFIRE), encoding="utf-8")
    dep = (
        "    <dependency><groupId>demo</groupId><artifactId>core</artifactId>"
        "<version>1.0</version></dependency>\n"
    )
    for name, deps in (("core", ""), ("app", dep)):
        (root / name).mkdir()
        (root / name / "pom.xml").write_text(
            _MODULE_POM.format(name=name, deps=deps, jupiter=JUPITER), encoding="utf-8"
        )
        (root / name / "src" / "test" / "java" / "demo").mkdir(parents=True)
    (root / "core" / "src" / "main" / "java" / "demo").mkdir(parents=True)
    (root / "core" / "src" / "main" / "java" / "demo" / "Rules.java").write_text(
        RULES, encoding="utf-8"
    )
    core_cases = {**{k: v for k, v in ALLOW_CASES.items() if k != "allowNotAdmin"}, **PICK_CASES}
    (root / "core" / "src" / "test" / "java" / "demo" / "CoreTest.java").write_text(
        make_test_class("CoreTest", core_cases), encoding="utf-8"
    )
    app_cases = {} if drop_app_test else {"fromApp": ALLOW_CASES["allowNotAdmin"]}
    (root / "app" / "src" / "test" / "java" / "demo" / "AppTest.java").write_text(
        make_test_class("AppTest", app_cases or {"nothing": ";"}), encoding="utf-8"
    )
    return write_lock(root, "java")


@requires_maven
def test_a_decision_in_one_module_gets_its_vectors_from_tests_in_two(tmp_path: Path) -> None:
    lock = write_multi_module(tmp_path)
    _, gate = trace(tmp_path, lock, flake_reruns=1)
    allow_id = "core/src/main/java/demo/Rules.java::Rules.allow::1"
    assert gate.passed, gate.findings + [r for d in gate.decisions for r in d.reasons]
    t = by_id(gate, allow_id).trace
    assert t is not None and all(c.status == "PAIR" for c in t.conditions)
    witnesses = {x for c in t.conditions for x in c.true_tests + c.false_tests}
    assert {"demo.CoreTest::allowBoth()", "demo.AppTest::fromApp()"} <= witnesses


@requires_maven
def test_dropping_the_test_in_the_other_module_leaves_the_vector_missing(tmp_path: Path) -> None:
    lock = write_multi_module(tmp_path, drop_app_test=True)
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed
    assert missing(gate, "core/src/main/java/demo/Rules.java::Rules.allow::1") == ["B"]


@requires_maven
def test_tests_running_in_parallel_never_merge_their_evaluations(tmp_path: Path) -> None:
    from .jvm_fixture import ALLOW_CASES, make_test_class

    cases = {k: f"slow(); {v} slow();" for k, v in ALLOW_CASES.items()}
    extra = "    static void slow() { try { Thread.sleep(30); } catch (InterruptedException e) { throw new RuntimeException(e); } }\n"  # noqa: E501
    tests = make_test_class("RulesTest", cases, extra=extra)
    lock = write_project(
        tmp_path,
        tests=tests,
        extra={
            "src/test/resources/junit-platform.properties": (
                "junit.jupiter.execution.parallel.enabled=true\n"
                "junit.jupiter.execution.parallel.mode.default=concurrent\n"
                "junit.jupiter.execution.parallel.config.strategy=fixed\n"
                "junit.jupiter.execution.parallel.config.fixed.parallelism=3\n"
            )
        },
    )
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    # PICK has no tests here; ALLOW's three tests run on three threads and each keeps its own
    assert by_id(gate, ALLOW_ID).status == "PASS", gate.findings + by_id(gate, ALLOW_ID).reasons
