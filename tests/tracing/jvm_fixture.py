"""Tiny invented Java target projects with known decisions, built in a temp dir, for the end
to end tests of the JVM tracers (real `mvn test` / `gradle test` subprocesses, the real JUnit 5
extension, the real gate).

The projects need a JDK and Maven (Java) or Gradle (Kotlin) on PATH and JUnit Jupiter, the surefire
plugin and (Kotlin) the Kotlin Gradle plugin from a Maven repository; a warm-up build on a tiny
project says once per session whether that works, and every end-to-end test skips with the build
tool's own words when it does not.
"""

from __future__ import annotations

import functools
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from riskrated.decisions.engine import Config, analyze_decision
from riskrated.decisions.lockfile import LOCK_FILENAME, build_lock, dumps
from riskrated.decisions.scan import scan_path
from riskrated.tracing.config import TraceSettings
from riskrated.tracing.gate import GateResult
from riskrated.tracing.runner import trace_run

JUPITER = "5.11.4"
SUREFIRE = "3.5.2"

POM = f"""\
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 http://maven.apache.org/xsd/maven-4.0.0.xsd">
  <modelVersion>4.0.0</modelVersion>
  <groupId>demo</groupId>
  <artifactId>demo</artifactId>
  <version>1.0</version>
  <properties>
    <maven.compiler.release>17</maven.compiler.release>
    <project.build.sourceEncoding>UTF-8</project.build.sourceEncoding>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.junit.jupiter</groupId>
      <artifactId>junit-jupiter</artifactId>
      <version>{JUPITER}</version>
      <scope>test</scope>
    </dependency>
  </dependencies>
  <build>
    <plugins>
      <plugin>
        <groupId>org.apache.maven.plugins</groupId>
        <artifactId>maven-surefire-plugin</artifactId>
        <version>{SUREFIRE}</version>
      </plugin>
    </plugins>
  </build>
</project>
"""

PROBE_TEST = """\
package probe;

import org.junit.jupiter.api.Test;

class ProbeTest {
    @Test
    void ok() {}
}
"""


def _java_home_bin() -> str | None:
    home = os.environ.get("JAVA_HOME")
    if home and (Path(home) / "bin" / "java").is_file():
        return str(Path(home) / "bin" / "java")
    return shutil.which("java")


@functools.cache
def maven_skip_reason() -> str | None:
    """None when `mvn test` works on a tiny JUnit 5 project here, else why not."""
    if _java_home_bin() is None:
        return "no JDK (JAVA_HOME or java on PATH): the Java tracer cannot run here"
    mvn = shutil.which("mvn")
    if mvn is None:
        return "mvn is not on PATH: the Java tracer cannot run here"
    with tempfile.TemporaryDirectory(prefix="rr-mvn-probe-") as raw:
        root = Path(raw)
        (root / "pom.xml").write_text(POM, encoding="utf-8")
        (root / "src" / "test" / "java" / "probe").mkdir(parents=True)
        (root / "src" / "test" / "java" / "probe" / "ProbeTest.java").write_text(
            PROBE_TEST, encoding="utf-8"
        )
        done = subprocess.run(
            [mvn, "-B", "-q", "test"],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=900,
            check=False,
        )
        if done.returncode != 0:
            tail = " | ".join((done.stdout + done.stderr).strip().splitlines()[-4:])
            return f"`mvn test` does not work on a tiny JUnit 5 project here ({tail})"
    return None


def skip_unless_maven() -> None:
    reason = maven_skip_reason()
    if reason is not None:
        pytest.skip(reason)


@pytest.fixture(scope="session")
def maven_ready() -> None:
    skip_unless_maven()


requires_maven = pytest.mark.usefixtures("maven_ready")


RULES = """\
package demo;

public final class Rules {
    private Rules() {}

    public static String allow(boolean active, boolean admin) {
        if (active && admin) {
            return "yes";
        }
        return "no";
    }

    public static int pick(boolean a, boolean b, boolean c) {
        if (a || (b && c)) {
            return 1;
        }
        return 0;
    }
}
"""

SHAPES = """\
package demo;

import java.util.List;
import java.util.function.BooleanSupplier;

public final class Shapes {
    private Shapes() {}

    public static String tern(boolean a, boolean b) {
        return a && b ? "both" : "no";
    }

    public static int loop(int a, int limit) {
        int n = 0;
        while (n < a && n < limit) {
            n++;
        }
        return n;
    }

    public static int countdown(int n, boolean stop) {
        int i = 0;
        do {
            i++;
        } while (i < n && !stop);
        return i;
    }

    public static int forLoop(int n, boolean skip) {
        int s = 0;
        for (int i = 0; i < n && !skip; i++) {
            s += i;
        }
        return s;
    }

    public static boolean boxed(Boolean a, boolean b) {
        return a && b;
    }

    public static boolean sideEffect(BooleanSupplier next, boolean other) {
        return next.getAsBoolean() && other;
    }

    public static String merged(int a, boolean flag) {
        boolean big = a > 10 && !flag;
        int n = 3;
        if (!big) {
            return "small";
        }
        return "big" + n;
    }

    public static long between(List<Integer> xs, int lo, int hi) {
        return xs.stream().filter(x -> x > lo && x < hi).count();
    }

    public static boolean down(int n) {
        return n <= 0 || down(n - 1) && n % 2 == 1;
    }

    public static boolean multiline(
            int a,
            int b) {
        return a > 0
                && (b > 0
                        || a > 5);
    }

    public static final class Box {
        public final int v;

        public Box(int v) {
            this.v = v;
        }

        public Box(int a, int b) {
            this(a > 0 && b > 0 ? 1 : 0);
        }
    }
}
"""

ALLOW_ID = "src/main/java/demo/Rules.java::Rules.allow::1"
PICK_ID = "src/main/java/demo/Rules.java::Rules.pick::1"
SHAPE_IDS = {
    "tern": "src/main/java/demo/Shapes.java::Shapes.tern::1",
    "loop": "src/main/java/demo/Shapes.java::Shapes.loop::1",
    "countdown": "src/main/java/demo/Shapes.java::Shapes.countdown::1",
    "forLoop": "src/main/java/demo/Shapes.java::Shapes.forLoop::1",
    "boxed": "src/main/java/demo/Shapes.java::Shapes.boxed::1",
    "sideEffect": "src/main/java/demo/Shapes.java::Shapes.sideEffect::1",
    "merged": "src/main/java/demo/Shapes.java::Shapes.merged::1",
    "between": "src/main/java/demo/Shapes.java::Shapes.between::closure1",
    "down": "src/main/java/demo/Shapes.java::Shapes.down::1",
    "multiline": "src/main/java/demo/Shapes.java::Shapes.multiline::1",
    "box": "src/main/java/demo/Shapes.java::Shapes.Box.<init>::1",
}

ALLOW_CASES = {
    "allowBoth": 'assertEquals("yes", Rules.allow(true, true));',
    "allowInactive": 'assertEquals("no", Rules.allow(false, true));',
    "allowNotAdmin": 'assertEquals("no", Rules.allow(true, false));',
}
PICK_CASES = {
    "pickA": "assertEquals(1, Rules.pick(true, false, false));",
    "pickBandC": "assertEquals(1, Rules.pick(false, true, true));",
    "pickBonly": "assertEquals(0, Rules.pick(false, true, false));",
    "pickNone": "assertEquals(0, Rules.pick(false, false, false));",
}
SHAPE_CASES: dict[str, str] = {
    "ternBoth": 'assertEquals("both", Shapes.tern(true, true));',
    "ternAFalse": 'assertEquals("no", Shapes.tern(false, true));',
    "ternBFalse": 'assertEquals("no", Shapes.tern(true, false));',
    "loopABound": "assertEquals(1, Shapes.loop(1, 5));",
    "loopLimitBound": "assertEquals(1, Shapes.loop(5, 1));",
    "countdownRuns": "assertEquals(3, Shapes.countdown(3, false));",
    "countdownStopped": "assertEquals(1, Shapes.countdown(3, true));",
    "forRuns": "assertEquals(3, Shapes.forLoop(3, false));",
    "forSkipped": "assertEquals(0, Shapes.forLoop(3, true));",
    "forEmpty": "assertEquals(0, Shapes.forLoop(0, false));",
    "boxedBoth": "assertTrue(Shapes.boxed(Boolean.TRUE, true));",
    "boxedAFalse": "assertFalse(Shapes.boxed(Boolean.FALSE, true));",
    "boxedBFalse": "assertFalse(Shapes.boxed(Boolean.TRUE, false));",
    "sideEffectOnce": (
        "int[] calls = {0}; "
        "assertTrue(Shapes.sideEffect(() -> { calls[0]++; return true; }, true)); "
        "assertEquals(1, calls[0]);"
    ),
    "sideEffectFirstFalse": (
        "int[] calls = {0}; "
        "assertFalse(Shapes.sideEffect(() -> { calls[0]++; return false; }, true)); "
        "assertEquals(1, calls[0]);"
    ),
    "sideEffectSecondFalse": (
        "int[] calls = {0}; "
        "assertFalse(Shapes.sideEffect(() -> { calls[0]++; return true; }, false)); "
        "assertEquals(1, calls[0]);"
    ),
    "mergedBig": 'assertEquals("big3", Shapes.merged(11, false));',
    "mergedSmall": 'assertEquals("small", Shapes.merged(5, false));',
    "mergedFlag": 'assertEquals("small", Shapes.merged(11, true));',
    "betweenBoth": "assertEquals(1, Shapes.between(List.of(1, 5, 9), 3, 8));",
    "betweenLow": "assertEquals(0, Shapes.between(List.of(1), 3, 8));",
    "betweenHigh": "assertEquals(0, Shapes.between(List.of(9), 3, 8));",
    "downZero": "assertTrue(Shapes.down(0));",
    "downOne": "assertTrue(Shapes.down(1));",
    "downTwo": "assertFalse(Shapes.down(2));",
    "downThree": "assertFalse(Shapes.down(3));",
    "multilineBoth": "assertTrue(Shapes.multiline(1, 1));",
    "multilineAFalse": "assertFalse(Shapes.multiline(0, 1));",
    "multilineBFalseAHigh": "assertTrue(Shapes.multiline(6, 0));",
    "multilineBothFalse": "assertFalse(Shapes.multiline(1, 0));",
    "boxBoth": "assertEquals(1, new Shapes.Box(1, 1).v);",
    "boxAFalse": "assertEquals(0, new Shapes.Box(0, 1).v);",
    "boxBFalse": "assertEquals(0, new Shapes.Box(1, 0).v);",
}

HEAD = """\
package demo;

import static org.junit.jupiter.api.Assertions.*;

import java.util.List;
import org.junit.jupiter.api.Test;

class {name} {{
"""


def make_test_class(
    name: str,
    cases: dict[str, str],
    *,
    drop: tuple[str, ...] = (),
    replace: dict[str, str] | None = None,
    req: dict[str, str] | None = None,
    extra: str = "",
) -> str:
    replace = replace or {}
    req = req or {}
    out = [HEAD.format(name=name)]
    for case, body in cases.items():
        if case in drop:
            continue
        out.append(
            f"    // vv: req:{req.get(case, 'REQ-1')}\n"
            f"    @Test\n"
            f"    void {case}() {{\n"
            f"        {replace.get(case, body)}\n"
            f"    }}\n"
        )
    out.append(extra)
    out.append("}\n")
    return "\n".join(out)


def rules_tests(
    drop: tuple[str, ...] = (),
    replace: dict[str, str] | None = None,
    req: dict[str, str] | None = None,
    extra: str = "",
) -> str:
    return make_test_class(
        "RulesTest", {**ALLOW_CASES, **PICK_CASES}, drop=drop, replace=replace, req=req, extra=extra
    )


def shapes_tests() -> str:
    return make_test_class("ShapesTest", SHAPE_CASES)


def write_project(
    root: Path,
    *,
    rules: str = RULES,
    tests: str | None = None,
    shapes: bool = False,
    extra: dict[str, str] | None = None,
    reqs: bool = True,
) -> Path:
    """Write the Maven project; returns the lock path (the lock sits at the project root)."""
    main = root / "src" / "main" / "java" / "demo"
    test = root / "src" / "test" / "java" / "demo"
    main.mkdir(parents=True, exist_ok=True)
    test.mkdir(parents=True, exist_ok=True)
    (root / "pom.xml").write_text(POM, encoding="utf-8")
    (main / "Rules.java").write_text(rules, encoding="utf-8")
    (test / "RulesTest.java").write_text(
        tests if tests is not None else rules_tests(), encoding="utf-8"
    )
    if shapes:
        (main / "Shapes.java").write_text(SHAPES, encoding="utf-8")
        (test / "ShapesTest.java").write_text(shapes_tests(), encoding="utf-8")
    for rel, text in (extra or {}).items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return write_lock(root, "java", reqs=reqs)


def write_lock(root: Path, language: str, *, reqs: bool = True) -> Path:
    scan = scan_path(root, root, languages=[language])
    analyses = [analyze_decision(d, Config()) for d in scan.decisions]
    req_map = {a.decision.id: ["REQ-1"] for a in analyses} if reqs else {}
    lock = build_lock(analyses, Config(), scope=[], requirement_ids=req_map)
    path = root / LOCK_FILENAME
    path.write_text(dumps(lock), encoding="utf-8")
    return path


def settings(language: str = "java", **overrides: object) -> TraceSettings:
    base = TraceSettings(language=language, flake_reruns=1)
    return base.with_overrides(**overrides)


def trace(
    root: Path, lock: Path, language: str = "java", **overrides: object
) -> tuple[Path, GateResult]:
    return trace_run(
        root,
        settings(language, **overrides),
        lock_path=lock,
        tool_version="test",
        config_path=None,
        log=lambda _m: None,
    )
