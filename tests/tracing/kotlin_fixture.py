"""Tiny invented Kotlin target projects with known decisions (Gradle + Kotlin JVM plugin + JUnit 5),
built in a temp dir, for the end to end tests of the Kotlin tracer (a real `gradle test`, the real
JUnit 5 extension, the real gate). Same shape as `jvm_fixture.py`, which supplies the helpers.

Needs a JDK, `gradle` on PATH (or a wrapper in the project), the Kotlin Gradle plugin and JUnit
Jupiter from a repository; a warm-up build on a tiny project says once per session whether that
works, and every end-to-end test skips with Gradle's own words when it does not.
"""

from __future__ import annotations

import functools
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from .jvm_fixture import _java_home_bin, trace, write_lock

KOTLIN = "2.1.21"
JUPITER = "5.11.4"

SETTINGS = 'rootProject.name = "demo"\n'
BUILD = f"""\
plugins {{ kotlin("jvm") version "{KOTLIN}" }}

repositories {{ mavenCentral() }}

dependencies {{
    testImplementation("org.junit.jupiter:junit-jupiter:{JUPITER}")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}}

tasks.test {{ useJUnitPlatform() }}
"""

PROBE_TEST = """\
package probe

import org.junit.jupiter.api.Test

class ProbeTest {
    @Test
    fun ok() {}
}
"""


@functools.cache
def gradle_skip_reason() -> str | None:
    """None when `gradle test` works on a tiny Kotlin + JUnit 5 project here, else why not."""
    if _java_home_bin() is None:
        return "no JDK (JAVA_HOME or java on PATH): the Kotlin tracer cannot run here"
    gradle = shutil.which("gradle")
    if gradle is None:
        return "gradle is not on PATH: the Kotlin tracer cannot run here"
    with tempfile.TemporaryDirectory(prefix="rr-gradle-probe-") as raw:
        root = Path(raw)
        (root / "settings.gradle.kts").write_text(SETTINGS, encoding="utf-8")
        (root / "build.gradle.kts").write_text(BUILD, encoding="utf-8")
        test = root / "src" / "test" / "kotlin" / "probe"
        test.mkdir(parents=True)
        (test / "ProbeTest.kt").write_text(PROBE_TEST, encoding="utf-8")
        done = subprocess.run(
            [gradle, "--no-daemon", "--console=plain", "-q", "test"],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=1500,
            check=False,
        )
        if done.returncode != 0:
            tail = " | ".join((done.stdout + done.stderr).strip().splitlines()[-4:])
            return f"`gradle test` does not work on a tiny Kotlin project here ({tail})"
    return None


@pytest.fixture(scope="session")
def gradle_ready() -> None:
    reason = gradle_skip_reason()
    if reason is not None:
        pytest.skip(reason)


requires_gradle = pytest.mark.usefixtures("gradle_ready")

RULES = """\
package demo

object Rules {
    fun allow(active: Boolean, admin: Boolean): String {
        if (active && admin) {
            return "yes"
        }
        return "no"
    }

    fun pick(a: Boolean, b: Boolean, c: Boolean): Int {
        if (a || (b && c)) {
            return 1
        }
        return 0
    }
}
"""

SHAPES = """\
package demo

object Shapes {
    fun tern(a: Boolean, b: Boolean): String = if (a && b) "both" else "no"

    fun both(a: Boolean, b: Boolean) = a && b

    fun branch(a: Boolean, b: Boolean): Int = when {
        a && b -> 2
        a || b -> 1
        else -> 0
    }

    fun loop(a: Int, limit: Int): Int {
        var n = 0
        while (n < a && n < limit) {
            n++
        }
        return n
    }

    fun countdown(n: Int, stop: Boolean): Int {
        var i = 0
        do {
            i++
        } while (i < n && !stop)
        return i
    }

    fun nullable(s: String?, f: Boolean): Boolean = s?.isEmpty() == false && f

    fun elvis(x: Int?, f: Boolean): Boolean = (x ?: 0) > 1 && f

    fun notCall(l: List<Int>, f: Boolean): Boolean = f && !l.isEmpty()

    fun sideEffect(next: () -> Boolean, other: Boolean): Boolean = next() && other

    fun merged(a: Int, flag: Boolean): String {
        val big = a > 10 && !flag
        val n = 3
        if (!big) {
            return "small"
        }
        return "big$n"
    }

    fun between(xs: List<Int>, lo: Int, hi: Int): Int = xs.filter { it > lo && it < hi }.size

    fun down(n: Int): Boolean = n <= 0 || down(n - 1) && n % 2 == 1

    fun multiline(
        a: Int,
        b: Int,
    ): Boolean =
        a > 0
            && (b > 0
                || a > 5)

    fun template(a: Boolean, b: Boolean): String = "<${a && b}>"

    class Box(val v: Int) {
        constructor(a: Int, b: Int) : this(if (a > 0 && b > 0) 1 else 0)
    }
}
"""

REFUSED = """\
package demo

object Refused {
    fun smart(x: Any?): Boolean = x is String && x.length > 1

    fun nonNull(s: String?): Int = if (s != null && s.length > 2) s.length else 0

    inline fun inl(a: Boolean, b: Boolean): Boolean = a && b

    suspend fun susp(a: Boolean, b: Boolean): Boolean = a && b

    tailrec fun tail(n: Int, acc: Boolean): Boolean = if (n <= 0 && acc) acc else tail(n - 1, acc)

    fun bits(a: Int, b: Int): Boolean = (a > 0) and (b > 0)

    fun chained(a: Int): Boolean {
        val x = a > 1 || a < -1
        val y = x && a != 0
        return y
    }

    fun late(a: Int, flag: Boolean): String {
        val big = a > 10 && !flag
        println("between")
        if (big) {
            return "big"
        }
        return "small"
    }

    const val K = true && false
}
"""

RULES_ID = "src/main/kotlin/demo/Rules.kt::Rules."
ALLOW_ID = RULES_ID + "allow::1"
PICK_ID = RULES_ID + "pick::1"
SHAPE_NAMES = {
    "tern": "Shapes.tern::1",
    "both": "Shapes.both::1",
    "branch1": "Shapes.branch::1",
    "branch2": "Shapes.branch::2",
    "loop": "Shapes.loop::1",
    "countdown": "Shapes.countdown::1",
    "nullable": "Shapes.nullable::1",
    "elvis": "Shapes.elvis::1",
    "notCall": "Shapes.notCall::1",
    "sideEffect": "Shapes.sideEffect::1",
    "merged": "Shapes.merged::1",
    "between": "Shapes.between::closure1",
    "down": "Shapes.down::1",
    "multiline": "Shapes.multiline::1",
    "template": "Shapes.template::1",
    "box": "Shapes.Box.<init>::1",
}
SHAPE_IDS = {k: f"src/main/kotlin/demo/Shapes.kt::{v}" for k, v in SHAPE_NAMES.items()}

ALLOW_CASES = {
    "allowBoth": 'assertEquals("yes", Rules.allow(true, true))',
    "allowInactive": 'assertEquals("no", Rules.allow(false, true))',
    "allowNotAdmin": 'assertEquals("no", Rules.allow(true, false))',
}
PICK_CASES = {
    "pickA": "assertEquals(1, Rules.pick(true, false, false))",
    "pickBandC": "assertEquals(1, Rules.pick(false, true, true))",
    "pickBonly": "assertEquals(0, Rules.pick(false, true, false))",
    "pickNone": "assertEquals(0, Rules.pick(false, false, false))",
}
SHAPE_CASES: dict[str, str] = {
    "ternBoth": 'assertEquals("both", Shapes.tern(true, true))',
    "ternAFalse": 'assertEquals("no", Shapes.tern(false, true))',
    "ternBFalse": 'assertEquals("no", Shapes.tern(true, false))',
    "bothBoth": "assertTrue(Shapes.both(true, true))",
    "bothAFalse": "assertFalse(Shapes.both(false, true))",
    "bothBFalse": "assertFalse(Shapes.both(true, false))",
    "branchBoth": "assertEquals(2, Shapes.branch(true, true))",
    "branchA": "assertEquals(1, Shapes.branch(true, false))",
    "branchB": "assertEquals(1, Shapes.branch(false, true))",
    "branchNone": "assertEquals(0, Shapes.branch(false, false))",
    "loopABound": "assertEquals(1, Shapes.loop(1, 5))",
    "loopLimitBound": "assertEquals(1, Shapes.loop(5, 1))",
    "countdownRuns": "assertEquals(3, Shapes.countdown(3, false))",
    "countdownStopped": "assertEquals(1, Shapes.countdown(3, true))",
    "nullableBoth": 'assertTrue(Shapes.nullable("x", true))',
    "nullableNull": "assertFalse(Shapes.nullable(null, true))",
    "nullableFalse": 'assertFalse(Shapes.nullable("x", false))',
    "elvisBoth": "assertTrue(Shapes.elvis(5, true))",
    "elvisNull": "assertFalse(Shapes.elvis(null, true))",
    "elvisFalse": "assertFalse(Shapes.elvis(5, false))",
    "notCallBoth": "assertTrue(Shapes.notCall(listOf(1), true))",
    "notCallEmpty": "assertFalse(Shapes.notCall(listOf(), true))",
    "notCallF": "assertFalse(Shapes.notCall(listOf(1), false))",
    "sideEffectOnce": (
        "var calls = 0; assertTrue(Shapes.sideEffect({ calls++; true }, true)); "
        "assertEquals(1, calls)"
    ),
    "sideEffectFirstFalse": (
        "var calls = 0; assertFalse(Shapes.sideEffect({ calls++; false }, true)); "
        "assertEquals(1, calls)"
    ),
    "sideEffectSecondFalse": (
        "var calls = 0; assertFalse(Shapes.sideEffect({ calls++; true }, false)); "
        "assertEquals(1, calls)"
    ),
    "mergedBig": 'assertEquals("big3", Shapes.merged(11, false))',
    "mergedSmall": 'assertEquals("small", Shapes.merged(5, false))',
    "mergedFlag": 'assertEquals("small", Shapes.merged(11, true))',
    "betweenBoth": "assertEquals(1, Shapes.between(listOf(1, 5, 9), 3, 8))",
    "betweenLow": "assertEquals(0, Shapes.between(listOf(1), 3, 8))",
    "betweenHigh": "assertEquals(0, Shapes.between(listOf(9), 3, 8))",
    "downZero": "assertTrue(Shapes.down(0))",
    "downOne": "assertTrue(Shapes.down(1))",
    "downTwo": "assertFalse(Shapes.down(2))",
    "downThree": "assertFalse(Shapes.down(3))",
    "multilineBoth": "assertTrue(Shapes.multiline(1, 1))",
    "multilineAFalse": "assertFalse(Shapes.multiline(0, 1))",
    "multilineBFalseAHigh": "assertTrue(Shapes.multiline(6, 0))",
    "multilineBothFalse": "assertFalse(Shapes.multiline(1, 0))",
    "templateBoth": 'assertEquals("<true>", Shapes.template(true, true))',
    "templateAFalse": 'assertEquals("<false>", Shapes.template(false, true))',
    "templateBFalse": 'assertEquals("<false>", Shapes.template(true, false))',
    "boxBoth": "assertEquals(1, Shapes.Box(1, 1).v)",
    "boxAFalse": "assertEquals(0, Shapes.Box(0, 1).v)",
    "boxBFalse": "assertEquals(0, Shapes.Box(1, 0).v)",
}

HEAD = """\
package demo

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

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
            f"    fun {case}() {{\n"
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
    refused: bool = False,
    extra: dict[str, str] | None = None,
    reqs: bool = True,
) -> Path:
    """Write the Gradle project; returns the lock path (the lock sits at the project root)."""
    main = root / "src" / "main" / "kotlin" / "demo"
    test = root / "src" / "test" / "kotlin" / "demo"
    main.mkdir(parents=True, exist_ok=True)
    test.mkdir(parents=True, exist_ok=True)
    (root / "settings.gradle.kts").write_text(SETTINGS, encoding="utf-8")
    (root / "build.gradle.kts").write_text(BUILD, encoding="utf-8")
    (main / "Rules.kt").write_text(rules, encoding="utf-8")
    (test / "RulesTest.kt").write_text(
        tests if tests is not None else rules_tests(), encoding="utf-8"
    )
    if shapes:
        (main / "Shapes.kt").write_text(SHAPES, encoding="utf-8")
        (test / "ShapesTest.kt").write_text(shapes_tests(), encoding="utf-8")
    if refused:
        (main / "Refused.kt").write_text(REFUSED, encoding="utf-8")
    for rel, text in (extra or {}).items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return write_lock(root, "kotlin", reqs=reqs)


__all__ = ["trace", "write_project", "requires_gradle", "gradle_ready"]
