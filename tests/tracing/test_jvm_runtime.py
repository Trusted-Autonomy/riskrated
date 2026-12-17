"""The JVM runtime (`Rr.java`, `RrExtension.java`) and the build-tool glue shared by the Java and
Kotlin tracers: pin, installation into the sandbox copy, reading test sources, selection syntax,
settings. Nothing here needs a JDK or a build tool.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from riskrated.errors import ConfigError
from riskrated.tracing import hookpin
from riskrated.tracing.config import TraceSettings
from riskrated.tracing.langs import _jvm as jvm
from riskrated.tracing.langs import java as java_tracer
from riskrated.tracing.proc import RunnerError

TEST_FILE = """\
package demo;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;

class AllowTest {
    // vv: req:REQ-1, req:REQ-2
    // mcdc: allow:A
    @Test
    void both() {}

    // riskrated_scaffold
    @Test
    @org.junit.jupiter.api.DisplayName("a (name)")
    void second() {
        // riskrated scaffold: not satisfying
    }

    @ParameterizedTest(
        name = "{0} (x)"
    )
    void table(int x) {}

    void helper() {}

    @Test
    void third() {}
}

class Other {
    @Test
    void lone() {}
}
"""


# --------------------------------------------------------------------------------------------
# Pin
# --------------------------------------------------------------------------------------------


def test_pinned_digest_matches_the_shipped_runtime() -> None:
    found = jvm.JVM_RUNTIME.digest(jvm.HOOK_SOURCE_DIR)
    assert found == jvm.PINNED_HOOK_DIGEST, (
        f"a jvm_runtime file changed; set PINNED_HOOK_DIGEST = {found!r} in "
        "src/riskrated/tracing/langs/_jvm.py once the change is reviewed"
    )


def test_a_modified_runtime_is_refused(tmp_path: Path) -> None:
    fake = tmp_path / "fake"
    shutil.copytree(jvm.HOOK_SOURCE_DIR, fake)
    (fake / "Rr.java").write_text("// tampered\n", encoding="utf-8")
    artifact = hookpin.RuntimeArtifact(fake, jvm.HOOK_FILES, jvm.PINNED_HOOK_DIGEST)
    with pytest.raises(hookpin.HookPinError, match="pinned digest"):
        artifact.install(tmp_path / "dest")


def test_the_runtime_names_the_environment_the_tracer_sets() -> None:
    source = (jvm.HOOK_SOURCE_DIR / "Rr.java").read_text(encoding="utf-8")
    for name in (
        "RR_TRACE_MODE",
        "RR_TRACE_RUN_ID",
        "RR_TRACE_ROLE",
        "RR_TRACE_DIR",
        "RR_TRACE_TRACER_ID",
        "RR_TRACE_RUNTIME_DIR",
        "RR_TRACE_PLAN_HASH",
        "RR_TRACE_PLAN",
        "RR_JVM_TESTS",
    ):
        assert f'"{name}"' in source, name
    assert "package rrtrace;" in source


def test_the_tracer_is_discovered() -> None:
    from riskrated.tracing import tracers

    assert tracers.get("java") is java_tracer.TRACER
    assert java_tracer.TRACER.runtime is jvm.JVM_RUNTIME


# --------------------------------------------------------------------------------------------
# Installation into the sandbox copy
# --------------------------------------------------------------------------------------------


def make_module(root: Path, *, tests: bool = True) -> None:
    (root / "src" / "main" / "java" / "demo").mkdir(parents=True)
    (root / "src" / "main" / "java" / "demo" / "A.java").write_text(
        "package demo; class A {}\n", encoding="utf-8"
    )
    if tests:
        (root / "src" / "test" / "java" / "demo").mkdir(parents=True)


def test_install_puts_the_runtime_in_every_module_and_is_idempotent(tmp_path: Path) -> None:
    make_module(tmp_path)
    make_module(tmp_path / "core", tests=False)
    make_module(tmp_path / "app")
    modules = jvm.install_runtime(tmp_path, jvm.HOOK_SOURCE_DIR, ["core/src/main/java/demo/A.java"])
    assert sorted(m.relative_to(tmp_path).as_posix() for m in modules) == [".", "app", "core"]
    for rel in ("", "core/", "app/"):
        assert (tmp_path / rel / "src/main/java/rrtrace/Rr.java").is_file()
    assert (tmp_path / "app/src/test/java/rrtrace/RrExtension.java").is_file()
    assert not (tmp_path / "core/src/test").exists()  # no tests there: nothing to extend
    service = tmp_path / "src/test/resources" / jvm.SERVICE_FILE
    assert service.read_text(encoding="utf-8") == "rrtrace.RrExtension\n"
    before = sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*") if p.is_file())
    jvm.install_runtime(tmp_path, jvm.HOOK_SOURCE_DIR, [])
    after = sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*") if p.is_file())
    assert before == after
    assert service.read_text(encoding="utf-8") == "rrtrace.RrExtension\n"


def test_install_keeps_an_existing_service_file_entry(tmp_path: Path) -> None:
    make_module(tmp_path)
    service = tmp_path / "src/test/resources" / jvm.SERVICE_FILE
    service.parent.mkdir(parents=True)
    service.write_text("demo.Mine", encoding="utf-8")
    jvm.install_runtime(tmp_path, jvm.HOOK_SOURCE_DIR, [])
    assert service.read_text(encoding="utf-8").splitlines() == ["demo.Mine", "rrtrace.RrExtension"]


def test_install_refuses_a_foreign_file_in_the_reserved_package(tmp_path: Path) -> None:
    make_module(tmp_path)
    pkg = tmp_path / "src/main/java/rrtrace"
    pkg.mkdir()
    (pkg / "Mine.java").write_text("package rrtrace; class Mine {}\n", encoding="utf-8")
    with pytest.raises(RunnerError, match="reserved for the trace runtime"):
        jvm.install_runtime(tmp_path, jvm.HOOK_SOURCE_DIR, [])


def test_install_refuses_a_source_outside_a_module_layout(tmp_path: Path) -> None:
    make_module(tmp_path)
    with pytest.raises(RunnerError, match="cannot place the trace runtime"):
        jvm.install_runtime(tmp_path, jvm.HOOK_SOURCE_DIR, ["lib/A.java"])


def test_module_of() -> None:
    assert jvm.module_of("src/main/java/demo/A.java") == ""
    assert jvm.module_of("core/api/src/main/kotlin/x/A.kt") == "core/api"
    assert jvm.module_of("src/test/java/A.java") == ""
    assert jvm.module_of("demo/A.java") is None


# --------------------------------------------------------------------------------------------
# Reading the test sources
# --------------------------------------------------------------------------------------------


def test_the_scan_reads_tests_tags_and_markers() -> None:
    classes, methods = jvm._scan_file(TEST_FILE)
    assert classes == ["demo.AllowTest", "demo.Other"]
    by_name = {m.method: m for m in methods}
    assert set(by_name) == {"both", "second", "table", "third", "lone"}  # `helper` is no test
    assert by_name["both"].req == ["REQ-1", "REQ-2"] and by_name["both"].mcdc == ["allow:A"]
    assert by_name["second"].marker and by_name["second"].sentinel
    assert not by_name["second"].req  # tags do not leak across methods
    assert not by_name["third"].marker and not by_name["third"].sentinel
    assert by_name["lone"].top_class == "demo.Other"


def test_the_scan_reads_kotlin_backtick_names() -> None:
    text = (
        "package demo\n\nimport org.junit.jupiter.api.Test\n\nclass KTest {\n"
        "    // vv: req:R1\n    @Test\n    fun `both true`() {}\n}\n"
    )
    _classes, methods = jvm._scan_file(text)
    assert [(m.method, m.req) for m in methods] == [("both true", ["R1"])]


def test_the_tsv_has_one_row_per_class_and_test() -> None:
    classes, methods = jvm._scan_file(TEST_FILE)
    sources = jvm.TestSources(
        {c: "src/test/java/demo/AllowTest.java" for c in classes}, methods, 1, []
    )
    rows = jvm._tsv(sources).splitlines()
    assert rows[0] == "C\tdemo.AllowTest\tsrc/test/java/demo/AllowTest.java"
    assert "M\tdemo.AllowTest\tboth\tREQ-1\x1fREQ-2\tallow:A\t0\t0" in rows
    assert "M\tdemo.AllowTest\tsecond\t\t\t1\t1" in rows


@pytest.mark.parametrize(
    ("imports", "reason"),
    [
        ("import org.junit.Test;", "uses JUnit 4"),
        ("import static org.junit.Assert.assertTrue;", "uses JUnit 4"),
        ("import org.testng.annotations.Test;", "uses TestNG"),
    ],
)
def test_other_frameworks_are_refused_with_their_name(
    tmp_path: Path, imports: str, reason: str
) -> None:
    make_module(tmp_path)
    (tmp_path / "src/test/java/demo/OldTest.java").write_text(
        f"package demo;\n{imports}\nclass OldTest {{ @Test public void t() {{}} }}\n",
        encoding="utf-8",
    )
    modules = list(jvm._walk_modules(tmp_path))
    sources = jvm.scan_tests(tmp_path, modules)
    assert len(sources.refused) == 1 and reason in sources.refused[0]
    assert "OldTest.java" in sources.refused[0]


def test_jupiter_and_platform_imports_are_not_mistaken_for_junit_4(tmp_path: Path) -> None:
    make_module(tmp_path)
    (tmp_path / "src/test/java/demo/ATest.java").write_text(
        "package demo;\nimport org.junit.jupiter.api.Test;\nimport org.junit.platform.suite.api.Suite;\n"  # noqa: E501
        "class ATest { @Test void t() {} }\n",
        encoding="utf-8",
    )
    sources = jvm.scan_tests(tmp_path, list(jvm._walk_modules(tmp_path)))
    assert sources.refused == [] and sources.jupiter == 1


def test_a_project_without_jupiter_tests_is_refused_by_name(tmp_path: Path) -> None:
    make_module(tmp_path)
    with pytest.raises(RunnerError, match="no JUnit Jupiter test sources"):
        java_tracer.TRACER._prepare(tmp_path, jvm.HOOK_SOURCE_DIR, [])


# --------------------------------------------------------------------------------------------
# Selection, ids, reports
# --------------------------------------------------------------------------------------------


def test_selection_names_each_class_and_method_once() -> None:
    ids = [
        "demo.AllowTest::both()",
        "demo.AllowTest::table(int)::#1",
        "demo.AllowTest::table(int)::#2",
        "demo.Outer$Inner::deep()",
    ]
    assert jvm._maven_selection(ids) == [
        "-Dtest=demo.AllowTest#both,demo.AllowTest#table,demo.Outer$Inner#deep"
    ]
    assert jvm._gradle_selection(ids[:1]) == ["--tests", "demo.AllowTest.both"]
    assert jvm._maven_selection([]) == []


def test_executed_means_something_ran() -> None:
    assert jvm._executed({"setup": "passed", "call": "passed", "teardown": "passed"})
    assert not jvm._executed({"setup": "skipped", "call": "skipped", "teardown": "skipped"})


# --------------------------------------------------------------------------------------------
# Settings and build detection
# --------------------------------------------------------------------------------------------


def java_settings(**options: object) -> TraceSettings:
    return TraceSettings(language="java", options={"java": dict(options)})


def test_unknown_option_is_a_config_error() -> None:
    with pytest.raises(ConfigError, match="unknown key"):
        java_tracer.TRACER.validate_settings(java_settings(cargo="x"))


@pytest.mark.parametrize("arg", ["-Dtest=Foo", "--tests", "-DskipTests", "-x"])
def test_test_selecting_arguments_are_refused(arg: str) -> None:
    with pytest.raises(ConfigError, match="selects or skips tests"):
        java_tracer.TRACER.validate_settings(java_settings(args=[arg]))
    with pytest.raises(ConfigError, match="selects or skips tests"):
        java_tracer.TRACER.validate_settings(TraceSettings(language="java", test_args=(arg,)))


def test_option_types_are_checked() -> None:
    with pytest.raises(ConfigError, match='must be "auto"'):
        java_tracer.TRACER.validate_settings(java_settings(build="ant"))
    with pytest.raises(ConfigError, match="offline"):
        java_tracer.TRACER.validate_settings(java_settings(offline="yes"))
    with pytest.raises(ConfigError, match="args"):
        java_tracer.TRACER.validate_settings(java_settings(args="-q"))


def test_a_missing_jdk_is_a_config_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("JAVA_HOME", raising=False)
    monkeypatch.setenv("PATH", "")
    with pytest.raises(ConfigError, match="no JDK found"):
        java_tracer.TRACER.validate_settings(java_settings())


def test_build_detection_is_explicit_about_ambiguity_and_absence(tmp_path: Path) -> None:
    with pytest.raises(RunnerError, match="no pom.xml"):
        jvm._detect_build(tmp_path, {})
    (tmp_path / "pom.xml").write_text("<project/>", encoding="utf-8")
    (tmp_path / "build.gradle").write_text("", encoding="utf-8")
    with pytest.raises(RunnerError, match="both a pom.xml and a Gradle build"):
        jvm._detect_build(tmp_path, {})
    assert jvm._detect_build(tmp_path, {"build": "maven", "executable": "mymvn"}) == jvm.BuildTool(
        "maven", "mymvn"
    )


def test_a_wrapper_in_the_project_is_preferred_and_a_missing_tool_is_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "pom.xml").write_text("<project/>", encoding="utf-8")
    monkeypatch.setenv("PATH", "")
    with pytest.raises(RunnerError, match="mvn was not found on PATH"):
        jvm._detect_build(tmp_path, {})
    (tmp_path / "mvnw").write_text("#!/bin/sh\n", encoding="utf-8")
    assert jvm._detect_build(tmp_path, {}) == jvm.BuildTool("maven", str(tmp_path / "mvnw"))


def test_portable_settings_drop_absolute_executables(tmp_path: Path) -> None:
    s = java_settings(executable=str(tmp_path / "tools" / "mvn"))
    out = java_tracer.TRACER.portable_settings(s, tmp_path)
    assert out["options"]["java"]["executable"] == "tools/mvn"
    other = java_tracer.TRACER.portable_settings(s, tmp_path / "elsewhere")
    assert other["options"]["java"]["executable"] == "mvn"


def test_commands_never_select_tests_unless_asked_and_name_the_build_tool_flags(
    tmp_path: Path,
) -> None:
    mvn = jvm.BuildTool("maven", "mvn")
    full = java_tracer.TRACER._command(
        mvn, {"offline": True, "args": ["-q"]}, None, None, ["-pl", "app"]
    )
    assert full[0] == "mvn" and "-o" in full and "-Dtest" not in " ".join(full)
    assert full[full.index("test") + 1 :] == ["-pl", "app"]
    rerun = java_tracer.TRACER._command(mvn, {}, ["demo.ATest::t()"], None, [])
    assert rerun[-1] == "-Dtest=demo.ATest#t"
    gradle = java_tracer.TRACER._command(
        jvm.BuildTool("gradle", "gradle"), {}, ["demo.ATest::t()"], tmp_path / "init.gradle", []
    )
    assert gradle[:3] == ["gradle", "--no-daemon", "--console=plain"]
    assert gradle[-2:] == ["--tests", "demo.ATest.t"] and "cleanTest" in gradle


def test_the_jupiter_autodetection_property_is_appended_not_replaced(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("JAVA_TOOL_OPTIONS", "-Xmx512m")
    env = java_tracer.TRACER._env({"RR_TRACE_MODE": "trace"})
    assert env["JAVA_TOOL_OPTIONS"] == f"-Xmx512m {jvm.AUTODETECT}"
    assert env["RR_TRACE_TRACER_ID"] == java_tracer.TRACER_ID and env["RR_TRACE_MODE"] == "trace"
