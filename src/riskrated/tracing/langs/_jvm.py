"""What the Java and Kotlin tracers share: the pinned JVM runtime, the Maven / Gradle runner and the
JSON-lines plumbing. Not a tracer itself (the leading underscore keeps `tracers.py` from
loading it);
`langs/java.py` and `langs/kotlin.py` add the source rewriter and subclass `JvmTracer`.

* **Runtime.** Two plain Java files, `jvm_runtime/Rr.java` (the probes and the evidence writer) and
  `jvm_runtime/RrExtension.java` (a JUnit Jupiter extension that names the current test and reports
  each test's outcome per phase), pinned by SHA-256 below. They are copied into the *sandbox copy*
  of the project as ordinary sources (`<module>/src/main/java/rrtrace/Rr.java`, the extension under
  `src/test/java/rrtrace/` with a `META-INF/services` entry), so Maven or Gradle compiles them with
  the project and no build file is edited. The plain run gets the same files, so the two runs
  differ in the instrumented sources only. Jupiter finds the extension by auto-detection, which the
  tracer enables with a system property in `JAVA_TOOL_OPTIONS`.
* **Run.** `mvn test` or `gradle test` in the sandbox copy. Every forked test JVM inherits the
  `RR_TRACE_*` environment and writes its own `process-<role>-jvm-<pid>.jsonl`; a small controller
  file from this process records the build tool's exit status and the instrumented files' digests.
* **Collect.** The shared JSON-lines collector (`riskrated.tracing.jsonl`).

See docs/languages.md (sections "Java" and "Kotlin") and docs/tracing-a-new-language.md.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from riskrated.decisions.ir import Decision
from riskrated.errors import ConfigError
from riskrated.tracing import evidence as ev
from riskrated.tracing import jsonl
from riskrated.tracing.config import TraceSettings
from riskrated.tracing.folding import Folding
from riskrated.tracing.hookpin import RuntimeArtifact
from riskrated.tracing.plan import DecisionPlan, PosTree, RewriteResult, Untraceable
from riskrated.tracing.proc import RunnerError, run_process
from riskrated.tracing.seam import (
    MODE_PLAIN,
    MODE_TRACE,
    MUTANT_ERROR,
    MUTANT_KILLED,
    MUTANT_SURVIVED,
    MutantOutcome,
    MutantRequest,
    RunOutcome,
    RunRequest,
    TracerBase,
    trace_env,
)

HOOK_SOURCE_DIR = Path(__file__).resolve().parent.parent / "jvm_runtime"
HOOK_FILES = ("Rr.java", "RrExtension.java")

# SHA-256 over, for each file in HOOK_FILES: name, NUL, bytes, NUL (the algorithm of
# `RuntimeArtifact.digest`, repeated by the runtime itself as its `runtime_version`).
# `tests/tracing/test_jvm_runtime.py` fails when a runtime file changes without this pin being
# updated; the failure message prints the new value.
PINNED_HOOK_DIGEST = "150e12842e4a1e85668ed209916dae3a2eab8cef99bbe8b9a0fe4f17d428405c"

JVM_RUNTIME = RuntimeArtifact(HOOK_SOURCE_DIR, HOOK_FILES, PINNED_HOOK_DIGEST)

RUNTIME_NAME = "rrtrace"  # the one package the rewritten source calls; a source may not mention it
PROBE = f"{RUNTIME_NAME}.Rr"

SERVICE_FILE = "META-INF/services/org.junit.jupiter.api.extension.Extension"
AUTODETECT = "-Djunit.jupiter.extensions.autodetection.enabled=true"
_SKIP_DIRS = frozenset({".git", "target", "build", ".gradle", ".idea", "out", "node_modules"})
_BUILD_KEYS = frozenset({"build", "executable", "offline", "args"})
_FORBIDDEN_ARGS = ("-Dtest", "--tests", "-DskipTests", "-Dmaven.test.skip", "-x", "--exclude-task")
_BUILD_FILES = (
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "settings.gradle",
    "settings.gradle.kts",
    "gradle.properties",
    "gradle/libs.versions.toml",
    "gradle/wrapper/gradle-wrapper.properties",
    ".mvn/maven.config",
    ".mvn/jvm.config",
    ".mvn/extensions.xml",
)
_MODULE_BUILD_FILES = ("pom.xml", "build.gradle", "build.gradle.kts")
_SOURCE_PATH = re.compile(r"^(?:(?P<root>.*)/)?src/(?P<set>main|test)/(?P<lang>java|kotlin)/")
_JUNIT4 = re.compile(
    r"^\s*import\s+(?:static\s+)?org\.junit\.(?!jupiter\b|platform\b)", re.MULTILINE
)
_TESTNG = re.compile(r"^\s*import\s+org\.testng\.", re.MULTILINE)
_JUPITER = re.compile(r"^\s*import\s+(?:static\s+)?org\.junit\.jupiter\.", re.MULTILINE)
_SENTINEL = "riskrated scaffold: not satisfying"
_REQ = re.compile(r"^req:([A-Za-z0-9][A-Za-z0-9._-]*)$")
_TEST_ANNOTATIONS = frozenset(
    {"Test", "ParameterizedTest", "RepeatedTest", "TestTemplate", "TestFactory"}
)
_ANNOTATION = re.compile(r"@([A-Za-z_][\w.]*)")
_JAVA_METHOD = re.compile(r"\bvoid\s+([A-Za-z_$][\w$]*)\s*\(")
_KOTLIN_METHOD = re.compile(r"\bfun\s+(?:<[^>]*>\s*)?(?:`([^`]+)`|([A-Za-z_][\w]*))\s*\(")
_TOP_TYPE = re.compile(
    r"^(?:(?:public|private|protected|internal|abstract|final|open|sealed|static|data|inline|"
    r"value|annotation|enum|fun)\s+)*(?:class|interface|object|record)\s+([A-Za-z_$][\w$]*)"
)
_PACKAGE = re.compile(r"^\s*package\s+([\w.]+)")
_STRING = re.compile(r'"(?:\\.|[^"\\])*"')


# --------------------------------------------------------------------------------------------
# Splicing text into a file by byte offset (shared by both rewriters)
# --------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Wrap:
    start: int
    end: int
    open: str
    close: str
    rank: int  # equal ranges: the lower rank is the outer wrap


def apply_wraps(data: bytes, wraps: Sequence[Wrap]) -> bytes:
    """Insert every wrap's text before `start` and after `end`, properly nested. At one offset the
    closers come first (innermost first), then the openers (outermost first). Never adds a newline
    of its own, so line numbers do not move."""
    inserts: dict[int, list[tuple[tuple[int, ...], str]]] = {}
    for w in wraps:
        inserts.setdefault(w.end, []).append(((0, -w.start, -w.rank), w.close))
        inserts.setdefault(w.start, []).append(((1, -w.end, w.rank), w.open))
    out = bytearray()
    last = 0
    for offset in sorted(inserts):
        out += data[last:offset]
        for _, text in sorted(inserts[offset], key=lambda item: item[0]):
            out += text.encode("utf-8")
        last = offset
    out += data[last:]
    return bytes(out)


def split_bom(source: str) -> tuple[str, str]:
    return ("\ufeff", source[1:]) if source.startswith("\ufeff") else ("", source)


# --------------------------------------------------------------------------------------------
# The rewrite common to both languages
# --------------------------------------------------------------------------------------------


@dataclass(slots=True)
class Located:
    """One decision found in a parsed file: its node, its leaves (in evaluation order), the
    operand tree and, per leaf position, the lock's condition id."""

    decision: Decision
    node: Any
    leaves: list[Any]
    tree: PosTree
    cond_of_pos: list[str]
    fold: Folding
    negate: bool = False


@dataclass(frozen=True, slots=True)
class Syntax:
    """What differs between the languages: parsing, finding one decision, and the two structural
    self-checks. `parse` returns an object with `.text(node)`."""

    parse: Callable[[bytes, str], Any]
    locate: Callable[[Any, Decision], Located]
    token_stream: Callable[[Any, bool], list[str]]
    census: Callable[[Any], list[tuple[str, str, str]]]
    context: str
    # a leaf the probe call needs parentheses around (Kotlin: `!late` must not become
    # `!rrtrace.Rr.c(..)`, which the grammar reads as a negated package name)
    paren_leaf: Callable[[Any, Any], bool] = lambda src, leaf: False
    # the text that negates a leaf in a mutant (Kotlin: `!!` is a token, so `!late` needs `(!(..))`)
    negate: tuple[str, str] = ("!(", ")")


def _expected_census(
    plans: Sequence[DecisionPlan], negates: Mapping[int, bool]
) -> list[tuple[str, str, str]]:
    out: list[tuple[str, str, str]] = []
    for plan in plans:
        out.append(("s", str(plan.k), ""))
        out.append(("n" if negates[plan.k] else "e", f"{PROBE}.s({plan.k})", ""))
        out.extend(("c", str(plan.k), str(leaf.pos)) for leaf in plan.leaves)
    return out


def rewrite_with(
    syntax: Syntax,
    source: str,
    decisions: Sequence[Decision],
    k_of: Mapping[str, int],
    *,
    mutation: tuple[str, str] | None = None,
) -> RewriteResult:
    """Instrument `decisions` (all from this file) or, with `mutation=(decision id, condition id)`,
    produce a mutant that negates one condition and carries no probes. Every rewrite is parsed
    again, its probes are removed structurally and the syntax must equal the original's."""
    if RUNTIME_NAME in source:
        raise Untraceable(f"source already mentions the reserved name {RUNTIME_NAME}")
    result = RewriteResult(source=source)
    if not decisions:
        return result
    bom, text = split_bom(source)
    data = text.encode("utf-8")
    src = syntax.parse(data, decisions[0].path)

    wraps: list[Wrap] = []
    negates: dict[int, bool] = {}
    for decision in sorted(decisions, key=lambda d: (d.span.start_line, d.span.start_col)):
        if mutation is not None and decision.id != mutation[0]:
            continue
        try:
            loc = syntax.locate(src, decision)
        except Untraceable as exc:
            if mutation is not None:
                raise
            result.untraceable[decision.id] = str(exc)
            continue
        if mutation is not None:
            positions = [p for p, c in enumerate(loc.cond_of_pos) if c == mutation[1]]
            if not positions:
                raise Untraceable(
                    f"decision {decision.id} has no condition {mutation[1]!r} to mutate"
                )
            for p in positions:
                leaf = loc.leaves[p]
                wraps.append(Wrap(leaf.start_byte, leaf.end_byte, *syntax.negate, 0))
            continue
        k = k_of[decision.id]
        negates[k] = loc.negate
        end_call = "n" if loc.negate else "e"
        node = loc.node
        wraps.append(
            Wrap(node.start_byte, node.end_byte, f"{PROBE}.{end_call}({PROBE}.s({k}), ", ")", 1)
        )
        for p, leaf in enumerate(loc.leaves):
            open_, close = f"{PROBE}.c({k}, {p}, ", ")"
            if syntax.paren_leaf(src, leaf):
                open_, close = f"({open_}", f"{close})"
            wraps.append(Wrap(leaf.start_byte, leaf.end_byte, open_, close, 0))
        result.plans.append(
            DecisionPlan(
                k=k,
                decision_id=decision.id,
                path=decision.path,
                source_hash=decision.source_hash,
                context=syntax.context,
                leaves=tuple(
                    loc.fold.leaf(p, loc.cond_of_pos[p], " ".join(src.text(leaf).split()))
                    for p, leaf in enumerate(loc.leaves)
                ),
                tree=loc.tree,
                line_start=node.start_point[0] + 1,
                line_end=node.end_point[0] + 1,
            )
        )
    if not wraps:
        return result

    new_data = apply_wraps(data, wraps)
    try:
        new_src = syntax.parse(new_data, decisions[0].path)
    except Untraceable as exc:
        raise Untraceable(f"rewritten source does not parse: {exc}") from exc
    if mutation is None:
        if syntax.token_stream(new_src, True) != syntax.token_stream(src, False):
            raise Untraceable(
                "structural check failed: removing the probes from the rewritten file does not "
                "give back the original syntax tree"
            )
        if sorted(syntax.census(new_src)) != sorted(_expected_census(result.plans, negates)):
            raise Untraceable(
                "structural check failed: the probe calls in the rewritten file are not exactly "
                "the ones the plan lists"
            )
    result.source = bom + new_data.decode("utf-8")
    return result


# --------------------------------------------------------------------------------------------
# The project: build tool, modules, where the runtime goes
# --------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class BuildTool:
    kind: str  # "maven" | "gradle"
    executable: str


def _options(settings: TraceSettings, language: str) -> Mapping[str, Any]:
    return settings.options.get(language, {})


def _java_binary() -> str | None:
    home = os.environ.get("JAVA_HOME")
    if home:
        candidate = Path(home) / "bin" / "java"
        if candidate.is_file():
            return str(candidate)
    return shutil.which("java")


def _base_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("RR_TRACE_", "RR_JVM_"))}
    env["NO_COLOR"] = "1"
    return env


def _detect_build(sandbox: Path, options: Mapping[str, Any]) -> BuildTool:
    kind = str(options.get("build", "auto"))
    maven = (sandbox / "pom.xml").is_file()
    gradle = any(
        (sandbox / n).is_file()
        for n in ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts")
    )
    if kind == "auto":
        if maven and gradle:
            raise RunnerError(
                "the project has both a pom.xml and a Gradle build: set "
                '[tracing.options.<language>].build to "maven" or "gradle"'
            )
        if not maven and not gradle:
            raise RunnerError(
                "no pom.xml, build.gradle(.kts) or settings.gradle(.kts) at the project root: "
                "the JVM tracers run `mvn test` or `gradle test` there (multi-module builds need "
                "the root build file)"
            )
        kind = "maven" if maven else "gradle"
    configured = options.get("executable")
    if configured:
        return BuildTool(kind, str(configured))
    wrapper = sandbox / ("mvnw" if kind == "maven" else "gradlew")
    if wrapper.is_file():
        return BuildTool(kind, str(wrapper))
    found = shutil.which("mvn" if kind == "maven" else "gradle")
    if found is None:
        raise RunnerError(
            f"{'mvn' if kind == 'maven' else 'gradle'} was not found on PATH (and the project has "
            f"no wrapper): install it or set [tracing.options.<language>].executable"
        )
    return BuildTool(kind, found)


def _walk_modules(root: Path) -> Iterator[Path]:
    """Every directory that has `src/main` or `src/test`, outermost first."""
    for current, dirs, _ in os.walk(root):
        here = Path(current)
        if (here / "src" / "main").is_dir() or (here / "src" / "test").is_dir():
            yield here
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS and d != "src")


def module_of(rel: str) -> str | None:
    """The module directory (POSIX, "" for the root) a source path belongs to, else None."""
    m = _SOURCE_PATH.match(rel)
    return None if m is None else (m.group("root") or "")


def _write_if_different(path: Path, data: bytes) -> None:
    if path.is_file() and path.read_bytes() == data:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def install_runtime(sandbox: Path, runtime_dir: Path, instrumented: Sequence[str]) -> list[Path]:
    """Put the runtime into the sandbox copy: `Rr.java` in the main source set of every module
    (the instrumented code and the tests both see it), the extension and its ServiceLoader entry in
    the test source set of every module that has tests. Idempotent. Returns the modules."""
    modules = list(_walk_modules(sandbox))
    have = {m.relative_to(sandbox).as_posix() for m in modules}
    have = {"" if h == "." else h for h in have}
    for rel in instrumented:
        owner = module_of(rel)
        if owner is None:
            raise RunnerError(
                f"cannot place the trace runtime for {rel}: it is not under "
                "<module>/src/main|test/java|kotlin/"
            )
        if owner not in have:
            raise RunnerError(f"cannot find the module of {rel}")
    rr = (runtime_dir / "Rr.java").read_bytes()
    ext = (runtime_dir / "RrExtension.java").read_bytes()
    for module in modules:
        main = module / "src" / "main" / "java" / RUNTIME_NAME
        test = module / "src" / "test" / "java" / RUNTIME_NAME
        for stale in (main, test):
            for existing in stale.glob("*.java") if stale.is_dir() else ():
                if existing.name not in HOOK_FILES:
                    raise RunnerError(
                        f"{existing.relative_to(sandbox).as_posix()} exists: the package "
                        f"{RUNTIME_NAME} is reserved for the trace runtime"
                    )
        _write_if_different(main / "Rr.java", rr)
        if (module / "src" / "test").is_dir():
            _write_if_different(test / "RrExtension.java", ext)
            service = module / "src" / "test" / "resources" / SERVICE_FILE
            entry = f"{RUNTIME_NAME}.RrExtension\n"
            current = service.read_text(encoding="utf-8") if service.is_file() else ""
            if entry.strip() not in current.splitlines():
                service.parent.mkdir(parents=True, exist_ok=True)
                service.write_text(
                    current + ("" if current.endswith("\n") or not current else "\n") + entry,
                    encoding="utf-8",
                )
    return modules


def _runtime_intact(sandbox: Path, modules: Sequence[Path], runtime_dir: Path) -> bool:
    for module in modules:
        main = module / "src" / "main" / "java" / RUNTIME_NAME / "Rr.java"
        ext = module / "src" / "test" / "java" / RUNTIME_NAME / "RrExtension.java"
        if not main.is_file() or main.read_bytes() != (runtime_dir / "Rr.java").read_bytes():
            return False
        if (module / "src" / "test").is_dir() and (
            not ext.is_file() or ext.read_bytes() != (runtime_dir / "RrExtension.java").read_bytes()
        ):
            return False
    return True


# --------------------------------------------------------------------------------------------
# Reading the test sources: which tests exist, their tags, and which frameworks are refused
# --------------------------------------------------------------------------------------------


@dataclass(slots=True)
class _TestMethod:
    top_class: str
    method: str
    req: list[str]
    mcdc: list[str]
    marker: bool
    sentinel: bool = False


def _depth(line: str) -> int:
    text = _STRING.sub('""', line)
    return text.count("(") - text.count(")")


def _scan_file(text: str) -> tuple[list[str], list[_TestMethod]]:
    """(top-level class names as `package.Name`, test methods) of one Java or Kotlin test file.
    A test method is a `void` / `fun` that carries a Jupiter test annotation; the tags are the `//`
    comment lines directly above it (blank lines, comments and annotations only in between)."""
    lines = text.split("\n")
    package = ""
    classes: list[str] = []
    methods: list[_TestMethod] = []
    current = ""
    req: list[str] = []
    mcdc: list[str] = []
    marker = False
    is_test = False
    in_block = False
    carry = 0
    starts: list[int] = []
    for number, raw in enumerate(lines):
        line = raw.strip()
        if carry > 0:  # the arguments of an annotation that started on an earlier line
            carry += _depth(line)
            continue
        if in_block:
            if "*/" in line:
                in_block = False
            continue
        if line == "":
            continue
        if line.startswith("/*"):
            in_block = "*/" not in line
            continue
        if line.startswith("//"):
            body = line[2:].strip()
            if body.startswith("vv:"):
                for item in body[3:].split(","):
                    m = _REQ.match(item.strip())
                    if m and m.group(1) not in req:
                        req.append(m.group(1))
            elif body.startswith("mcdc:"):
                mcdc.append(body[5:].strip())
            elif body.startswith("riskrated_scaffold"):
                marker = True
            continue
        pm = _PACKAGE.match(raw)
        if pm:
            package = pm.group(1)
            continue
        tm = _TOP_TYPE.match(raw)
        if tm:
            current = f"{package}.{tm.group(1)}" if package else tm.group(1)
            classes.append(current)
            req, mcdc, marker, is_test = [], [], False, False
            continue
        names = {a.rsplit(".", 1)[-1] for a in _ANNOTATION.findall(_STRING.sub('""', line))}
        if names & _TEST_ANNOTATIONS:
            is_test = True
        mm = _JAVA_METHOD.search(line) or _KOTLIN_METHOD.search(line)
        if mm is not None:
            if is_test:
                name = next(g for g in mm.groups() if g)
                methods.append(_TestMethod(current, name, list(req), list(mcdc), marker))
                starts.append(number)
            req, mcdc, marker, is_test = [], [], False, False
            continue
        if line.startswith("@"):
            carry = max(0, _depth(line))
            continue
        req, mcdc, marker, is_test = [], [], False, False
    for index, method in enumerate(methods):
        end = starts[index + 1] if index + 1 < len(methods) else len(lines)
        method.sentinel = any(_SENTINEL in line for line in lines[starts[index] : end])
    return classes, methods


@dataclass(slots=True)
class TestSources:
    classes: dict[str, str]  # top-level class (`package.Name`) -> file, sandbox-relative
    methods: list[_TestMethod]
    jupiter: int
    refused: list[str]  # a reason per unsupported framework file


def scan_tests(sandbox: Path, modules: Sequence[Path]) -> TestSources:
    out = TestSources({}, [], 0, [])
    for module in modules:
        for lang in ("java", "kotlin"):
            base = module / "src" / "test" / lang
            if not base.is_dir():
                continue
            for path in sorted(base.rglob("*")):
                if path.suffix not in (".java", ".kt") or RUNTIME_NAME in path.parts:
                    continue
                rel = path.relative_to(sandbox).as_posix()
                try:
                    text = path.read_text(encoding="utf-8")
                except (OSError, UnicodeDecodeError):
                    continue
                if _JUNIT4.search(text):
                    out.refused.append(
                        f"{rel} uses JUnit 4 (org.junit.*): only JUnit Jupiter (5.5 or newer) is "
                        "supported; JUnit 4 tests would run without being attributed to a test"
                    )
                if _TESTNG.search(text):
                    out.refused.append(
                        f"{rel} uses TestNG: only JUnit Jupiter (5.5 or newer) is supported"
                    )
                if _JUPITER.search(text):
                    out.jupiter += 1
                classes, methods = _scan_file(text)
                for cls in classes:
                    out.classes[cls] = rel
                out.methods.extend(methods)
    return out


def _tsv(tests: TestSources) -> str:
    def clean(s: str) -> str:
        return s.replace("\t", " ").replace("\n", " ")

    rows = [f"C\t{cls}\t{rel}" for cls, rel in sorted(tests.classes.items())]
    for m in tests.methods:
        rows.append(
            "\t".join(
                [
                    "M",
                    m.top_class,
                    clean(m.method),
                    "\x1f".join(clean(r) for r in m.req),
                    "\x1f".join(clean(r) for r in m.mcdc),
                    "1" if m.marker else "0",
                    "1" if m.sentinel else "0",
                ]
            )
        )
    return "\n".join(rows) + "\n"


# --------------------------------------------------------------------------------------------
# Test ids, selection, reports
# --------------------------------------------------------------------------------------------


def _split_id(test_id: str) -> tuple[str, str] | None:
    """`pkg.Outer$Inner::method(int)[::#n]` -> (class, method name)."""
    cls, sep, rest = test_id.partition("::")
    if not sep or not cls:
        return None
    name = rest.split("::", 1)[0].split("(", 1)[0]
    return (cls, name) if name else None


def _maven_selection(ids: Sequence[str]) -> list[str]:
    parts: list[str] = []
    for test_id in ids:
        split = _split_id(test_id)
        if split is not None:
            item = f"{split[0]}#{split[1]}"
            if item not in parts:
                parts.append(item)
    return [f"-Dtest={','.join(parts)}"] if parts else []


def _gradle_selection(ids: Sequence[str]) -> list[str]:
    out: list[str] = []
    for test_id in ids:
        split = _split_id(test_id)
        if split is not None:
            out += ["--tests", f"{split[0]}.{split[1]}"]
    return out


def _report_dirs(sandbox: Path, modules: Sequence[Path]) -> list[Path]:
    dirs: list[Path] = []
    for module in modules:
        dirs.append(module / "target" / "surefire-reports")
        dirs.append(module / "build" / "test-results")
    return dirs


def _executed_in_reports(dirs: Sequence[Path]) -> int:
    """How many test cases the build's own XML reports say ran (skipped ones not counted)."""
    count = 0
    for base in dirs:
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("TEST-*.xml")):
            try:
                root = ET.parse(path).getroot()
            except (ET.ParseError, OSError):
                raise RunnerError(f"cannot read the test report {path.name}") from None
            for case in root.iter("testcase"):
                if case.find("skipped") is None:
                    count += 1
    return count


def _read_results(trace_dir: Path, role: str) -> dict[str, dict[str, str]]:
    """test id -> phases, from this role's JVM files (lines read one by one; no verification here,
    the collector does that later)."""
    results: dict[str, dict[str, str]] = {}
    for path in sorted(trace_dir.glob(f"process-{role}-jvm*.jsonl")):
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                rec = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if (
                isinstance(rec, dict)
                and rec.get("t") == "result"
                and isinstance(rec.get("phases"), dict)
            ):
                results[str(rec["test"])] = {str(k): str(v) for k, v in rec["phases"].items()}
    return results


def _executed(phases: Mapping[str, str]) -> bool:
    return any(v != "skipped" for v in phases.values())


def _tail(path: Path, n: int = 12) -> str:
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    return "\n".join(line for line in lines[-n:] if line.strip())


# --------------------------------------------------------------------------------------------
# The controller file (this process's own evidence file)
# --------------------------------------------------------------------------------------------


def _write_controller(
    trace_dir: Path,
    request: RunRequest,
    tracer_id: str,
    runtime_version: str,
    modified: Sequence[str],
    exit_status: int,
) -> None:
    import hashlib

    lines: list[dict[str, Any]] = [
        {
            "t": "header",
            "schema": jsonl.SCHEMA,
            "run_id": request.run_id,
            "role": request.role,
            "tracer_id": tracer_id,
            "runtime_version": runtime_version,
            "plan_hash": request.plan_hash if request.mode == MODE_TRACE else "",
        }
    ]
    if modified:
        lines.append({"t": "modified", "files": sorted(modified)})
    body = b"".join(
        (json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
        for rec in lines
    )
    end = {
        "t": "end",
        "exit_status": exit_status,
        "lines": len(lines),
        "digest": hashlib.sha256(body).hexdigest(),
    }
    path = trace_dir / f"process-{request.role}-build-{os.getpid()}.jsonl"
    path.write_bytes(
        body + (json.dumps(end, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
    )


_GRADLE_INIT = """\
allprojects {
    tasks.withType(Test).configureEach {
        filter { failOnNoMatchingTests = false }
    }
}
"""


class JvmTracer(TracerBase):
    """Subclass sets `language`, `tracer_id`, `how_traced`, `limits` and implements `rewrite` and
    `mutate`."""

    runtime = JVM_RUNTIME
    copy_exclude = ("target", "build", ".gradle")

    # ---------------------------------------------------------------- configuration

    def validate_settings(self, settings: TraceSettings) -> None:
        options = _options(settings, self.language)
        label = f"[tracing.options.{self.language}]"
        unknown = sorted(set(options) - _BUILD_KEYS)
        if unknown:
            raise ConfigError(
                f"{label}: unknown key(s) {', '.join(unknown)} "
                f"(known: {', '.join(sorted(_BUILD_KEYS))})"
            )
        if options.get("build", "auto") not in ("auto", "maven", "gradle"):
            raise ConfigError(f'{label}.build must be "auto", "maven" or "gradle"')
        executable = options.get("executable", "x")
        if not isinstance(executable, str) or not executable:
            raise ConfigError(f"{label}.executable must be a non-empty string")
        if not isinstance(options.get("offline", False), bool):
            raise ConfigError(f"{label}.offline must be true or false")
        extra = options.get("args", [])
        if not isinstance(extra, list) or not all(isinstance(a, str) for a in extra):
            raise ConfigError(f"{label}.args must be a list of strings")
        for arg in [*extra, *settings.test_args]:
            if arg.split("=", 1)[0] in _FORBIDDEN_ARGS:
                raise ConfigError(
                    f"the build argument {arg!r} selects or skips tests, which the tracer does "
                    "itself (it must see every test that ran, and run exactly the ones it names "
                    "for reruns and mutants)"
                )
        if _java_binary() is None:
            raise ConfigError(
                "no JDK found: set JAVA_HOME or put `java` on PATH (the JVM tracers run the "
                "project's own Maven or Gradle build, which needs one)"
            )

    # ---------------------------------------------------------------- running

    def _command(
        self,
        tool: BuildTool,
        options: Mapping[str, Any],
        ids: Sequence[str] | None,
        init: Path | None,
        test_args: Sequence[str],
    ) -> list[str]:
        extra = [str(a) for a in options.get("args", [])]
        offline = bool(options.get("offline", False))
        if tool.kind == "maven":
            return [
                tool.executable,
                "-B",
                "--fail-at-end",
                "-Dorg.slf4j.simpleLogger.log.org.apache.maven.cli.transfer.Slf4jMavenTransferListener=warn",
                "-Dsurefire.failIfNoSpecifiedTests=false",
                "-DfailIfNoTests=false",
                *(["-o"] if offline else []),
                *extra,
                "test",
                *test_args,
                *(_maven_selection(ids) if ids is not None else []),
            ]
        command = [
            tool.executable,
            "--no-daemon",
            "--console=plain",
            "--continue",
            *(["--offline"] if offline else []),
            *(["-I", str(init)] if init is not None else []),
            *extra,
            "cleanTest",
            "test",
            *test_args,
            *(_gradle_selection(ids) if ids is not None else []),
        ]
        return command

    def _env(self, request_env: Mapping[str, str]) -> dict[str, str]:
        env = _base_env()
        env.update(request_env)
        env["RR_TRACE_TRACER_ID"] = self.tracer_id
        existing = env.get("JAVA_TOOL_OPTIONS", "")
        env["JAVA_TOOL_OPTIONS"] = f"{existing} {AUTODETECT}".strip()
        return env

    @staticmethod
    def _portable(
        command: Sequence[str], sandbox: Path, run_dir: Path, runtime_dir: Path
    ) -> list[str]:
        out: list[str] = []
        for i, token in enumerate(command):
            for real, label in (
                (str(runtime_dir.resolve()), "<run>/hook"),
                (str(run_dir.resolve()), "<run>"),
                (str(sandbox.resolve()), "<sandbox>"),
            ):
                token = token.replace(real, label)
            out.append(Path(token).name if i == 0 else token)
        return out

    def _prepare(
        self, sandbox: Path, runtime_dir: Path, instrumented: Sequence[str]
    ) -> tuple[list[Path], TestSources]:
        modules = install_runtime(sandbox, runtime_dir, instrumented)
        tests = scan_tests(sandbox, modules)
        if tests.refused:
            raise RunnerError("; ".join(tests.refused))
        if tests.jupiter == 0:
            raise RunnerError(
                "no JUnit Jupiter test sources (org.junit.jupiter.*) under src/test/java or "
                "src/test/kotlin: the JVM tracers support JUnit 5 only"
            )
        for base in _report_dirs(sandbox, modules):
            shutil.rmtree(base, ignore_errors=True)
        return modules, tests

    def _check_counts(
        self, request_log: Path, sandbox: Path, modules: Sequence[Path], seen: int
    ) -> None:
        ran = _executed_in_reports(_report_dirs(sandbox, modules))
        if ran != seen:
            raise RunnerError(
                f"the build ran {ran} test(s) but the trace runtime's JUnit extension "
                f"reported {seen}: "
                "tests it cannot attribute (JUnit 4 or TestNG tests, @TestFactory dynamic tests, "
                f"a failing @BeforeAll) would be counted wrongly; see {request_log.name}"
            )

    def run_tests(self, request: RunRequest) -> RunOutcome:
        options = _options(request.settings, self.language)
        tool = (
            _detect_build(request.sandbox, options)
            if not request.executable
            else BuildTool(
                "maven" if (request.sandbox / "pom.xml").is_file() else "gradle", request.executable
            )
        )
        manifest_files: dict[str, str] = {}
        if request.mode == MODE_TRACE and request.manifest_path is not None:
            manifest_files = dict(
                json.loads(request.manifest_path.read_text(encoding="utf-8"))["files"]
            )
        modules, tests = self._prepare(request.sandbox, request.runtime_dir, sorted(manifest_files))
        run_logs = request.run_dir / ev.LOGS_DIR
        run_logs.mkdir(exist_ok=True)
        log = run_logs / f"{request.role}.log"
        table = request.run_dir / f"jvm-tests-{request.role}.tsv"
        table.write_text(_tsv(tests), encoding="utf-8")
        init = request.run_dir / "rr-init.gradle"
        init.write_text(_GRADLE_INIT, encoding="utf-8")
        ids = list(request.args) if request.role.startswith("rerun-") else None
        test_args = [] if ids is not None else list(request.args or request.settings.test_args)
        command = self._command(tool, options, ids, init, test_args)
        env = self._env(trace_env(request))
        env["RR_TRACE_RUNTIME_DIR"] = str(request.runtime_dir)
        env["RR_JVM_TESTS"] = str(table)
        done = run_process(command, request.sandbox, env, request.settings.timeout_seconds, log)
        seen = _read_results(request.trace_dir, request.role)
        if not done.timed_out:
            if not seen:
                raise RunnerError(
                    f"{tool.kind} exited {done.exit_code} without running a test in the "
                    f"{request.role} run (the build failed or no test ran): "
                    f"see logs/{log.name}\n{_tail(log)}"
                )
            self._check_counts(
                log, request.sandbox, modules, sum(1 for p in seen.values() if _executed(p))
            )
        modified: list[str] = []
        for rel, digest in manifest_files.items():
            path = request.sandbox / rel
            if not path.is_file() or ev.sha256_file(path) != digest:
                modified.append(rel)
        if not _runtime_intact(request.sandbox, modules, request.runtime_dir):
            raise RunnerError(
                "the trace runtime copy in the sandbox changed during the run (refused)"
            )
        _write_controller(
            request.trace_dir,
            request,
            self.tracer_id,
            self.runtime.digest(request.runtime_dir),
            modified,
            done.exit_code,
        )
        return RunOutcome(
            done.exit_code,
            done.seconds,
            self._portable(done.command, request.sandbox, request.run_dir, request.runtime_dir),
            done.timed_out,
        )

    def run_mutant(self, request: MutantRequest) -> MutantOutcome:
        options = _options(request.settings, self.language)
        tool = _detect_build(request.sandbox, options)
        modules = install_runtime(request.sandbox, request.runtime_dir, [])
        for base in _report_dirs(request.sandbox, modules):
            shutil.rmtree(base, ignore_errors=True)
        init = request.scratch / "rr-init.gradle"
        init.write_text(_GRADLE_INIT, encoding="utf-8")
        env = self._env(
            trace_env(
                RunRequest(
                    settings=request.settings,
                    project_root=request.project_root,
                    sandbox=request.sandbox,
                    run_dir=request.scratch,
                    runtime_dir=request.runtime_dir,
                    trace_dir=request.scratch,
                    run_id=request.run_id,
                    role=request.role,
                    mode=MODE_PLAIN,
                    plan_hash="",
                    plan_path=None,
                    manifest_path=None,
                    args=(),
                )
            )
        )
        env["RR_TRACE_RUNTIME_DIR"] = str(request.runtime_dir)
        command = self._command(tool, options, list(request.tests), init, [])
        done = run_process(
            command, request.sandbox, env, request.settings.timeout_seconds, request.log_path
        )
        if done.timed_out:
            return MutantOutcome(
                MUTANT_KILLED, (), done.exit_code, "mutant timed out (counts as killed)"
            )
        results = _read_results(request.scratch, request.role)
        failed = sorted(
            t
            for t, phases in results.items()
            if _executed(phases) and any(v != "passed" for v in phases.values())
        )
        if failed:
            return MutantOutcome(MUTANT_KILLED, tuple(failed), done.exit_code, "")
        if not results:
            return MutantOutcome(
                MUTANT_ERROR,
                (),
                done.exit_code,
                f"no test ran ({tool.kind} exit {done.exit_code}: the mutant may not compile)",
            )
        if done.exit_code == 0:
            return MutantOutcome(
                MUTANT_SURVIVED,
                (),
                done.exit_code,
                "every exercising test still passed with the condition negated",
            )
        return MutantOutcome(
            MUTANT_ERROR,
            (),
            done.exit_code,
            f"{tool.kind} exit {done.exit_code} with no failing test: not a test failure",
        )

    # ---------------------------------------------------------------- evidence

    def trace_files(self, trace_dir: Path, role: str) -> dict[str, str]:
        return jsonl.list_trace_files(trace_dir, role)

    def collect(
        self, run_dir: Path, record: Mapping[str, Any], role: str
    ) -> tuple[ev.RunData | None, list[str]]:
        return jsonl.collect(run_dir, record, role, tracer_id=self.tracer_id)

    def test_inputs(self, sandbox: Path, traced: ev.RunData) -> dict[str, str]:
        files: set[str] = {n for n in _BUILD_FILES if (sandbox / n).is_file()}
        for module in _walk_modules(sandbox):
            for name in _MODULE_BUILD_FILES:
                if (module / name).is_file():
                    files.add((module / name).relative_to(sandbox).as_posix())
        for meta in traced.meta.values():
            rel = Path(meta["file"])
            if meta["file"] and not rel.is_absolute() and ".." not in rel.parts:
                files.add(rel.as_posix())
        return {
            rel: ev.sha256_file(sandbox / rel) for rel in sorted(files) if (sandbox / rel).is_file()
        }

    def environment(self, settings: TraceSettings, project_root: Path) -> dict[str, Any]:
        info: dict[str, Any] = {"platform": sys.platform}
        java = _java_binary()
        env = _base_env()

        def first_lines(command: list[str], count: int) -> list[str]:
            try:
                done = subprocess.run(
                    command,
                    cwd=project_root,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=120,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError):
                return []
            text = (done.stdout + "\n" + done.stderr).splitlines()
            return [t.strip() for t in text if t.strip() and not t.startswith("Picked up")][:count]

        if java is not None:
            info["java"] = first_lines([java, "-version"], 3)
        try:
            tool = _detect_build(project_root, _options(settings, self.language))
        except RunnerError as exc:
            info["build_tool"] = f"not found: {exc}"
            return info
        info["build_tool"] = tool.kind
        flag = "-v" if tool.kind == "maven" else "--version"
        info["build_tool_version"] = first_lines([tool.executable, flag], 1)
        return info

    def portable_settings(self, settings: TraceSettings, project_root: Path) -> dict[str, Any]:
        out = settings.to_json()
        options = out.get("options", {}).get(self.language)
        exe = options.get("executable") if isinstance(options, dict) else None
        if isinstance(options, dict) and isinstance(exe, str) and Path(exe).is_absolute():
            try:
                options["executable"] = Path(exe).relative_to(project_root).as_posix()
            except ValueError:
                options["executable"] = Path(exe).name
        return out
