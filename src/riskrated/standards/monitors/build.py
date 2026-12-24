"""Rules about build configuration: pinned toolchains and hardening options.

Languages: Dockerfiles, toolchain pin files, GitHub Actions workflows (setup actions), `tsconfig`
JSON, `pyproject.toml` and mypy INI files, and CMake, Makefile and Meson build files. The rules read
configuration as text and data. They run no compiler and do not know what a build produced.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterable
from typing import Any

from ..monitorkit import Arg, Finding, NotApplicable, Rule, Scan, SourceFile
from ..monitorkit.model import KIND_CONFIG

# ------------------------------------------------------------------ toolchain-pinned

_SETUP_KEYS = {
    "python-version": "setup-python",
    "node-version": "setup-node",
    "go-version": "setup-go",
    "java-version": "setup-java",
    "ruby-version": "setup-ruby",
    "dotnet-version": "setup-dotnet",
    "toolchain": "rust-toolchain",
}
_FLOATING = re.compile(r"(?i)\b(latest|lts|stable|nightly|current)\b|[*^~><]|\bx\b|\.x\b")
_FROM = re.compile(r"(?:--platform=\S+\s+)?(?P<image>\S+)(?:\s+[Aa][Ss]\s+(?P<name>\S+))?\s*\Z")


def _image_problem(image: str) -> str | None:
    if "@sha256:" in image:
        return None
    name, _, tag = image.rpartition(":") if ":" in image.rsplit("/", 1)[-1] else (image, "", "")
    if not tag:
        return f"base image {image} has no tag (it follows the latest release)"
    if tag.lower() == "latest" or not re.search(r"\d", tag):
        return f"base image {name}:{tag} uses a moving tag"
    return None


def _dockerfile_problems(f: SourceFile) -> Iterable[Finding]:
    args: dict[str, str] = {}
    stages: set[str] = set()
    for ins in f.instructions:
        if ins.name == "ARG":
            key, sep, value = ins.args.partition("=")
            if sep:
                args[key.strip()] = value.strip().strip("\"'")
        elif ins.name == "FROM":
            m = _FROM.match(ins.args)
            if not m:
                continue
            image = m.group("image")
            if image.lower() != "scratch" and image not in stages:
                resolved = re.sub(
                    r"\$\{(\w+)(?::-([^}]*))?\}|\$(\w+)",
                    lambda x: args.get(x.group(1) or x.group(3), x.group(2) or ""),
                    image,
                )
                if "$" in image and not resolved.strip(":@/"):
                    yield Finding(
                        f.path,
                        ins.line,
                        f"base image {image} is set by an argument with no default",
                    )
                else:
                    why = _image_problem(resolved)
                    if why:
                        yield Finding(f.path, ins.line, why)
            if m.group("name"):
                stages.add(m.group("name"))


def _setup_problems(f: SourceFile) -> Iterable[Finding]:
    assert f.config is not None
    for e in f.config.entries:
        if e.key in _SETUP_KEYS and len(e.path) >= 2 and "with" in e.path:
            if isinstance(e.value, (int, float)) and not isinstance(e.value, bool):
                continue  # 3.12 read as a number: a version
            if not isinstance(e.value, str) or "${{" in e.value:
                continue  # a matrix value or an expression: not decidable here
            if _FLOATING.search(e.value):
                yield Finding(f.path, e.line, f"{e.key} {e.value!r} is not a fixed version")


def _toolchain(scan: Scan) -> Iterable[Finding]:
    pinned = 0
    for f in scan.files:
        if "toolchain-pin" in f.tags:
            pinned += 1
        elif "dockerfile" in f.tags:
            problems = list(_dockerfile_problems(f))
            yield from problems
            pinned += 1 if not problems and f.instructions else 0
        elif "github-workflow" in f.tags and f.config is not None:
            yield from _setup_problems(f)
            pinned += sum(
                1
                for e in f.config.entries
                if e.key in _SETUP_KEYS
                and "with" in e.path
                and e.value
                and not _FLOATING.search(str(e.value))
            )
    if not pinned:
        yield Finding(
            "",
            0,
            "no toolchain version is pinned (a Dockerfile base image tag, a .python-version, "
            ".nvmrc or .tool-versions file, or a setup action's version in a workflow)",
        )


# --------------------------------------------------------------- hardening-options

HARDENING = ("ts-strict", "py-strict-types", "c-hardening")
_C_EXT = (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh")
_C_FLAGS: dict[str, re.Pattern[str]] = {
    "stack protector (-fstack-protector-strong or -all)": re.compile(
        r"-fstack-protector-(strong|all)"
    ),
    "fortified libc calls (-D_FORTIFY_SOURCE=2 or 3)": re.compile(r"_FORTIFY_SOURCE[= ]*[23]"),
    "full RELRO (-Wl,-z,relro and -z,now)": re.compile(r"relro[\s\S]*now|now[\s\S]*relro"),
    "position-independent executables (-fPIE/-pie)": re.compile(
        r"-fPIE|-fpie|-fPIC|-pie\b|POSITION_INDEPENDENT_CODE|b_pie"
    ),
}


def _truthy(value: Any) -> bool:
    return value is True or (isinstance(value, str) and value.strip().lower() == "true")


def _tsconfig_options(
    f: SourceFile, by_path: dict[str, SourceFile], depth: int = 0
) -> tuple[dict[str, Any], bool]:
    """Merged compilerOptions along relative `extends`, and whether the chain was fully read."""
    assert f.config is not None
    data = f.config.data if isinstance(f.config.data, dict) else {}
    options: dict[str, Any] = {}
    complete = True
    ext = data.get("extends")
    parents = (
        [ext]
        if isinstance(ext, str)
        else [x for x in ext if isinstance(x, str)]
        if isinstance(ext, list)
        else []
    )
    for parent in parents:
        target = None
        if parent.startswith(".") and depth < 10:
            base = posixpath.normpath(posixpath.join(f.directory, parent))
            target = by_path.get(base) or by_path.get(base + ".json")
        if target is None:
            complete = False
            continue
        inherited, ok = _tsconfig_options(target, by_path, depth + 1)
        options.update(inherited)
        complete = complete and ok
    own = data.get("compilerOptions")
    if isinstance(own, dict):
        options.update(own)
    return options, complete


def _ts_strict(scan: Scan) -> Iterable[Finding]:
    configs = {f.path: f for f in scan.files if "tsconfig" in f.tags and f.config is not None}
    for f in configs.values():
        data = f.config.data if f.config is not None else None
        if not isinstance(data, dict) or not ("compilerOptions" in data or "extends" in data):
            continue  # a solution-style config with only references
        options, complete = _tsconfig_options(f, configs)
        strict = _truthy(options.get("strict")) or (
            _truthy(options.get("noImplicitAny")) and _truthy(options.get("strictNullChecks"))
        )
        if strict:
            continue
        if not complete:
            continue  # an extended package config we cannot read: not decidable, not a finding
        yield Finding(f.path, 0, "TypeScript strict mode is not enabled (compilerOptions.strict)")


def _py_strict(scan: Scan) -> Iterable[Finding]:
    ok = False
    for f in scan.files:
        if f.config is None:
            continue
        data = f.config.data
        if "pyproject" in f.tags and isinstance(data, dict):
            tool: Any = data.get("tool")
            tool = tool if isinstance(tool, dict) else {}
            mypy = tool.get("mypy")
            if isinstance(mypy, dict) and _truthy(mypy.get("strict")):
                ok = True
            pyright = tool.get("pyright")
            if isinstance(pyright, dict) and (
                pyright.get("typeCheckingMode") == "strict" or bool(pyright.get("strict"))
            ):
                ok = True
        elif "mypy-config" in f.tags and isinstance(data, dict):
            section = data.get("mypy")
            if isinstance(section, dict) and _truthy(section.get("strict")):
                ok = True
    if not ok:
        yield Finding(
            "",
            0,
            "Python source found, but no strict type-checking configuration "
            "(mypy strict = true or pyright strict) was found",
        )


def _c_hardening(scan: Scan) -> Iterable[Finding]:
    text = "\n".join(f.code for f in scan.files if f.tags & {"cmake", "makefile", "meson"})
    if not text.strip():
        yield Finding(
            "", 0, "C or C++ source found, but no CMakeLists.txt, Makefile or meson.build was read"
        )
        return
    for label, pattern in _C_FLAGS.items():
        if not pattern.search(text):
            yield Finding("", 0, f"build files do not enable {label}")


def _hardening(scan: Scan) -> Iterable[Finding]:
    wanted = scan.list_arg("require")
    checks = {
        "ts-strict": (any("tsconfig" in f.tags for f in scan.files), _ts_strict),
        "py-strict-types": (any(p.endswith((".py", ".pyi")) for p in scan.paths), _py_strict),
        "c-hardening": (any(p.endswith(_C_EXT) for p in scan.paths), _c_hardening),
    }
    applied = 0
    for name in HARDENING:
        if name not in wanted:
            continue
        present, check = checks[name]
        if not present:
            continue
        applied += 1
        yield from check(scan)
    if not applied:
        raise NotApplicable(
            "none of the requested settings applies: no tsconfig, Python or C/C++ source was found"
        )


RULES: tuple[Rule, ...] = (
    Rule(
        id="build.toolchain-pinned",
        title="Toolchain versions are pinned in build configuration",
        kind=KIND_CONFIG,
        languages=("dockerfile", "toolchain-pin", "github-workflow"),
        presence=True,
        unreadable=(
            "**/pom.xml",
            "**/build.gradle",
            "**/build.gradle.kts",
            "**/Cargo.toml",
            "**/go.mod",
            "**/*.csproj",
            "**/Gemfile",
            "**/build.sbt",
            "**/WORKSPACE",
            "**/MODULE.bazel",
        ),
        detect=_toolchain,
        blind_spots=(
            "Reads Dockerfile FROM lines, toolchain pin files (.python-version, .nvmrc, "
            ".tool-versions, rust-toolchain; their content is not read) and setup-* version "
            "inputs in GitHub workflows. A pinned version is not checked to be current or patched, "
            "and other build systems (Maven, Gradle, Bazel) are not read."
        ),
        remedy="Pin the base image tag or digest and the language toolchain versions.",
    ),
    Rule(
        id="build.hardening-options",
        title="Build configuration enables the listed hardening options",
        kind=KIND_CONFIG,
        languages=("tsconfig", "pyproject", "mypy-config", "cmake", "makefile", "meson"),
        presence=True,
        args=(
            Arg(
                "require",
                "options to require: " + ", ".join(HARDENING),
                required=True,
                choices=HARDENING,
            ),
        ),
        detect=_hardening,
        blind_spots=(
            "Reads tsconfig.json, pyproject.toml and mypy INI files, and CMake, Makefile and "
            "Meson text (comments removed). Autotools, Bazel, Gradle and pyrightconfig.json are "
            "not read; a flag set in an environment variable or a CI step is not seen, nor is "
            "whether the build uses the configuration."
        ),
        remedy="Enable the missing option in the project's build configuration.",
    ),
)
