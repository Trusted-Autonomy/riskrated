"""Rules about third-party components: an SBOM, the package indexes they come from, and whether
development content is packaged for production.

Languages: CI YAML (the SBOM rule), Python requirements files and `pyproject.toml`, `package.json`
and `package-lock.json`, `uv.toml` (the index rule), Dockerfiles, `package.json` and
`pyproject.toml` (the packaging rule). Text only: nothing is resolved, installed or built, and no
package index is asked anything. Ecosystems other than Python and npm are not read.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterable, Mapping
from typing import Any

from ..monitorkit import Finding, Instruction, NotApplicable, Rule, Scan, SourceFile, ci_commands
from ..monitorkit.model import KIND_CONFIG
from .ci import UNREADABLE_CI
from .release import (
    _PROVENANCE_USES,
    _SBOM_CMD,
    _SBOM_FLAG,
    _SBOM_FORMAT,
)

# ---------------------------------------------------------------- an SBOM is generated

_SBOM_USES = tuple(u for u in _PROVENANCE_USES if "sbom" in u or u.startswith("cyclonedx/")) + (
    "actions/attest-sbom",
)


def _generates_sbom(f: SourceFile) -> int:
    """Line of the first step that generates an SBOM, else 0."""
    for cmd in ci_commands(f):
        if cmd.is_uses:
            if cmd.text.strip().lower().split("@", 1)[0].startswith(_SBOM_USES):
                return cmd.line
            continue
        for stmt in cmd.statements():
            if _SBOM_CMD.search(stmt) or _SBOM_FLAG.search(stmt):
                return cmd.line
            if _SBOM_FORMAT.search(stmt) and re.search(
                r"\b(sbom|bom)\b|syft|trivy|cdx|pip-audit|npm", stmt, re.I
            ):
                return cmd.line
    return 0


def _sbom(scan: Scan) -> Iterable[Finding]:
    if not any(_generates_sbom(f) for f in scan.files):
        yield Finding("", 0, "no CI step generates a software bill of materials (SBOM)")


# ---------------------------------------------------------------- package index exposure

_URL_DEP = re.compile(r"@\s*(http://|git://|git\+http://|svn\+http://)", re.I)
_PLAIN = re.compile(r"(http://|git://|git\+http://)", re.I)
_NPM_PLAIN = re.compile(r"^(http://|git://|git\+http://)", re.I)


def _index_include(path: str, args: Mapping[str, Any]) -> bool:
    name = posixpath.basename(path)
    if name.endswith(".json"):
        return name in ("package.json", "package-lock.json")
    if name.endswith(".toml"):
        return name in ("pyproject.toml", "uv.toml")
    return True


def _requirement_lines(f: SourceFile) -> Iterable[tuple[int, str]]:
    buf: list[str] = []
    start = 0
    for number, raw in enumerate(f.code.split("\n"), 1):
        line = raw.rstrip("\r")
        if not buf:
            start = number
        if line.endswith("\\"):
            buf.append(line[:-1])
            continue
        buf.append(line)
        yield start, " ".join(p.strip() for p in buf).strip()
        buf = []


def _requirements_findings(f: SourceFile) -> Iterable[Finding]:
    for number, line in _requirement_lines(f):
        if not line:
            continue
        m = re.match(
            r"(--extra-index-url|--index-url|-i|--find-links|-f|--trusted-host)\b\s*=?\s*(\S*)",
            line,
        )
        if m:
            opt, value = m.group(1), m.group(2)
            if opt == "--extra-index-url":
                yield Finding(
                    f.path,
                    number,
                    "--extra-index-url adds a second package index: a package with the same name "
                    "on the public index can be installed instead of the intended one",
                )
            elif opt == "--trusted-host":
                yield Finding(
                    f.path, number, "--trusted-host turns off TLS checks for a package host"
                )
            elif value.lower().startswith("http://"):
                yield Finding(
                    f.path, number, f"{opt} uses a package index over plain http: {value[:60]}"
                )
            continue
        if _URL_DEP.search(line):
            yield Finding(
                f.path, number, "a requirement is fetched over an unencrypted URL (http or git://)"
            )


def _pyproject_findings(f: SourceFile) -> Iterable[Finding]:
    assert f.config is not None
    for e in f.config.entries:
        if e.path[:2] == ("tool", "uv") and e.key == "extra-index-url":
            yield Finding(f.path, e.line, "tool.uv extra-index-url adds a second package index")
        elif e.key == "index-strategy" and e.value in ("unsafe-best-match", "unsafe-any-match"):
            yield Finding(
                f.path,
                e.line,
                f"index-strategy {e.value} takes the best version from any index, so a "
                "same-named package on another index can win",
            )
        elif (
            e.key in ("url", "index-url", "extra-index-url")
            and isinstance(e.value, str)
            and e.value.lower().startswith("http://")
        ):
            yield Finding(f.path, e.line, f"{e.dotted()}: a package index over plain http")
        elif isinstance(e.value, str) and _URL_DEP.search(e.value):
            yield Finding(
                f.path, e.line, f"{e.dotted()}: dependency fetched over an unencrypted URL"
            )


def _package_json_findings(f: SourceFile) -> Iterable[Finding]:
    data = f.config.data if f.config else None
    if not isinstance(data, dict):
        return
    for block in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = data.get(block)
        if isinstance(deps, dict):
            for name, spec in sorted(deps.items()):
                if isinstance(spec, str) and _NPM_PLAIN.match(spec.strip()):
                    yield Finding(f.path, 0, f"{block}.{name} is fetched over an unencrypted URL")
    pc = data.get("publishConfig")
    if isinstance(pc, dict) and str(pc.get("registry", "")).lower().startswith("http://"):
        yield Finding(f.path, 0, "publishConfig.registry is a plain http registry")


def _lock_entries(data: Any) -> Iterable[tuple[str, dict[str, Any]]]:
    pkgs = data.get("packages") if isinstance(data, dict) else None
    if isinstance(pkgs, dict):
        for key, v in pkgs.items():
            if key and isinstance(v, dict) and not v.get("link"):
                yield str(key), v
    deps = data.get("dependencies") if isinstance(data, dict) else None
    stack = [("", deps)] if isinstance(deps, dict) else []
    while stack:
        prefix, block = stack.pop()
        for name, v in block.items():
            if not isinstance(v, dict):
                continue
            yield prefix + name, v
            if isinstance(v.get("dependencies"), dict):
                stack.append((prefix + name + ">", v["dependencies"]))


def _lock_findings(f: SourceFile) -> Iterable[Finding]:
    if f.config is None:
        return
    plain = 0
    unhashed = 0
    first_plain = first_unhashed = ""
    for name, entry in _lock_entries(f.config.data):
        resolved = entry.get("resolved")
        if not isinstance(resolved, str) or not resolved:
            continue
        if resolved.lower().startswith(("http://", "git://", "git+http://")):
            plain += 1
            first_plain = first_plain or name
        if not entry.get("integrity") and not resolved.startswith(("file:", "git+")):
            unhashed += 1
            first_unhashed = first_unhashed or name
    if plain:
        yield Finding(
            f.path,
            0,
            f"{plain} locked package(s) resolve over an unencrypted URL (e.g. {first_plain})",
        )
    if unhashed:
        yield Finding(
            f.path,
            0,
            f"{unhashed} locked package(s) have no integrity hash (e.g. {first_unhashed})",
        )


def _index_exposure(scan: Scan) -> Iterable[Finding]:
    manifests = 0
    for f in scan.files:
        if "requirements-txt" in f.tags:
            manifests += 1
            yield from _requirements_findings(f)
        elif "pyproject" in f.tags and f.config is not None:
            manifests += 1
            yield from _pyproject_findings(f)
        elif "package-json" in f.tags:
            manifests += 1
            yield from _package_json_findings(f)
        elif posixpath.basename(f.path) == "package-lock.json":
            yield from _lock_findings(f)
        elif posixpath.basename(f.path) == "uv.toml" and f.config is not None:
            for e in f.config.entries:
                if e.key == "extra-index-url":
                    yield Finding(f.path, 0, "uv.toml extra-index-url adds a second package index")
                elif e.key == "index-strategy" and e.value in (
                    "unsafe-best-match",
                    "unsafe-any-match",
                ):
                    yield Finding(f.path, 0, f"uv.toml index-strategy {e.value} is unsafe")
    if not manifests:
        raise NotApplicable("no Python or npm dependency manifest was read")


# ---------------------------------------------------------------- development content packaged

_DEV_DIRS = frozenset(
    {
        "test",
        "tests",
        "__tests__",
        "spec",
        "specs",
        "example",
        "examples",
        "sample",
        "samples",
        "demo",
        "demos",
        "fixtures",
        "mocks",
        "e2e",
    }
)
_PY_DEV_DEPS = frozenset(
    {
        "pytest",
        "coverage",
        "mypy",
        "ruff",
        "black",
        "flake8",
        "pylint",
        "ipdb",
        "tox",
        "hypothesis",
        "nose",
        "pytest-cov",
        "django-debug-toolbar",
        "debugpy",
        "bandit",
        "isort",
    }
)
_JS_DEV_DEPS = frozenset(
    {
        "jest",
        "mocha",
        "chai",
        "sinon",
        "nodemon",
        "eslint",
        "prettier",
        "supertest",
        "cypress",
        "vitest",
        "jasmine",
        "karma",
        "ts-node-dev",
        "webpack-dev-server",
        "playwright",
        "@playwright/test",
    }
)
_RUN_SPLIT = re.compile(r"&&|\|\||;|\n")


def _first_part(path: str) -> str:
    p = path.strip().strip("\"'").lstrip("!")
    p = re.sub(r"^\./", "", p)
    return re.split(r"[/*]", p.lstrip("/"), maxsplit=1)[0].lower()


def _final_stage(f: SourceFile) -> tuple[Instruction, ...]:
    ins = f.instructions
    last = 0
    for i, ins_i in enumerate(ins):
        if ins_i.name == "FROM":
            last = i
    return tuple(ins[last:])


def _install_flag(tokens: list[str], *flags: str) -> bool:
    return any(t == fl or t.startswith(fl + "=") for t in tokens for fl in flags)


def _dockerfile_findings(f: SourceFile) -> Iterable[Finding]:
    stage = _final_stage(f)
    node_production = any(
        i.name == "ENV" and re.search(r"NODE_ENV[= ]\s*[\"']?production", i.args) for i in stage
    )
    for ins in stage:
        if ins.name in ("COPY", "ADD"):
            toks = ins.args.split()
            if any(t.startswith("--from") for t in toks):
                continue
            operands = [t for t in toks if not t.startswith("--")]
            for src in operands[:-1]:
                if _first_part(src) in _DEV_DIRS:
                    yield Finding(
                        f.path,
                        ins.line,
                        f"the final image stage copies {src}, which holds test or sample content",
                    )
        elif ins.name == "RUN":
            for stmt in _RUN_SPLIT.split(ins.args):
                yield from _run_findings(f, ins.line, stmt.strip(), node_production)


def _run_findings(f: SourceFile, line: int, stmt: str, node_production: bool) -> Iterable[Finding]:
    toks = stmt.split()
    if not toks:
        return
    if toks[0] in ("echo", "printf", "cat"):
        return
    text = " ".join(toks)
    if re.search(r"\bpip3?\s+install\b", text):
        if re.search(r"(-r|--requirement)[= ]\s*\S*(dev|test)\S*", text) or re.search(
            r"\[[^\]]*\b(dev|test|tests|testing|lint|docs)\b[^\]]*\]", text
        ):
            yield Finding(
                f.path, line, "the final image stage installs a development or test dependency set"
            )
        return
    m = re.search(r"\b(npm|yarn|pnpm)\s+(install|ci|i|add)\b(.*)", text)
    if m and not node_production:
        rest = m.group(3).split()
        if m.group(2) == "add":
            return
        if _install_flag(rest, "-g", "--global", "--omit", "--only", "--production", "--prod"):
            return
        if any(not t.startswith("-") for t in rest):
            return  # installs named packages, not the project's dependency list
        yield Finding(
            f.path,
            line,
            f"the final image stage runs `{m.group(1)} {m.group(2)}` without omitting "
            "development dependencies (--omit=dev, --production or NODE_ENV=production)",
        )
        return
    if re.search(r"\buv\s+sync\b", text) and not re.search(
        r"--no-dev|--only-group|--no-default-groups|--only-dev\b|--no-group\s+dev|--production",
        text,
    ):
        yield Finding(
            f.path,
            line,
            "the final image stage runs `uv sync` without --no-dev: dev group is installed",
        )
    elif re.search(r"\bpoetry\s+install\b", text) and not re.search(
        r"--only[= ]\s*main|--without[= ]\s*\S*dev|--no-dev|--only[= ]\s*\S*main|--without\s+test",
        text,
    ):
        yield Finding(
            f.path,
            line,
            "the final image stage runs `poetry install` without excluding the dev group",
        )
    elif re.search(r"\bpipenv\s+install\b", text) and re.search(r"--dev\b", text):
        yield Finding(f.path, line, "the final image stage runs `pipenv install --dev`")


def _package_json_packaging(f: SourceFile) -> Iterable[Finding]:
    data = f.config.data if f.config else None
    if not isinstance(data, dict):
        return
    files = data.get("files")
    if isinstance(files, list):
        for item in files:
            if isinstance(item, str) and not item.strip().startswith("!"):
                if _first_part(item) in _DEV_DIRS:
                    yield Finding(f.path, 0, f"package.json `files` ships {item}")
    deps = data.get("dependencies")
    if isinstance(deps, dict):
        for name in sorted(deps):
            if name in _JS_DEV_DEPS:
                yield Finding(
                    f.path,
                    0,
                    f"{name} is a test or development tool under dependencies, not devDependencies",
                )


_BUILDERS = ("setuptools", "hatch", "poetry", "flit", "pdm", "maturin")
_INCLUDE_KEYS = frozenset({"include", "packages", "only-include", "artifacts", "force-include"})


def _pyproject_packaging(f: SourceFile) -> Iterable[Finding]:
    assert f.config is not None
    for e in f.config.entries:
        if not isinstance(e.value, str):
            continue
        in_builder = e.path[:1] == ("tool",) and len(e.path) > 1 and e.path[1] in _BUILDERS
        if (
            in_builder
            and "sdist" not in e.path
            and e.key in _INCLUDE_KEYS
            and _first_part(e.value) in _DEV_DIRS
        ):
            yield Finding(f.path, e.line, f"{e.dotted()}: the package build includes {e.value}")
        elif e.path[:1] == ("project",) and e.path[1:2] == ("dependencies",):
            name = re.split(r"[\s<>=!~;\[@(]", e.value.strip(), maxsplit=1)[0].lower()
            if name in _PY_DEV_DEPS:
                yield Finding(
                    f.path,
                    e.line,
                    f"{name} is a test or development tool in the runtime dependencies",
                )
    data = f.config.data
    poetry = data.get("tool", {}).get("poetry", {}) if isinstance(data, dict) else {}
    deps = poetry.get("dependencies") if isinstance(poetry, dict) else None
    if isinstance(deps, dict):
        for name in sorted(deps):
            if str(name).lower() in _PY_DEV_DEPS:
                yield Finding(
                    f.path,
                    0,
                    f"{name} is a test or development tool in tool.poetry.dependencies",
                )


def _packaging(scan: Scan) -> Iterable[Finding]:
    read = 0
    for f in scan.files:
        if "dockerfile" in f.tags:
            read += 1
            yield from _dockerfile_findings(f)
        elif "package-json" in f.tags:
            read += 1
            yield from _package_json_packaging(f)
        elif "pyproject" in f.tags and f.config is not None:
            read += 1
            yield from _pyproject_packaging(f)
    if not read:
        raise NotApplicable("no Dockerfile, package.json or pyproject.toml was read")


RULES: tuple[Rule, ...] = (
    Rule(
        id="asvsgdeps.sbom-generated",
        title="CI generates a software bill of materials",
        kind=KIND_CONFIG,
        languages=("ci-yaml",),
        presence=True,
        unreadable=UNREADABLE_CI,
        detect=_sbom,
        blind_spots=(
            "Reads CI YAML only and looks for a known SBOM generator (syft, cdxgen, CycloneDX "
            "tools, trivy or docker with an SBOM flag, the SBOM actions). An SBOM made by hand or "
            "by a script the workflow calls is not seen, nor whether it lists every component, "
            "is kept, or states where each component comes from."
        ),
        remedy="Add a CI step that generates an SBOM from the lock files or the built image.",
    ),
    Rule(
        id="asvsgdeps.index-confusion-exposure",
        title="Dependency manifests do not add an unprotected second package index",
        kind=KIND_CONFIG,
        languages=("requirements-txt", "pyproject", "package-json", "json", "toml"),
        applies_to=("requirements-txt", "pyproject", "package-json"),
        include=_index_include,
        detect=_index_exposure,
        blind_spots=(
            "Reads Python requirements files, pyproject.toml, uv.toml, package.json and "
            "package-lock.json. It flags a second index, an unsafe index strategy, plain-http "
            "sources and lock entries without a hash. .npmrc, pip.conf, Maven, Cargo, Go and other "
            "ecosystems are not read, and it cannot tell that a private package name is "
            "reserved on the public index or that every package comes from the intended index."
        ),
        remedy="Use one index per package source, over https, and keep hashed lock files.",
    ),
    Rule(
        id="asvsgdeps.packaging-excludes-dev",
        title="Production packaging does not ship tests, samples or development dependencies",
        kind=KIND_CONFIG,
        languages=("dockerfile", "package-json", "pyproject"),
        detect=_packaging,
        blind_spots=(
            "Reads Dockerfiles (final stage only), package.json and pyproject.toml. It flags "
            "constructs that visibly include tests, examples or development dependencies; it does "
            "not see a .dockerignore, MANIFEST.in, .npmignore, a COPY of the whole context that "
            "carries tests, content added by a build script, or what an image or package contains."
        ),
        remedy="Exclude test and sample content and install only runtime dependencies.",
    ),
)
