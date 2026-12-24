"""Rules about dependency manifests: pinned versions and automated updates.

Languages: Python requirements files, `pyproject.toml`, and npm `package.json`. Other ecosystems
(Go modules, Maven, Cargo, Bundler, NuGet) are not read: a repository with only those gets
`unavailable`, never `evidence`. The rules read manifests as data; they do not resolve versions,
read lock-file contents, or ask any index or advisory service.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterable, Iterator
from typing import Any

from ..monitorkit import Finding, NotApplicable, Rule, Scan, SourceFile, ancestors
from ..monitorkit.model import KIND_CONFIG

_PY_LOCKS = (
    "uv.lock",
    "poetry.lock",
    "pdm.lock",
    "pylock.toml",
    "Pipfile.lock",
    "requirements.lock",
    "conda-lock.yml",
)
_NPM_LOCKS = (
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "bun.lockb",
)
_EXACT_NPM = re.compile(r"=?v?\d+\.\d+\.\d+([-+][0-9A-Za-z.+-]+)?\Z")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")


def _logical_lines(code: str) -> Iterator[tuple[int, str]]:
    """Requirement lines with `\\` continuations joined; the number is the first physical line."""
    buf: list[str] = []
    start = 0
    for number, raw in enumerate(code.split("\n"), 1):
        line = raw.rstrip("\r")
        if not buf:
            start = number
        if line.endswith("\\"):
            buf.append(line[:-1])
            continue
        buf.append(line)
        yield start, " ".join(p.strip() for p in buf).strip()
        buf = []
    if buf:
        yield start, " ".join(p.strip() for p in buf).strip()


def unpinned_requirements(f: SourceFile) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    for number, line in _logical_lines(f.code):
        if not line or line.startswith(("-", ".", "/")):
            continue  # options, `-r other.txt`, `-e .`, local paths
        if "--hash=" in line:
            continue
        spec = line.split(";", 1)[0].strip()
        name = _NAME.match(spec)
        label = name.group(0) if name else spec[:40]
        if "://" in spec or " @ " in spec:
            if re.search(r"@[0-9a-f]{40}\b", spec) or "#sha256=" in spec:
                continue
            out.append(
                (number, f"{label} is installed from a URL that is not fixed to a commit or hash")
            )
        elif re.search(r"===?\s*[\w.+!-]+\s*(,|$)", spec) and "*" not in spec:
            continue
        else:
            out.append((number, f"{label} is not pinned to one version (==)"))
    return out


def _py_specs(data: Any) -> tuple[list[str], int]:
    """(PEP 508 strings, count of dependencies declared in forms we cannot judge as pinned)."""
    specs: list[str] = []
    other = 0
    if not isinstance(data, dict):
        return specs, other
    project = data.get("project", {})
    if isinstance(project, dict):
        specs += [s for s in project.get("dependencies", []) if isinstance(s, str)]
        opt = project.get("optional-dependencies", {})
        if isinstance(opt, dict):
            for v in opt.values():
                specs += [s for s in v if isinstance(s, str)] if isinstance(v, list) else []
    groups = data.get("dependency-groups", {})
    if isinstance(groups, dict):
        for v in groups.values():
            specs += [s for s in v if isinstance(s, str)] if isinstance(v, list) else []
    tool = data.get("tool", {})
    poetry = tool.get("poetry", {}) if isinstance(tool, dict) else {}
    if isinstance(poetry, dict):
        tables = [poetry.get("dependencies", {}), poetry.get("dev-dependencies", {})]
        for g in (poetry.get("group", {}) or {}).values():
            if isinstance(g, dict):
                tables.append(g.get("dependencies", {}))
        for t in tables:
            if isinstance(t, dict):
                other += len([k for k in t if k != "python"])
    return specs, other


def _has_lock(directory: str, names: Iterable[str], paths: frozenset[str]) -> bool:
    return any(posixpath.join(d, n) in paths for d in ancestors(directory) for n in names)


def _locked(scan: Scan) -> Iterable[Finding]:
    declared = 0
    for f in scan.files:
        if "requirements-txt" in f.tags:
            declared += 1
            for number, message in unpinned_requirements(f):
                yield Finding(f.path, number, message)
        elif "pyproject" in f.tags and f.config is not None:
            specs, other = _py_specs(f.config.data)
            if not specs and not other:
                continue
            declared += 1
            pinned = (
                bool(specs)
                and not other
                and all(re.search(r"===?\s*[\w.+!-]+\s*(,|$)", s.split(";", 1)[0]) for s in specs)
            )
            if pinned or _py_locked(f, scan):
                continue
            yield Finding(
                f.path,
                0,
                "declares dependencies without exact versions and no lock file "
                f"({', '.join(_PY_LOCKS[:4])}, ...) or fully pinned requirements file sits beside "
                "it or in a parent directory",
            )
        elif "package-json" in f.tags and f.config is not None:
            data = f.config.data
            deps: dict[str, Any] = {}
            if isinstance(data, dict):
                for key in ("dependencies", "devDependencies", "optionalDependencies"):
                    block = data.get(key)
                    if isinstance(block, dict):
                        deps.update({str(k): v for k, v in block.items()})
            if not deps:
                continue
            declared += 1
            if _has_lock(f.directory, _NPM_LOCKS, scan.paths):
                continue
            loose = sorted(
                k for k, v in deps.items() if not (isinstance(v, str) and _EXACT_NPM.match(v))
            )
            if loose:
                yield Finding(
                    f.path,
                    0,
                    f"{len(loose)} dependencies are not exact versions (e.g. {loose[0]}) and no "
                    f"lock file ({', '.join(_NPM_LOCKS[:4])}) sits beside it or above it",
                )
    if not declared:
        raise NotApplicable("no manifest declares a dependency")


def _py_locked(pyproject: SourceFile, scan: Scan) -> bool:
    if _has_lock(pyproject.directory, _PY_LOCKS, scan.paths):
        return True
    for f in scan.files:
        if "requirements-txt" in f.tags and f.directory == pyproject.directory:
            if not unpinned_requirements(f) and any(
                s for _, s in _logical_lines(f.code) if s and not s.startswith("-")
            ):
                return True
    return False


# ---------------------------------------------------------------- update automation

_DEPENDABOT_PY = {"pip", "uv"}
_DEPENDABOT_NPM = {"npm"}


def _automation(scan: Scan) -> Iterable[Finding]:
    manifests: dict[str, SourceFile] = {}
    for f in scan.files:
        if "requirements-txt" in f.tags or "pyproject" in f.tags:
            manifests.setdefault("python", f)
        if "package-json" in f.tags:
            manifests.setdefault("npm", f)
    if not manifests:
        raise NotApplicable("no Python or npm manifest was read")
    covered: set[str] = set()
    tool_seen = False
    for f in scan.files:
        if "dependabot-config" in f.tags and f.config is not None:
            tool_seen = True
            data = f.config.data
            updates = data.get("updates", []) if isinstance(data, dict) else []
            for u in updates if isinstance(updates, list) else []:
                eco = str(u.get("package-ecosystem", "")) if isinstance(u, dict) else ""
                if eco in _DEPENDABOT_PY:
                    covered.add("python")
                if eco in _DEPENDABOT_NPM:
                    covered.add("npm")
        elif "renovate-config" in f.tags:
            data = f.config.data if f.config is not None else None
            if isinstance(data, dict) and data.get("enabled") is False:
                continue
            tool_seen = True
            covered |= {"python", "npm"}
        elif "package-json" in f.tags and f.config is not None:
            data = f.config.data
            if isinstance(data, dict) and isinstance(data.get("renovate"), dict):
                tool_seen = True
                covered |= {"python", "npm"}
    if not tool_seen:
        yield Finding("", 0, "no Dependabot or Renovate configuration was found")
        return
    for eco, manifest in sorted(manifests.items()):
        if eco not in covered:
            yield Finding(
                manifest.path,
                0,
                f"a Dependabot or Renovate configuration exists but none covers {eco} dependencies",
            )


RULES: tuple[Rule, ...] = (
    Rule(
        id="deps.versions-locked",
        title="Dependency manifests pin versions or have a committed lock file",
        kind=KIND_CONFIG,
        languages=("requirements-txt", "pyproject", "package-json"),
        detect=_locked,
        blind_spots=(
            "Reads Python requirements files, pyproject.toml and package.json only; Go, Maven, "
            "Cargo, Bundler and NuGet manifests are not read. It checks that a lock file exists, "
            "not that it matches the manifest, is installed from, or is current."
        ),
        remedy="Pin direct dependencies to exact versions or commit the lock file.",
    ),
    Rule(
        id="deps.update-automation",
        title="Dependency update automation covers the manifest ecosystems",
        kind=KIND_CONFIG,
        languages=(
            "requirements-txt",
            "pyproject",
            "package-json",
            "dependabot-config",
            "renovate-config",
        ),
        applies_to=("requirements-txt", "pyproject", "package-json"),
        detect=_automation,
        blind_spots=(
            "Reads Dependabot config and Renovate JSON (a renovate.json5 is not parsed, so it "
            "counts as present for every ecosystem). It checks the ecosystem, not the directories, "
            "schedule or groups, and not that update pull requests are reviewed or merged."
        ),
        remedy="Add a Dependabot or Renovate configuration covering each manifest ecosystem.",
    ),
)
