"""Static egress scan: which Python files use an outside AI processor, and is each use declared?

Reads `*.py` with `ast` only (nothing is imported or executed, no network). A file "uses" a
processor when it

* imports a module that is a known AI-SDK signature or one a registered vendor lists in
  `modules` (`import x`, `import x.y`, `from x import y`; relative imports are ignored);
* calls `importlib.import_module("x")` or `__import__("x")` with a string literal; or
* contains a string literal naming a known or registered `hosts` entry.

Every use must be covered, or the scan reports a problem (fail closed):

* the file belongs to no system in the data map          -> classify it;
* the signature belongs to no registered vendor           -> register the vendor and declare a flow;
* the signature belongs to vendor V, and an owning system S has no declared flow S -> V.

What this does NOT see, and the report says so: any language but Python; a processor reached
through an internal wrapper (the wrapper file is what is checked); a host built at runtime;
a dynamic import with a non-literal target (listed as a warning, not a failure); a processor
absent from the built-in list that no vendor declares (the list is a heuristic, not complete);
data that actually flows. A clean result means "no undeclared use of a *known* signature in
files the scan read", nothing more.
"""

from __future__ import annotations

import ast
import os
import re
from dataclasses import dataclass
from pathlib import Path

from .model import DataMap

# Heuristic and incomplete by design. Extend per project through a vendor's `modules`/`hosts`.
KNOWN_AI_MODULES: tuple[str, ...] = (
    "openai", "anthropic", "google.generativeai", "google.genai", "google.cloud.aiplatform",
    "vertexai", "cohere", "mistralai", "groq", "together", "replicate", "litellm",
    "huggingface_hub", "langchain_openai", "langchain_anthropic", "langchain_google_genai",
)
KNOWN_AI_HOSTS: tuple[str, ...] = (
    "api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com",
    "api.cohere.com", "api.mistral.ai", "api.groq.com", "api.together.xyz", "openrouter.ai",
    "api.x.ai", "api.perplexity.ai", "api.deepseek.com",
)

SKIP_DIRS = frozenset({
    ".git", ".hg", ".venv", "venv", "env", "node_modules", "__pycache__", ".tox", ".nox",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".hypothesis", "build", "dist", ".riskrated",
})
_MAX_FILE_BYTES = 2 * 1024 * 1024
_DYNAMIC_IMPORTERS = ("__import__", "import_module")


@dataclass(frozen=True)
class EgressResult:
    problems: tuple[str, ...]
    warnings: tuple[str, ...]
    notes: tuple[str, ...]
    files_scanned: int
    files_excluded: int
    uses: int

    @property
    def passed(self) -> bool:
        return not self.problems


@dataclass(frozen=True)
class _Use:
    line: int
    kind: str  # "module" or "host"
    signature: str


def glob_regex(pattern: str) -> re.Pattern[str]:
    """Posix glob: `**/` any directories (or none), `**` anything, `*` and `?` within a segment."""
    out: list[str] = []
    i = 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("^" + "".join(out) + "$")


def _python_files(root: Path) -> tuple[list[str], int]:
    """Relative posix paths of regular `*.py` files, sorted; and a count of symlinks skipped."""
    found: list[str] = []
    skipped_links = 0
    for current, dirs, files in os.walk(root, followlinks=False):
        here = Path(current)
        kept = []
        for name in sorted(dirs):
            if name in SKIP_DIRS:
                continue
            if (here / name).is_symlink():
                skipped_links += 1
                continue
            kept.append(name)
        dirs[:] = kept
        for name in sorted(files):
            if not name.endswith(".py"):
                continue
            full = here / name
            if full.is_symlink():
                skipped_links += 1
                continue
            found.append(full.relative_to(root).as_posix())
    return sorted(found), skipped_links


def _host_pattern(host: str) -> re.Pattern[str]:
    return re.compile(r"(?<![a-z0-9.-])" + re.escape(host) + r"(?![a-z0-9-])")


def _module_matches(candidate: str, signature: str) -> bool:
    return candidate == signature or candidate.startswith(signature + ".")


def _scan_tree(
    tree: ast.AST, modules: list[str], hosts: dict[str, re.Pattern[str]], rel: str
) -> tuple[list[_Use], list[str]]:
    uses: dict[tuple[int, str, str], _Use] = {}
    warnings: list[str] = []

    def add(line: int, kind: str, signature: str) -> None:
        uses.setdefault((line, kind, signature), _Use(line, kind, signature))

    def from_candidate(candidate: str, line: int) -> None:
        for sig in modules:
            if _module_matches(candidate, sig):
                add(line, "module", sig)

    for node in ast.walk(tree):
        line = getattr(node, "lineno", 0)
        if isinstance(node, ast.Import):
            for alias in node.names:
                from_candidate(alias.name, line)
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                from_candidate(node.module, line)
                for alias in node.names:
                    if alias.name != "*":
                        from_candidate(f"{node.module}.{alias.name}", line)
        elif isinstance(node, ast.Call):
            func = node.func
            name = func.id if isinstance(func, ast.Name) else (
                func.attr if isinstance(func, ast.Attribute) else None
            )
            if name in _DYNAMIC_IMPORTERS and node.args:
                target = node.args[0]
                if isinstance(target, ast.Constant) and isinstance(target.value, str):
                    from_candidate(target.value, line)
                else:
                    warnings.append(
                        f"{rel}:{line}: dynamic import with a non-literal target; not analysed"
                    )
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            lowered = node.value.lower()
            for host, pattern in hosts.items():
                if host in lowered and pattern.search(lowered):
                    add(line, "host", host)
    return sorted(uses.values(), key=lambda u: (u.line, u.kind, u.signature)), warnings


def scan_egress(root: Path, data_map: DataMap) -> EgressResult:
    # signature -> registered vendor ids that declare it; empty tuple = known signature, no vendor
    module_vendors: dict[str, tuple[str, ...]] = {m: () for m in KNOWN_AI_MODULES}
    host_vendors: dict[str, tuple[str, ...]] = {h: () for h in KNOWN_AI_HOSTS}
    for vendor in data_map.vendors:
        for module in vendor.modules:
            module_vendors[module] = (*module_vendors.get(module, ()), vendor.id)
        for host in vendor.hosts:
            host_vendors[host] = (*host_vendors.get(host, ()), vendor.id)
    modules = sorted(module_vendors)
    hosts = {h: _host_pattern(h) for h in sorted(host_vendors)}

    owners = [(s, [glob_regex(p) for p in s.paths]) for s in data_map.systems]
    excludes = [glob_regex(p) for p in data_map.exclude_paths]
    declared = {(f.system, f.vendor) for f in data_map.flows}

    files, skipped_links = _python_files(root)
    problems: list[str] = []
    warnings: list[str] = []
    evidenced: set[tuple[str, str]] = set()
    scanned = excluded = total_uses = 0

    for rel in files:
        if any(rx.match(rel) for rx in excludes):
            excluded += 1
            continue
        scanned += 1
        full = root / rel
        try:
            raw = full.read_bytes()
            if len(raw) > _MAX_FILE_BYTES:
                raise ValueError(f"larger than {_MAX_FILE_BYTES} bytes")
            tree = ast.parse(raw, filename=rel)
        except (OSError, SyntaxError, ValueError, RecursionError) as exc:
            problems.append(
                f"{rel}: cannot be analysed ({type(exc).__name__}: {exc}); fails closed"
            )
            continue
        uses, dynamic = _scan_tree(tree, modules, hosts, rel)
        warnings.extend(dynamic)
        if not uses:
            continue
        file_systems = [s for s, rxs in owners if any(rx.match(rel) for rx in rxs)]
        for use in uses:
            total_uses += 1
            vendors = (module_vendors if use.kind == "module" else host_vendors)[use.signature]
            where = f"{rel}:{use.line}: {use.kind} {use.signature!r}"
            if not file_systems:
                problems.append(
                    f"{where}: used in a file that belongs to no system in the data map"
                )
                continue
            if not vendors:
                problems.append(
                    f"{where}: an AI processor signature that no registered vendor declares "
                    f"(systems: {', '.join(s.id for s in file_systems)})"
                )
                continue
            for system in file_systems:
                for vendor_id in vendors:
                    if (system.id, vendor_id) in declared:
                        evidenced.add((system.id, vendor_id))
                    else:
                        problems.append(
                            f"{where}: vendor {vendor_id} used from system {system.id} with no "
                            f"declared flow {system.id} -> {vendor_id}"
                        )

    notes: list[str] = []
    for flow in data_map.flows:
        if (flow.system, flow.vendor) not in evidenced:
            notes.append(
                f"flow {flow.system} -> {flow.vendor}: no use found in the Python scanned "
                f"(may run through another language, a wrapper or runtime configuration)"
            )
    if skipped_links:
        notes.append(f"{skipped_links} symlink(s) not followed")
    return EgressResult(
        problems=tuple(problems), warnings=tuple(warnings), notes=tuple(notes),
        files_scanned=scanned, files_excluded=excluded, uses=total_uses,
    )
