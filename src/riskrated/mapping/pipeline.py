"""Orchestration of one `rr map` run (read config + register, index, collect, link, report)."""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from riskrated import __version__
from riskrated.config import Config, load_config
from riskrated.mapping import dynamic as dyn
from riskrated.mapping.decisions_map import DecisionProblem, DecisionRef, load_decisions
from riskrated.mapping.inventory import (
    Inventory,
    pytest_cases,
    resolve_citations,
    scenario_cases,
)
from riskrated.mapping.model import STRENGTHS, Link, TestCase
from riskrated.mapping.pyindex import ProjectIndex
from riskrated.mapping.routes import build_routes
from riskrated.mapping.rowmap import (
    DynamicData,
    MapResult,
    Options,
    TestKey,
    build_document,
    resolve_impls,
)
from riskrated.mapping.sandbox import (
    MappingError,
    copy_project,
    manifest_names,
    plugin_sha256,
    pytest_base,
    pytest_run,
)
from riskrated.mapping.sanitize import clean
from riskrated.mapping.static import StaticMapper
from riskrated.provisional import load_register_noticed
from riskrated.register import Register


@dataclass(frozen=True, slots=True)
class MapSettings:
    config_path: Path
    root: Path | None = None
    source_roots: tuple[str, ...] = ()
    lock: Path | None = None
    lock_root: str = "."
    python: str | None = None
    pythonpath: tuple[str, ...] = ()
    dynamic: bool = False
    timeout: int = 1800
    min_strength: str = "medium"
    min_lines: int = 1
    suggest: bool = False
    suggest_max: int = 8
    list_cap: int = 50
    keep_sandbox: bool = False
    pytest_args: tuple[str, ...] = ()


@dataclass(slots=True)
class Mapped:
    result: MapResult
    config: Config
    register: Register
    cases: dict[TestKey, TestCase]
    sandbox: Path | None


Log = Callable[[str], None]


def _stderr(msg: str) -> None:
    print(msg, file=sys.stderr)


def detect_source_roots(root: Path, register: Register) -> tuple[str, ...]:
    """Import roots of the register's implementation files: climb while `__init__.py` exists."""
    roots: set[str] = set()
    for row in register.rows:
        for entry in row.implementation:
            rel = entry.partition("::")[0].strip().removeprefix("./")
            if not rel.endswith(".py") or not (root / rel).is_file():
                continue
            parent = PurePosixPath(rel).parent
            while str(parent) != "." and (root / parent / "__init__.py").is_file():
                parent = parent.parent
            roots.add("" if str(parent) == "." else str(parent))
    return tuple(sorted(r or "." for r in roots))


def _build_index(
    root: Path, config: Config, register: Register, source_roots: tuple[str, ...]
) -> ProjectIndex:
    index = ProjectIndex(root)
    for sr in source_roots:
        index.add_tree(sr, is_source=True)
    for row in register.rows:
        for entry in row.implementation:
            rel = entry.partition("::")[0].strip().removeprefix("./")
            if rel.endswith(".py") and (root / rel).is_file():
                index.add_file(rel, is_source=True)
    for layer in config.layers:
        index.add_tree(layer.root, is_source=False)
    index.finalize(tuple(sr for sr in source_roots if sr != "."))
    return index


def _fixture_roots(case: TestCase, index: ProjectIndex) -> list[tuple[tuple[str, str], str]]:
    roots: list[tuple[tuple[str, str], str]] = []
    for fx in case.fixtures or []:
        if fx.get("autouse"):
            continue  # applies to every test; says nothing about this one
        file, func = fx.get("file"), fx.get("function")
        if not file or not func or file not in index.files:
            continue
        qual = str(func).replace("<locals>.", "")
        if qual in index.files[file].defs:
            roots.append(((file, qual), "fixture"))
    return roots


def _static_for_case(
    case: TestCase, index: ProjectIndex, mapper: StaticMapper
) -> tuple[list[Link], list[Link], bool]:
    """(links, heuristic links, analysis available)."""
    roots: list[tuple[tuple[str, str], str]] = []
    if case.file is None or case.file not in index.files:
        return [], [], False
    if case.kind == "pytest":
        if case.function is None:
            return [], [], False
        qual = f"{case.cls}.{case.function}" if case.cls else case.function
        defs = index.files[case.file].defs
        if qual not in defs:
            # nested classes / generated tests: fall back to a suffix match, else unavailable
            hits = [q for q in defs if q.endswith(f".{case.function}")]
            if len(hits) != 1:
                return [], [], False
            qual = hits[0]
        roots.append(((case.file, qual), "body"))
        roots.extend(_fixture_roots(case, index))
        heur = mapper.heuristic_links(case.file, case.function)
    else:
        defs = index.files[case.file].defs
        for name in ("run", "setup", "teardown"):
            if name in defs:
                roots.append(((case.file, name), "body"))
        if not roots:
            return [], [], False
        heur = []
    return mapper.links_for(roots, case.file), heur, True


def _file_imports(index: ProjectIndex, files: set[str]) -> dict[str, list[Link]]:
    out: dict[str, list[Link]] = {}
    for path in sorted(files):
        info = index.files.get(path)
        if info is None:
            continue
        links: dict[tuple[str, str], Link] = {}
        bindings = [(n, b) for n, b in sorted(info.imports.items())]
        bindings += [(b.module, b) for b in info.module_imports]
        for name, binding in bindings:
            target = index.resolve_binding(path, binding)
            if target is None or target.path not in index.files:
                continue
            if not index.files[target.path].is_source:
                continue
            qual = target.qual if target.kind == "symbol" else ""
            links[(target.path, qual)] = Link(
                target.path,
                qual,
                "import-only",
                "weak",
                "module",
                f"module-level import of {name}",
                (),
                0,
            )
        out[path] = list(links.values())
    return out


def run_mapping(settings: MapSettings, log: Log = _stderr) -> Mapped:
    if settings.min_strength not in STRENGTHS[:3]:
        raise MappingError("--min-strength must be one of strong, medium, weak")
    config = load_config(settings.config_path, settings.root)
    root = config.root
    register = load_register_noticed(config.resolve(config.register_path), config.register_format)
    source_roots = settings.source_roots or detect_source_roots(root, register)
    for sr in source_roots:
        if sr != "." and not (root / sr).is_dir():
            raise MappingError(f"source root {sr!r} is not a directory under {root}")
    failures: dict[str, Any] = {"parse": [], "collection": [], "scenarios": [], "dynamic": []}

    log(f"indexing source ({', '.join(source_roots) or 'no source roots'}) and tests")
    index = _build_index(root, config, register, source_roots)
    impls = resolve_impls(register.rows, index)
    # (resolve_impls may parse implementation files for the first time; collect failures after)
    failures["parse"] = [{"file": f, "error": m} for f, m in sorted(set(index.failures))]

    source_files = sorted(p for p, i in index.files.items() if i.is_source)
    routes = build_routes(index, source_files)
    mapper = StaticMapper(index, routes)

    pytest_layers = [ly for ly in config.layers if ly.kind == "pytest"]
    manifest_layers = [ly for ly in config.layers if ly.kind == "manifest"]
    if settings.dynamic and len(pytest_layers) != 1:
        raise MappingError("--dynamic supports exactly one pytest layer in this version")

    temp = Path(tempfile.mkdtemp(prefix="rr-map-"))
    sandbox = temp / "project"
    work = temp / "work"
    work.mkdir()
    keep = settings.keep_sandbox
    try:
        log("copying the project to a temporary sandbox (the original is never executed)")
        copy_project(root, sandbox)
        scrub = {"sandbox": sandbox, "root": root}
        env = dict(os.environ)
        inv = Inventory()
        warnings: list[str] = []
        dynamic_data: DynamicData | None = None
        runtime: dict[str, Any] = {}
        impl_dirs = sorted(
            {
                str(PurePosixPath(r.file).parent)
                for refs in impls.values()
                for r in refs
                if r.mappable
                and not any(
                    r.file == sr or r.file.startswith(sr.rstrip("/") + "/")
                    for sr in source_roots
                    if sr != "."
                )
            }
        )
        cov_dirs = [sr for sr in source_roots if sr != "."] + impl_dirs
        for layer in pytest_layers:
            log(f"collecting tests of layer {layer.name!r} (pytest --collect-only, in the sandbox)")
            base = pytest_base(layer.command, settings.python)
            doc, _ran = pytest_run(
                base=base,
                sandbox_root=sandbox,
                cwd_rel=layer.root,
                work_dir=work,
                name=f"collect-{layer.name}",
                pythonpath=settings.pythonpath,
                source_dirs=cov_dirs,
                extra_args=settings.pytest_args,
                collect_only=True,
                coverage=False,
                timeout=settings.timeout,
            )
            for err in doc.get("collect_errors") or []:
                failures["collection"].append(
                    {
                        "layer": layer.name,
                        "nodeid": str(err.get("nodeid", "")),
                        "message": clean(err.get("message", ""), scrub, env),
                    }
                )
            for reason in dyn.unusable_reasons(doc):
                failures["collection"].append(
                    {"layer": layer.name, "nodeid": "", "message": clean(reason, scrub, env)}
                )
            cases, warns = pytest_cases(layer, doc)
            warnings.extend(warns)
            inv.add(cases)
            runtime["python"] = doc.get("python")
            runtime["pytest"] = doc.get("pytest")
        for layer in manifest_layers:
            log(f"listing scenarios of layer {layer.name!r} (manifest command, in the sandbox)")
            try:
                names = manifest_names(
                    layer.command,
                    settings.python,
                    sandbox,
                    layer.root,
                    settings.pythonpath,
                    min(settings.timeout, 300),
                )
            except MappingError as exc:
                failures["scenarios"].append({"layer": layer.name, "error": clean(exc, scrub, env)})
                continue
            scen, warns = scenario_cases(layer, names, index)
            warnings.extend(warns)
            inv.add(scen)
        if settings.dynamic:
            layer = pytest_layers[0]
            log("running the tests with coverage contexts (this runs the whole suite once)")
            try:
                ddoc, ran = pytest_run(
                    base=pytest_base(layer.command, settings.python),
                    sandbox_root=sandbox,
                    cwd_rel=layer.root,
                    work_dir=work,
                    name=f"run-{layer.name}",
                    pythonpath=settings.pythonpath,
                    source_dirs=cov_dirs,
                    extra_args=settings.pytest_args,
                    collect_only=False,
                    coverage=True,
                    timeout=settings.timeout,
                )
                dynamic_data = dyn.parse_dynamic(ddoc)
                runtime["coverage"] = dynamic_data.coverage_version
                reasons = [
                    *([dynamic_data.failed_reason] if dynamic_data.failed_reason else []),
                    *dyn.unusable_reasons(ddoc),
                    *dyn.incomplete_reasons(ddoc),
                    *(["the dynamic run timed out; data is incomplete"] if ran.timed_out else []),
                ]
                failures["dynamic"].extend(clean(r, scrub, env) for r in reasons)
            except MappingError as exc:
                failures["dynamic"].append(clean(exc, scrub, env))
                dynamic_data = None
            if dynamic_data is not None and (
                dynamic_data.failed_reason or dyn.unusable_reasons(ddoc)
            ):
                dynamic_data = None

        # ---- static analysis
        cases_by_key: dict[TestKey, TestCase] = {(c.layer, c.id): c for c in inv.cases.values()}
        static: dict[TestKey, list[Link]] = {}
        heuristic: dict[TestKey, list[Link]] = {}
        unavailable: set[TestKey] = set()
        for key, case in sorted(cases_by_key.items()):
            links, heur, ok = _static_for_case(case, index, mapper)
            static[key] = links
            heuristic[key] = heur
            if not ok:
                unavailable.add(key)
        file_imports = _file_imports(
            index, {c.file for c in cases_by_key.values() if c.file is not None}
        )

        # ---- decisions
        decisions: list[DecisionRef] = []
        problems: list[DecisionProblem] = []
        lock_sha: str | None = None
        if settings.lock is not None:
            decisions, problems, lock_sha = load_decisions(root, settings.lock, settings.lock_root)

        citations = resolve_citations(register.rows, config.layers, inv)
        meta: dict[str, Any] = {
            "tool_version": __version__,
            "register": {
                "path": config.register_path,
                "sha256": register.sha256,
                "rows": len(register.rows),
            },
            "config_sha256": config.sha256,
            "layers": [
                {"name": ly.name, "kind": ly.kind, "prefix": ly.prefix, "root": ly.root}
                for ly in config.layers
            ],
            "source_roots": list(source_roots),
            "decision_lock": None
            if lock_sha is None
            else {"sha256": lock_sha, "root": settings.lock_root},
            "dynamic": bool(settings.dynamic),
            "runtime": {k: v for k, v in sorted(runtime.items()) if v},
            "mapping_plugin_sha256": plugin_sha256(),
            "warnings": sorted(set(warnings)),
            "routes_indexed": len(routes),
        }
        options = Options(
            min_score=config.min_score,
            min_strength=settings.min_strength,
            min_lines=settings.min_lines,
            suggest_max=settings.suggest_max,
            list_cap=settings.list_cap,
        )
        result = build_document(
            rows=register.rows,
            layers=config.layers,
            inv=inv,
            citations=citations,
            impls=impls,
            static=static,
            heuristic=heuristic,
            file_imports=file_imports,
            dynamic=dynamic_data,
            decisions=decisions,
            decision_problems=problems,
            analysis_unavailable=unavailable,
            options=options,
            meta=meta,
            failures=failures,
        )
        return Mapped(result, config, register, cases_by_key, sandbox if keep else None)
    finally:
        if keep:
            log(f"sandbox kept at {sandbox}")
        else:
            shutil.rmtree(temp, ignore_errors=True)
