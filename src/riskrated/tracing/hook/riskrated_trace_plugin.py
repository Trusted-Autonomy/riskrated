"""pytest plugin for riskrated condition tracing (hook API v1). Standard library and pytest only.

Loaded with ``-p riskrated_trace_plugin`` from a hook directory the runner copied and hash-pinned.
Configured entirely by environment variables set by the runner:

    RR_TRACE_MODE       "trace" (install the probe runtime) or "plain" (results only)
    RR_TRACE_DIR        directory that receives one ``process-*.json`` file per pytest process
    RR_TRACE_RUN_ID     run id every file is bound to
    RR_TRACE_ROLE       "plain", "traced" or "rerun-<n>"
    RR_TRACE_PLAN_HASH  hash of the instrumentation plan (traced runs)
    RR_TRACE_SANDBOX    root of the sandbox copy the tests run in
    RR_TRACE_MANIFEST   JSON file {"files": {relative path: sha256 of the instrumented file}}

What it records per process: every test's phase outcomes, its markers (``req``, ``mcdc``, the
scaffold marker), the raw probe observations attributed to the test that was *running* (``call``
phase) or to ``<node>@setup`` / ``<node>@teardown`` pseudo-tests, interpreter facts (so an
unexpected
``sitecustomize`` is visible), and which instrumented files were actually loaded from the sandbox.
The file carries a ``binding`` digest over its canonical content, which includes the run id, hook
version and plan hash. Observations are written once, at session end.
"""

from __future__ import annotations

import builtins
import hashlib
import importlib
import inspect
import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

HOOK_API = 1
SCHEMA = "rr-trace-process-v1"
SCAFFOLD_MARKER = "riskrated_scaffold"
SENTINEL = "RISKRATED-SCAFFOLD-NOT-SATISFYING"
_FILES = ("riskrated_trace_runtime.py", "riskrated_trace_plugin.py")


def hook_digest(directory: Path) -> str:
    h = hashlib.sha256()
    for name in _FILES:
        h.update(name.encode() + b"\0" + (directory / name).read_bytes() + b"\0")
    return h.hexdigest()


def _env(name: str) -> str:
    value = os.environ.get(name)
    if value is None:
        raise pytest.UsageError(f"riskrated trace plugin: environment variable {name} is not set")
    return value


class _NoRuntime:
    """Stand-in for the probe runtime in plain (uninstrumented) runs: the real runtime is neither
    imported nor reachable, so test code cannot call it there."""

    OUTSIDE = ""

    def set_current(self, name: str) -> None:
        return None

    def reset_open(self) -> None:
        return None

    def snapshot(self) -> dict[str, Any]:
        return {}

    def anomalies(self) -> dict[str, int]:
        return {}


MODE = os.environ.get("RR_TRACE_MODE", "")
_HOOK_DIR = os.path.dirname(os.path.realpath(__file__))
rt: Any = _NoRuntime()
if MODE == "trace":
    rt = importlib.import_module("riskrated_trace_runtime")


def _probe_sites() -> dict[int, tuple[str, int, int]]:
    """Allowed probe sites from the plan the run was started with (checked against its hash)."""
    plan_path = os.environ.get("RR_TRACE_PLAN")
    expected = os.environ.get("RR_TRACE_PLAN_HASH", "")
    if not plan_path or not expected:
        raise RuntimeError("riskrated trace plugin: RR_TRACE_PLAN / RR_TRACE_PLAN_HASH not set")
    plan = json.loads(Path(plan_path).read_text(encoding="utf-8"))
    canonical = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    if hashlib.sha256(canonical.encode("ascii")).hexdigest() != expected:
        raise RuntimeError("riskrated trace plugin: plan.json does not match RR_TRACE_PLAN_HASH")
    sandbox = os.path.realpath(_env("RR_TRACE_SANDBOX"))
    sites: dict[int, tuple[str, int, int]] = {}
    for d in plan["decisions"]:
        real = os.path.realpath(os.path.join(sandbox, d["file"]))
        sites[int(d["k"])] = (real, int(d["line_start"]), int(d["line_end"]))
    return sites


if MODE == "trace":
    # Install before any target module is imported (this plugin is loaded by `-p`, before
    # conftest files and collection).
    rt.configure(_probe_sites())
    setattr(builtins, "__rr_rt__", rt)  # noqa: B010
# The hook directory was only needed to import this plugin and the runtime. Take it off sys.path and
# forget the runtime module so test code cannot `import riskrated_trace_runtime` (in plain runs it
# is not even imported). In traced runs the instrumented code still reaches it through the builtin.
sys.path[:] = [p for p in sys.path if not p or os.path.realpath(p) != _HOOK_DIR]
sys.modules.pop("riskrated_trace_runtime", None)

_results: dict[str, dict[str, Any]] = {}
_meta: dict[str, dict[str, Any]] = {}


def pytest_configure(config: pytest.Config) -> None:
    if MODE not in {"trace", "plain"}:
        raise pytest.UsageError("riskrated trace plugin: RR_TRACE_MODE must be 'trace' or 'plain'")
    for name in ("RR_TRACE_DIR", "RR_TRACE_RUN_ID", "RR_TRACE_ROLE", "RR_TRACE_SANDBOX"):
        _env(name)
    config.addinivalue_line("markers", "mcdc(tag): ties a test to one MC/DC vector")
    config.addinivalue_line("markers", "req(id): requirement id the decision is checked against")
    config.addinivalue_line(
        "markers", f"{SCAFFOLD_MARKER}: generated stub, NOT satisfying any gate until replaced"
    )


@pytest.hookimpl(wrapper=True)
def pytest_collection() -> Any:
    rt.set_current("<collection>")
    try:
        return (yield)
    finally:
        rt.set_current(rt.OUTSIDE)


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    root = Path(_env("RR_TRACE_SANDBOX")).resolve()
    for item in items:
        reqs: list[str] = []
        for mark in item.iter_markers(name="req"):
            reqs.extend(str(a) for a in mark.args)
        tags: list[str] = []
        for mark in item.iter_markers(name="mcdc"):
            tags.extend(str(a) for a in mark.args)
        sentinel = False
        func = getattr(item, "function", None)
        if func is not None:
            try:
                sentinel = SENTINEL in inspect.getsource(func)
            except (OSError, TypeError):
                sentinel = False
        try:
            rel = Path(str(item.path)).resolve().relative_to(root).as_posix()
        except ValueError:
            rel = str(item.path)
        _meta[item.nodeid] = {
            "file": rel,
            "req": sorted(set(reqs)),
            "mcdc": sorted(set(tags)),
            "scaffold_marker": item.get_closest_marker(SCAFFOLD_MARKER) is not None,
            "scaffold_sentinel": sentinel,
        }


def _phase(item: pytest.Item, suffix: str) -> None:
    rt.reset_open()
    rt.set_current(item.nodeid + suffix)


@pytest.hookimpl(wrapper=True)
def pytest_runtest_setup(item: pytest.Item) -> Any:
    _phase(item, "@setup")
    try:
        return (yield)
    finally:
        rt.reset_open()
        rt.set_current(rt.OUTSIDE)


@pytest.hookimpl(wrapper=True)
def pytest_runtest_call(item: pytest.Item) -> Any:
    _phase(item, "")
    try:
        return (yield)
    finally:
        rt.reset_open()
        rt.set_current(rt.OUTSIDE)


@pytest.hookimpl(wrapper=True)
def pytest_runtest_teardown(item: pytest.Item) -> Any:
    _phase(item, "@teardown")
    try:
        return (yield)
    finally:
        rt.reset_open()
        rt.set_current(rt.OUTSIDE)


def pytest_runtest_logreport(report: pytest.TestReport) -> None:
    entry = _results.setdefault(report.nodeid, {"phases": {}, "xfail": False})
    entry["phases"][report.when] = report.outcome
    if hasattr(report, "wasxfail"):
        entry["xfail"] = True


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _loaded_files(sandbox: Path) -> list[str]:
    root = os.path.realpath(sandbox)
    found: set[str] = set()
    for module in list(sys.modules.values()):
        file = getattr(module, "__file__", None)
        if not isinstance(file, str):
            continue
        real = os.path.realpath(file)
        if real.startswith(root + os.sep):
            found.add(Path(real).relative_to(root).as_posix())
    return sorted(found)


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    out_dir = Path(_env("RR_TRACE_DIR"))
    sandbox = Path(_env("RR_TRACE_SANDBOX"))
    role = _env("RR_TRACE_ROLE")
    here = Path(__file__).resolve().parent
    manifest_files: dict[str, str] = {}
    manifest_env = os.environ.get("RR_TRACE_MANIFEST")
    if manifest_env:
        manifest_files = dict(json.loads(Path(manifest_env).read_text(encoding="utf-8"))["files"])
    loaded = _loaded_files(sandbox)
    mismatched = []
    for rel, expected in sorted(manifest_files.items()):
        path = sandbox / rel
        if rel in loaded and (not path.is_file() or _sha256_file(path) != expected):
            mismatched.append(rel)
    worker = os.environ.get("PYTEST_XDIST_WORKER", "main")
    customize = {
        name: str(getattr(sys.modules[name], "__file__", ""))
        for name in ("sitecustomize", "usercustomize")
        if name in sys.modules
    }

    def _portable(text: str, box: Path, hook: Path) -> str:
        """Replace the machine-specific prefixes of the sandbox and hook directories."""
        for prefix, token in (
            (str(box), "<sandbox>"),
            (os.path.realpath(box), "<sandbox>"),
            (str(hook), "<hook>"),
            (os.path.realpath(hook), "<hook>"),
        ):
            text = text.replace(prefix, token)
        return text

    payload: dict[str, Any] = {
        "schema": SCHEMA,
        "hook_api": HOOK_API,
        "hook_version": hook_digest(here),
        "run_id": _env("RR_TRACE_RUN_ID"),
        "role": role,
        "mode": MODE,
        "plan_hash": os.environ.get("RR_TRACE_PLAN_HASH", ""),
        "worker": worker,
        "pid": os.getpid(),
        "exitstatus": int(exitstatus),
        "python": {
            "version": sys.version,
            "executable": os.path.basename(sys.executable),
            "pythonpath": _portable(os.environ.get("PYTHONPATH", ""), sandbox, here),
            "customize": customize,
        },
        "results": _results,
        "tests": _meta,
        "trace": rt.snapshot() if MODE == "trace" else {},
        "anomalies": rt.anomalies() if MODE == "trace" else {},
        "loaded_files": loaded,
        "instrumented_modified_after_load": mismatched,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    payload["binding"] = hashlib.sha256(canonical.encode("ascii")).hexdigest()
    out_dir.mkdir(parents=True, exist_ok=True)
    name = f"process-{role}-{worker}-{os.getpid()}.json"
    (out_dir / name).write_text(
        json.dumps(payload, sort_keys=True, indent=1, ensure_ascii=True) + "\n", encoding="utf-8"
    )
