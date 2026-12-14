"""pytest plugin run INSIDE the target's interpreter by `rr map` (standard library only, plus
`coverage` when per-test coverage is requested).

It never decides anything. It writes what pytest knows to one JSON file (`RR_MAP_OUT`):

* collection: every collected item (node id, file, class, function, parametrization id, markers,
  fixtures with the file/line they are defined at) and every collection error;
* execution (only when `RR_MAP_COVERAGE=1`): per test the outcome of each phase and the source
  lines executed during the *call* phase. Lines executed during fixture setup/teardown are kept in
  separate contexts and are not reported as the test's lines.

Environment:
  RR_MAP_OUT       output JSON path (required)
  RR_MAP_ROOT      project root; every path in the output is relative to it, POSIX style
  RR_MAP_COVERAGE  "1" to record per-test executed lines
  RR_MAP_SOURCE    os.pathsep-separated absolute source directories to measure
"""

from __future__ import annotations

import inspect
import json
import os
import platform
import sys
from pathlib import Path
from typing import Any

_ITEMS: list[dict[str, Any]] = []
_COLLECT_ERRORS: list[dict[str, str]] = []
_OUTCOMES: dict[str, dict[str, str]] = {}
_STATE: dict[str, Any] = {"cov": None, "error": None, "unsupported": []}


def _root() -> Path:
    return Path(os.environ["RR_MAP_ROOT"]).resolve()


def _rel(path: str | Path) -> str | None:
    try:
        return Path(path).resolve().relative_to(_root()).as_posix()
    except (ValueError, OSError):
        return None


def _json_safe(value: Any) -> Any:
    if isinstance(value, str | int | float | bool) or value is None:
        return value
    return repr(value)


def _fixture_records(item: Any) -> tuple[list[dict[str, Any]] | None, str | None]:
    info = getattr(item, "_fixtureinfo", None)
    if info is None:
        return None, "item has no _fixtureinfo (pytest internals changed?)"
    name2defs = getattr(info, "name2fixturedefs", None)
    argnames = list(getattr(info, "argnames", ()))
    closure = list(getattr(info, "names_closure", ()))
    if name2defs is None:
        return None, "fixture info has no name2fixturedefs"
    explicit = list(argnames)
    for mark in item.iter_markers("usefixtures"):
        explicit.extend(str(a) for a in mark.args)
    reachable: set[str] = set()
    queue = list(explicit)
    while queue:
        name = queue.pop()
        if name in reachable:
            continue
        reachable.add(name)
        defs = name2defs.get(name)
        if defs:
            queue.extend(getattr(defs[-1], "argnames", ()))
    records: list[dict[str, Any]] = []
    for name in closure:
        defs = name2defs.get(name)
        rec: dict[str, Any] = {"name": name, "autouse": name not in reachable}
        if defs:
            func = inspect.unwrap(getattr(defs[-1], "func", None) or (lambda: None))
            code = getattr(func, "__code__", None)
            if code is not None:
                rec["file"] = _rel(code.co_filename)
                rec["line"] = code.co_firstlineno
                rec["function"] = getattr(func, "__qualname__", name)
        records.append(rec)
    return records, None


def _marker_records(item: Any) -> list[dict[str, Any]]:
    out = []
    for mark in item.iter_markers():
        out.append(
            {
                "name": mark.name,
                "args": [_json_safe(a) for a in mark.args],
                "kwargs": {str(k): _json_safe(v) for k, v in sorted(mark.kwargs.items())},
            }
        )
    return out


def pytest_collection_modifyitems(session: Any, config: Any, items: list[Any]) -> None:
    for item in items:
        path, line, _name = item.location
        callspec = getattr(item, "callspec", None)
        fixtures, fixture_error = _fixture_records(item)
        cls = getattr(item, "cls", None)
        _ITEMS.append(
            {
                "nodeid": item.nodeid,
                "file": _rel(getattr(item, "path", None) or path),
                "line": line,
                "name": item.name,
                "function": getattr(item, "originalname", None) or item.name,
                "class": cls.__qualname__ if cls is not None else None,
                "params": callspec.id if callspec is not None else None,
                "markers": _marker_records(item),
                "fixtures": fixtures,
                "fixture_error": fixture_error,
            }
        )


def _error_line(text: str) -> str:
    """The exception line of a pytest failure text (last `E ` line), else its last line."""
    lines = [ln.strip() for ln in text.strip().splitlines() if ln.strip()]
    errors = [ln[1:].strip() for ln in lines if ln.startswith("E ")]
    return errors[-1] if errors else (lines[-1] if lines else "")


def pytest_collectreport(report: Any) -> None:
    if getattr(report, "failed", False):
        text = str(getattr(report, "longreprtext", "") or report.longrepr)
        _COLLECT_ERRORS.append({"nodeid": report.nodeid, "message": _error_line(text)})


def pytest_configure(config: Any) -> None:
    # xdist runs tests (and collects) in worker processes this plugin does not see
    if getattr(config.option, "numprocesses", None) or hasattr(config, "workerinput"):
        _STATE["unsupported"].append("pytest-xdist (-n / --numprocesses) is not supported")
    if os.environ.get("RR_MAP_COVERAGE") != "1":
        return
    try:
        import coverage  # type: ignore[import-not-found,import-untyped,unused-ignore]
    except ImportError as exc:  # fail closed: the caller reports this as a failed dynamic run
        _STATE["error"] = f"the coverage package is not importable by the target interpreter: {exc}"
        return
    sources = [s for s in os.environ.get("RR_MAP_SOURCE", "").split(os.pathsep) if s]
    data_file = str(Path(os.environ["RR_MAP_OUT"]).with_suffix(".coverage"))
    cov = coverage.Coverage(
        data_file=data_file, source=sources or None, config_file=False, branch=False
    )
    cov.start()
    _STATE["cov"] = cov


def _switch(phase: str, item: Any) -> None:
    cov = _STATE["cov"]
    if cov is not None:
        cov.switch_context(f"{item.nodeid}|{phase}")


def pytest_runtest_setup(item: Any) -> None:
    _switch("setup", item)


def pytest_runtest_call(item: Any) -> None:
    _switch("call", item)


def pytest_runtest_teardown(item: Any) -> None:
    _switch("teardown", item)


def pytest_runtest_logreport(report: Any) -> None:
    _OUTCOMES.setdefault(report.nodeid, {})[report.when] = report.outcome
    cov = _STATE["cov"]
    if cov is not None and report.when == "teardown":
        cov.switch_context("")


def _lines_by_test(cov: Any) -> dict[str, dict[str, list[int]]]:
    data = cov.get_data()
    result: dict[str, dict[str, list[int]]] = {}
    for filename in sorted(data.measured_files()):
        rel = _rel(filename)
        if rel is None:
            continue
        for lineno, contexts in data.contexts_by_lineno(filename).items():
            for context in contexts:
                nodeid, _sep, phase = context.rpartition("|")
                if phase != "call" or not nodeid:
                    continue
                result.setdefault(nodeid, {}).setdefault(rel, []).append(lineno)
    return {
        nodeid: {f: sorted(set(lines)) for f, lines in sorted(files.items())}
        for nodeid, files in sorted(result.items())
    }


def _outside_modules() -> list[str]:
    """Top-level modules of the measured source dirs that were imported from outside the copy."""
    names: set[str] = set()
    for entry in os.environ.get("RR_MAP_SOURCE", "").split(os.pathsep):
        directory = Path(entry) if entry else None
        if directory is None or not directory.is_dir():
            continue
        for child in directory.iterdir():
            if child.is_dir() and (child / "__init__.py").is_file():
                names.add(child.name)
            elif child.suffix == ".py":
                names.add(child.stem)
    outside = []
    for name in sorted(names):
        module = sys.modules.get(name)
        paths = [getattr(module, "__file__", None), *list(getattr(module, "__path__", []))]
        where = next((p for p in paths if p), None)
        if module is not None and where is not None and _rel(where) is None:
            outside.append(name)
    return outside


def pytest_sessionfinish(session: Any, exitstatus: Any) -> None:
    doc: dict[str, Any] = {
        "python": sys.version.split()[0],
        "pytest": getattr(sys.modules.get("pytest"), "__version__", None),
        "implementation": platform.python_implementation(),
        "items": sorted(_ITEMS, key=lambda i: i["nodeid"]),
        "collect_errors": sorted(_COLLECT_ERRORS, key=lambda e: e["nodeid"]),
        "outcomes": {k: dict(sorted(v.items())) for k, v in sorted(_OUTCOMES.items())},
        "coverage": None,
        "coverage_error": _STATE["error"],
        "unsupported": _STATE["unsupported"],
        "outside_modules": _outside_modules(),
        "exitstatus": int(exitstatus),
    }
    cov = _STATE["cov"]
    if cov is not None:
        cov.stop()
        cov.save()
        doc["coverage"] = {
            "version": getattr(sys.modules.get("coverage"), "__version__", None),
            "lines": _lines_by_test(cov),
        }
    Path(os.environ["RR_MAP_OUT"]).write_text(
        json.dumps(doc, sort_keys=True, indent=1) + "\n", encoding="utf-8"
    )
