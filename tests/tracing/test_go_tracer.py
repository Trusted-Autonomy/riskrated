"""The Go tracer end to end: real `go test` binaries driven through the real gate.

Needs `go` on PATH and the Go grammar (`riskrated[go]`); every test that runs Go skips with that
reason otherwise. Nothing here needs the network: the module has no dependencies (the vendor
fixture uses a sibling module through a local `replace`, offline).
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from riskrated.decisions import languages as langs
from riskrated.errors import ConfigError
from riskrated.tracing import evidence as ev
from riskrated.tracing import tracers
from riskrated.tracing.config import TraceSettings
from riskrated.tracing.context import load_context
from riskrated.tracing.gate import GateResult, evaluate
from riskrated.tracing.hookpin import HookPinError
from riskrated.tracing.langs import go
from riskrated.tracing.proc import RunnerError
from riskrated.tracing.seam import RuntimeArtifact, TracerSupport

from .go_fixture import (
    ALLOW_ID,
    CLASSIFY_LIST_ID,
    CLASSIFY_OR_ID,
    COMBINED_ID,
    COUNTED_ID,
    FX,
    FX_TEST,
    GATE_ID,
    GUARDED_ID,
    INIT_ID,
    MAIN_ID,
    PICK_ID,
    PROBE_SENSING_TEST,
    READY_ID,
    WARM_ID,
    conditions,
    go_skip_reason,
    go_trace,
    reasons,
    requires_go,
    status,
    write_files,
    write_lock,
    write_module,
)

if "go" not in langs.known():
    pytest.skip("tree-sitter-go is not installed (riskrated[go])", allow_module_level=True)

TRACEABLE = {ALLOW_ID, PICK_ID, GATE_ID, CLASSIFY_LIST_ID, CLASSIFY_OR_ID}


def without(tests: str, *names: str) -> str:
    """`tests` with the top-level test functions `names` removed (with their `// vv:` tag)."""
    out = tests
    for name in names:
        start = out.index(f"func {name}(")
        end = out.index("\n}\n", start) + 3
        tag = out.rfind("// vv:", 0, start)
        if tag != -1 and out[tag:start].count("\n") == 1:
            start = tag
        out = out[:start] + out[end:].lstrip("\n")
    return out


def trace_lines(run_dir: Path, role: str) -> list[dict[str, object]]:
    out: list[dict[str, object]] = []
    for path in sorted((run_dir / ev.TRACE_DIR).glob(f"process-{role}-*.jsonl")):
        out.extend(json.loads(line) for line in path.read_text().splitlines())
    return out


# --------------------------------------------------------------------------------------------
# Identity: the pinned runtime and the discovery (no `go` needed)
# --------------------------------------------------------------------------------------------


def test_the_go_tracer_is_discovered_and_satisfies_the_protocol() -> None:
    assert tracers.get("go") is go.TRACER
    assert isinstance(go.TRACER, TracerSupport)
    assert go.TRACER.language == "go"
    assert go.TRACER.tracer_id == go.TRACER_ID


def test_the_runtime_is_pinned_and_agrees_with_the_tracer() -> None:
    digest = go.GO_RUNTIME.digest(go.RUNTIME_DIR)
    assert digest == go.PINNED_RUNTIME_DIGEST, (
        f"the Go runtime changed: new pinned digest {digest} "
        "(update PINNED_RUNTIME_DIGEST in tracing/langs/go.py)"
    )
    source = (go.RUNTIME_DIR / "rr_trace_rt.go").read_text(encoding="utf-8")
    assert f'tracerID = "{go.TRACER_ID}"' in source
    # The runtime recomputes this digest itself, with go.mod as a constant (so a vendored copy
    # that has no go.mod agrees): the file and the constant must not drift apart.
    own = (go.RUNTIME_DIR / "go.mod").read_text(encoding="utf-8")
    assert f"ownGoMod = {json.dumps(own)}" in source


def test_install_copies_exactly_the_pinned_files(tmp_path: Path) -> None:
    assert go.GO_RUNTIME.install(tmp_path / "hook") == go.PINNED_RUNTIME_DIGEST
    assert sorted(p.name for p in (tmp_path / "hook").iterdir()) == sorted(go.RUNTIME_FILES)


# --------------------------------------------------------------------------------------------
# Settings and small pure functions
# --------------------------------------------------------------------------------------------


def go_settings(*args: str, **options: object) -> TraceSettings:
    return TraceSettings(language="go", test_args=args, options={"go": dict(options)})


def test_unknown_options_and_bad_types_are_config_errors() -> None:
    with pytest.raises(ConfigError, match="unknown option"):
        go.TRACER.validate_settings(go_settings(cargo="x"))
    with pytest.raises(ConfigError, match="must be a list"):
        go.TRACER.validate_settings(go_settings(packages="./..."))
    with pytest.raises(ConfigError, match="not found"):
        go.TRACER.validate_settings(go_settings(go="definitely-not-a-go-binary"))


@pytest.mark.parametrize(
    ("args", "needle"),
    [
        (("-run=TestX",), "selects or reformats tests"),
        (("-json",), "not supported"),
        (("-overlay=x.json",), "not supported"),
        (("--", "-test.run=X"), "set by the tracer"),
        (("--", "-count=2"), "set by the tracer"),
        (("--", "-shuffle=on"), "set by the tracer"),
        (("-tags", "x"), "not a flag"),
        (("./pkg",), "not a flag"),
        (("--", "-short", "verbose"), "not a flag"),
    ],
)
def test_arguments_the_tracer_owns_are_refused(args: tuple[str, ...], needle: str) -> None:
    with pytest.raises(ConfigError, match=needle):
        go.split_args(args)


def test_build_flags_and_test_flags_are_split_and_normalised() -> None:
    assert go.split_args(("-tags=x", "-race", "--", "-short", "-timeout=30s")) == (
        ["-tags=x", "-race"],
        ["-test.short", "-test.timeout=30s"],
    )
    assert go.split_args(()) == ([], [])


def test_portable_settings_name_no_absolute_path(tmp_path: Path) -> None:
    s = go_settings(go=str(tmp_path / "bin" / "go"), dir=str(tmp_path / "svc"))
    out = go.TRACER.portable_settings(s, tmp_path)
    assert out["options"]["go"] == {"go": "bin/go", "dir": "svc"}
    other = go.TRACER.portable_settings(s, tmp_path / "elsewhere")
    assert other["options"]["go"] == {"go": "go", "dir": "svc"}


@pytest.mark.parametrize(
    ("text", "exit_code", "expected"),
    [
        ("=== RUN   TestA\n--- PASS: TestA (0.00s)\nPASS\n", 0, "passed"),
        ("--- FAIL: TestA (0.00s)\n    a_test.go:1: no\nFAIL\n", 1, "failed"),
        ("--- SKIP: TestA (0.00s)\nPASS\n", 0, "skipped"),
        # A process that exits 0 without ever printing the test's result did not run it.
        ("testing: warning: no tests to run\nPASS\n", 0, "skipped"),
        ("--- PASS: TestA (0.00s)\n--- FAIL: TestA/sub (0.00s)\n", 0, "passed"),
        ("--- PASS: TestA (0.00s)\n", 2, "failed"),
    ],
)
def test_a_test_result_is_read_from_the_binary_output_and_exit_status(
    text: str, exit_code: int, expected: str
) -> None:
    assert go.parse_result(text, "TestA", exit_code) == expected


def test_a_runtime_file_is_sealed_only_when_it_is_whole(tmp_path: Path) -> None:
    whole = tmp_path / "whole.jsonl"
    body = b'{"t":"header"}\n{"t":"obs"}\n'
    whole.write_bytes(body)
    go._seal(whole, 0)
    lines = whole.read_bytes().splitlines()
    end = json.loads(lines[-1])
    assert end == {
        "t": "end",
        "exit_status": 0,
        "lines": 2,
        "digest": hashlib.sha256(body).hexdigest(),
    }
    cut = tmp_path / "cut.jsonl"
    cut.write_bytes(b'{"t":"header"}\n{"t":"ob')  # the process died mid-write
    go._seal(cut, 0)
    assert cut.read_bytes() == b'{"t":"header"}\n{"t":"ob'


# --------------------------------------------------------------------------------------------
# A traced run of the fixture module through the real gate
# --------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def green(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path, GateResult]:
    """One shared traced run of the fixture module: (project root, run dir, gate)."""
    if (why := go_skip_reason()) is not None:
        pytest.skip(why)
    root = tmp_path_factory.mktemp("gomod")
    lock = write_module(root)
    run_dir, gate = go_trace(root, lock)
    return root, run_dir, gate


@requires_go
def test_the_traceable_decisions_pass_with_independence_pairs(
    green: tuple[Path, Path, GateResult],
) -> None:
    root, _run_dir, gate = green
    got = status(gate)
    assert {i for i, s in got.items() if s == "PASS"} == TRACEABLE, got
    # Table-driven subtests with t.Parallel(), a tagless switch with a case list, and a merged
    # boolean all end in real pairs.
    for decision in TRACEABLE:
        assert set(conditions(gate, decision).values()) == {"PAIR"}, decision
    assert set(conditions(gate, CLASSIFY_LIST_ID)) == {"A", "B"}
    assert gate.findings == [] or all("not traceable" not in f for f in gate.findings)
    # The original tree has no trace of the run.
    assert "rr_trace_rt" not in (root / "go.mod").read_text()
    assert "rr_trace_rt" not in (root / "fx.go").read_text()
    assert not (root / "vendor").exists()


@requires_go
def test_every_untraceable_shape_is_reported_with_its_own_reason(
    green: tuple[Path, Path, GateResult],
) -> None:
    _root, _run_dir, gate = green
    got = status(gate)
    expected = {
        READY_ID: "package level",
        INIT_ID: "inside an init function",
        MAIN_ID: "inside TestMain",
        COMBINED_ID: "merged from two statements",
        GUARDED_ID: "recover()",
    }
    for decision, needle in expected.items():
        assert got[decision] == "FAIL", decision
        assert any("not traceable" in r and needle in r for r in reasons(gate, decision)), (
            decision,
            reasons(gate, decision),
        )
    assert not gate.passed


@requires_go
def test_a_side_effecting_condition_is_exact_but_never_counted_as_evidence(
    green: tuple[Path, Path, GateResult],
) -> None:
    _root, _run_dir, gate = green
    # TestCountedShortCircuits passes under the probes (the counter stays 0 when the flag is
    # false), so short-circuit is kept; the decision is not accepted on evidence it cannot trust.
    assert status(gate)[COUNTED_ID] == "FAIL"
    assert any("tainted" in r for r in reasons(gate, COUNTED_ID))


@requires_go
def test_an_evaluation_before_any_test_belongs_to_no_test(
    green: tuple[Path, Path, GateResult],
) -> None:
    _root, run_dir, gate = green
    obs = [x for x in trace_lines(run_dir, "traced") if x["t"] == "obs"]
    outside = [x for x in obs if x["test"] == go.OUTSIDE_TEST]
    assert outside, "the package-level call of Warm is filed under <outside-test>"
    # Warm(true, false) at program start would be the pair for B; it is not counted. Only
    # TestWarm's vector remains, so the decision has no pair.
    assert status(gate)[WARM_ID] == "FAIL"
    assert set(conditions(gate, WARM_ID).values()) == {"MISSING"}


@requires_go
def test_observations_are_filed_under_the_top_level_test_that_ran(
    green: tuple[Path, Path, GateResult],
) -> None:
    _root, run_dir, _gate = green
    tests_seen = {
        x["test"]
        for x in trace_lines(run_dir, "traced")
        if x["t"] == "obs" and x["test"] != go.OUTSIDE_TEST
    }
    assert ".::TestAllowBoth" in tests_seen and ".::TestPick" in tests_seen
    assert not any("/" in str(t) for t in tests_seen), "subtests belong to their top-level test"
    # Every runtime file is for this run and plan, with the pinned runtime version.
    record = ev.load_record(run_dir)
    assert record["tracer"] == {"language": "go", "id": go.TRACER_ID}
    assert record["hook_version"] == go.PINNED_RUNTIME_DIGEST
    headers = [x for x in trace_lines(run_dir, "traced") if x["t"] == "header"]
    runtime = [h for h in headers if h.get("worker") == "go"]
    assert runtime and all(h["runtime_version"] == go.PINNED_RUNTIME_DIGEST for h in runtime)
    assert all(h["run_id"] == record["run_id"] for h in runtime)


@requires_go
def test_plain_and_instrumented_runs_behave_identically(
    green: tuple[Path, Path, GateResult],
) -> None:
    _root, run_dir, _gate = green

    def outcomes(role: str) -> dict[str, str]:
        return {
            str(x["test"]): str(x["phases"]["call"])  # type: ignore[index]
            for x in trace_lines(run_dir, role)
            if x["t"] == "result"
        }

    plain, traced = outcomes("plain"), outcomes("traced")
    assert plain and plain == traced
    assert plain[".::TestPick"] == "passed"
    assert plain[".::TestSkippedIsNotAPass"] == "skipped"
    assert not [x for x in trace_lines(run_dir, "plain") if x["t"] == "obs"]
    # The plain run never loads the runtime; the traced build does.
    assert "rr_trace_rt" not in (run_dir / ev.LOGS_DIR / "plain.log").read_text()


@requires_go
def test_an_untagged_test_supplies_no_requirement(green: tuple[Path, Path, GateResult]) -> None:
    _root, run_dir, _gate = green
    tests = {x["test"]: x for x in trace_lines(run_dir, "traced") if x["t"] == "test"}
    assert tests[".::TestAllowBoth"]["req"] == ["REQ-1"]
    assert tests[".::TestUntaggedGivesNoEvidence"]["req"] == []
    assert tests[".::TestAllowBoth"]["file"] == "fx_test.go"


@requires_go
def test_the_flake_rerun_records_only_the_witness_tests(
    green: tuple[Path, Path, GateResult],
) -> None:
    root, run_dir, gate = green
    record = ev.load_record(run_dir)
    batch = record["flake"]["batches"][0]
    rerun = [x for x in trace_lines(run_dir, batch["roles"][0]) if x["t"] == "result"]
    assert {x["test"] for x in rerun} == set(batch["tests"]) <= gate.witness_tests()
    again = evaluate(load_context(run_dir, root, check_tree=True, tool_version="test"))
    assert status(again) == status(gate)


# --------------------------------------------------------------------------------------------
# The gate's other answers
# --------------------------------------------------------------------------------------------


@requires_go
def test_a_dropped_test_leaves_a_missing_independence_pair(tmp_path: Path) -> None:
    lock = write_module(tmp_path, tests=without(FX_TEST, "TestAllowNotAdmin"))
    _run_dir, gate = go_trace(tmp_path, lock)
    got = status(gate)
    assert got[ALLOW_ID] == "FAIL" and got[PICK_ID] == "PASS"
    assert conditions(gate, ALLOW_ID) == {"A": "PAIR", "B": "MISSING"}
    assert any("no independence pair" in r for r in reasons(gate, ALLOW_ID))


@requires_go
def test_a_failing_test_supplies_no_evidence(tmp_path: Path) -> None:
    broken = FX_TEST.replace(
        'if Allow(true, true) != "yes" {\n\t\tt.Fatal("both")',
        'if Allow(true, true) != "no" {\n\t\tt.Fatal("both")',
    )
    assert broken != FX_TEST
    lock = write_module(tmp_path, tests=broken)
    run_dir, gate = go_trace(tmp_path, lock)
    assert not gate.passed
    # TestAllowBoth is the only TT vector for Allow: without it the pairs are gone.
    assert status(gate)[ALLOW_ID] == "FAIL"
    results = {
        x["test"]: x["phases"]["call"]  # type: ignore[index]
        for x in trace_lines(run_dir, "traced")
        if x["t"] == "result"
    }
    assert results[".::TestAllowBoth"] == "failed"
    assert results[".::TestAllowInactive"] == "passed"


@requires_go
def test_a_behaviour_change_under_instrumentation_is_caught(tmp_path: Path) -> None:
    lock = write_module(tmp_path, extra={"sense_test.go": PROBE_SENSING_TEST})
    _run_dir, gate = go_trace(tmp_path, lock)
    assert not gate.passed
    assert any(
        "outcome differs between runs for .::TestFileHasNoProbes" in f for f in gate.findings
    ), gate.findings
    assert any("different go test exit statuses" in f for f in gate.findings), gate.findings


@requires_go
def test_an_instrumented_copy_that_does_not_compile_is_a_finding_not_a_pass(
    tmp_path: Path,
) -> None:
    # `f && g` on a defined bool type compiles as written but not as an argument to a bool probe.
    typed = (
        FX
        + "\ntype Flag bool\n\nfunc Typed(f, g Flag) bool {\n\tif f && g {\n\t\treturn true\n\t}\n"
        + "\treturn false\n}\n"
    )
    lock = write_module(tmp_path, fx=typed)
    run_dir, gate = go_trace(tmp_path, lock)
    assert not gate.passed
    assert (
        "the instrumented copy did not compile (see logs/traced.log): a probe may not fit the "
        "code (a defined bool type, an untyped constant)"
    ) in gate.findings
    assert not any("does not pass uninstrumented" in f for f in gate.findings)
    assert status(gate)["fx.go::Typed::1"] == "FAIL"
    assert "cannot use f" in (run_dir / ev.LOGS_DIR / "traced.log").read_text()


@requires_go
def test_the_mutation_check_kills_a_flipped_condition(tmp_path: Path) -> None:
    lock = write_module(tmp_path)
    run_dir, gate = go_trace(
        tmp_path, lock, mutation="listed", mutation_decisions=tuple(sorted(TRACEABLE))
    )
    files = sorted((run_dir / ev.MUTATION_DIR).glob("*.json"))
    assert len(files) == len(TRACEABLE)
    for file in files:
        conds = json.loads(file.read_text())["conditions"]
        assert conds and all(c["status"] == "killed" for c in conds.values()), file.name
    assert all(status(gate)[i] == "PASS" for i in TRACEABLE)


@requires_go
def test_a_mutation_no_test_notices_survives(tmp_path: Path) -> None:
    weak = FX_TEST.replace(
        'if Allow(true, true) != "yes" {\n\t\tt.Fatal("both")',
        'if Allow(true, true) == "" {\n\t\tt.Fatal("both")',
    )
    weak = weak.replace(
        'if Allow(false, true) != "no" {\n\t\tt.Fatal("inactive")',
        'if Allow(false, true) == "" {\n\t\tt.Fatal("inactive")',
    )
    weak = weak.replace(
        'if Allow(true, false) != "no" {\n\t\tt.Fatal("not admin")',
        'if Allow(true, false) == "" {\n\t\tt.Fatal("not admin")',
    )
    lock = write_module(tmp_path, tests=weak)
    run_dir, _gate = go_trace(tmp_path, lock, mutation="listed", mutation_decisions=(ALLOW_ID,))
    (file,) = sorted((run_dir / ev.MUTATION_DIR).glob("*.json"))
    conds = json.loads(file.read_text())["conditions"]
    assert {c["status"] for c in conds.values()} == {"survived"}


@requires_go
def test_test_flags_after_the_separator_reach_the_binary(tmp_path: Path) -> None:
    slow = (
        FX_TEST.replace("import (\n", 'import (\n\t"time"\n')
        + "\nfunc TestSlow(t *testing.T) {\n\ttime.Sleep(30 * time.Second)\n}\n"
    )
    lock = write_module(tmp_path, tests=slow)
    run_dir, gate = go_trace(tmp_path, lock, test_args=("--", "-timeout=2s"))
    results = {
        x["test"]: x["phases"]["call"]  # type: ignore[index]
        for x in trace_lines(run_dir, "traced")
        if x["t"] == "result"
    }
    assert results[".::TestSlow"] == "failed" and results[".::TestPick"] == "passed"
    assert not gate.passed


# --------------------------------------------------------------------------------------------
# Layouts
# --------------------------------------------------------------------------------------------


@requires_go
def test_a_module_in_a_subdirectory_is_found_and_ids_are_project_relative(
    tmp_path: Path,
) -> None:
    lock = write_module(tmp_path, sub="svc")
    run_dir, gate = go_trace(tmp_path, lock)
    got = status(gate)
    assert got["svc/fx.go::Allow::1"] == "PASS" and got["svc/fx.go::Pick::1"] == "PASS"
    tests = {x["test"]: x for x in trace_lines(run_dir, "traced") if x["t"] == "test"}
    assert tests["svc::TestAllowBoth"]["file"] == "svc/fx_test.go"


@requires_go
def test_two_modules_in_one_workspace_are_traced_together(tmp_path: Path) -> None:
    for name in ("a", "b"):
        write_files(tmp_path / name, go_mod=f"module example.com/{name}\n\ngo 1.22\n")
    (tmp_path / "go.work").write_text("go 1.22\n\nuse (\n\t./a\n\t./b\n)\n", encoding="utf-8")
    lock = write_lock(tmp_path)
    run_dir, gate = go_trace(tmp_path, lock)
    got = status(gate)
    assert got["a/fx.go::Allow::1"] == "PASS" and got["b/fx.go::Allow::1"] == "PASS"
    tests = {x["test"] for x in trace_lines(run_dir, "traced") if x["t"] == "test"}
    assert {"a::TestPick", "b::TestPick"} <= tests
    for name in ("a", "b"):
        assert "rr_trace_rt" not in (tmp_path / name / "go.mod").read_text()


@requires_go
def test_two_modules_without_a_workspace_need_a_dir_option(tmp_path: Path) -> None:
    for name in ("a", "b"):
        write_files(tmp_path / name, go_mod=f"module example.com/{name}\n\ngo 1.22\n")
    lock = write_lock(tmp_path)
    with pytest.raises(RunnerError, match="dir"):
        go_trace(tmp_path, lock)


DEP_GO = "package dep\n\nfunc Yes() bool { return true }\n"
USES_DEP = FX + "\nfunc FromDep() bool {\n\treturn dep.Yes()\n}\n"


@requires_go
def test_a_vendored_module_is_traced_offline_through_its_vendor_directory(
    tmp_path: Path,
) -> None:
    dep = tmp_path / "dep"
    dep.mkdir()
    (dep / "go.mod").write_text("module example.com/dep\n\ngo 1.22\n", encoding="utf-8")
    (dep / "dep.go").write_text(DEP_GO, encoding="utf-8")
    app = tmp_path / "app"
    fx = USES_DEP.replace(
        'import "sync/atomic"', 'import (\n\t"sync/atomic"\n\n\t"example.com/dep"\n)'
    )
    write_files(
        app,
        fx=fx,
        go_mod=(
            "module example.com/app\n\ngo 1.22\n\nrequire example.com/dep v0.0.0\n\n"
            "replace example.com/dep => ../dep\n"
        ),
    )
    env = {**os.environ, "GOFLAGS": "-mod=mod", "GOPROXY": "off", "GOTOOLCHAIN": "local"}
    done = subprocess.run(
        ["go", "mod", "vendor"], cwd=app, env=env, capture_output=True, text=True, check=False
    )
    assert done.returncode == 0, done.stderr
    lock = write_lock(tmp_path, app)
    # Two go.mod files (the sibling dependency is part of the project): name the module.
    run_dir, gate = go_trace(tmp_path, lock, options={"go": {"dir": "app"}})
    got = status(gate)
    assert got["app/fx.go::Allow::1"] == "PASS" and got["app/fx.go::Pick::1"] == "PASS"
    assert not (app / "vendor" / "rr.invalid").exists()
    assert "rr_trace_rt" not in (app / "vendor" / "modules.txt").read_text()
    instrumented = run_dir / ev.INSTRUMENTED_DIR
    assert (instrumented / "app" / "fx.go").is_file()


@requires_go
def test_a_go_toolchain_newer_than_the_module_directive_is_not_needed(tmp_path: Path) -> None:
    """A module that declares an old language version (before per-iteration loop variables) still
    builds and traces; the fixture's parallel subtests use their own copy of the case."""
    old = FX_TEST.replace("for _, tc := range cases {", "for _, tc := range cases {\n\t\ttc := tc")
    lock = write_module(tmp_path, go_mod="module example.com/fx\n\ngo 1.18\n", tests=old)
    _run_dir, gate = go_trace(tmp_path, lock)
    assert status(gate)[PICK_ID] == "PASS"


@requires_go
def test_a_module_that_declares_a_go_version_older_than_1_16_is_refused(tmp_path: Path) -> None:
    lock = write_module(tmp_path, go_mod="module example.com/fx\n\ngo 1.15\n")
    with pytest.raises(RunnerError, match="1.16"):
        go_trace(tmp_path, lock)


@requires_go
def test_a_missing_go_executable_is_a_config_error(tmp_path: Path) -> None:
    lock = write_module(tmp_path)
    with pytest.raises(ConfigError, match="not found"):
        go_trace(tmp_path, lock, options={"go": {"go": "definitely-not-a-go-binary"}})


# --------------------------------------------------------------------------------------------
# The seam contract, for the Go tracer: the gate trusts nothing the runtime says
# --------------------------------------------------------------------------------------------


def copy_run(run_dir: Path, tmp_path: Path) -> Path:
    dest = tmp_path / "run"
    shutil.copytree(run_dir, dest)
    return dest


def runtime_file(run_dir: Path) -> tuple[dict[str, object], str, Path]:
    record = ev.load_record(run_dir)
    name = next(n for n in record["runs"]["traced"]["files"] if "-go-" in n)
    return record, name, run_dir / ev.TRACE_DIR / name


def write_record(run_dir: Path, record: dict[str, object]) -> None:
    (run_dir / ev.RECORD_FILE).write_text(ev.dumps(record), encoding="utf-8")


@requires_go
def test_the_gate_replays_observations_it_does_not_trust_the_runtime(
    green: tuple[Path, Path, GateResult], tmp_path: Path
) -> None:
    root, original, _gate = green
    run_dir = copy_run(original, tmp_path)
    record, name, path = runtime_file(run_dir)
    # Forge every observation's outcome and re-seal the file, so the hash and the end line are
    # valid: only the replay in the shared gate can catch it.
    lines = [json.loads(x) for x in path.read_text().splitlines()[:-1]]
    for line in lines:
        if line["t"] == "obs":
            head, _, out = line["token"].partition(">")
            line["token"] = head + ">" + ("F" if out == "T" else "T")
    sealed = b"".join((json.dumps(x, sort_keys=True) + "\n").encode() for x in lines)
    end = {
        "t": "end",
        "exit_status": 0,
        "lines": len(lines),
        "digest": hashlib.sha256(sealed).hexdigest(),
    }
    path.write_bytes(sealed + (json.dumps(end, sort_keys=True) + "\n").encode())
    record["runs"]["traced"]["files"][name] = ev.sha256_file(path)  # type: ignore[index]
    write_record(run_dir, record)
    gate = evaluate(load_context(run_dir, root, check_tree=False, tool_version="test"))
    assert not gate.passed
    assert status(gate)[ALLOW_ID] == "FAIL"


@requires_go
def test_a_truncated_evidence_file_fails_closed(
    green: tuple[Path, Path, GateResult], tmp_path: Path
) -> None:
    root, original, _gate = green
    run_dir = copy_run(original, tmp_path)
    record, name, path = runtime_file(run_dir)
    lines = path.read_bytes().splitlines(keepends=True)
    path.write_bytes(b"".join(lines[:-1]))  # the process "died" before its end line
    record["runs"]["traced"]["files"][name] = ev.sha256_file(path)  # type: ignore[index]
    write_record(run_dir, record)
    ctx = load_context(run_dir, root, check_tree=False, tool_version="test")
    assert any("no end line" in p for p in ctx.problems)
    assert not evaluate(ctx).passed


@requires_go
def test_a_tampered_or_foreign_evidence_file_is_rejected(
    green: tuple[Path, Path, GateResult], tmp_path: Path
) -> None:
    root, original, _gate = green
    run_dir = copy_run(original, tmp_path)
    record, name, path = runtime_file(run_dir)
    before = path.read_bytes()
    path.write_bytes(before + b"\n")
    ctx = load_context(run_dir, root, check_tree=False, tool_version="test")
    assert any("does not match the hash" in p for p in ctx.problems)
    path.write_bytes(before.replace(str(record["run_id"]).encode(), b"someone-elses-run"))
    record["runs"]["traced"]["files"][name] = ev.sha256_file(path)  # type: ignore[index]
    write_record(run_dir, record)
    ctx = load_context(run_dir, root, check_tree=False, tool_version="test")
    assert any("different run_id" in p for p in ctx.problems)


@requires_go
def test_a_modified_runtime_is_refused_before_go_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = tmp_path / "fake-runtime"
    shutil.copytree(go.RUNTIME_DIR, fake)
    (fake / "rr_trace_rt.go").write_text(
        (fake / "rr_trace_rt.go").read_text() + "\n// tampered\n", encoding="utf-8"
    )
    artifact = RuntimeArtifact(fake, go.RUNTIME_FILES, go.PINNED_RUNTIME_DIGEST)
    monkeypatch.setattr(go.TRACER, "runtime", artifact)
    lock = write_module(tmp_path / "proj")
    with pytest.raises(HookPinError, match="pinned digest"):
        go_trace(tmp_path / "proj", lock)


@requires_go
def test_a_runtime_that_reports_the_wrong_tracer_is_not_accepted(
    green: tuple[Path, Path, GateResult], tmp_path: Path
) -> None:
    root, original, _gate = green
    run_dir = copy_run(original, tmp_path)
    record, name, path = runtime_file(run_dir)
    forged = path.read_bytes().replace(go.TRACER_ID.encode(), b"some-other-tracer-v9")
    assert forged != path.read_bytes()
    path.write_bytes(forged)
    record["runs"]["traced"]["files"][name] = ev.sha256_file(path)  # type: ignore[index]
    write_record(run_dir, record)
    ctx = load_context(run_dir, root, check_tree=False, tool_version="test")
    assert ctx.problems or not evaluate(ctx).passed
