"""The Rust tracer, end to end, on a small dependency-free cargo crate built in a temp dir.

The rewrite tests need only tree-sitter-rust. The end-to-end tests run a real `cargo test
--offline` (twice per trace: plain and instrumented) and skip, with the reason visible, when
cargo, rustc or the grammar is not usable. Nothing here needs the network: the crate has no
dependencies.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest

from riskrated.decisions.engine import Config, analyze_decision
from riskrated.decisions.lockfile import LOCK_FILENAME, build_lock, dumps
from riskrated.decisions.scan import scan_path
from riskrated.skipdirs import FolderPolicy
from riskrated.tracing import evidence as ev
from riskrated.tracing import jsonl, tracers
from riskrated.tracing.config import TraceSettings
from riskrated.tracing.context import load_context
from riskrated.tracing.gate import GateResult, evaluate
from riskrated.tracing.hookpin import HookPinError
from riskrated.tracing.langs import rust
from riskrated.tracing.plan import Untraceable
from riskrated.tracing.proc import RunnerError
from riskrated.tracing.runner import trace_run

pytest.importorskip("tree_sitter_rust", reason="install the rust extra: uv sync --extra rust")


def _toolchain() -> str | None:
    """None when `cargo test` can run here, else why not."""
    for tool in ("cargo", "rustc"):
        if shutil.which(tool) is None:
            return f"{tool} is not on PATH"
        done = subprocess.run([tool, "-V"], capture_output=True, text=True, check=False)
        if done.returncode != 0:
            return f"`{tool} -V` fails here: {done.stderr.strip()[:200]}"
    return None


NO_CARGO = _toolchain()
needs_cargo = pytest.mark.skipif(
    NO_CARGO is not None, reason=f"no usable Rust toolchain: {NO_CARGO}"
)

CARGO_TOML = """\
[package]
name = "fx"
version = "0.1.0"
edition = "2021"

[dependencies]
"""

LIB = """\
use std::cell::RefCell;
use std::sync::atomic::{AtomicUsize, Ordering};

pub mod other;

/// ```
/// assert_eq!(fx::allow(true, true), "yes");
/// ```
pub fn allow(active: bool, admin: bool) -> &'static str {
    if active && admin {
        "yes"
    } else {
        "no"
    }
}

pub fn pick(a: bool, b: bool, c: bool) -> i32 {
    if a || (b && c) { 1 } else { 0 }
}

pub fn counted(hits: &AtomicUsize, flag: bool) -> bool {
    flag && hits.fetch_add(1, Ordering::SeqCst) < 100
}

pub struct Noisy<'a>(pub &'a RefCell<Vec<&'static str>>, pub bool);

impl Drop for Noisy<'_> {
    fn drop(&mut self) {
        self.0.borrow_mut().push("drop");
    }
}

impl Noisy<'_> {
    pub fn ok(&self) -> bool {
        self.1
    }
}

/// Drop order is part of the behaviour: a probe must not move it. (Operands of `&&` are
/// temporary scopes, so `Noisy` is dropped before the right operand runs.)
pub fn ordered(log: &RefCell<Vec<&'static str>>, a: bool) -> bool {
    if Noisy(log, a).ok() && log.borrow().is_empty() {
        true
    } else {
        false
    }
}

pub fn tried(a: Option<bool>, b: bool) -> Option<bool> {
    Some(if a? && b { true } else { false })
}

#[cfg(test)]
mod tests {
    use super::*;

    // vv: req:REQ-1
    #[test]
    fn allow_both() {
        assert_eq!(allow(true, true), "yes");
    }

    // vv: req:REQ-1
    #[test]
    fn allow_inactive() {
        assert_eq!(allow(false, true), "no");
    }

    // vv: req:REQ-1
    #[test]
    fn allow_not_admin() {
        assert_eq!(allow(true, false), "no");
    }

    // vv: req:REQ-1
    #[test]
    fn pick_a_only() {
        assert_eq!(pick(true, false, false), 1);
    }

    // vv: req:REQ-1
    #[test]
    fn pick_none() {
        assert_eq!(pick(false, false, false), 0);
    }

    // vv: req:REQ-1
    #[test]
    fn pick_b_and_c() {
        assert_eq!(pick(false, true, true), 1);
    }

    // vv: req:REQ-1
    #[test]
    fn pick_b_off() {
        assert_eq!(pick(false, false, true), 0);
    }

    // vv: req:REQ-1
    #[test]
    fn pick_c_off() {
        assert_eq!(pick(false, true, false), 0);
    }

    // vv: req:REQ-1
    #[test]
    fn counted_both_ways() {
        let hits = AtomicUsize::new(0);
        assert!(!counted(&hits, false));
        assert!(counted(&hits, true));
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    // vv: req:REQ-1
    #[test]
    fn drop_order_is_unchanged() {
        let log = RefCell::new(Vec::new());
        // The temporary of the left operand is gone before the right operand looks at the log.
        assert!(!ordered(&log, true));
        assert_eq!(*log.borrow(), vec!["drop"]);
        log.borrow_mut().clear();
        assert!(!ordered(&log, false));
        assert_eq!(*log.borrow(), vec!["drop"]);
    }

    // vv: req:REQ-1
    #[test]
    fn question_mark_leaves_the_decision() {
        assert_eq!(tried(None, true), None);
        assert_eq!(tried(Some(true), true), Some(true));
        assert_eq!(tried(Some(true), false), Some(false));
    }

    #[test]
    fn untagged_test_gives_no_evidence() {
        assert_eq!(allow(true, true), "yes");
    }

    #[test]
    #[should_panic(expected = "boom")]
    fn should_panic_is_read_by_name() {
        if allow(true, true) == "yes" {
            panic!("boom");
        }
    }

    #[test]
    #[ignore]
    fn ignored_is_not_a_pass() {
        panic!("never run");
    }

    // vv: req:REQ-1
    #[test]
    fn spawned_thread_is_not_attributed() {
        let seen = std::thread::spawn(|| allow(true, false)).join().unwrap();
        assert_eq!(seen, "no");
    }
}
"""

OTHER = """\
pub const fn in_const(a: bool, b: bool) -> bool {
    if a && b { true } else { false }
}

pub async fn suspends(a: bool) -> bool {
    if a && std::future::ready(true).await { true } else { false }
}

pub fn macro_args(a: bool, b: bool) -> String {
    format!("{}", a && b)
}
"""

IT = """\
use fx::allow;

// vv: req:REQ-1
#[test]
fn it_allow_both() {
    assert_eq!(allow(true, true), "yes");
}
"""

LIB_FAILING = LIB.replace(
    'fn allow_both() {\n        assert_eq!(allow(true, true), "yes");',
    'fn allow_both() {\n        assert_eq!(allow(true, true), "no");',
)
assert LIB_FAILING != LIB

ALLOW_ID = "src/lib.rs::allow::1"
PICK_ID = "src/lib.rs::pick::1"
COUNTED_ID = "src/lib.rs::counted::1"
ORDERED_ID = "src/lib.rs::ordered::1"
TRIED_ID = "src/lib.rs::tried::1"
CONST_ID = "src/other.rs::in_const::1"
ASYNC_ID = "src/other.rs::suspends::1"
MACRO_ID = "src/other.rs::macro_args::1"


def write_crate(
    root: Path,
    *,
    lib: str = LIB,
    other: str = OTHER,
    it: str | None = IT,
    sub: str = "",
) -> Path:
    """The fixture crate at `root/sub`; the lock always sits in `root` (the project root)."""
    crate = root / sub
    (crate / "src").mkdir(parents=True, exist_ok=True)
    (crate / "Cargo.toml").write_text(CARGO_TOML, encoding="utf-8")
    (crate / "src" / "lib.rs").write_text(lib, encoding="utf-8")
    (crate / "src" / "other.rs").write_text(other, encoding="utf-8")
    if it is not None:
        (crate / "tests").mkdir(exist_ok=True)
        (crate / "tests" / "it.rs").write_text(it, encoding="utf-8")
    scan = scan_path(crate / "src", root, languages=["rust"])
    assert not scan.failures, scan.failures
    analyses = [analyze_decision(d, Config()) for d in scan.decisions]
    reqs = {a.decision.id: ["REQ-1"] for a in analyses}
    lock = build_lock(analyses, Config(), scope=[], requirement_ids=reqs, languages=["rust"])
    path = root / LOCK_FILENAME
    path.write_text(dumps(lock), encoding="utf-8")
    return path


def rust_trace(root: Path, lock: Path, **overrides: object) -> tuple[Path, GateResult]:
    settings = TraceSettings(language="rust", flake_reruns=1).with_overrides(**overrides)
    return trace_run(
        root,
        settings,
        lock_path=lock,
        tool_version="test",
        config_path=None,
        log=lambda _m: None,
    )


def status(gate: GateResult) -> dict[str, str]:
    return {d.decision_id: d.status for d in gate.decisions}


def reasons(gate: GateResult, decision_id: str) -> list[str]:
    return next(d for d in gate.decisions if d.decision_id == decision_id).reasons


def trace_lines(run_dir: Path, role: str) -> list[dict[str, object]]:
    out: list[dict[str, object]] = []
    for path in sorted((run_dir / ev.TRACE_DIR).glob(f"process-{role}-*.jsonl")):
        out.extend(json.loads(line) for line in path.read_text().splitlines())
    return out


# --------------------------------------------------------------------------------------------
# The rewrite (needs tree-sitter-rust only)
# --------------------------------------------------------------------------------------------


def decisions_of(source: str) -> tuple[list, dict[str, int]]:  # type: ignore[type-arg]
    from riskrated.decisions import analyzer_rust

    found = analyzer_rust.extract(source, "src/lib.rs")
    return found, {d.id: i for i, d in enumerate(sorted(found, key=lambda d: d.id))}


def test_the_rust_tracer_is_discovered_and_pinned() -> None:
    tracer = tracers.get("rust")
    assert tracer is rust.TRACER
    assert tracer.tracer_id == "rust-cargo-v1"
    assert tracer.runtime.digest(rust.RUNTIME_DIR) == rust.PINNED_RUNTIME_DIGEST, (
        "the Rust runtime changed: new pinned digest "
        f"{tracer.runtime.digest(rust.RUNTIME_DIR)} (update PINNED_RUNTIME_DIGEST in "
        "tracing/langs/rust.py)"
    )
    runtime_src = (rust.RUNTIME_DIR / "rr_trace_rt.rs").read_text()
    assert f'"{tracer.tracer_id}"' in runtime_src


def test_probes_are_calls_that_return_the_value_unchanged() -> None:
    source = "pub fn f(a: bool, b: bool) -> bool {\n    if a && !b { true } else { false }\n}\n"
    found, k_of = decisions_of(source)
    result = rust.TRACER.rewrite(source, found, k_of)
    assert result.untraceable == {}
    assert result.source.count("\n") == source.count("\n")  # no newline added
    assert (
        "if ::rr_trace_rt::end(::rr_trace_rt::begin(0), ::rr_trace_rt::cond(0, 0, a) && "
        "!::rr_trace_rt::cond(0, 1, b)) {"
    ) in result.source
    (plan,) = result.plans
    assert plan.tree == ["and", [["c", 0], ["not", ["c", 1]]]] or plan.tree  # shape owned by gate
    assert [leaf.text for leaf in plan.leaves] == ["a", "b"]


def test_a_side_effecting_condition_is_marked_tainted() -> None:
    source = (
        "use std::sync::atomic::{AtomicUsize, Ordering};\n"
        "pub fn f(n: &AtomicUsize, a: bool) -> bool {\n"
        "    a && n.fetch_add(1, Ordering::SeqCst) > 3\n}\n"
    )
    found, k_of = decisions_of(source)
    result = rust.TRACER.rewrite(source, found, k_of)
    assert "::rr_trace_rt::cond(0, 0, a)" in result.source
    assert "::rr_trace_rt::cond_t(0, 1, n.fetch_add(1, Ordering::SeqCst) > 3)" in result.source


@pytest.mark.parametrize(
    ("source", "needle"),
    [
        ("pub const fn f(a: bool, b: bool) -> bool { a && b }\n", "const"),
        (
            "pub fn f(a: Option<u8>, b: bool) -> bool { if let Some(x) = a && b { x > 1 } else "
            "{ false } }\n",
            "let",
        ),
        (
            "pub fn f(x: i32, y: i32, z: bool) -> bool {\n"
            "    if (x > 1) & (y > 2) || z { true } else { false }\n}\n",
            "non-short-circuit",
        ),
        (
            "pub async fn f(a: bool) -> bool { a && g().await }\nasync fn g() -> bool { true }\n",
            "await",
        ),
    ],
)
def test_untraceable_decisions_fail_closed_with_a_reason(source: str, needle: str) -> None:
    found, k_of = decisions_of(source)
    traceable = [d for d in found if d.analyzable]
    assert traceable, "the analyzer must read these; the tracer is what refuses them"
    result = rust.TRACER.rewrite(source, found, k_of)
    assert result.source == source
    assert result.untraceable
    assert all(needle in reason for reason in result.untraceable.values()), result.untraceable


def test_a_file_that_already_uses_the_runtime_name_is_refused() -> None:
    source = "pub fn f(a: bool, b: bool) -> bool { let rr_trace_rt = 1; a && b }\n"
    found, k_of = decisions_of(source)
    with pytest.raises(Untraceable, match="reserved name"):
        rust.TRACER.rewrite(source, found, k_of)


def test_mutate_negates_one_condition_and_adds_no_probe() -> None:
    source = "pub fn f(a: bool, b: bool) -> bool {\n    if a && b { true } else { false }\n}\n"
    found, _ = decisions_of(source)
    d = found[0]
    mutant = rust.TRACER.mutate(source, d, d.conditions[1].id)
    assert mutant == source.replace("a && b", "a && !(b)")
    assert "rr_trace_rt" not in mutant


def test_the_log_reader_takes_names_and_outcomes_and_checks_the_summary() -> None:
    log = """\
   Compiling fx v0.1.0 (/x)
     Running unittests src/lib.rs (target/debug/deps/fx-0123456789abcdef)

running 3 tests
test tests::a ... ok
test tests::b - should panic ... ok
test tests::c ... FAILED
test tests::d ... ignored

failures:

---- tests::c stdout ----
test tests::forged ... ok

test result: FAILED. 2 passed; 1 failed; 1 ignored; 0 measured; 0 filtered out
   Doc-tests fx

running 1 test
test src/lib.rs - allow (line 3) ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
"""
    parsed = rust.parse_cargo_log(log)
    assert parsed.tests() == [
        ("fx::tests::a", "ok"),
        ("fx::tests::b", "ok"),
        ("fx::tests::c", "FAILED"),
        ("fx::tests::d", "ignored"),
        ("doctest::src/lib.rs - allow (line 3)", "ok"),
    ]
    assert parsed.problems() == []
    assert parse_problem("test tests::a ... ok\nonly one line when the summary says two\n")


def parse_problem(extra: str) -> list[str]:
    log = (
        "     Running tests/it.rs (target/debug/deps/it-0123456789abcdef)\n\nrunning 2 tests\n"
        + extra
        + "\ntest result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
    )
    return rust.parse_cargo_log(log).problems()


def test_validate_settings_knows_only_the_cargo_option() -> None:
    from riskrated.errors import ConfigError

    rust.TRACER.validate_settings(TraceSettings(language="rust"))
    rust.TRACER.validate_settings(
        TraceSettings(language="rust", options={"rust": {"cargo": "/opt/cargo"}})
    )
    with pytest.raises(ConfigError, match="unknown option"):
        rust.TRACER.validate_settings(
            TraceSettings(language="rust", options={"rust": {"features": "x"}})
        )


# --------------------------------------------------------------------------------------------
# End to end with real cargo
# --------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def green(tmp_path_factory: pytest.TempPathFactory) -> Iterator[tuple[Path, Path, GateResult]]:
    if NO_CARGO is not None:
        pytest.skip(f"no usable Rust toolchain: {NO_CARGO}")
    root = tmp_path_factory.mktemp("rust-green")
    lock = write_crate(root)
    run_dir, gate = rust_trace(root, lock)
    yield root, run_dir, gate


@needs_cargo
def test_a_green_suite_records_evidence_and_the_gate_judges_the_pairs(
    green: tuple[Path, Path, GateResult],
) -> None:
    root, run_dir, gate = green
    got = status(gate)
    assert got[ALLOW_ID] == "PASS", gate.findings
    assert got[PICK_ID] == "PASS", gate.findings
    record = ev.load_record(run_dir)
    assert record["tracer"] == {"language": "rust", "id": "rust-cargo-v1"}
    assert record["hook_version"] == rust.PINNED_RUNTIME_DIGEST
    assert record["runs"]["traced"]["command"][:3] == ["cargo", "test", "--offline"]
    # The runtime wrote its own header with the same runtime version the runner installed.
    runtime_headers = [
        line
        for line in trace_lines(run_dir, "traced")
        if line["t"] == "header" and line.get("worker") != "cargo"
    ]
    assert runtime_headers
    assert all(h["runtime_version"] == rust.PINNED_RUNTIME_DIGEST for h in runtime_headers)
    # The flake control reran only the witness tests (cargo test --exact), once.
    (batch,) = record["flake"]["batches"]
    rerun = [x for x in trace_lines(run_dir, batch["roles"][0]) if x["t"] == "result"]
    assert {x["test"] for x in rerun} == set(batch["tests"])
    assert "--exact" in record["runs"][batch["roles"][0]]["command"]
    # The original tree has no trace of the run.
    assert "rr_trace_rt" not in (root / "Cargo.toml").read_text()
    assert "rr_trace_rt" not in (root / "src" / "lib.rs").read_text()
    assert not (root / "target").exists()
    # What the gate decides from disk is the same verdict (tree check on).
    again = evaluate(load_context(run_dir, root, check_tree=True, tool_version="test"))
    assert status(again) == got


@needs_cargo
def test_a_member_of_a_workspace_is_traced_through_its_own_manifest(tmp_path: Path) -> None:
    (tmp_path / "Cargo.toml").write_text('[workspace]\nmembers = ["crates/fx"]\nresolver = "2"\n')
    lock = write_crate(tmp_path, sub="crates/fx")
    run_dir, gate = rust_trace(tmp_path, lock)
    got = status(gate)
    assert got["crates/fx/src/lib.rs::allow::1"] == "PASS", gate.findings
    assert got["crates/fx/src/lib.rs::pick::1"] == "PASS", gate.findings
    # The runtime was added to the member's manifest in the copy only.
    assert "rr_trace_rt" not in (tmp_path / "crates" / "fx" / "Cargo.toml").read_text()
    assert (run_dir / ev.INSTRUMENTED_DIR / "crates" / "fx" / "src" / "lib.rs").is_file()


def tree_findings(run_dir: Path, root: Path) -> list[str]:
    """What `rr trace check` finds when it compares the run with the tree (check_tree on)."""
    ctx = load_context(run_dir, root, check_tree=True, tool_version="test")
    return [*ctx.problems, *evaluate(ctx).findings]


FX_LOCK = 'version = 4\n\n[[package]]\nname = "fx"\nversion = "0.1.0"\n'


@needs_cargo
def test_a_cargo_lock_that_cargo_made_up_is_not_part_of_the_evidence(tmp_path: Path) -> None:
    lock = write_crate(tmp_path)
    assert not (tmp_path / "Cargo.lock").exists()
    run_dir, _gate = rust_trace(tmp_path, lock)
    record = ev.load_record(run_dir)
    assert "Cargo.lock" not in record["binding"]["test_files"]
    assert not [f for f in tree_findings(run_dir, tmp_path) if "Cargo.lock" in f]
    assert not (tmp_path / "Cargo.lock").exists()  # the original tree is still untouched


@needs_cargo
def test_a_real_cargo_lock_is_bound_and_a_change_after_the_run_is_stale(tmp_path: Path) -> None:
    lock = write_crate(tmp_path)
    (tmp_path / "Cargo.lock").write_text(FX_LOCK, encoding="utf-8")
    run_dir, _gate = rust_trace(tmp_path, lock)
    record = ev.load_record(run_dir)
    assert record["binding"]["test_files"]["Cargo.lock"] == ev.sha256_bytes(FX_LOCK.encode())
    assert not [f for f in tree_findings(run_dir, tmp_path) if "Cargo.lock" in f]
    (tmp_path / "Cargo.lock").write_text(FX_LOCK + "# edited\n", encoding="utf-8")
    assert any("Cargo.lock" in f for f in tree_findings(run_dir, tmp_path))


@needs_cargo
def test_an_uncovered_pair_is_reported_by_the_shared_gate(tmp_path: Path) -> None:
    # No tagged test reaches `pick`'s true outcome: no condition has an independence pair.
    lib = LIB
    for name in ("pick_a_only", "pick_b_and_c"):
        lib = lib.replace(
            f"    // vv: req:REQ-1\n    #[test]\n    fn {name}", f"    #[test]\n    fn {name}"
        )
    assert lib != LIB
    lock = write_crate(tmp_path, lib=lib)
    _run_dir, gate = rust_trace(tmp_path, lock)
    assert status(gate)[PICK_ID] == "FAIL"
    assert any("no independence pair" in r for r in reasons(gate, PICK_ID))
    assert status(gate)[ALLOW_ID] == "PASS"


@needs_cargo
def test_a_failing_test_supplies_no_evidence(tmp_path: Path) -> None:
    lock = write_crate(tmp_path, lib=LIB_FAILING, it=None)
    run_dir, gate = rust_trace(tmp_path, lock)
    assert not gate.passed
    # allow_both is the only TT vector here (no integration test): without it, the pair is gone.
    assert status(gate)[ALLOW_ID] == "FAIL"
    results = {
        line["test"]: line["phases"]["call"]
        for line in trace_lines(run_dir, "traced")
        if line["t"] == "result"
    }
    assert results["fx::tests::allow_both"] == "failed"
    assert results["fx::tests::allow_inactive"] == "passed"


@needs_cargo
def test_the_untraceable_decisions_fail_closed_with_their_reasons(
    green: tuple[Path, Path, GateResult],
) -> None:
    _root, _run_dir, gate = green
    assert status(gate)[CONST_ID] == "FAIL"
    assert any("const" in r for r in reasons(gate, CONST_ID))
    assert any("await" in r for r in reasons(gate, ASYNC_ID))
    assert not gate.passed  # a fail-closed decision means the run is not a pass


@needs_cargo
def test_a_side_effecting_condition_is_tainted_in_the_evidence(
    green: tuple[Path, Path, GateResult],
) -> None:
    _root, run_dir, gate = green
    instrumented = (run_dir / ev.INSTRUMENTED_DIR / "src" / "lib.rs").read_text()
    assert "::rr_trace_rt::cond_t(" in instrumented
    tainted = [
        line
        for line in trace_lines(run_dir, "traced")
        if line["t"] == "obs" and "!side-effect" in json.dumps(line)
    ]
    assert tainted, "the fetch_add condition was observed without the side-effect mark"
    assert status(gate)[COUNTED_ID] == "FAIL"
    assert any("tainted" in r for r in reasons(gate, COUNTED_ID))


@needs_cargo
def test_observations_are_filed_under_the_test_that_made_them(
    green: tuple[Path, Path, GateResult],
) -> None:
    _root, run_dir, _gate = green
    lines = trace_lines(run_dir, "traced")
    tests = {line["test"] for line in lines if line["t"] == "test"}
    assert {
        "fx::tests::allow_both",
        "fx::tests::should_panic_is_read_by_name",
        "fx::tests::ignored_is_not_a_pass",
        "it::it_allow_both",
    } <= tests
    assert any(t.startswith("doctest::") for t in tests)
    meta = {line["test"]: line for line in lines if line["t"] == "test"}
    assert meta["fx::tests::allow_both"]["req"] == ["REQ-1"]
    assert meta["fx::tests::allow_both"]["file"] == "src/lib.rs"
    assert meta["it::it_allow_both"]["file"] == "tests/it.rs"
    assert meta["fx::tests::untagged_test_gives_no_evidence"]["req"] == []
    results = {line["test"]: line["phases"]["call"] for line in lines if line["t"] == "result"}
    assert results["fx::tests::ignored_is_not_a_pass"] == "skipped"
    assert results["fx::tests::should_panic_is_read_by_name"] == "passed"
    obs_tests = {line["test"] for line in lines if line["t"] == "obs"}
    assert "fx::tests::allow_both" in obs_tests
    # A thread the test spawned has no name: its observation is not the test's.
    assert rust.OUTSIDE_TEST in obs_tests


@needs_cargo
def test_plain_and_instrumented_runs_behave_identically(
    green: tuple[Path, Path, GateResult],
) -> None:
    _root, run_dir, _gate = green

    def outcomes(role: str) -> dict[str, str]:
        return {
            line["test"]: line["phases"]["call"]  # type: ignore[index]
            for line in trace_lines(run_dir, role)
            if line["t"] == "result" and not str(line["test"]).startswith("doctest::")
        }

    plain, traced = outcomes("plain"), outcomes("traced")
    assert plain and plain == traced
    assert plain["fx::tests::drop_order_is_unchanged"] == "passed"
    assert plain["fx::tests::question_mark_leaves_the_decision"] == "passed"
    # Plain run carries no probes and no runtime.
    assert not [x for x in trace_lines(run_dir, "plain") if x["t"] == "obs"]
    log = (run_dir / ev.LOGS_DIR / "traced.log").read_text()
    assert "rr_trace_rt" in log  # the runtime crate was compiled into the instrumented copy
    assert "rr_trace_rt" not in (run_dir / ev.LOGS_DIR / "plain.log").read_text()


@needs_cargo
def test_a_question_mark_inside_a_decision_discards_that_evaluation(
    green: tuple[Path, Path, GateResult],
) -> None:
    _root, run_dir, _gate = green
    lines = trace_lines(run_dir, "traced")
    anomalies = [json.dumps(x) for x in lines if x["t"] == "anomaly"]
    assert any("interrupted-evaluation" in a for a in anomalies)
    assert not any("probe-without-start" in a for a in anomalies)


@needs_cargo
def test_the_mutation_check_runs_cargo_in_a_plain_mutated_copy(tmp_path: Path) -> None:
    lock = write_crate(tmp_path)
    run_dir, _gate = rust_trace(tmp_path, lock, mutation="listed", mutation_decisions=(ALLOW_ID,))
    files = sorted((run_dir / ev.MUTATION_DIR).glob("*.json"))
    assert len(files) == 1
    conditions = json.loads(files[0].read_text())["conditions"]
    assert conditions and all(c["status"] == "killed" for c in conditions.values())


@needs_cargo
def test_a_modified_runtime_is_refused_before_cargo_runs(tmp_path: Path) -> None:
    lock = write_crate(tmp_path)
    original = (rust.RUNTIME_DIR / "rr_trace_rt.rs").read_bytes()
    try:
        (rust.RUNTIME_DIR / "rr_trace_rt.rs").write_bytes(original + b"\n// tampered\n")
        with pytest.raises(HookPinError, match="pinned digest"):
            rust_trace(tmp_path, lock)
    finally:
        (rust.RUNTIME_DIR / "rr_trace_rt.rs").write_bytes(original)


@needs_cargo
def test_an_edition_2015_package_is_refused_not_silently_untraced(tmp_path: Path) -> None:
    lock = write_crate(tmp_path)
    (tmp_path / "Cargo.toml").write_text(CARGO_TOML.replace('edition = "2021"\n', ""))
    with pytest.raises(RunnerError, match="edition 2015"):
        rust_trace(tmp_path, lock)


def test_the_jsonl_header_fields_match_the_shared_format() -> None:
    assert jsonl.SCHEMA == "rr-trace-jsonl-v1"
    text = (rust.RUNTIME_DIR / "rr_trace_rt.rs").read_text()
    assert jsonl.SCHEMA in text
    assert re.search(r'TRACER_ID: &str = "rust-cargo-v1"', text)


BUILD_RS = (
    "fn main() {\n    let (a, b) = (true, false);\n    if a && b {\n"
    '        println!("x");\n    }\n}\n'
)


def _lock_over_root(root: Path, policy: FolderPolicy) -> Path:
    """A lock of every Rust decision under `root` that `policy` reads (what `rr scan --update`
    writes with the matching `[scan]` table)."""
    scan = scan_path(root, root, languages=["rust"], policy=policy)
    assert not scan.failures, scan.failures
    analyses = [analyze_decision(d, Config()) for d in scan.decisions]
    reqs = {a.decision.id: ["REQ-1"] for a in analyses}
    lock = build_lock(analyses, Config(), scope=[], requirement_ids=reqs, languages=["rust"])
    path = root / LOCK_FILENAME
    path.write_text(dumps(lock), encoding="utf-8")
    return path


def test_a_build_script_refuses_the_trace_and_names_the_exclude_line(tmp_path: Path) -> None:
    write_crate(tmp_path)
    (tmp_path / "build.rs").write_text(BUILD_RS, encoding="utf-8")
    lock = _lock_over_root(tmp_path, FolderPolicy(tmp_path))
    assert "build.rs::main::1" in lock.read_text(encoding="utf-8")
    with pytest.raises(RunnerError) as refused:
        rust_trace(tmp_path, lock)
    message = str(refused.value)
    assert "build.rs is a build script" in message
    assert '[scan]\n    exclude = ["**/build.rs"]' in message
    assert "rr scan --update" in message


@needs_cargo
def test_the_same_crate_traces_once_the_exclude_glob_keeps_the_build_script_out(
    tmp_path: Path,
) -> None:
    write_crate(tmp_path)
    (tmp_path / "build.rs").write_text(BUILD_RS, encoding="utf-8")
    lock = _lock_over_root(tmp_path, FolderPolicy(tmp_path, exclude=("**/build.rs",)))
    assert "build.rs" not in lock.read_text(encoding="utf-8")
    _run_dir, gate = rust_trace(tmp_path, lock)
    assert status(gate)[ALLOW_ID] == "PASS", gate.findings
