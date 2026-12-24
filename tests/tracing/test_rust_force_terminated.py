"""A Rust test that kills a daemon it started (invented crate), with and without a
`[tracing] force_terminated` entry.

The Rust runtime writes a process's observations and its `end` line when the process exits
normally, so a killed process leaves a file with a header only. By default the gate fails on it;
an entry naming the process turns that into a note. Nothing else about the run changes.
"""

from __future__ import annotations

import json
from pathlib import Path

from riskrated.tracing import evidence as ev
from riskrated.tracing.config import ForceTerminated

from .test_rust_tracer import IT, needs_cargo, rust_trace, trace_lines, write_crate

DAEMON_RS = """\
use std::io::Write;

fn main() {
    // The call opens this process's trace file; then it waits to be stopped.
    println!("{}", fx::allow(true, true));
    std::io::stdout().flush().unwrap();
    loop {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}
"""

KILL_TEST = """\
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

#[test]
fn restart_kills_the_worker_it_started() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_daemon"))
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "yes");
    child.kill().unwrap();
    child.wait().unwrap();
}
"""

REASON = "the restart test kills the worker it starts"


def _crate(root: Path) -> Path:
    lock = write_crate(root, it=IT)
    (root / "src" / "bin").mkdir()
    (root / "src" / "bin" / "daemon.rs").write_text(DAEMON_RS, encoding="utf-8")
    (root / "tests" / "kill.rs").write_text(KILL_TEST, encoding="utf-8")
    return lock


def _truncation(findings: list[str]) -> list[str]:
    return [f for f in findings if "no end line" in f]


@needs_cargo
def test_a_killed_daemon_fails_the_gate_by_default(tmp_path: Path) -> None:
    run_dir, gate = rust_trace(tmp_path, _crate(tmp_path), flake_reruns=0)
    record = ev.load_record(run_dir)
    assert record["runs"]["plain"]["exit_code"] == 0
    assert record["runs"]["traced"]["exit_code"] == 0
    (finding,) = _truncation(gate.findings)
    assert "traced: trace file process-traced-daemon-" in finding
    assert "`[tracing] force_terminated`" in finding
    # What the daemon recorded before it was killed: its header, nothing else.
    (daemon,) = (run_dir / ev.TRACE_DIR).glob("process-traced-daemon-*.jsonl")
    assert [json.loads(x)["t"] for x in daemon.read_text().splitlines()] == ["header"]


@needs_cargo
def test_listing_the_daemon_turns_the_finding_into_a_note_and_nothing_else(
    tmp_path: Path,
) -> None:
    lock = _crate(tmp_path)
    _dir, bare = rust_trace(tmp_path, lock, flake_reruns=0)
    flagged = (ForceTerminated(REASON, process="daemon"),)
    run_dir, gate = rust_trace(tmp_path, lock, flake_reruns=0, force_terminated=flagged)
    assert _truncation(bare.findings) and not _truncation(gate.findings)
    (note,) = [n for n in gate.notes if n.startswith("ignored: force-terminated")]
    assert f"({REASON}): process `daemon`, 1 trace file (traced 1)" in note
    assert not [f for f in gate.findings if "force_terminated" in f], "the entry is not stale"
    # Every other finding of the unflagged run is still there; only the truncation one went.
    assert [f for f in bare.findings if "no end line" not in f] == gate.findings
    # The test harness process still wrote and sealed its own file.
    sealed = [r for r in trace_lines(run_dir, "traced") if r["t"] == "end"]
    assert sealed
