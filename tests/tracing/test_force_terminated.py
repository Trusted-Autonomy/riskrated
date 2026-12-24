"""`[tracing] force_terminated`: a test that kills a process it started leaves a trace file with no
`end` line. By default that fails the gate; a listed process or test turns that one finding into a
note. Everything here uses the toy tracer of `test_seam_contract.py` (it writes the same
`rr-trace-jsonl-v1` files as the Rust, Go, TypeScript, JVM and C runtimes) with an invented rule
set; the toy run's own process ends normally and a second, invented `daemon` process is added whose
file stops short, as a killed process's would. `test_rust_force_terminated.py` does it with a real
invented Rust crate."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from riskrated.errors import ConfigError
from riskrated.tracing import evidence as ev
from riskrated.tracing import jsonl
from riskrated.tracing.config import ForceTerminated, TraceSettings, load_settings
from riskrated.tracing.context import load_context
from riskrated.tracing.gate import GateContext, GateResult, build_document, evaluate
from riskrated.tracing.report import render_markdown

from . import test_seam_contract as seam
from .test_seam_contract import PICK_ID, TESTS, ToyTracer, toy_trace, without, write_project

toy = seam.toy  # the toy-tracer fixture, shared with the seam contract tests

REASON = "the restart test kills the worker it started"
DAEMON = {"process": "daemon", "reason": REASON}
KILLED_TEST = "tests/cases.toytest::restart_kills_the_worker"


def entries(*raw: dict[str, str]) -> tuple[ForceTerminated, ...]:
    return tuple(ForceTerminated.from_table(r, "test entry") for r in raw)


def save(run_dir: Path, record: dict[str, Any]) -> None:
    (run_dir / ev.RECORD_FILE).write_text(ev.dumps(record), encoding="utf-8")


def add_process(
    run_dir: Path,
    *,
    worker: str = "daemon",
    tests: tuple[str, ...] = (KILLED_TEST,),
    half_line: bool = False,
    sealed: bool = False,
    exit_status: int = 0,
    role: str = "traced",
) -> Path:
    """Add the trace file of a second process of the run: the header, one `test` line for each of
    `tests`, then either nothing more (killed), half of one more line, or the `end` line (`sealed`).
    Returns its path; the run record lists it."""
    record = ev.load_record(run_dir)
    main = next(iter(record["runs"][role]["files"]))
    header = (run_dir / ev.TRACE_DIR / main).read_bytes().splitlines(keepends=True)[0]
    data = header
    for name in tests:
        line = {
            "file": "tests/cases.toytest",
            "mcdc": [],
            "req": [],
            "scaffold_marker": False,
            "scaffold_sentinel": False,
            "t": "test",
            "test": name,
        }
        data += (json.dumps(line, sort_keys=True) + "\n").encode()
    if half_line:
        data += b'{"files": ["src/rul'
    if sealed:
        import hashlib

        end = {
            "t": "end",
            "exit_status": exit_status,
            "lines": 1 + len(tests),
            "digest": hashlib.sha256(data).hexdigest(),
        }
        data += (json.dumps(end, sort_keys=True) + "\n").encode()
    name = f"process-{role}-{worker}-90001.jsonl"
    path = run_dir / ev.TRACE_DIR / name
    path.write_bytes(data)
    record["runs"][role]["files"][name] = ev.sha256_file(path)
    save(run_dir, record)
    return path


def rewrite(run_dir: Path, path: Path, data: bytes, role: str = "traced") -> None:
    """Replace a trace file by `data` and keep the run record's hash in step."""
    path.write_bytes(data)
    record = ev.load_record(run_dir)
    record["runs"][role]["files"][path.name] = ev.sha256_file(path)
    save(run_dir, record)


def context(run_dir: Path, root: Path) -> GateContext:
    return load_context(run_dir, root, check_tree=False, tool_version="test")


def make_run(
    toy: ToyTracer,
    root: Path,
    *raw: dict[str, str],
    tests: str = TESTS,
    killed: bool = True,
    half_line: bool = False,
) -> Path:
    """A toy run whose settings carry the `force_terminated` entries `raw` and, with `killed`, an
    added `daemon` process whose file stops short. The entries are bound into the run record, so
    they must be in place when the run is made."""
    lock = write_project(root, tests=tests)
    run_dir, _gate = toy_trace(root, lock, force_terminated=entries(*raw))
    if killed:
        add_process(run_dir, half_line=half_line)
    return run_dir


# --------------------------------------------------------------------------------------------
# Default behaviour and what an entry changes
# --------------------------------------------------------------------------------------------


def test_without_an_entry_a_killed_process_still_fails_the_gate(
    toy: ToyTracer, tmp_path: Path
) -> None:
    run_dir = make_run(toy, tmp_path)
    ctx = context(run_dir, tmp_path)
    (problem,) = ctx.problems
    assert "daemon-90001.jsonl has no end line" in problem
    assert "`[tracing] force_terminated`" in problem
    assert not evaluate(ctx).passed
    assert not ctx.notes
    assert ctx.ignored_terminations == []


def test_a_process_entry_turns_the_missing_end_line_into_a_visible_note(
    toy: ToyTracer, tmp_path: Path
) -> None:
    run_dir = make_run(toy, tmp_path, {"process": "dae*", "reason": REASON})
    ctx = context(run_dir, tmp_path)
    assert ctx.problems == []
    gate = evaluate(ctx)
    assert gate.passed, gate.findings
    (note,) = gate.notes
    assert note.startswith(f"ignored: force-terminated ({REASON}): process `dae*`, 1 trace file")
    assert "(traced 1)" in note
    assert "1 complete line kept as evidence" in note  # the `test` line; the header is not counted
    assert "half-written" not in note
    doc = build_document(ctx, gate)
    assert doc["force_terminated"]["entries"] == [{"process": "dae*", "reason": REASON}]
    (ignored,) = doc["force_terminated"]["ignored"]
    assert ignored["process"] == "daemon"
    assert ignored["role"] == "traced"
    assert ignored["partial_line_dropped"] is False
    assert "ignored: force-terminated" in render_markdown(doc, toy)
    json.dumps(doc)


def test_a_sealed_process_is_not_touched_by_an_entry_and_the_entry_is_then_stale(
    toy: ToyTracer, tmp_path: Path
) -> None:
    run_dir = make_run(toy, tmp_path, DAEMON, killed=False)
    add_process(run_dir, sealed=True)
    ctx = context(run_dir, tmp_path)
    assert [p.split(":")[0] for p in ctx.problems] == ["stale-force-terminated"]
    assert ctx.ignored_terminations == []


def test_complete_lines_before_the_kill_stay_evidence_and_the_half_line_is_dropped(
    toy: ToyTracer, tmp_path: Path
) -> None:
    # Without an entry both facts are reported: the half line and the missing end line.
    bare_dir = make_run(toy, tmp_path / "bare", half_line=True)
    bare, problems = toy.collect(bare_dir, ev.load_record(bare_dir), "traced")
    assert bare is not None
    assert any("partial line" in p for p in problems)
    assert any("no end line" in p for p in problems)
    # With one, the complete lines are merged exactly as before and the half line is counted out.
    run_dir = make_run(toy, tmp_path / "flagged", DAEMON, half_line=True)
    data, problems = toy.collect(run_dir, ev.load_record(run_dir), "traced")
    assert problems == []
    assert data is not None
    assert data.meta.keys() == bare.meta.keys()
    assert KILLED_TEST in data.meta, "the line before the kill is still read"
    assert data.loaded_files == bare.loaded_files, "the half `loaded` line is not"
    (ignored,) = data.ignored
    assert ignored.partial_line_dropped is True
    assert ignored.complete_lines == 1
    assert "1 half-written last line dropped" in context(run_dir, tmp_path / "flagged").notes[0]


def test_a_header_that_was_cut_in_half_is_covered_only_by_a_process_entry(
    toy: ToyTracer, tmp_path: Path
) -> None:
    def half_header(root: Path, entry: dict[str, str]) -> GateContext:
        run_dir = make_run(toy, root, entry, killed=False)
        path = add_process(run_dir)
        rewrite(run_dir, path, path.read_bytes().splitlines(keepends=True)[0][:40])
        return context(run_dir, root)

    ctx = half_header(tmp_path / "by-test", {"test": "*", "reason": REASON})
    assert any("is empty" in p for p in ctx.problems)  # a test entry needs a test to match
    ctx = half_header(tmp_path / "by-process", DAEMON)
    assert ctx.problems == []
    assert ctx.ignored_terminations[0].complete_lines == 0


def test_a_test_entry_covers_a_file_only_when_every_test_in_it_matches(
    toy: ToyTracer, tmp_path: Path
) -> None:
    other = "tests/cases.toytest::other_case"
    pattern = {"test": "tests/cases.toytest::restart_*", "reason": REASON}
    # The file names the restart test and one more: the entry fits only one of them.
    mixed = make_run(toy, tmp_path / "mixed", pattern, killed=False)
    add_process(mixed, tests=(KILLED_TEST, other))
    ctx = context(mixed, tmp_path / "mixed")
    assert any("no end line" in p for p in ctx.problems)
    assert any(p.startswith("stale-force-terminated") for p in ctx.problems)
    # The file names only the restart test.
    only = make_run(toy, tmp_path / "only", pattern)
    ctx = context(only, tmp_path / "only")
    assert ctx.problems == []
    assert "test `tests/cases.toytest::restart_*`" in ctx.notes[0]
    # A file that names no test at all cannot be tied to a test.
    none = make_run(toy, tmp_path / "none", pattern, killed=False)
    add_process(none, tests=())
    ctx = context(none, tmp_path / "none")
    assert any("no end line" in p for p in ctx.problems)


# --------------------------------------------------------------------------------------------
# What an entry cannot do
# --------------------------------------------------------------------------------------------


def test_an_entry_that_matches_nothing_is_a_finding_so_entries_do_not_rot(
    toy: ToyTracer, tmp_path: Path
) -> None:
    run_dir = make_run(  # every process ended normally
        toy, tmp_path, DAEMON, {"test": "gone::*", "reason": "old"}, killed=False
    )
    ctx = context(run_dir, tmp_path)
    stale = [p for p in ctx.problems if p.startswith("stale-force-terminated")]
    assert len(stale) == 2
    assert "entry 1" in stale[0] and "process `daemon`" in stale[0] and REASON in stale[0]
    assert "entry 2" in stale[1] and "test `gone::*`" in stale[1]
    assert not evaluate(ctx).passed


def test_one_entry_covers_the_killed_process_and_a_different_one_stays_stale(
    toy: ToyTracer, tmp_path: Path
) -> None:
    run_dir = make_run(toy, tmp_path, DAEMON, {"process": "gone", "reason": "old"})
    ctx = context(run_dir, tmp_path)
    (problem,) = ctx.problems
    assert problem.startswith("stale-force-terminated") and "entry 2" in problem
    assert len(ctx.notes) == 1


def test_an_entry_never_covers_a_malformed_or_foreign_or_edited_file(
    toy: ToyTracer, tmp_path: Path
) -> None:
    run_dir = make_run(toy, tmp_path, DAEMON)
    (path,) = (p for p in (run_dir / ev.TRACE_DIR).glob("*daemon*"))
    good = path.read_bytes()
    run_id = ev.load_record(run_dir)["run_id"].encode()
    for text, expect in (
        (good.replace(b'"t": "test"', b'"t": "tes', 1), "malformed"),
        (good.replace(run_id, b"someone-elses-run", 1), "different run_id"),
        (good.replace(b'"schema": "rr-trace-jsonl-v1"', b'"schema": "other"', 1), "malformed"),
        (good.replace(b'"t": "test"', b'"t": "teleport"', 1), "malformed"),
    ):
        assert text != good
        rewrite(run_dir, path, text)
        ctx = context(run_dir, tmp_path)
        assert any(expect in p and "daemon-" in p for p in ctx.problems), (expect, ctx.problems)
        assert ctx.ignored_terminations == []


def test_a_half_line_after_a_valid_end_line_is_not_a_kill(toy: ToyTracer, tmp_path: Path) -> None:
    run_dir = make_run(toy, tmp_path, DAEMON, killed=False)
    path = add_process(run_dir, sealed=True)
    rewrite(run_dir, path, path.read_bytes() + b'{"t": "obs"')
    ctx = context(run_dir, tmp_path)
    assert any("partial line" in p for p in ctx.problems)


def test_an_entry_does_not_hide_a_missing_vector_or_other_gate_findings(
    toy: ToyTracer, tmp_path: Path
) -> None:
    run_dir = make_run(toy, tmp_path, DAEMON, tests=without(TESTS, "pick_b_only"))
    ctx = context(run_dir, tmp_path)
    assert ctx.problems == []
    gate = evaluate(ctx)
    assert not gate.passed
    pick = next(d for d in gate.decisions if d.decision_id == PICK_ID)
    assert pick.status == "FAIL"
    assert any("no independence pair" in r for r in pick.reasons)
    assert len(gate.notes) == 1  # still visible


def test_a_process_that_ended_with_an_error_is_not_covered(toy: ToyTracer, tmp_path: Path) -> None:
    """One process was killed on purpose (listed); another ended by itself with an error. The
    second writes its `end` line, so the entry has nothing to do with it and the gate still
    compares the exit statuses of the traced and the plain run."""
    run_dir = make_run(toy, tmp_path, DAEMON)
    add_process(run_dir, worker="helper", sealed=True, exit_status=3)
    ctx = context(run_dir, tmp_path)
    assert ctx.problems == []
    assert len(ctx.ignored_terminations) == 1
    gate = evaluate(ctx)
    assert not gate.passed
    assert any("exit status" in f for f in gate.findings), gate.findings


def test_adding_an_entry_after_the_run_is_refused(toy: ToyTracer, tmp_path: Path) -> None:
    """The entries are part of the settings the run record binds; they cannot be added afterwards
    to turn a failed run into a passing one."""
    run_dir = make_run(toy, tmp_path)
    record = ev.load_record(run_dir)
    record["settings"]["force_terminated"] = [DAEMON]
    save(run_dir, record)
    ctx = context(run_dir, tmp_path)
    assert any("does not match its binding" in p for p in ctx.problems)
    assert not evaluate(ctx).passed


def test_the_entries_are_part_of_what_the_run_recorded() -> None:
    settings = TraceSettings(force_terminated=(ForceTerminated(REASON, process="w"),))
    again = TraceSettings.from_json(settings.to_json())
    assert again.force_terminated == settings.force_terminated
    assert "force_terminated" not in TraceSettings().to_json()
    assert jsonl._worker_of("process-rerun-1-poller_daemon-412.jsonl", "rerun-1") == "poller_daemon"


# --------------------------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------------------------


def settings_from(tmp_path: Path, body: str) -> TraceSettings:
    path = tmp_path / "riskrated.toml"
    path.write_text("[tracing]\n" + body, encoding="utf-8")
    return load_settings(path)


def test_force_terminated_is_read_from_inline_tables_or_an_array_of_tables(tmp_path: Path) -> None:
    inline = settings_from(
        tmp_path,
        'force_terminated = [{ process = "w*", reason = "a" }, { test = "t::*", reason = "b" }]\n',
    )
    assert inline.force_terminated == (
        ForceTerminated("a", process="w*"),
        ForceTerminated("b", test="t::*"),
    )
    spread = settings_from(tmp_path, '[[tracing.force_terminated]]\nprocess = "w*"\nreason = "a"\n')
    assert spread.force_terminated == (ForceTerminated("a", process="w*"),)
    assert settings_from(tmp_path, "").force_terminated == ()


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ('force_terminated = "w"\n', "must be a list of tables"),
        ('force_terminated = ["w"]\n', "force_terminated[1] must be a table"),
        ('force_terminated = [{ process = "w" }]\n', "force_terminated[1].reason"),
        ('force_terminated = [{ process = "w", reason = "  " }]\n', "force_terminated[1].reason"),
        ('force_terminated = [{ reason = "r" }]\n', "needs exactly one of `test`"),
        (
            'force_terminated = [{ test = "t", process = "w", reason = "r" }]\n',
            "needs exactly one of `test`",
        ),
        ('force_terminated = [{ process = "", reason = "r" }]\n', "force_terminated[1].process"),
        ('force_terminated = [{ process = 3, reason = "r" }]\n', "force_terminated[1].process"),
        (
            'force_terminated = [{ process = "w", reason = "r", expires = "2027-01-01" }]\n',
            "unknown key(s) in [tracing].force_terminated[1]: expires",
        ),
        (
            'force_terminated = [{ process = "w", reason = "r" }, { process = "x" }]\n',
            "force_terminated[2].reason",
        ),
        ("force_terminated_by = []\n", "unknown key(s) in [tracing]: force_terminated_by"),
    ],
)
def test_a_bad_force_terminated_entry_is_a_config_error_naming_the_entry(
    tmp_path: Path, body: str, message: str
) -> None:
    with pytest.raises(ConfigError) as info:
        settings_from(tmp_path, body)
    assert message in str(info.value)


def test_a_bad_force_terminated_entry_is_exit_2_on_the_command_line(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from riskrated.tracing.cli import main

    (tmp_path / "riskrated.toml").write_text(
        '[tracing]\nforce_terminated = [{ process = "w" }]\n', encoding="utf-8"
    )
    code = main(["run", "--project", str(tmp_path), "--config", str(tmp_path / "riskrated.toml")])
    assert code == 2
    assert "force_terminated[1].reason" in capsys.readouterr().err


def test_the_gate_report_json_is_plain_data(toy: ToyTracer, tmp_path: Path) -> None:
    run_dir = make_run(toy, tmp_path, DAEMON)
    ctx = context(run_dir, tmp_path)
    gate: GateResult = evaluate(ctx)
    json.dumps(build_document(ctx, gate))
