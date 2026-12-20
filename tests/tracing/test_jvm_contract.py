"""The tracer seam contract (`test_seam_contract.py`), proven again for each real JVM tracer: a run
passes the shared gate end to end, the evidence is the shared JSON-lines format, the gate replays
what it is given, truncated, tampered or foreign evidence fails closed, a modified runtime is
refused before anything runs, the mutation check goes through the seam, and `rewrite` / `mutate`
are exact.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import pytest

from riskrated.tracing import evidence as ev
from riskrated.tracing import tracers
from riskrated.tracing.cli import main as trace_main
from riskrated.tracing.config import TraceSettings
from riskrated.tracing.context import load_context
from riskrated.tracing.gate import GateResult, evaluate
from riskrated.tracing.hookpin import HookPinError, RuntimeArtifact
from riskrated.tracing.langs import _jvm as jvm
from riskrated.tracing.proc import RunnerError
from riskrated.tracing.seam import RunRequest, TracerSupport, trace_env

from . import jvm_fixture as java_kit
from . import kotlin_fixture as kotlin_kit
from .jvm_fixture import trace


@dataclass(frozen=True)
class Kit:
    """What differs between the JVM languages: the invented project and its toolchain."""

    language: str
    grammar: str  # the tree-sitter module that reads this language
    skip_reason: Callable[[], str | None]
    write_project: Callable[..., Path]
    rules_tests: Callable[..., str]
    allow_id: str
    pick_id: str
    build_file: str
    decision_path: str
    example: str
    rewritten_line: int
    rewritten: str
    mutated: str
    mutated_from: str
    mutated_to: str


KITS = {
    "java": Kit(
        language="java",
        grammar="tree_sitter_java",
        skip_reason=java_kit.maven_skip_reason,
        write_project=java_kit.write_project,
        rules_tests=java_kit.rules_tests,
        allow_id=java_kit.ALLOW_ID,
        pick_id=java_kit.PICK_ID,
        build_file="pom.xml",
        decision_path="src/main/java/demo/R.java",
        example=(
            "package demo;\n\npublic final class R {\n"
            "    public static String allow(boolean a, boolean b) {\n"
            '        return a && b ? "yes" : "no";\n    }\n}\n'
        ),
        rewritten_line=4,
        rewritten=(
            "        return rrtrace.Rr.e(rrtrace.Rr.s(0), rrtrace.Rr.c(0, 0, a) &&"
            ' rrtrace.Rr.c(0, 1, b)) ? "yes" : "no";'
        ),
        mutated="return !(a) && b ?",
        mutated_from="return a && b ?",
        mutated_to="return !(a) && b ?",
    ),
    "kotlin": Kit(
        language="kotlin",
        grammar="tree_sitter_kotlin",
        skip_reason=kotlin_kit.gradle_skip_reason,
        write_project=kotlin_kit.write_project,
        rules_tests=kotlin_kit.rules_tests,
        allow_id=kotlin_kit.ALLOW_ID,
        pick_id=kotlin_kit.PICK_ID,
        build_file="build.gradle.kts",
        decision_path="src/main/kotlin/demo/R.kt",
        example=(
            "package demo\n\nobject R {\n"
            '    fun allow(a: Boolean, b: Boolean): String = if (a && b) "yes" else "no"\n}\n'
        ),
        rewritten_line=3,
        rewritten=(
            "    fun allow(a: Boolean, b: Boolean): String ="
            " if (rrtrace.Rr.e(rrtrace.Rr.s(0), rrtrace.Rr.c(0, 0, a) &&"
            ' rrtrace.Rr.c(0, 1, b))) "yes" else "no"'
        ),
        mutated="if ((!(a)) && b)",
        mutated_from="if (a && b)",
        mutated_to="if ((!(a)) && b)",
    ),
}
LANGUAGES = list(KITS)


@pytest.fixture(scope="module", params=LANGUAGES)
def language(request: pytest.FixtureRequest) -> str:
    return str(request.param)


@pytest.fixture(scope="module")
def kit(language: str) -> Kit:
    chosen = KITS[language]
    pytest.importorskip(
        chosen.grammar, reason=f"install the {language} extra: uv sync --extra {language}"
    )
    return chosen


@pytest.fixture(scope="module")
def ready(kit: Kit) -> None:
    reason = kit.skip_reason()
    if reason is not None:
        pytest.skip(reason)


requires_build = pytest.mark.usefixtures("ready")


def test_the_tracers_satisfy_the_protocol_and_are_discovered(language: str) -> None:
    tracer = tracers.get(language)
    assert tracer is not None and isinstance(tracer, TracerSupport)
    assert language in tracers.known()
    assert tracer.language == language and tracer.runtime is jvm.JVM_RUNTIME
    with pytest.raises(ValueError, match="already has a tracer"):
        tracers.register(tracer)
    assert tracers.get("python") is not None
    assert (
        tracer.tracer_id.startswith(language)
        and tracer.how_traced.strip()
        and tracer.limits.strip()
    )


def test_trace_env_names_are_the_contract() -> None:
    request = RunRequest(
        settings=TraceSettings(),
        project_root=Path("/p"),
        sandbox=Path("/s"),
        run_dir=Path("/r"),
        runtime_dir=Path("/r/hook"),
        trace_dir=Path("/r/traces"),
        run_id="id",
        role="traced",
        mode="trace",
        plan_hash="h",
        plan_path=Path("/r/plan.json"),
        manifest_path=Path("/r/instrumented/manifest.json"),
        args=(),
    )
    env = trace_env(request)
    assert env["RR_TRACE_MODE"] == "trace" and env["RR_TRACE_PLAN_HASH"] == "h"
    assert env["RR_TRACE_PLAN"] == "/r/plan.json" and env["RR_TRACE_DIR"] == "/r/traces"
    source = (jvm.HOOK_SOURCE_DIR / "Rr.java").read_text(encoding="utf-8")
    for name in env:
        assert f'"{name}"' in source or name in ("RR_TRACE_SANDBOX", "RR_TRACE_MANIFEST"), name


def test_rewrite_and_mutate_are_exact(kit: Kit) -> None:
    if kit.language == "java":
        from riskrated.decisions.analyzer_java import extract
    else:
        from riskrated.decisions.analyzer_kotlin import extract

    tracer = tracers.get(kit.language)
    assert tracer is not None
    source = kit.example
    decisions = extract(source, kit.decision_path)
    k_of = {d.id: i for i, d in enumerate(sorted(decisions, key=lambda d: d.id))}
    result = tracer.rewrite(source, decisions, k_of)
    assert result.source.splitlines()[kit.rewritten_line] == kit.rewritten
    (plan,) = result.plans
    assert plan.tree == ["and", [["c", 0], ["c", 1]]]
    assert (plan.line_start, plan.line_end) == (kit.rewritten_line + 1,) * 2
    assert [leaf.cond for leaf in plan.leaves] == ["A", "B"]
    mutant = tracer.mutate(source, decisions[0], "A")
    assert mutant == source.replace(kit.mutated_from, kit.mutated_to)


def test_a_traced_language_is_resolved_and_the_others_are_still_refused(
    kit: Kit, tmp_path: Path
) -> None:
    from riskrated.tracing.runner import resolve_targets

    lock = kit.write_project(tmp_path)
    resolved = resolve_targets(lock, kit.language)
    assert resolved.by_file and all(t.problem is None for t in resolved.targets)
    # a default (Python) run says these decisions are not its job, and names the flag
    default = resolve_targets(lock)
    assert all(f"--language {kit.language}" in (t.problem or "") for t in default.targets)


# --------------------------------------------------------------------------------------------
# One real traced run, copied per test so each can tamper with its own evidence
# --------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def green(
    tmp_path_factory: pytest.TempPathFactory, kit: Kit, ready: None
) -> tuple[Path, Path, GateResult]:
    root = tmp_path_factory.mktemp("contract")
    lock = kit.write_project(root)
    run_dir, gate = trace(root, lock, kit.language)
    return root, run_dir, gate


@pytest.fixture
def evidence(green: tuple[Path, Path, GateResult], tmp_path: Path) -> tuple[Path, Path, dict]:
    root, run_dir, _ = green
    copy = tmp_path / "run"
    shutil.copytree(run_dir, copy)
    return root, copy, ev.load_record(copy)


def reseal(run_dir: Path, record: dict, name: str, path: Path) -> None:
    record["runs"]["traced"]["files"][name] = ev.sha256_file(path)
    (run_dir / ev.RECORD_FILE).write_text(ev.dumps(record), encoding="utf-8")


@requires_build
def test_a_run_passes_the_shared_gate_end_to_end(
    kit: Kit, green: tuple[Path, Path, GateResult]
) -> None:
    root, run_dir, gate = green
    assert gate.passed, gate.findings
    assert {d.decision_id: d.status for d in gate.decisions} == {
        kit.allow_id: "PASS",
        kit.pick_id: "PASS",
    }
    record = ev.load_record(run_dir)
    assert record["tracer"]["language"] == kit.language
    assert record["hook_version"] == jvm.JVM_RUNTIME.pinned_digest
    again = evaluate(load_context(run_dir, root, check_tree=True, tool_version="test"))
    assert again.passed, again.findings


@requires_build
def test_the_gate_replays_observations_it_does_not_trust_the_runtime(
    evidence: tuple[Path, Path, dict],
) -> None:
    root, run_dir, record = evidence
    name = next(n for n in record["runs"]["traced"]["files"] if "-jvm" in n)
    path = run_dir / ev.TRACE_DIR / name
    body = path.read_bytes().splitlines(keepends=True)[:-1]
    forged = [line.replace(b'"token":"0T,1T>T"', b'"token":"0T,1T>F"') for line in body]
    assert forged != body
    sealed = b"".join(forged)
    end = {
        "t": "end",
        "exit_status": 0,
        "lines": len(forged),
        "digest": hashlib.sha256(sealed).hexdigest(),
    }
    path.write_bytes(sealed + (json.dumps(end, sort_keys=True) + "\n").encode())
    reseal(run_dir, record, name, path)
    gate = evaluate(load_context(run_dir, root, check_tree=False, tool_version="test"))
    assert not gate.passed


@requires_build
def test_a_truncated_evidence_file_fails_closed(evidence: tuple[Path, Path, dict]) -> None:
    root, run_dir, record = evidence
    name = next(n for n in record["runs"]["traced"]["files"] if "-jvm" in n)
    path = run_dir / ev.TRACE_DIR / name
    path.write_bytes(b"".join(path.read_bytes().splitlines(keepends=True)[:-1]))  # no end line
    reseal(run_dir, record, name, path)
    ctx = load_context(run_dir, root, check_tree=False, tool_version="test")
    assert any("no end line" in p for p in ctx.problems)
    assert not evaluate(ctx).passed


@requires_build
def test_a_tampered_or_foreign_evidence_file_is_rejected(evidence: tuple[Path, Path, dict]) -> None:
    root, run_dir, record = evidence
    name = next(n for n in record["runs"]["traced"]["files"] if "-jvm" in n)
    path = run_dir / ev.TRACE_DIR / name
    original = path.read_bytes()
    path.write_bytes(original + b"\n")  # the hash no longer matches the record
    ctx = load_context(run_dir, root, check_tree=False, tool_version="test")
    assert any("does not match the hash" in p for p in ctx.problems)
    path.write_bytes(original.replace(record["run_id"].encode(), b"someone-elses-run"))
    reseal(run_dir, record, name, path)
    ctx = load_context(run_dir, root, check_tree=False, tool_version="test")
    assert any("different run_id" in p for p in ctx.problems)


@requires_build
def test_evidence_from_another_tracer_is_not_accepted(
    kit: Kit, evidence: tuple[Path, Path, dict]
) -> None:
    root, run_dir, record = evidence
    other = "kotlin" if kit.language == "java" else "java"
    name = next(n for n in record["runs"]["traced"]["files"] if "-jvm" in n)
    path = run_dir / ev.TRACE_DIR / name
    first, *rest = path.read_bytes().splitlines(keepends=True)
    mine = tracers.get(kit.language)
    foreign = tracers.get(other)
    assert mine is not None and foreign is not None
    forged_head = first.replace(
        f'"tracer_id":"{mine.tracer_id}"'.encode(), f'"tracer_id":"{foreign.tracer_id}"'.encode()
    )
    assert forged_head != first
    body = forged_head + b"".join(rest[:-1])
    end = {
        "t": "end",
        "exit_status": 0,
        "lines": len(rest),
        "digest": hashlib.sha256(body).hexdigest(),
    }
    path.write_bytes(body + (json.dumps(end, sort_keys=True) + "\n").encode())
    reseal(run_dir, record, name, path)
    ctx = load_context(run_dir, root, check_tree=False, tool_version="test")
    assert ctx.problems or not evaluate(ctx).passed


def test_a_modified_runtime_is_refused_before_anything_runs(
    kit: Kit, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = tmp_path / "rt"
    shutil.copytree(jvm.HOOK_SOURCE_DIR, fake)
    (fake / "Rr.java").write_text(
        (fake / "Rr.java").read_text() + "\n// tampered\n", encoding="utf-8"
    )
    tracer = tracers.get(kit.language)
    assert tracer is not None
    monkeypatch.setattr(
        tracer, "runtime", RuntimeArtifact(fake, jvm.HOOK_FILES, jvm.PINNED_HOOK_DIGEST)
    )
    lock = kit.write_project(tmp_path / "p")
    with pytest.raises(HookPinError, match="pinned digest"):
        trace(tmp_path / "p", lock, kit.language)


@requires_build
def test_the_mutation_check_runs_through_the_seam(kit: Kit, tmp_path: Path) -> None:
    lock = kit.write_project(tmp_path)
    run_dir, gate = trace(tmp_path, lock, kit.language, mutation="all")
    assert gate.passed, gate.findings
    files = sorted((run_dir / ev.MUTATION_DIR).glob("*.json"))
    assert len(files) == 2
    for file in files:
        conditions = json.loads(file.read_text())["conditions"]
        assert conditions and all(c["status"] == "killed" for c in conditions.values())


@requires_build
def test_a_missing_vector_fails_the_gate_through_the_seam(kit: Kit, tmp_path: Path) -> None:
    lock = kit.write_project(tmp_path, tests=kit.rules_tests(drop=("pickBonly",)))
    _run_dir, gate = trace(tmp_path, lock, kit.language)
    assert not gate.passed
    assert {d.decision_id: d.status for d in gate.decisions} == {
        kit.allow_id: "PASS",
        kit.pick_id: "FAIL",
    }


@requires_build
def test_the_rr_trace_cli_takes_the_language(
    kit: Kit, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock = kit.write_project(tmp_path)
    (tmp_path / "riskrated.toml").write_text(
        f'[tracing]\nlock = "{lock.name}"\nflake_reruns = 1\n', encoding="utf-8"
    )
    monkeypatch.chdir(tmp_path)
    code = trace_main(["run", "--project", str(tmp_path), "--language", kit.language])
    assert code == 0
    runs = sorted((tmp_path / ".riskrated" / "evidence").iterdir())
    assert ev.load_record(runs[-1])["tracer"]["language"] == kit.language


def test_the_build_failure_is_an_error_not_a_pass(kit: Kit, tmp_path: Path) -> None:
    lock = kit.write_project(tmp_path)
    (tmp_path / kit.build_file).unlink()
    with pytest.raises(RunnerError):
        trace(tmp_path, lock, kit.language)
