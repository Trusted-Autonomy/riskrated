"""The TypeScript tracer: pin, rewrite, self-check, behavior identity, and end to end with real
`node --test` subprocesses and the real gate.

Rewrite tests need the `typescript` extra (tree-sitter grammar); runs need Node 23.6 or newer.
Each skips with a visible reason when its prerequisite is absent.
"""

from __future__ import annotations

import dataclasses
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from riskrated.errors import ConfigError
from riskrated.tracing import evidence as ev
from riskrated.tracing import hookpin, tracers
from riskrated.tracing.config import TraceSettings
from riskrated.tracing.gate import DecisionResult, GateResult
from riskrated.tracing.plan import Untraceable

from .ts_fixture import (
    ALLOW_ID,
    PICK_ID,
    SHAPE_IDS,
    requires_node,
    rules_tests,
    trace,
    write_project,
)

pytest.importorskip(
    "tree_sitter_typescript", reason="install the typescript extra: uv sync --extra typescript"
)

from riskrated.decisions.analyzer_typescript import extract  # noqa: E402
from riskrated.tracing.langs import typescript as tt  # noqa: E402

CORPUS = Path(__file__).parent.parent / "decisions" / "typescript_corpus"
CORPUS_FILES = sorted(p for p in CORPUS.iterdir() if p.suffix in (".ts", ".tsx", ".mts", ".cts"))


def rewrite(source: str, path: str = "t.ts") -> tuple[str, tt.RewriteResult]:
    decisions = extract(source, path)
    result = tt.rewrite_source(source, decisions, {d.id: i for i, d in enumerate(decisions)})
    return result.source, result


def by_id(gate: GateResult, did: str) -> DecisionResult:
    return next(d for d in gate.decisions if d.decision_id == did)


def missing(gate: GateResult, did: str) -> list[str]:
    t = by_id(gate, did).trace
    assert t is not None
    return [c.condition for c in t.conditions if c.status == "MISSING"]


def why(gate: GateResult, did: str) -> str:
    return " | ".join(by_id(gate, did).reasons) + " | " + " | ".join(gate.findings)


def disqualified(gate: GateResult, did: str) -> str:
    t = by_id(gate, did).trace
    assert t is not None
    return " | ".join(r for o in t.observed for _, rs in o.disqualified for r in rs)


# --------------------------------------------------------------------------------------------
# Pin and registration
# --------------------------------------------------------------------------------------------


def test_pinned_digest_matches_the_shipped_runtime() -> None:
    found = tt.NODE_RUNTIME.digest(tt.HOOK_SOURCE_DIR)
    assert found == tt.PINNED_HOOK_DIGEST, (
        f"a hook_node file changed; set PINNED_HOOK_DIGEST = {found!r} in "
        "src/riskrated/tracing/langs/typescript.py once the change is reviewed"
    )


def test_install_copies_exactly_the_pinned_files(tmp_path: Path) -> None:
    digest = tt.NODE_RUNTIME.install(tmp_path / "hook")
    assert digest == tt.PINNED_HOOK_DIGEST
    assert sorted(p.name for p in (tmp_path / "hook").iterdir()) == sorted(tt.HOOK_FILES)


def test_a_modified_runtime_is_refused(tmp_path: Path) -> None:
    fake = tmp_path / "fake"
    shutil.copytree(tt.HOOK_SOURCE_DIR, fake)
    (fake / "rr_trace_runtime.mjs").write_text("// tampered\n", encoding="utf-8")
    artifact = tt.RuntimeArtifact(fake, tt.HOOK_FILES, tt.PINNED_HOOK_DIGEST)
    with pytest.raises(hookpin.HookPinError, match="pinned digest"):
        artifact.install(tmp_path / "dest")


def test_the_runtime_ships_next_to_the_package_and_in_the_wheel_config() -> None:
    assert all((tt.HOOK_SOURCE_DIR / name).is_file() for name in tt.HOOK_FILES)
    pyproject = (Path(__file__).parents[2] / "pyproject.toml").read_text(encoding="utf-8")
    assert 'packages = ["src/riskrated"]' in pyproject  # hatch includes package data by default


def test_the_tracer_is_discovered_and_ids_agree_with_the_runtime() -> None:
    assert tracers.get("typescript") is tt.TRACER
    runtime = (tt.HOOK_SOURCE_DIR / "rr_trace_jsonl.mjs").read_text(encoding="utf-8")
    assert f"'{tt.TRACER_ID}'" in runtime


# --------------------------------------------------------------------------------------------
# Settings
# --------------------------------------------------------------------------------------------


def ts_settings(**options: object) -> TraceSettings:
    return TraceSettings(language="typescript", options={"typescript": dict(options)})


def test_unknown_option_is_a_config_error() -> None:
    with pytest.raises(ConfigError, match="unknown key"):
        tt.TRACER.validate_settings(ts_settings(cargo="x"))


def test_tracer_owned_arguments_are_refused() -> None:
    with pytest.raises(ConfigError, match="set by the tracer"):
        tt.TRACER.validate_settings(ts_settings(node_args=["--test-reporter=spec"]))
    bad = TraceSettings(language="typescript", test_args=("--test-isolation=none",))
    with pytest.raises(ConfigError, match="set by the tracer"):
        tt.TRACER.validate_settings(bad)


def test_missing_node_is_a_config_error() -> None:
    with pytest.raises(ConfigError, match="not found"):
        tt.TRACER.validate_settings(ts_settings(node="definitely-not-a-node-binary"))


def test_portable_settings_drop_absolute_node_paths(tmp_path: Path) -> None:
    s = ts_settings(node=str(tmp_path / "bin" / "node"))
    out = tt.TRACER.portable_settings(s, tmp_path)
    assert out["options"]["typescript"]["node"] == "bin/node"
    other = tt.TRACER.portable_settings(s, tmp_path / "elsewhere")
    assert other["options"]["typescript"]["node"] == "node"


# --------------------------------------------------------------------------------------------
# Rewrite: shapes, plan, self-check
# --------------------------------------------------------------------------------------------


@pytest.mark.parametrize("path", CORPUS_FILES, ids=lambda p: p.name)
def test_every_corpus_file_rewrites_and_self_checks(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    decisions = extract(source, path.name)
    new, result = rewrite(source, path.name)  # a failed self-check raises Untraceable
    planned = {p.decision_id for p in result.plans}
    assert planned | set(result.untraceable) == {d.id for d in decisions}
    assert not planned & set(result.untraceable)
    assert all(reason for reason in result.untraceable.values())
    assert new.count("\n") == source.count("\n")  # no line moves
    if planned:
        assert tt.RUNTIME_NAME in new
    else:
        assert new == source


def test_the_corpus_is_mostly_traceable() -> None:
    planned = untraceable = 0
    for path in CORPUS_FILES:
        _, result = rewrite(path.read_text(encoding="utf-8"), path.name)
        planned += len(result.plans)
        untraceable += len(result.untraceable)
    assert planned >= 50 and untraceable >= 8


def test_shapes_and_the_plan() -> None:
    source = (
        "export const f = (a: number | null, d: number, b: boolean, c: boolean) =>\n"
        "  b && c ? (a ?? d) : !b || c;\n"
    )
    new, result = rewrite(source)
    assert result.untraceable == {}
    contexts = {p.decision_id.split("::")[-1]: p.context for p in result.plans}
    assert sorted(contexts.values()) == ["nullish", "truthiness", "truthiness"]
    for plan in result.plans:
        assert plan.line_start >= 2 - 1 and plan.line_end >= plan.line_start
    assert "__rr.s(" in new and "__rr.c(__rr_h, " in new
    assert "(a ?? d)" not in new  # the nullish leaf is wrapped, not left bare


def test_await_conditions_use_the_boxed_async_thunk() -> None:
    new, result = rewrite(
        "export async function g(p: Promise<boolean>, y: boolean) {\n  return (await p) && y;\n}\n"
    )
    assert result.untraceable == {}
    assert "(await __rr.a(" in new and "async (__rr_h) => [(" in new and ")]))[0]" in new


def test_untraceable_decisions_carry_reasons() -> None:
    source = (
        "export function a(x: boolean | null, y: boolean) { let z = x; z ||= y; return z; }\n"
        "export function* b(x: boolean) { return x && (yield 1); }\n"
        "export function c(x: boolean, y: boolean) { switch (true) { case x && y: return 1; }"
        " return 0; }\n"
        "export function d(x: boolean, y: boolean, z: boolean) { const ok = x && y; if (ok || z) {"
        " return 1; } return 0; }\n"
    )
    _, result = rewrite(source)
    reasons = {k.split("::")[1]: v for k, v in result.untraceable.items()}
    assert "logical assignment" in reasons["a"]
    assert "yield" in reasons["b"]
    assert "switch" in reasons["c"]
    assert "merged" in reasons["d"]
    assert result.plans == []


def test_source_that_mentions_the_reserved_name_is_refused() -> None:
    source = "const __rr = 1;\nexport function f(a: boolean, b: boolean) { return a && b; }\n"
    with pytest.raises(Untraceable, match="reserved name"):
        rewrite(source)


def test_a_decision_the_rewriter_cannot_read_identically_fails_closed() -> None:
    source = "export function f(a: boolean, b: boolean) { return a && b; }\n"
    (decision,) = extract(source, "t.ts")
    forged = dataclasses.replace(decision, source_hash="0" * len(decision.source_hash))
    result = tt.rewrite_source(source, [forged], {forged.id: 0})
    assert "source_hash" in result.untraceable[forged.id]
    assert result.plans == [] and result.source == source


def test_bom_and_crlf_survive() -> None:
    source = "\ufeffexport function f(a: boolean, b: boolean) {\r\n  return a && b;\r\n}\r\n"
    new, result = rewrite(source)
    assert result.plans and new.startswith("\ufeff") and new.count("\r\n") == 3


def test_tsx_rewrites_and_self_checks() -> None:
    source = (
        "export const View = (p: { a: boolean; b: boolean }) =>\n"
        "  p.a && p.b ? <b>{p.a || p.b}</b> : <i>no</i>;\n"
    )
    new, result = rewrite(source, "view.tsx")
    assert len(result.plans) == 2 and "__rr.s(" in new


def test_probes_cannot_change_a_statement_boundary() -> None:
    # `return` followed by a newline is the classic ASI trap; the structural check must hold.
    source = "export function f(a: boolean, b: boolean) {\n  const t = a\n  && b\n  return t\n}\n"
    new, result = rewrite(source)
    assert new.count("\n") == source.count("\n")
    assert result.plans or result.untraceable


def test_mutant_negates_exactly_one_condition_and_carries_no_probes() -> None:
    source = "export function f(a: boolean, b: boolean) { return a && b; }\n"
    (d,) = extract(source, "t.ts")
    cond = d.conditions[0].id
    mutant = tt.TRACER.mutate(source, d, cond)
    assert "__rr" not in mutant
    assert mutant == "export function f(a: boolean, b: boolean) { return (!(a)) && b; }\n"
    nullish = "export const g = (a: number | null, b: number) => a ?? b;\n"
    (n,) = extract(nullish, "t.ts")
    assert "== null ? false : undefined" in tt.TRACER.mutate(nullish, n, n.conditions[0].id)


def test_mutating_an_untraceable_decision_raises() -> None:
    source = "export function f(a: boolean | null, b: boolean) { let z = a; z ||= b; return z; }\n"
    (d,) = extract(source, "t.ts")
    with pytest.raises(Untraceable, match="logical assignment"):
        tt.TRACER.mutate(source, d, d.conditions[0].id)


# --------------------------------------------------------------------------------------------
# Behavior identity with and without probes (probes are identity functions here)
# --------------------------------------------------------------------------------------------

STUB = (
    "globalThis.__rr = Object.freeze({\n"
    "  s: (k, fam, fn) => fn(null),\n"
    "  a: async (k, fam, fn) => fn(null),\n"
    "  c: (h, pos, v) => v,\n"
    "});\n"
)

BEHAVIOR_SOURCE = """\
export function pickVal(a: unknown, b: unknown): unknown { return a || b; }
export function both(a: unknown, b: unknown): unknown { return a && b; }
export function nul(a: unknown, b: unknown): unknown { return a ?? b; }
export function neg(a: unknown): boolean { return !a; }
export function mixed(a: number | null, b: string, c: boolean): unknown {
  return b && (a ?? c) || !c;
}
export function tern(a: unknown, b: unknown): string { return a && b ? 'y' : 'n'; }
export function order(log: string[]): boolean {
  const t = (n: string, v: boolean) => { log.push(n); return v; };
  return t('a', false) || t('b', true) && t('c', false) || t('d', true);
}
export function loop(n: number): number {
  let i = 0; let hits = 0;
  while (i < n && hits < 3) { i++; if (i % 2 === 0 || i === 3) { hits++; } }
  return i * 10 + hits;
}
export async function awaited(p: Promise<unknown>, q: Promise<unknown>): Promise<unknown> {
  return (await p) && (await q);
}
export async function promiseValued(p: Promise<unknown>): Promise<unknown> {
  return (await p) || p;
}
export function* gen(a: boolean, b: boolean): Generator<number> {
  while (a && b) { yield 1; a = false; }
}
export class Counter {
  n = 0;
  hit(): boolean { this.n++; return this.n > 1; }
  go(x: boolean): boolean { return x && this.hit() || this.hit(); }
}
"""

BEHAVIOR_DRIVER = """\
import * as m from './mod.ts';
const out: unknown[] = [];
const values = [0, 1, '', 'x', null, undefined, NaN, [], {}, false, true, 0n, -0];
for (const f of [m.pickVal, m.both, m.nul, m.tern]) {
  for (const a of values) {
    for (const b of values) { out.push(String(f(a, b)) + typeof f(a, b)); }
  }
}
const keep = {}; out.push(m.pickVal(0, keep) === keep, m.both(1, keep) === keep);
for (const a of values) { out.push(m.neg(a)); }
for (const a of [null, 1, 0]) for (const b of ['', 'x']) for (const c of [true, false])
  { out.push(String(m.mixed(a as number | null, b, c))); }
const log: string[] = []; out.push(m.order(log), log.join(''));
for (const n of [0, 1, 5, 20]) { out.push(m.loop(n)); }
out.push(await m.awaited(Promise.resolve(1), Promise.resolve('z')));
const never = Promise.reject(new Error('never awaited')); never.catch(() => {});
out.push(await m.awaited(Promise.resolve(0), never));
const pv = Promise.resolve(0);
out.push((await m.promiseValued(pv)) === pv);
out.push([...m.gen(true, true)].length, [...m.gen(true, false)].length);
const c = new m.Counter(); out.push(c.go(true), c.go(true), c.go(false), c.n);
try { m.both({ get x() { return 1; } }, (() => { throw new Error('boom'); })()); }
catch (e) { out.push((e as Error).message); }
console.log(JSON.stringify(out));
"""


@requires_node
def test_rewritten_program_behaves_identically(tmp_path: Path) -> None:
    node = shutil.which("node")
    assert node is not None
    plain, probed = tmp_path / "plain", tmp_path / "probed"
    for root in (plain, probed):
        root.mkdir()
        (root / "driver.ts").write_text(BEHAVIOR_DRIVER, encoding="utf-8")
    (plain / "mod.ts").write_text(BEHAVIOR_SOURCE, encoding="utf-8")
    new, result = rewrite(BEHAVIOR_SOURCE, "mod.ts")
    assert result.untraceable == {} and len(result.plans) >= 10
    (probed / "mod.ts").write_text(new, encoding="utf-8")
    (probed / "stub.mjs").write_text(STUB, encoding="utf-8")
    runs = []
    for root, extra in ((plain, []), (probed, ["--import=./stub.mjs"])):
        done = subprocess.run(
            [node, "--no-warnings", *extra, "driver.ts"],
            cwd=root,
            capture_output=True,
            text=True,
            check=False,
        )
        runs.append((done.returncode, done.stdout, done.stderr))
    assert runs[0][0] == 0, runs[0][2]
    assert runs[0] == runs[1]  # same exit status, same stdout bytes, same stderr
    assert len(json.loads(runs[0][1])) > 400


# --------------------------------------------------------------------------------------------
# End to end: node --test, the real runtime, the real gate
# --------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def green(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path, GateResult]:
    if (reason := _skip_reason()) is not None:
        pytest.skip(reason)
    root = tmp_path_factory.mktemp("green")
    lock = write_project(root, shapes=True)
    run_dir, gate = trace(root, lock)
    return root, run_dir, gate


def _skip_reason() -> str | None:
    from .ts_fixture import node_skip_reason

    return node_skip_reason()


@requires_node
def test_every_shape_passes_with_real_pairs(green: tuple[Path, Path, GateResult]) -> None:
    _, _, gate = green
    assert gate.findings == []
    assert gate.passed
    assert {d.decision_id for d in gate.decisions} == {ALLOW_ID, PICK_ID, *SHAPE_IDS.values()}
    assert all(d.status == "PASS" for d in gate.decisions)
    allow = by_id(gate, ALLOW_ID)
    assert allow.trace is not None
    assert all(c.status == "PAIR" for c in allow.trace.conditions)
    witnesses = {t for c in allow.trace.conditions for t in c.true_tests + c.false_tests}
    assert "tests/rules.test.ts::allow > both" in witnesses
    assert all(r.covered for r in allow.trace.required)


@requires_node
def test_nullish_and_async_decisions_have_their_own_vectors(
    green: tuple[Path, Path, GateResult],
) -> None:
    _, _, gate = green
    for name in ("fallback", "slow", "take", "countdown"):
        t = by_id(gate, SHAPE_IDS[name]).trace
        assert t is not None and all(c.status == "PAIR" for c in t.conditions), name
    slow = by_id(gate, SHAPE_IDS["slow"]).trace
    assert slow is not None
    tests = {x for c in slow.conditions for x in c.true_tests + c.false_tests}
    assert "tests/shapes.test.ts::slow > both" in tests


@requires_node
def test_target_tree_untouched(green: tuple[Path, Path, GateResult]) -> None:
    root, _, _ = green
    for rel in ("src/rules.ts", "src/shapes.ts"):
        assert "__rr" not in (root / rel).read_text(encoding="utf-8")


@requires_node
def test_instrumented_equals_plain(green: tuple[Path, Path, GateResult]) -> None:
    _, run_dir, _ = green
    record = ev.load_record(run_dir)
    plain, p1 = tt.TRACER.collect(run_dir, record, "plain")
    traced, p2 = tt.TRACER.collect(run_dir, record, "traced")
    assert not p1 and not p2 and plain is not None and traced is not None
    assert {n: (r.phases, r.xfail) for n, r in plain.results.items()} == {
        n: (r.phases, r.xfail) for n, r in traced.results.items()
    }
    assert len(plain.results) == 7 + 25
    assert plain.trace == {}  # the plain run recorded no probe data at all
    assert set(plain.exit_statuses) == set(traced.exit_statuses) == {0}


@requires_node
def test_the_evidence_command_has_no_local_paths(green: tuple[Path, Path, GateResult]) -> None:
    _, run_dir, _ = green
    text = (run_dir / "run-record.json").read_text(encoding="utf-8")
    assert "--import=<run>/hook/rr_trace_runtime.mjs" in text.replace("file://", "")
    assert str(run_dir) not in text.split('"commands"')[-1] if '"commands"' in text else True


@requires_node
def test_deleted_test_turns_gate_red_and_names_vector(tmp_path: Path) -> None:
    lock = write_project(tmp_path, tests=rules_tests(drop=("not admin",)))
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed
    allow = by_id(gate, ALLOW_ID)
    assert allow.status == "FAIL" and by_id(gate, PICK_ID).status == "PASS"
    assert missing(gate, ALLOW_ID) == ["B"]
    assert "no independence pair" in why(gate, ALLOW_ID)


@requires_node
def test_a_failing_test_never_supplies_a_vector(tmp_path: Path) -> None:
    tests = rules_tests(replace={"not admin": "assert.equal(allow(true, false), 'yes');"})
    lock = write_project(tmp_path, tests=tests)
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed
    assert missing(gate, ALLOW_ID) == ["B"]
    assert any("does not pass uninstrumented" in f for f in gate.findings)


@requires_node
def test_scaffold_marker_and_sentinel_never_satisfy(tmp_path: Path) -> None:
    tests = rules_tests().replace(
        "// vv: req:REQ-1\n  it('not admin'",
        "// vv: req:REQ-1\n  // riskrated_scaffold\n  it('not admin'",
    )
    assert "riskrated_scaffold" in tests
    lock = write_project(tmp_path, tests=tests)
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed and missing(gate, ALLOW_ID) == ["B"]
    assert "scaffold" in disqualified(gate, ALLOW_ID)

    sentinel = rules_tests(
        replace={
            "not admin": "/* riskrated scaffold: not satisfying */ "
            "assert.equal(allow(true, false), 'no');"
        }
    )
    lock = write_project(tmp_path / "s", tests=sentinel)
    _, gate = trace(tmp_path / "s", lock, flake_reruns=0)
    assert not gate.passed and missing(gate, ALLOW_ID) == ["B"]


@requires_node
def test_requirement_tag_must_match_the_lock(tmp_path: Path) -> None:
    lock = write_project(tmp_path, tests=rules_tests(req={"not admin": "REQ-9"}))
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed and missing(gate, ALLOW_ID) == ["B"]
    assert "no req tag" in disqualified(gate, ALLOW_ID)


@requires_node
def test_flaky_test_never_supplies_a_pair(tmp_path: Path) -> None:
    counter = tmp_path / "counter.txt"
    body = (
        "const fs = process.getBuiltinModule('node:fs'); "
        f"const p = {str(counter)!r}; "
        "const n = fs.existsSync(p) ? Number(fs.readFileSync(p, 'utf8')) : 0; "
        "fs.writeFileSync(p, String(n + 1)); "
        "if (n >= 2) { assert.equal(allow(true, true), 'yes'); } "
        "else { assert.equal(allow(true, false), 'no'); }"
    )
    lock = write_project(tmp_path / "p", tests=rules_tests(replace={"not admin": body}))
    _, gate = trace(tmp_path / "p", lock, flake_reruns=1)
    assert not gate.passed and missing(gate, ALLOW_ID) == ["B"]
    assert "not reproduced in every rerun" in disqualified(gate, ALLOW_ID)


@requires_node
def test_a_test_that_behaves_differently_instrumented_is_caught(tmp_path: Path) -> None:
    probe = (
        "// vv: req:REQ-1\n"
        "it('probe', () => { assert.equal(typeof (globalThis as any).__rr, 'undefined'); });\n"
    )
    tests = rules_tests() + "\n" + probe
    lock = write_project(tmp_path, tests=tests)
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed
    assert any("probe" in f for f in gate.findings)


@requires_node
def test_failing_uninstrumented_suite_fails_the_gate(tmp_path: Path) -> None:
    broken = "it('always fails', () => { assert.fail('no'); });\n"
    lock = write_project(tmp_path, tests=rules_tests() + "\n" + broken)
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed
    assert any("exit" in f or "fail" in f for f in gate.findings)


@requires_node
def test_file_that_fails_to_load_fails_the_gate(tmp_path: Path) -> None:
    lock = write_project(tmp_path, tests=rules_tests() + "\nthrow new Error('load failure');\n")
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed


@requires_node
def test_untraceable_decisions_fail_closed(tmp_path: Path) -> None:
    rules = (
        "export function sticky(a: boolean | null, b: boolean): boolean | null {\n"
        "  let z = a;\n  z ||= b;\n  return z;\n}\n\n"
        "export function ok(a: boolean, b: boolean): boolean {\n  return a && b;\n}\n"
    )
    tests = (
        "import { it } from 'node:test';\nimport assert from 'node:assert/strict';\n"
        "import { sticky, ok } from '../src/rules.ts';\n"
        "// vv: req:REQ-1\nit('sticky', () => { assert.equal(sticky(null, true), true); });\n"
        "// vv: req:REQ-1\nit('ok tt', () => { assert.equal(ok(true, true), true); });\n"
        "// vv: req:REQ-1\nit('ok fu', () => { assert.equal(ok(false, true), false); });\n"
        "// vv: req:REQ-1\nit('ok tf', () => { assert.equal(ok(true, false), false); });\n"
    )
    lock = write_project(tmp_path, rules=rules, tests=tests)
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed
    assert by_id(gate, "rules.ts::ok::1").status == "PASS"
    sticky = by_id(gate, "rules.ts::sticky::1")
    assert sticky.status == "FAIL" and "logical assignment" in why(gate, sticky.decision_id)


@requires_node
def test_mutation_kills_when_tests_assert_and_survives_when_they_do_not(tmp_path: Path) -> None:
    lock = write_project(tmp_path / "asserted")
    _, ok = trace(
        tmp_path / "asserted",
        lock,
        flake_reruns=0,
        mutation="listed",
        mutation_decisions=(ALLOW_ID,),
    )
    assert ok.passed, ok.findings
    m = by_id(ok, ALLOW_ID).mutation
    assert m is not None and {v["status"] for v in m["conditions"].values()} == {"killed"}

    unchecked = rules_tests(
        replace={
            "both": "void allow(true, true);",
            "inactive": "void allow(false, true);",
            "not admin": "void allow(true, false);",
        }
    )
    lock2 = write_project(tmp_path / "unchecked", tests=unchecked)
    _, bad = trace(
        tmp_path / "unchecked",
        lock2,
        flake_reruns=0,
        mutation="listed",
        mutation_decisions=(ALLOW_ID,),
    )
    assert not bad.passed
    assert "executed but not asserted" in why(bad, ALLOW_ID)
    assert by_id(bad, PICK_ID).status == "PASS"  # not listed, so not mandatory


@requires_node
def test_every_traceable_decision_mutates_and_is_killed_by_the_fixture(tmp_path: Path) -> None:
    lock = write_project(tmp_path, shapes=True)
    _, gate = trace(tmp_path, lock, flake_reruns=0, mutation="all", timeout_seconds=10)
    assert gate.passed, gate.findings + [r for d in gate.decisions for r in d.reasons]
    for d in gate.decisions:
        assert d.mutation is not None, d.decision_id
        statuses = {v["status"] for v in d.mutation["conditions"].values()}
        assert statuses <= {"killed"}, (d.decision_id, statuses)


@requires_node
def test_evaluations_outside_any_test_are_not_attributed(tmp_path: Path) -> None:
    tests = rules_tests(drop=("not admin",)).replace(
        "describe('allow'",
        "allow(true, false); // module load, no test is running\ndescribe('allow'",
        1,
    )
    lock = write_project(tmp_path, tests=tests)
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed and missing(gate, ALLOW_ID) == ["B"]


@requires_node
def test_overlapping_tests_supply_no_evidence_rather_than_wrong_evidence(tmp_path: Path) -> None:
    tests = (
        "import { describe, it } from 'node:test';\n"
        "import assert from 'node:assert/strict';\n"
        "import { allow } from '../src/rules.ts';\n"
        "const tick = () => new Promise((r) => setTimeout(r, 20));\n"
        "describe('conc', { concurrency: true }, () => {\n"
        "  // vv: req:REQ-1\n"
        "  it('x1', async () => {\n"
        "    await tick(); assert.equal(allow(true, true), 'yes'); await tick();\n"
        "  });\n"
        "  // vv: req:REQ-1\n"
        "  it('x2', async () => {\n"
        "    await tick(); assert.equal(allow(false, true), 'no'); await tick();\n"
        "  });\n"
        "  // vv: req:REQ-1\n"
        "  it('x3', async () => {\n"
        "    await tick(); assert.equal(allow(true, false), 'no'); await tick();\n"
        "  });\n"
        "});\n"
    )
    lock = write_project(tmp_path, tests=tests)
    run_dir, gate = trace(tmp_path, lock, flake_reruns=0)
    assert by_id(gate, ALLOW_ID).status == "FAIL"
    record = ev.load_record(run_dir)
    traced, problems = tt.TRACER.collect(run_dir, record, "traced")
    assert traced is not None and not problems
    assert traced.anomalies.get("concurrent-tests", 0) >= 1
    assert set(traced.trace) == {"<ambiguous>"}  # filed under a pseudo test that never counts
