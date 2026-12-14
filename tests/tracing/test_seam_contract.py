"""The tracer seam, proven with a toy language that has nothing to do with Python.

``toy`` source is a file of lines ``rule NAME: EXPR`` (``and``, ``or``, ``not``, parentheses,
identifiers); a toy test is a line ``test NAME [REQ-1]: NAME(x=1, y=0) == 1`` in a ``.toytest``
file. The tracer below is the smallest complete implementation of `seam.TracerSupport`, and it
doubles as the worked example in docs/tracing-a-new-language.md:

* (a) `rewrite` splices ``@k( ... @k.pos:ident ... )`` probes into the rule lines and checks the
  result by stripping the probes again;
* (b) the runtime is one pinned file, ``toyrun.py``, that evaluates the rules with those probes;
* (c) `run_tests` launches it in the sandbox copy; it tags each observation with the current test;
* (d) it writes ``rr-trace-jsonl-v1`` lines, and `collect` is the shared `jsonl.collect`;
* (e) `compare_runs` is the shared `compare_outcomes`;
* (f) a rule that calls an ``io_`` condition is reported untraceable.

Nothing in the gate, the runner, the report or the mutation check is edited for the toy language:
the test registers the language and the tracer and runs `trace_run`.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from riskrated.decisions import languages as langs
from riskrated.decisions.coupling import classify
from riskrated.decisions.engine import Config, analyze_decision
from riskrated.decisions.ir import (
    And,
    Cond,
    Condition,
    Decision,
    Expr,
    Not,
    Or,
    Span,
    condition_label,
    expression_hash,
    make_decision_id,
    normalize,
)
from riskrated.decisions.lockfile import LOCK_FILENAME, build_lock, dumps
from riskrated.decisions.scan import scan_path
from riskrated.decisions.solver import EvalModel
from riskrated.tracing import evidence as ev
from riskrated.tracing import jsonl, tracers
from riskrated.tracing.cli import main as trace_main
from riskrated.tracing.config import TraceSettings
from riskrated.tracing.context import load_context
from riskrated.tracing.gate import GateResult, evaluate
from riskrated.tracing.hookpin import HookPinError, RuntimeArtifact
from riskrated.tracing.plan import DecisionPlan, Leaf, PosTree, RewriteResult, Untraceable
from riskrated.tracing.proc import RunnerError, run_process
from riskrated.tracing.runner import trace_run
from riskrated.tracing.seam import (
    MUTANT_ERROR,
    MUTANT_KILLED,
    MUTANT_SURVIVED,
    MutantOutcome,
    MutantRequest,
    RunOutcome,
    RunRequest,
    TracerBase,
    TracerSupport,
    trace_env,
)

# --------------------------------------------------------------------------------------------
# The toy language: parsing (used by the analyzer and by the tracer's rewriter)
# --------------------------------------------------------------------------------------------

_TOKEN = re.compile(r"\(|\)|[A-Za-z_]\w*")
_RULE = re.compile(r"^rule (\w+): (.+)$")
_KEYWORDS = {"and", "or", "not"}


class ToyError(Exception):
    pass


Tree = tuple[Any, ...]  # ("c", name) | ("not", t) | ("and", [t...]) | ("or", [t...])


def parse_expr(text: str) -> Tree:
    tokens = _TOKEN.findall(text)
    pos = 0

    def peek() -> str | None:
        return tokens[pos] if pos < len(tokens) else None

    def take() -> str:
        nonlocal pos
        if pos >= len(tokens):
            raise ToyError(f"unexpected end of {text!r}")
        pos += 1
        return tokens[pos - 1]

    def chain(kind: str, item: Any) -> Tree:
        first = item()
        rest = []
        while peek() == kind:
            take()
            rest.append(item())
        return (kind, [first, *rest]) if rest else first

    def atom() -> Tree:
        tok = take()
        if tok == "not":
            return ("not", atom())
        if tok == "(":
            inner = parse_or()
            if take() != ")":
                raise ToyError(f"missing ')' in {text!r}")
            return inner
        if tok in _KEYWORDS or tok == ")":
            raise ToyError(f"unexpected {tok!r} in {text!r}")
        return ("c", tok)

    def parse_and() -> Tree:
        return chain("and", atom)

    def parse_or() -> Tree:
        return chain("or", parse_and)

    tree = parse_or()
    if pos != len(tokens):
        raise ToyError(f"trailing tokens in {text!r}")
    return tree


def rules_of(source: str) -> list[tuple[int, str, str]]:
    """(1-based line, rule name, expression text) for every rule line."""
    found = []
    for number, line in enumerate(source.splitlines(), start=1):
        match = _RULE.match(line)
        if match:
            found.append((number, match.group(1), match.group(2)))
    return found


def extract(source: str, path: str, *, condition_cap: int = 12) -> list[Decision]:
    decisions: list[Decision] = []
    for line, name, text in rules_of(source):
        tree = parse_expr(text)
        if tree[0] == "c":
            continue  # not a compound decision
        ids: dict[str, str] = {}
        counts: dict[str, int] = {}

        def convert(t: Tree, ids: dict[str, str] = ids, counts: dict[str, int] = counts) -> Expr:
            if t[0] == "c":
                ids.setdefault(t[1], condition_label(len(ids)))
                counts[t[1]] = counts.get(t[1], 0) + 1
                return Cond(ids[t[1]])
            if t[0] == "not":
                return Not(convert(t[1]))
            kids = tuple(convert(c) for c in t[1])
            return And(kids) if t[0] == "and" else Or(kids)

        expr = normalize(convert(tree))
        conditions = tuple(Condition(i, n, n, counts[n]) for n, i in ids.items())
        decisions.append(
            Decision(
                id=make_decision_id(path, name, 1),
                language="toy",
                path=path,
                span=Span(line, 1, line, len(text) + 1),
                function=name,
                ordinal=1,
                form="rule",
                expression=expr,
                conditions=conditions,
                consequence="",
                coupling_class=classify(conditions).coupling_class,
                analyzable=True,
                unanalyzable_reason=None,
                source_hash=expression_hash(expr, {c.id: c.normalized for c in conditions}),
            )
        )
    return decisions


# --------------------------------------------------------------------------------------------
# The toy runtime: one standalone file, pinned by digest
# --------------------------------------------------------------------------------------------

TOYRUN = r"""
import hashlib, json, os, re, sys

TOKEN = re.compile(r"@\d+\.\d+:[A-Za-z_]\w*|@\d+\(|\(|\)|[A-Za-z_]\w*")
mode = os.environ["RR_TRACE_MODE"]
role = os.environ["RR_TRACE_ROLE"]
sandbox = os.environ["RR_TRACE_SANDBOX"]
here = os.path.dirname(os.path.abspath(__file__))
version = hashlib.sha256(
    b"toyrun.py\0" + open(os.path.join(here, "toyrun.py"), "rb").read() + b"\0"
).hexdigest()

# --- evidence writer: one file per process, one flushed line per fact, digest in the end line ---
out = open(
    os.path.join(os.environ["RR_TRACE_DIR"], "process-%s-main-%d.jsonl" % (role, os.getpid())), "wb"
)
sent = hashlib.sha256()
lines = 0

def emit(**rec):
    global lines
    data = (json.dumps(rec, sort_keys=True) + "\n").encode()
    out.write(data)
    out.flush()
    sent.update(data)
    lines += 1

emit(t="header", schema="rr-trace-jsonl-v1", run_id=os.environ["RR_TRACE_RUN_ID"], role=role,
     tracer_id="toy-v1", runtime_version=version,
     plan_hash=os.environ.get("RR_TRACE_PLAN_HASH", "") if mode == "trace" else "",
     worker="main", pid=os.getpid())

# --- the toy interpreter: probes record (position, value) and the decision outcome ---
rules, current, observed, frames = {}, [""], {}, []

def parse(tokens):
    pos = [0]
    def peek():
        return tokens[pos[0]] if pos[0] < len(tokens) else None
    def take():
        pos[0] += 1
        return tokens[pos[0] - 1]
    def chain(kind, item):
        parts = [item()]
        while peek() == kind:
            take()
            parts.append(item())
        return parts[0] if len(parts) == 1 else (kind, parts)
    def atom():
        tok = take()
        if tok == "not":
            return ("not", atom())
        if tok == "(":
            inner = chain("or", lambda: chain("and", atom)); take(); return inner
        if tok.startswith("@") and tok.endswith("("):
            inner = chain("or", lambda: chain("and", atom)); take()
            return ("dec", int(tok[1:-1]), inner)
        if tok.startswith("@"):
            head, name = tok.split(":")
            return ("probe", int(head.split(".")[1]), name)
        return ("c", tok)
    return chain("or", lambda: chain("and", atom))

def ev(node, env):
    kind = node[0]
    if kind == "c":
        return bool(env[node[1]])
    if kind == "probe":
        value = bool(env[node[2]])
        if frames:
            frames[-1].append((node[1], value))
        return value
    if kind == "not":
        return not ev(node[1], env)
    if kind == "and":
        for part in node[1]:
            if not ev(part, env):
                return False
        return True
    if kind == "or":
        for part in node[1]:
            if ev(part, env):
                return True
        return False
    frames.append([])
    value = ev(node[2], env)
    seq = frames.pop()
    steps = ",".join("%d%s" % (p, "T" if v else "F") for p, v in seq)
    token = steps + ">" + ("T" if value else "F")
    counts = observed.setdefault((current[0], node[1]), {})
    counts[token] = counts.get(token, 0) + 1
    return value

loaded = []
for dirpath, dirs, files in os.walk(sandbox):
    dirs.sort()
    for name in sorted(files):
        if name.endswith(".toy"):
            rel = os.path.relpath(os.path.join(dirpath, name), sandbox).replace(os.sep, "/")
            for line in open(os.path.join(dirpath, name)).read().splitlines():
                m = re.match(r"^rule (\w+): (.+)$", line)
                if m:
                    rules[m.group(1)] = parse(TOKEN.findall(m.group(2)))
            loaded.append(rel)
if mode == "trace":
    emit(t="loaded", files=loaded)

selected = sys.argv[1:]
failed = 0
for dirpath, dirs, files in os.walk(sandbox):
    dirs.sort()
    for name in sorted(files):
        if not name.endswith(".toytest"):
            continue
        rel = os.path.relpath(os.path.join(dirpath, name), sandbox).replace(os.sep, "/")
        for line in open(os.path.join(dirpath, name)).read().splitlines():
            m = re.match(r"^test (\w+) \[([^\]]*)\]: (\w+)\((.*)\) == (\d)$", line)
            if not m:
                continue
            test = rel + "::" + m.group(1)
            if selected and rel not in selected and test not in selected:
                continue
            current[0] = test
            env = dict(kv.split("=") for kv in m.group(4).replace(" ", "").split(","))
            env = {k: int(v) for k, v in env.items()}
            ok = int(ev(rules[m.group(3)], env)) == int(m.group(5))
            current[0] = ""
            if not ok:
                failed += 1
                print("FAILED " + test)
            emit(t="test", test=test, file=rel, req=[r for r in m.group(2).split(",") if r],
                 mcdc=[], scaffold_marker=False, scaffold_sentinel=False)
            emit(t="result", test=test, xfail=False,
                 phases={"setup": "passed", "call": "passed" if ok else "failed",
                         "teardown": "passed"})
            if mode == "trace":
                for (label, k), counts in sorted(observed.items()):
                    if label == test:
                        for token, count in sorted(counts.items()):
                            emit(t="obs", test=test, k=k, token=token, count=count)
final = {"t": "end", "exit_status": 1 if failed else 0, "lines": lines, "digest": sent.hexdigest()}
out.write((json.dumps(final, sort_keys=True) + "\n").encode())
out.close()
sys.exit(1 if failed else 0)
"""


def _pin(files: Mapping[str, str]) -> str:
    """The digest a tracer hardcodes: name, NUL, bytes, NUL for each runtime file, in order."""
    h = hashlib.sha256()
    for name, text in files.items():
        h.update(name.encode() + b"\0" + text.encode() + b"\0")
    return h.hexdigest()


# --------------------------------------------------------------------------------------------
# The toy tracer
# --------------------------------------------------------------------------------------------

_PROBE = re.compile(r"@\d+\.\d+:")


def _leaves(tree: Tree) -> list[str]:
    if tree[0] == "c":
        return [tree[1]]
    if tree[0] == "not":
        return _leaves(tree[1])
    return [name for child in tree[1] for name in _leaves(child)]


def _pos_tree(tree: Tree, counter: list[int]) -> PosTree:
    if tree[0] == "c":
        counter[0] += 1
        return ["c", counter[0] - 1]
    if tree[0] == "not":
        return ["not", _pos_tree(tree[1], counter)]
    return [tree[0], [_pos_tree(child, counter) for child in tree[1]]]


class ToyTracer(TracerBase):
    language = "toy"
    tracer_id = "toy-v1"
    runner_label = "toyrun"
    how_traced = "1. **Instrument a copy.** Toy rules get `@k(` and `@k.pos:` probes.\n"
    limits = "- **Toy tracer.** Only as strong as `toyrun.py`.\n"

    def __init__(self, runtime: RuntimeArtifact) -> None:
        self.runtime = runtime

    # (a) + (f)
    def rewrite(
        self, source: str, decisions: Sequence[Decision], k_of: Mapping[str, int]
    ) -> RewriteResult:
        lines = source.splitlines(keepends=True)
        result = RewriteResult(source)
        by_line = {d.span.start_line: d for d in decisions}
        for number, _name, text in rules_of(source):
            decision = by_line.get(number)
            if decision is None:
                continue
            tree = parse_expr(text)
            if any(leaf.startswith("io_") for leaf in _leaves(tree)):
                result.untraceable[decision.id] = (
                    "a condition calls io_*: evaluating it twice or out of order would change "
                    "the program"
                )
                continue
            k = k_of[decision.id]
            counter = [0]

            def probe(m: re.Match[str], counter: list[int] = counter, k: int = k) -> str:
                if m.group() in _KEYWORDS:
                    return m.group()
                counter[0] += 1
                return f"@{k}.{counter[0] - 1}:{m.group()}"

            body = re.sub(r"[A-Za-z_]\w*", probe, text)
            probed = f"@{k}({body})"
            # Self-check: removing the probes must give back exactly the original expression.
            stripped = _PROBE.sub("", probed)
            if not (stripped.startswith(f"@{k}(") and stripped[len(f"@{k}(") : -1] == text):
                raise Untraceable(f"{decision.id}: the rewrite did not preserve the expression")
            lines[number - 1] = lines[number - 1].replace(text, probed, 1)
            leaf_names = _leaves(tree)
            cond_of = {c.normalized: c.id for c in decision.conditions}
            result.plans.append(
                DecisionPlan(
                    k=k,
                    decision_id=decision.id,
                    path=decision.path,
                    source_hash=decision.source_hash,
                    context="branch",
                    leaves=tuple(Leaf(i, cond_of[leaf], leaf) for i, leaf in enumerate(leaf_names)),
                    tree=_pos_tree(tree, [0]),
                    line_start=number,
                    line_end=number,
                )
            )
        result.source = "".join(lines)
        return result

    def mutate(self, source: str, decision: Decision, condition: str) -> str:
        wanted = {c.normalized for c in decision.conditions if c.id == condition}
        lines = source.splitlines(keepends=True)
        for number, _name, text in rules_of(source):
            if number == decision.span.start_line:
                mutated = re.sub(
                    r"[A-Za-z_]\w*",
                    lambda m: f"(not {m.group()})" if m.group() in wanted else m.group(),
                    text,
                )
                lines[number - 1] = lines[number - 1].replace(text, mutated, 1)
        return "".join(lines)

    # (c)
    def run_tests(self, request: RunRequest) -> RunOutcome:
        (request.run_dir / ev.LOGS_DIR).mkdir(exist_ok=True)
        done = run_process(
            [sys.executable, str(request.runtime_dir / "toyrun.py"), *request.args],
            request.sandbox,
            {"PATH": os.environ.get("PATH", ""), **trace_env(request)},
            request.settings.timeout_seconds,
            request.run_dir / ev.LOGS_DIR / f"{request.role}.log",
        )
        return RunOutcome(done.exit_code, done.seconds, ["toyrun", *request.args], done.timed_out)

    def run_mutant(self, request: MutantRequest) -> MutantOutcome:
        trace_dir = request.scratch / "traces"
        trace_dir.mkdir(exist_ok=True)
        env = {
            "PATH": os.environ.get("PATH", ""),
            "RR_TRACE_MODE": "plain",
            "RR_TRACE_DIR": str(trace_dir),
            "RR_TRACE_RUN_ID": request.run_id,
            "RR_TRACE_ROLE": request.role,
            "RR_TRACE_SANDBOX": str(request.sandbox),
        }
        done = run_process(
            [sys.executable, str(request.runtime_dir / "toyrun.py"), *request.tests],
            request.sandbox,
            env,
            request.settings.timeout_seconds,
            request.log_path,
        )
        failed = re.findall(r"^FAILED (\S+)", request.log_path.read_text(), re.MULTILINE)
        if done.exit_code == 1:
            return MutantOutcome(MUTANT_KILLED, tuple(sorted(failed)), 1, "")
        if done.exit_code == 0:
            return MutantOutcome(MUTANT_SURVIVED, (), 0, "every exercising test still passed")
        return MutantOutcome(MUTANT_ERROR, (), done.exit_code, "toyrun crashed")

    # (d)
    def trace_files(self, trace_dir: Path, role: str) -> dict[str, str]:
        return jsonl.list_trace_files(trace_dir, role)

    def collect(
        self, run_dir: Path, record: Mapping[str, Any], role: str
    ) -> tuple[ev.RunData | None, list[str]]:
        return jsonl.collect(run_dir, record, role, tracer_id=self.tracer_id)

    def test_inputs(self, sandbox: Path, traced: ev.RunData) -> dict[str, str]:
        return {
            p.relative_to(sandbox).as_posix(): ev.sha256_file(p)
            for p in sorted(sandbox.rglob("*.toytest"))
        }

    def environment(self, settings: TraceSettings, project_root: Path) -> dict[str, Any]:
        return {"interpreter": "toyrun", "options": dict(settings.options.get("toy", {}))}


# --------------------------------------------------------------------------------------------
# Fixtures
# --------------------------------------------------------------------------------------------

RULES = "rule allow: active and admin\nrule pick: a or (b and c)\n"
TESTS = """\
test allow_both [REQ-1]: allow(active=1, admin=1) == 1
test allow_inactive [REQ-1]: allow(active=0, admin=1) == 0
test allow_not_admin [REQ-1]: allow(active=1, admin=0) == 0
test pick_a [REQ-1]: pick(a=1, b=0, c=0) == 1
test pick_b_and_c [REQ-1]: pick(a=0, b=1, c=1) == 1
test pick_b_only [REQ-1]: pick(a=0, b=1, c=0) == 0
test pick_none [REQ-1]: pick(a=0, b=0, c=0) == 0
"""
ALLOW_ID = "rules.toy::allow::1"
PICK_ID = "rules.toy::pick::1"


@pytest.fixture
def toy(tmp_path: Path) -> Iterator[ToyTracer]:
    runtime_dir = tmp_path / "toy-runtime"
    runtime_dir.mkdir()
    (runtime_dir / "toyrun.py").write_text(TOYRUN, encoding="utf-8")
    runtime = RuntimeArtifact(runtime_dir, ("toyrun.py",), _pin({"toyrun.py": TOYRUN}))
    support = langs.LanguageSupport(
        language="toy",
        extensions=(".toy",),
        analyzer_id="toy-v1",
        semantics=EvalModel.SHORT_CIRCUIT,
        extract=extract,
        parse_failure=ToyError,
        grammar=None,
    )
    tracer = ToyTracer(runtime)
    langs.register(support)
    tracers.register(tracer)
    try:
        yield tracer
    finally:
        tracers.unregister("toy")
        langs.unregister("toy")


def write_project(root: Path, *, rules: str = RULES, tests: str = TESTS) -> Path:
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / "tests").mkdir(exist_ok=True)
    (root / "src" / "rules.toy").write_text(rules, encoding="utf-8")
    (root / "tests" / "cases.toytest").write_text(tests, encoding="utf-8")
    src = root / "src"
    scan = scan_path(src, src, languages=["toy"])
    analyses = [analyze_decision(d, Config()) for d in scan.decisions]
    reqs = {a.decision.id: ["REQ-1"] for a in analyses}
    lock = build_lock(analyses, Config(), scope=[], requirement_ids=reqs, languages=["toy"])
    path = src / LOCK_FILENAME
    path.write_text(dumps(lock), encoding="utf-8")
    return path


def toy_trace(root: Path, lock: Path, **overrides: object) -> tuple[Path, GateResult]:
    settings = TraceSettings(
        language="toy",
        test_args=("tests/cases.toytest",),
        flake_reruns=1,
        options={"toy": {"note": "x"}},
    ).with_overrides(**overrides)
    return trace_run(
        root,
        settings,
        lock_path=lock,
        tool_version="test",
        config_path=None,
        log=lambda _m: None,
    )


def without(tests: str, *names: str) -> str:
    return "".join(
        line + "\n" for line in tests.splitlines() if not any(f"test {n} " in line for n in names)
    )


def reasons(gate: GateResult, decision_id: str) -> list[str]:
    return next(d for d in gate.decisions if d.decision_id == decision_id).reasons


# --------------------------------------------------------------------------------------------
# The contract
# --------------------------------------------------------------------------------------------


def test_the_toy_tracer_satisfies_the_protocol_and_registers(toy: ToyTracer) -> None:
    assert isinstance(toy, TracerSupport)
    assert tracers.get("toy") is toy
    assert "toy" in tracers.known()
    with pytest.raises(ValueError, match="already has a tracer"):
        tracers.register(toy)
    assert tracers.get("python") is not None  # discovered from riskrated/tracing/langs/


def test_a_toy_run_passes_the_shared_gate_end_to_end(toy: ToyTracer, tmp_path: Path) -> None:
    lock = write_project(tmp_path)
    run_dir, gate = toy_trace(tmp_path, lock)
    assert gate.passed, gate.findings
    assert {d.decision_id: d.status for d in gate.decisions} == {ALLOW_ID: "PASS", PICK_ID: "PASS"}
    record = ev.load_record(run_dir)
    assert record["tracer"] == {"language": "toy", "id": "toy-v1"}
    assert record["settings"]["language"] == "toy"
    assert record["hook_version"] == toy.runtime.pinned_digest
    # The evidence is the shared JSON-lines format, one file per process and role.
    names = sorted(p.name for p in (run_dir / ev.TRACE_DIR).iterdir())
    assert any(n.startswith("process-traced-main-") and n.endswith(".jsonl") for n in names)
    first = (run_dir / ev.TRACE_DIR / names[0]).read_text().splitlines()[0]
    assert json.loads(first)["schema"] == "rr-trace-jsonl-v1"
    # The instrumented source kept in the evidence is what ran.
    assert "@0(" in (run_dir / ev.INSTRUMENTED_DIR / "src" / "rules.toy").read_text()
    # Re-evaluating from disk (what `rr trace gate` does) gives the same verdict, tree check on.
    again = evaluate(load_context(run_dir, tmp_path, check_tree=True, tool_version="test"))
    assert again.passed, again.findings


def test_a_missing_vector_fails_the_gate_through_the_seam(toy: ToyTracer, tmp_path: Path) -> None:
    lock = write_project(tmp_path, tests=without(TESTS, "pick_b_only"))
    _run_dir, gate = toy_trace(tmp_path, lock)
    assert not gate.passed
    assert {d.decision_id: d.status for d in gate.decisions} == {ALLOW_ID: "PASS", PICK_ID: "FAIL"}
    assert any("no independence pair" in r for r in reasons(gate, PICK_ID))


def test_an_untraceable_decision_is_reported_with_its_reason(
    toy: ToyTracer, tmp_path: Path
) -> None:
    lock = write_project(tmp_path, rules=RULES + "rule risky: io_ready and io_ok\n")
    _run_dir, gate = toy_trace(tmp_path, lock)
    assert not gate.passed
    found = reasons(gate, "rules.toy::risky::1")
    assert any("not traceable" in r and "io_*" in r for r in found)
    assert {d.decision_id: d.status for d in gate.decisions}[ALLOW_ID] == "PASS"


def test_the_gate_replays_observations_it_does_not_trust_the_runtime(
    toy: ToyTracer, tmp_path: Path
) -> None:
    lock = write_project(tmp_path)
    run_dir, _ = toy_trace(tmp_path, lock)
    record = ev.load_record(run_dir)
    traced = next(n for n in record["runs"]["traced"]["files"])
    path = run_dir / ev.TRACE_DIR / traced
    # Forge one observation (an outcome the conditions do not imply) and re-seal the file so the
    # hash and the end line are valid: only the replay in the shared gate can catch it.
    body = path.read_bytes().splitlines(keepends=True)[:-1]
    forged = [line.replace(b"0T,1T>T", b"0T,1T>F") for line in body]
    assert forged != body
    sealed = b"".join(forged)
    digest = hashlib.sha256(sealed).hexdigest()
    end = {"t": "end", "exit_status": 0, "lines": len(forged), "digest": digest}
    path.write_bytes(sealed + (json.dumps(end, sort_keys=True) + "\n").encode())
    record["runs"]["traced"]["files"][traced] = ev.sha256_file(path)
    (run_dir / ev.RECORD_FILE).write_text(ev.dumps(record), encoding="utf-8")
    gate = evaluate(load_context(run_dir, tmp_path, check_tree=False, tool_version="test"))
    assert not gate.passed


def test_a_truncated_evidence_file_fails_closed(toy: ToyTracer, tmp_path: Path) -> None:
    lock = write_project(tmp_path)
    run_dir, _ = toy_trace(tmp_path, lock)
    record = ev.load_record(run_dir)
    traced = next(n for n in record["runs"]["traced"]["files"])
    path = run_dir / ev.TRACE_DIR / traced
    lines = path.read_bytes().splitlines(keepends=True)
    path.write_bytes(b"".join(lines[:-1]))  # the process "died" before its end line
    record["runs"]["traced"]["files"][traced] = ev.sha256_file(path)
    (run_dir / ev.RECORD_FILE).write_text(ev.dumps(record), encoding="utf-8")
    ctx = load_context(run_dir, tmp_path, check_tree=False, tool_version="test")
    assert any("no end line" in p for p in ctx.problems)
    assert not evaluate(ctx).passed


def test_a_tampered_or_foreign_evidence_file_is_rejected(toy: ToyTracer, tmp_path: Path) -> None:
    lock = write_project(tmp_path)
    run_dir, _ = toy_trace(tmp_path, lock)
    record = ev.load_record(run_dir)
    traced = next(n for n in record["runs"]["traced"]["files"])
    path = run_dir / ev.TRACE_DIR / traced
    original = path.read_bytes()
    path.write_bytes(original + b"\n")  # hash no longer matches the record
    ctx = load_context(run_dir, tmp_path, check_tree=False, tool_version="test")
    assert any("does not match the hash" in p for p in ctx.problems)
    path.write_bytes(original.replace(record["run_id"].encode(), b"someone-elses-run"))
    record["runs"]["traced"]["files"][traced] = ev.sha256_file(path)
    (run_dir / ev.RECORD_FILE).write_text(ev.dumps(record), encoding="utf-8")
    ctx = load_context(run_dir, tmp_path, check_tree=False, tool_version="test")
    assert any("different run_id" in p for p in ctx.problems)


def test_a_modified_runtime_is_refused_before_anything_runs(toy: ToyTracer, tmp_path: Path) -> None:
    lock = write_project(tmp_path)
    (toy.runtime.source_dir / "toyrun.py").write_text(TOYRUN + "\n# tampered\n", encoding="utf-8")
    with pytest.raises(HookPinError, match="pinned digest"):
        toy_trace(tmp_path, lock)


def test_the_mutation_check_runs_through_the_seam(toy: ToyTracer, tmp_path: Path) -> None:
    lock = write_project(tmp_path)
    run_dir, gate = toy_trace(tmp_path, lock, mutation="all")
    assert gate.passed, gate.findings
    files = sorted((run_dir / ev.MUTATION_DIR).glob("*.json"))
    assert len(files) == 2
    for file in files:
        conditions = json.loads(file.read_text())["conditions"]
        assert conditions and all(c["status"] == "killed" for c in conditions.values())


def test_rewrite_and_mutate_are_exact(toy: ToyTracer) -> None:
    decisions = extract(RULES, "rules.toy")
    k_of = {d.id: i for i, d in enumerate(sorted(decisions, key=lambda d: d.id))}
    result = toy.rewrite(RULES, decisions, k_of)
    assert result.source.splitlines()[0] == "rule allow: @0(@0.0:active and @0.1:admin)"
    assert result.source.splitlines()[1] == "rule pick: @1(@1.0:a or (@1.1:b and @1.2:c))"
    plan = next(p for p in result.plans if p.decision_id == PICK_ID)
    assert plan.tree == ["or", [["c", 0], ["and", [["c", 1], ["c", 2]]]]]
    assert (plan.line_start, plan.line_end) == (2, 2)
    mutant = toy.mutate(RULES, decisions[0], "A")
    assert mutant.splitlines()[0] == "rule allow: (not active) and admin"
    assert mutant.splitlines()[1] == RULES.splitlines()[1]


def test_a_language_without_a_tracer_is_never_a_pass(tmp_path: Path) -> None:
    # `toy` is registered as a language here but has no tracer: every decision of it is a finding
    # naming the missing tracer, and `trace_run` for it refuses to run at all.
    support = langs.LanguageSupport(
        language="toy",
        extensions=(".toy",),
        analyzer_id="toy-v1",
        semantics=EvalModel.SHORT_CIRCUIT,
        extract=extract,
        parse_failure=ToyError,
        grammar=None,
    )
    langs.register(support)
    try:
        lock = write_project(tmp_path)
        from riskrated.tracing.runner import resolve_targets

        resolved = resolve_targets(lock, "toy")
        problems = {t.problem for t in resolved.targets}
        assert problems == {
            "no tracer for toy: structural coverage evidence cannot be produced; this is not a pass"
        }
        with pytest.raises(RunnerError, match="no tracer for toy.*this is not a pass"):
            toy_trace(tmp_path, lock)
    finally:
        langs.unregister("toy")


def test_a_run_traces_one_language_and_says_so_for_the_others(
    toy: ToyTracer, tmp_path: Path
) -> None:
    from riskrated.tracing.runner import resolve_targets

    lock = write_project(tmp_path)
    resolved = resolve_targets(lock)  # a default (python) run: toy decisions are not its job
    assert all("not traced in this run" in (t.problem or "") for t in resolved.targets)
    assert all("--language toy" in (t.problem or "") for t in resolved.targets)
    assert resolve_targets(lock, "toy").by_file


def test_the_rr_trace_cli_takes_the_language(
    toy: ToyTracer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock = write_project(tmp_path)
    (tmp_path / "riskrated.toml").write_text(
        '[tracing]\nlock = "src/riskrated.decisions.lock.json"\n'
        'test_args = ["tests/cases.toytest"]\nflake_reruns = 1\n',
        encoding="utf-8",
    )
    assert lock.is_file()
    monkeypatch.chdir(tmp_path)
    code = trace_main(["run", "--project", str(tmp_path), "--language", "toy"])
    assert code == 0
    runs = sorted((tmp_path / ".riskrated" / "evidence").iterdir())
    assert ev.load_record(runs[-1])["tracer"]["language"] == "toy"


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
    assert trace_env(request) == {
        "RR_TRACE_MODE": "trace",
        "RR_TRACE_DIR": "/r/traces",
        "RR_TRACE_RUN_ID": "id",
        "RR_TRACE_ROLE": "traced",
        "RR_TRACE_SANDBOX": "/s",
        "RR_TRACE_PLAN_HASH": "h",
        "RR_TRACE_PLAN": "/r/plan.json",
        "RR_TRACE_MANIFEST": "/r/instrumented/manifest.json",
    }
    plain = trace_env(replace(request, mode="plain"))
    assert set(plain) == {
        "RR_TRACE_MODE",
        "RR_TRACE_DIR",
        "RR_TRACE_RUN_ID",
        "RR_TRACE_ROLE",
        "RR_TRACE_SANDBOX",
    }
