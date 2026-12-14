"""A tiny TypeScript target project with known decisions, built in a temp dir, for the end-to-end
tests of the TypeScript tracer (real `node --test` subprocesses; no packages, no network).

Every test file uses only `node:test`, `node:assert` and the project's own `.ts` files, so it runs
under Node's built-in type stripping with an empty sandbox `node_modules`.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

from riskrated.decisions.engine import Config, analyze_decision
from riskrated.decisions.lockfile import LOCK_FILENAME, build_lock, dumps
from riskrated.decisions.scan import scan_path
from riskrated.tracing.config import TraceSettings
from riskrated.tracing.gate import GateResult
from riskrated.tracing.runner import trace_run


def node_skip_reason() -> str | None:
    node = shutil.which("node")
    if node is None:
        return "node is not on PATH: the TypeScript tracer cannot run here"
    out = subprocess.run([node, "--version"], capture_output=True, text=True, check=False).stdout
    m = re.match(r"v(\d+)\.(\d+)", out.strip())
    if m is None or (int(m[1]), int(m[2])) < (23, 6):
        return (
            f"node {out.strip() or '?'} is older than 23.6 (built-in type stripping, registerHooks)"
        )
    return None


requires_node = pytest.mark.skipif(node_skip_reason() is not None, reason=node_skip_reason() or "")

RULES = """\
export function allow(active: boolean, admin: boolean): string {
  if (active && admin) {
    return "yes";
  }
  return "no";
}

export function pick(a: boolean, b: boolean, c: boolean): number {
  if (a || (b && c)) {
    return 1;
  }
  return 0;
}
"""

SHAPES = """\
export function tern(a: boolean, b: boolean): string {
  return a && b ? "both" : "no";
}

export function fallback(a: number | null, b: number | null): number | null {
  return a ?? b;
}

export function loop(a: number, limit: number): number {
  let n = 0;
  while (n < a && n < limit) {
    n++;
  }
  return n;
}

export function countdown(n: number, stop: boolean): number {
  let i = 0;
  do {
    i++;
  } while (i < n && !stop);
  return i;
}

export function forLoop(n: number, skip: boolean): number {
  let s = 0;
  for (let i = 0; i < n && !skip; i++) {
    s += i;
  }
  return s;
}

export const either = (a: boolean, b: boolean): boolean => a || b;

export async function slow(p: Promise<boolean>, b: boolean): Promise<string> {
  if ((await p) && b) {
    return "yes";
  }
  return "no";
}

export function* take(a: boolean, b: boolean): Generator<number> {
  while (a && b) {
    yield 1;
    a = false;
  }
}

export function sideEffect(next: () => boolean, other: boolean): boolean {
  return next() && other;
}
"""

ALLOW_ID = "rules.ts::allow::1"
PICK_ID = "rules.ts::pick::1"
SHAPE_IDS = {
    "tern": "shapes.ts::tern::1",
    "fallback": "shapes.ts::fallback::1",
    "loop": "shapes.ts::loop::1",
    "countdown": "shapes.ts::countdown::1",
    "forLoop": "shapes.ts::forLoop::1",
    "either": "shapes.ts::either::1",
    "slow": "shapes.ts::slow::1",
    "take": "shapes.ts::take::1",
    "sideEffect": "shapes.ts::sideEffect::1",
}


def case(name: str, body: str, *, req: str = "REQ-1") -> str:
    return f"// vv: req:{req}\nit({name!r}, () => {{ {body} }});"


def suite(imports: str, *groups: tuple[str, list[str]]) -> str:
    head = (
        "import { describe, it } from 'node:test';\n"
        "import assert from 'node:assert/strict';\n"
        f"{imports}\n"
    )
    blocks = []
    for name, cases in groups:
        inner = "\n".join("  " + c.replace("\n", "\n  ") for c in cases)
        blocks.append(f"describe({name!r}, () => {{\n{inner}\n}});\n")
    return head + "\n" + "\n".join(blocks)


ALLOW_CASES = {
    "both": "assert.equal(allow(true, true), 'yes');",
    "inactive": "assert.equal(allow(false, true), 'no');",
    "not admin": "assert.equal(allow(true, false), 'no');",
}
PICK_CASES = {
    "a": "assert.equal(pick(true, false, false), 1);",
    "b and c": "assert.equal(pick(false, true, true), 1);",
    "b only": "assert.equal(pick(false, true, false), 0);",
    "none": "assert.equal(pick(false, false, false), 0);",
}


def rules_tests(
    drop: tuple[str, ...] = (),
    replace: dict[str, str] | None = None,
    req: dict[str, str] | None = None,
) -> str:
    replace = replace or {}
    req = req or {}

    def make(cases: dict[str, str]) -> list[str]:
        return [
            case(n, replace.get(n, b), req=req.get(n, "REQ-1"))
            for n, b in cases.items()
            if n not in drop
        ]

    return suite(
        "import { allow, pick } from '../src/rules.ts';",
        ("allow", make(ALLOW_CASES)),
        ("pick", make(PICK_CASES)),
    )


# a bounded reader, so a mutant that makes the generator endless is killed instead of hanging
FIRST = (
    "const first = (g: Generator<number>) => { const r: number[] = []; "
    "for (const v of g) { r.push(v); if (r.length > 3) break; } return r; };"
)

SHAPE_CASES: dict[str, dict[str, str]] = {
    "tern": {
        "both": "assert.equal(tern(true, true), 'both');",
        "a false": "assert.equal(tern(false, true), 'no');",
        "b false": "assert.equal(tern(true, false), 'no');",
    },
    "fallback": {
        "a set": "assert.equal(fallback(1, 2), 1);",
        "b set": "assert.equal(fallback(null, 2), 2);",
        "none set": "assert.equal(fallback(null, null), null);",
    },
    "loop": {
        "a bound": "assert.equal(loop(1, 5), 1);",
        "limit bound": "assert.equal(loop(5, 1), 1);",
    },
    "countdown": {
        "runs": "assert.equal(countdown(3, false), 3);",
        "stopped": "assert.equal(countdown(3, true), 1);",
    },
    "forLoop": {
        "runs": "assert.equal(forLoop(3, false), 3);",
        "skipped": "assert.equal(forLoop(3, true), 0);",
        "empty": "assert.equal(forLoop(0, false), 0);",
    },
    "either": {
        "none": "assert.equal(either(false, false), false);",
        "a": "assert.equal(either(true, false), true);",
        "b": "assert.equal(either(false, true), true);",
    },
    "slow": {},
    "take": {
        "both": f"{FIRST} assert.deepEqual(first(take(true, true)), [1]);",
        "a false": f"{FIRST} assert.deepEqual(first(take(false, true)), []);",
        "b false": f"{FIRST} assert.deepEqual(first(take(true, false)), []);",
    },
    "sideEffect": {
        "once": (
            "let calls = 0; const r = sideEffect(() => { calls++; return true; }, true); "
            "assert.equal(r, true); assert.equal(calls, 1);"
        ),
        "first false": (
            "let calls = 0; const r = sideEffect(() => { calls++; return false; }, true); "
            "assert.equal(r, false); assert.equal(calls, 1);"
        ),
        "second false": (
            "let calls = 0; const r = sideEffect(() => { calls++; return true; }, false); "
            "assert.equal(r, false); assert.equal(calls, 1);"
        ),
    },
}

SLOW_CASES = """\
describe('slow', () => {
  // vv: req:REQ-1
  it('both', async () => { assert.equal(await slow(Promise.resolve(true), true), 'yes'); });
  // vv: req:REQ-1
  it('p false', async () => { assert.equal(await slow(Promise.resolve(false), true), 'no'); });
  // vv: req:REQ-1
  it('b false', async () => { assert.equal(await slow(Promise.resolve(true), false), 'no'); });
});
"""


def shapes_tests() -> str:
    groups = [
        (name, [case(n, b) for n, b in cases.items()])
        for name, cases in SHAPE_CASES.items()
        if cases
    ]
    names = ", ".join(SHAPE_CASES)
    return suite(f"import {{ {names} }} from '../src/shapes.ts';", *groups) + "\n" + SLOW_CASES


def write_project(
    root: Path,
    *,
    rules: str = RULES,
    tests: str | None = None,
    shapes: bool = False,
    extra: dict[str, str] | None = None,
    reqs: bool = True,
) -> Path:
    """Write the project; returns the lock path (decisions lock at `src/`)."""
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / "tests").mkdir(exist_ok=True)
    (root / "src" / "rules.ts").write_text(rules, encoding="utf-8")
    (root / "tests" / "rules.test.ts").write_text(
        tests if tests is not None else rules_tests(), encoding="utf-8"
    )
    if shapes:
        (root / "src" / "shapes.ts").write_text(SHAPES, encoding="utf-8")
        (root / "tests" / "shapes.test.ts").write_text(shapes_tests(), encoding="utf-8")
    for rel, text in (extra or {}).items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return write_lock(root, reqs=reqs)


def write_lock(root: Path, *, reqs: bool = True) -> Path:
    src = root / "src"
    scan = scan_path(src, src, languages=["typescript"])
    analyses = [analyze_decision(d, Config()) for d in scan.decisions]
    req_map = {a.decision.id: ["REQ-1"] for a in analyses} if reqs else {}
    lock = build_lock(analyses, Config(), scope=[], requirement_ids=req_map)
    path = src / LOCK_FILENAME
    path.write_text(dumps(lock), encoding="utf-8")
    return path


def settings(**overrides: object) -> TraceSettings:
    base = TraceSettings(
        language="typescript",
        test_args=("tests/*.test.ts",),
        flake_reruns=1,
    )
    return base.with_overrides(**overrides)


def trace(root: Path, lock: Path, **overrides: object) -> tuple[Path, GateResult]:
    return trace_run(
        root,
        settings(**overrides),
        lock_path=lock,
        tool_version="test",
        config_path=None,
        log=lambda _m: None,
    )
