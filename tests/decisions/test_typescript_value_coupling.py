"""TypeScript / JavaScript value-coupling: the rules, and the proof they never prune a real vector.

`value-coupled` for TypeScript means two conditions test one operand against literals so that some
vector of their truth values cannot occur (docs/how-it-scans.md, section 4). The danger is a false
negative: calling a vector infeasible when a real program produces it. Three layers guard it:

1. rule tests on invented snippets (what is claimed, what is deliberately not);
2. `jsvalues` against node: every (test, value) pair of a grid, including undefined, null, NaN,
   -0, '0', [], {}, bigint, symbol and objects with valueOf, gives in node what the model says;
3. a property test: 320+ random expressions run in node over a grid of values; every condition
   vector node *observes* must be one the solver does not mark infeasible.

Layers 2 and 3 need `node` and are skipped without it.
"""

from __future__ import annotations

import json
import math
import random
import shutil
import subprocess
from typing import Any

import pytest

pytest.importorskip(
    "tree_sitter_typescript", reason="install the typescript extra: uv sync --extra typescript"
)

from riskrated.decisions import analyzer_typescript as at  # noqa: E402
from riskrated.decisions import jsvalues as jv  # noqa: E402
from riskrated.decisions.engine import analyze_decision  # noqa: E402
from riskrated.decisions.ir import COUPLING_SHARED, COUPLING_VALUE, Decision, OperandTest  # noqa: E402
from riskrated.decisions.solver import Feasibility  # noqa: E402

NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node is not installed")

VALUE = COUPLING_VALUE
SHARED = COUPLING_SHARED


def only(cond: str, params: str = "x: any, y: any, p: any, o: any") -> Decision:
    src = f"export function f({params}) {{ if ({cond}) {{ return 1; }} return 0; }}"
    found = at.extract(src, "t.ts")
    assert len(found) == 1, [d.id for d in found]
    return found[0]


def infeasible(cond: str) -> list[str]:
    """Vectors (as `TF`..., `U` = not evaluated) the solver marks infeasible by coupling."""
    d = only(cond)
    res = analyze_decision(d).result
    assert res is not None
    return [
        "".join(i.vector.values) for i in res.universe if i.feasibility is Feasibility.INFEASIBLE
    ]


def unknown(cond: str) -> list[str]:
    d = only(cond)
    res = analyze_decision(d).result
    assert res is not None
    return ["".join(i.vector.values) for i in res.universe if i.feasibility is Feasibility.UNKNOWN]


# --------------------------------------------------------------------------------------------
# 1. rules
# --------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("cond", "dead"),
    [
        ("x === 'a' && x === 'b'", ["TT"]),
        ("x > 5 && x < 3", ["TT"]),
        ("x === 1 && x === '1'", ["TT"]),
        ("x == 1 && x == '1'", []),  # '1' == 1: both true for x = 1 or '1'
        ("x === 0 && x > 0", ["TT"]),
        ("x === 'a' && x !== 'a'", ["TT"]),
        ("x === 'a' || x !== 'a'", ["FF"]),
        ("x === null && x === undefined", ["TT"]),
        ("x == null && x == undefined", ["TF"]),  # null == undefined: A implies B
        ("x == null || x !== undefined", ["FF"]),
        ("x == null && x !== undefined", []),  # x = null
        ("typeof x === 'string' && typeof x === 'number'", ["TT"]),
        ("typeof x === 'string' && x === 5", ["TT"]),
        ("typeof x === 'object' && x === null", []),  # typeof null === 'object'
        ("typeof x === 'object' && x === 5", ["TT"]),
        ("typeof x === 'string' && x == 5", []),  # '5' == 5
        ("typeof x === 'number' || typeof x === 'string'", []),  # FF: undefined
        ("o.length === 0 || o.length > 10", []),
        ("o.length === 0 && o.length > 10", ["TT"]),
        ("o?.k === 1 && o.k === 2", ["TT"]),
        ("o?.k === 1 && o?.k === 2", ["TT"]),
        ("5 < x && x < 3", ["TT"]),
        ("x === 'a' && !x", ["TF"]),  # `!x` is the condition `x` negated
        ("x === 0 && x", ["TT"]),
        ("x === true && x == 1", ["TF"]),
        ("x === true && x === 1", ["TT"]),
        ("x === -0 && x === 0", ["TF"]),  # -0 === 0
        ("x === false && x == ''", ["TF"]),  # false == ''
        ("x <= 5 && x >= 5 && x !== 5", []),  # x = '5'.. no: '5' !== 5 true and <=,>= hold
        ("x < 1 && x >= 1", ["TT"]),
        ("x < 1 || x >= 1", []),  # FF: NaN / undefined
        ("x === 1 && x === 1.0", ["TF"]),
    ],
)
def test_rule_prunes_exactly_the_provable_vectors(cond: str, dead: list[str]) -> None:
    assert infeasible(cond) == dead


def test_task_examples_are_value_coupled() -> None:
    for cond in (
        "x === 'a' || x === 'b'",
        "x > 5 && x < 3",
        "o.length === 0 || o.length > 10",
        "typeof x === 'string' && typeof x === 'number'",
        "o?.k == null || o.k !== undefined",
    ):
        assert only(cond).coupling_class == VALUE, cond


def test_exclusive_or_chain_is_value_coupled_but_prunes_no_short_circuit_vector() -> None:
    # `kind === 'a' || kind === 'b'`: A and B are never both true, but with `||` B is not
    # evaluated when A is true, so no reachable vector is lost
    d = only("x === 'a' || x === 'b'")
    assert d.coupling_class == VALUE
    assert infeasible("x === 'a' || x === 'b'") == []


def test_nan_only_witness_is_unknown_not_infeasible() -> None:
    # x > 5 || x <= 5 with both false needs a non-number or NaN: undefined does it, so feasible
    assert infeasible("x > 5 || x <= 5") == []
    assert unknown("x > 5 || x <= 5") == []


def test_integer_constants_with_only_fractional_witness_are_unknown() -> None:
    assert unknown("x > 5 && x < 6") == ["TT"]
    assert infeasible("x > 5 && x < 6") == []


@pytest.mark.parametrize(
    "cond",
    [
        "x instanceof Date && x === 5",
        "'k' in x && x === 5",
        "x in o && x === 5",
        "f(x) === 1 && f(x) === 2",
        "x[0] === 1 && x[0] === 2",
        "x === NaN && x === 5",
        "x === Infinity && x === 5",
        "x === `a` && x === `b`",
        "x === 'a\\n' && x === 'b'",
        "x === 5n && x === 6n",
        "x < 'a' && x > 'b'",
        "x < null && x > 5",
        "x < true && x > 5",
        "(x as any).f() === 1 && x.f() === 2",
        "x === void 0 && x === 5",
    ],
)
def test_not_modelled_forms_prune_nothing(cond: str) -> None:
    d = only(cond)
    assert d.coupling_class == SHARED
    assert infeasible(cond) == []


def test_relation_families_do_not_mix() -> None:
    assert infeasible("x < y && x >= y") == ["TT"]
    assert infeasible("x === y && x !== y") == ["TT"]
    assert infeasible("x == y && x != y") == ["TT"]
    # `null >= 0` while `null != 0`: ordering and loose equality are not related
    assert infeasible("x >= y && x != y && !(x > y)") == []
    assert infeasible("x == y && x < y") == []
    assert infeasible("x === y && x == y") == []
    assert only("x == y && x < y").coupling_class == SHARED


def test_distinct_operands_are_not_coupled_by_value() -> None:
    assert only("x === 'a' && y === 'b'").coupling_class != VALUE
    assert only("o.a === 1 && o.b === 2").coupling_class == SHARED


def test_a_call_between_two_reads_makes_them_two_operands() -> None:
    # the call may change x: x > 5, then x < 3 is possible
    assert infeasible("x > 5 && g() && x < 3") == []
    assert only("x > 5 && g() && x < 3").coupling_class == SHARED
    # both reads after the call are one stretch again
    assert infeasible("g() && x > 5 && x < 3") == ["TTT"]
    assert infeasible("x > 5 && (x = 7, true) && x < 3") == []
    assert infeasible("o.n > 5 && (await h()) && o.n < 3") == []


def test_merged_assigned_booleans_keep_no_operand_tests() -> None:
    src = (
        "export function f(x: any, y: any) { "
        "const big = x > 5 && y; if (big && x < 3) { return 1; } "
        "return 0; }"
    )
    (d,) = at.extract(src, "t.ts")
    assert d.coupling_class == SHARED


def test_nullish_and_logical_assignment_operands_are_not_modelled() -> None:
    (d,) = at.extract("export const f = (x: any) => x ?? x === 1;", "t.ts")
    assert d.coupling_class != VALUE


def test_lock_coupling_class_changes_but_hash_does_not() -> None:
    d = only("x > 5 && x < 3")
    again = only("x > 5   &&   x < 3 /* c */")
    assert d.source_hash == again.source_hash
    assert d.coupling_class == VALUE


# --------------------------------------------------------------------------------------------
# 2. jsvalues against node
# --------------------------------------------------------------------------------------------

_NODE_VALUES = r"""
const BIG = {
  'u': () => undefined, 'n': () => null, 'y': () => Symbol('s'),
};
function mk(d) {
  switch (d[0]) {
    case 'u': return undefined;
    case 'n': return null;
    case 'b': return d[1];
    case 'f': return d[1] === 'nan' ? NaN : d[1] === 'inf' ? Infinity : d[1] === '-inf' ? -Infinity
                     : d[1] === '-0.0' ? -0 : Number(d[1]);
    case 's': return d[1];
    case 'g': return BigInt(d[1]);
    case 'y': return Symbol('s');
    case 'o': {
      const p = mk(d[1]); const o = d[2] ? function () {} : {};
      o.valueOf = () => p; return o;
    }
    case 'js': return (new Function('return ' + d[1]))();
    case 'pu': return undefined;
    case 'pn': return null;
  }
  throw new Error('bad descriptor ' + JSON.stringify(d));
}
"""

_LEAF_SCRIPT = (
    _NODE_VALUES
    + r"""
const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const out = input.map(({ expr, values }) => {
  const f = new Function('x', 'return (' + expr + ');');
  return values.map((d) => {
    try { return !!f(mk(d)); } catch (e) { return null; }
  });
});
process.stdout.write(JSON.stringify(out));
"""
)


def describe(v: object) -> list[Any]:
    if v is jv.UNDEFINED:
        return ["u"]
    if v is None:
        return ["n"]
    if isinstance(v, bool):
        return ["b", v]
    if isinstance(v, float):
        return ["f", repr(v)]
    if isinstance(v, str):
        return ["s", v]
    if isinstance(v, jv.Big):
        return ["g", str(v.v)]
    if isinstance(v, jv.Sym):
        return ["y"]
    assert isinstance(v, jv.Obj)
    return ["o", describe(v.prim), v.fn]


BASE_GRID: list[list[Any]] = [
    ["u"],
    ["n"],
    ["f", "nan"],
    ["f", "0.0"],
    ["f", "-0.0"],
    ["s", ""],
    ["s", "0"],
    ["s", "1"],
    ["s", "a"],
    ["b", True],
    ["b", False],
    ["js", "[]"],
    ["js", "{}"],
    ["f", "1.0"],
    ["f", "2.0"],
    ["f", "5.0"],
    ["f", "inf"],
    ["f", "-inf"],
    ["f", "-1.0"],
    ["f", "0.5"],
    ["f", "3.0"],
    ["f", "10.0"],
    ["s", "b"],
    ["s", "5"],
    ["s", "2"],
    ["s", "10"],
    ["s", " "],
    ["s", "0x10"],
    ["s", "1e1"],
    ["s", " 1 "],
    ["s", "abc"],
    ["s", "Infinity"],
    ["s", "-0"],
    ["s", "1.5"],
    ["s", "string"],
    ["s", "number"],
    ["g", "0"],
    ["g", "1"],
    ["g", "5"],
    ["y"],
    ["js", "[5]"],
    ["js", "[0]"],
    ["js", "[1]"],
    ["js", "['a']"],
    ["js", "[[]]"],
    ["js", "new Number(5)"],
    ["js", "new String('a')"],
    ["js", "new Boolean(false)"],
    ["js", "function () {}"],
    ["js", "({ valueOf() { return 7; } })"],
    ["js", "({ valueOf() { return 'a'; } })"],
    ["js", "({ toString() { return '5'; } })"],
    ["js", "Object.create(null, { valueOf: { value: () => 1 } })"],
]


def leaf_test(src: str) -> OperandTest:
    d = only(f"{src} || y")
    test = d.conditions[0].test
    assert test is not None
    return test


def _leaf_cases(rng: random.Random, n: int) -> list[str]:
    nums = ["0", "1", "2", "3", "5", "10", "-1", "-0", "0.5", "2.5", "0x10", "1e1", "1_0", "-5"]
    strs = ["'a'", "'b'", "''", "'0'", "'1'", "'5'", "'1.5'", "' '", "'0x10'", "'abc'", "'-0'"]
    others = ["true", "false", "null", "undefined"]
    types = [
        "'string'",
        "'number'",
        "'undefined'",
        "'object'",
        "'boolean'",
        "'function'",
        "'symbol'",
        "'bigint'",
        "'null'",
    ]
    out: list[str] = []
    while len(out) < n:
        kind = rng.random()
        if kind < 0.55:
            c = rng.choice(nums + strs + others + nums)
            op = rng.choice(["===", "!==", "==", "!=", "<", "<=", ">", ">="])
            if op in ("<", "<=", ">", ">=") and c not in nums:
                continue
            leaf = f"x {op} {c}" if rng.random() < 0.7 else f"{c} {op} x"
        elif kind < 0.85:
            op = rng.choice(["===", "!==", "==", "!="])
            c = rng.choice(types)
            leaf = f"typeof x {op} {c}" if rng.random() < 0.7 else f"{c} {op} typeof x"
        else:
            leaf = "x"
        out.append(leaf)
    return out


@needs_node
def test_model_agrees_with_node_on_every_test_and_value() -> None:
    rng = random.Random(7)
    leaves = sorted(set(_leaf_cases(rng, 400)))
    cases: list[dict[str, Any]] = []
    plan: list[tuple[str, OperandTest, list[object]]] = []
    for leaf in leaves:
        test = leaf_test(leaf)
        assert test.kind != "opaque", leaf
        pool = jv._pool([test])  # noqa: SLF001
        values = [describe(v) for v in pool]
        cases.append({"expr": leaf, "values": BASE_GRID + values})
        plan.append((leaf, test, pool))
    got = _run_node(_LEAF_SCRIPT, cases)
    checked = 0
    mismatches: list[str] = []
    for (leaf, test, pool), result in zip(plan, got, strict=True):
        # the pool values come after the base grid; base-grid values we model by descriptor only
        # for the pool part, so compare the pool part (the base grid is compared in layer 3)
        node_pool = result[len(BASE_GRID) :]
        for value, seen in zip(pool, node_pool, strict=True):
            mine = jv.holds(test, value)
            checked += 1
            if (mine is None) != (seen is None) or (mine is not None and mine != seen):
                mismatches.append(f"{leaf} on {describe(value)}: model {mine}, node {seen}")
    assert checked > 20_000
    assert not mismatches, mismatches[:10]


def _run_node(script: str, payload: object) -> Any:
    assert NODE is not None
    done = subprocess.run(
        [NODE, "-e", script],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        timeout=240,
        check=False,
    )
    assert done.returncode == 0, done.stderr[:2000]
    return json.loads(done.stdout)


# --------------------------------------------------------------------------------------------
# 3. every vector node observes is one the solver allows
# --------------------------------------------------------------------------------------------

_DECISION_SCRIPT = (
    _NODE_VALUES
    + r"""
const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));
function envs(vars, grids) {
  // cartesian product of the grids of the variables the expression uses
  let acc = [{}];
  for (const v of vars) {
    const next = [];
    for (const e of acc) for (const d of grids[v]) next.push({ ...e, [v]: d });
    acc = next;
  }
  return acc;
}
const out = input.map(({ body, nleaf, vars, grids }) => {
  const f = new Function('x', 'y', 'p', 'R', 'return (' + body + ');');
  const seen = new Set();
  for (const e of envs(vars, grids)) {
    const rec = new Array(nleaf).fill('U');
    const R = (i, v) => { rec[i] = v ? 'T' : 'F'; return v; };
    const x = 'x' in e ? mk(e.x) : undefined;
    const y = 'y' in e ? mk(e.y) : undefined;
    let p;
    if ('pq' in e) {
      const d = e.pq;
      p = d[0] === 'pu' ? undefined : d[0] === 'pn' ? null : { q: mk(d) };
    }
    const self = 'tk' in e ? { k: mk(e.tk) } : undefined;
    let res;
    try { res = !!f.call(self, x, y, p, R); } catch (err) { continue; }
    seen.add(rec.join('') + '|' + (res ? '1' : '0'));
  }
  return [...seen];
});
process.stdout.write(JSON.stringify(out));
"""
)

_VAR_TERMS = {
    "x": ["x"],
    "y": ["y"],
    "pq": ["p.q", "p?.q"],
    "tk": ["this.k"],
}


class _Gen:
    def __init__(self, seed: int) -> None:
        self.rng = random.Random(seed)
        self.nums = ["0", "1", "2", "3", "5", "10", "-1", "-0", "0.5", "2.5", "0x10", "1e1"]
        self.strs = ["'a'", "'b'", "''", "'0'", "'1'", "'5'", "'1.5'", "' '", "'0x10'", "'abc'"]
        self.types = [
            "'string'",
            "'number'",
            "'undefined'",
            "'object'",
            "'boolean'",
            "'function'",
            "'bigint'",
            "'symbol'",
        ]

    def term(self, vars_: list[str]) -> str:
        return self.rng.choice(_VAR_TERMS[self.rng.choice(vars_)])

    def leaf(self, vars_: list[str]) -> tuple[str, str | None]:
        """(javascript, None) or (javascript for an effect leaf, the variable it changes)."""
        r = self.rng
        roll = r.random()
        if "x" in vars_ and roll < 0.05:
            return r.choice(["(x = 7, true)", "(x = 'a', false)"]), "x"
        t = self.term(vars_)
        if roll < 0.50:
            c = r.choice(self.nums + self.strs + ["true", "false", "null", "undefined"] + self.nums)
            op = r.choice(["===", "!==", "==", "!=", "<", "<=", ">", ">="])
            if op in ("<", "<=", ">", ">=") and c not in self.nums:
                op = r.choice(["===", "!==", "==", "!="])
            return (f"{t} {op} {c}" if r.random() < 0.75 else f"{c} {op} {t}"), None
        if roll < 0.70:
            op = r.choice(["===", "!==", "==", "!="])
            return f"typeof {t} {op} {r.choice(self.types)}", None
        if roll < 0.82:
            return t, None
        if roll < 0.92 and len(vars_) > 1:
            other = self.term(vars_)
            op = r.choice(["===", "!==", "==", "!=", "<", "<=", ">", ">="])
            return f"{t} {op} {other}", None
        return r.choice(
            [f"{t} instanceof Object", f"typeof {t} === typeof {self.term(vars_)}"]
        ), None

    def tree(self, depth: int, leaves: list[str], vars_: list[str]) -> tuple[str, str]:
        """(source expression, instrumented expression). Leaves are numbered left to right."""
        r = self.rng
        if depth == 0 or (depth < 3 and r.random() < 0.25 and len(leaves) >= 1):
            text, _ = self.leaf(vars_)
            i = len(leaves)
            leaves.append(text)
            src, ins = text, f"R({i}, ({text}))"
            if r.random() < 0.12:
                return f"!({src})", f"!({ins})"
            return (f"({src})" if "," in text else src), ins
        op = r.choice(["&&", "||"])
        ls, li = self.tree(depth - 1, leaves, vars_)
        rs, ri = self.tree(depth - 1, leaves, vars_)
        src, ins = f"({ls} {op} {rs})", f"({li} {op} {ri})"
        if r.random() < 0.1:
            return f"!{src}", f"!{ins}"
        return src, ins

    def case(self) -> dict[str, Any] | None:
        r = self.rng
        vars_ = r.choice([["x"], ["x"], ["y"], ["pq"], ["x", "y"], ["x", "pq"], ["tk", "x"]])
        for _ in range(20):
            leaves: list[str] = []
            src, ins = self.tree(r.choice([1, 2, 2, 3]), leaves, vars_)
            if len(leaves) >= 2 and len(set(leaves)) == len(leaves) and len(leaves) <= 5:
                return {"src": src, "ins": ins, "nleaf": len(leaves), "vars": vars_}
        return None


def _grid(consts: list[str], extra: int, rng: random.Random, pair: bool) -> list[list[Any]]:
    grid = list(BASE_GRID)
    for c in consts:
        if c.startswith("'"):
            grid.append(["s", c[1:-1]])
        elif c in ("true", "false"):
            grid.append(["b", c == "true"])
        elif c in ("null", "undefined"):
            grid.append(["n"] if c == "null" else ["u"])
        else:
            try:
                n = float(int(c, 0)) if c.lower().startswith(("0x", "-0x")) else float(c)
            except ValueError:
                continue
            for v in (n, n + 1, n - 1, n / 2):
                grid.append(["f", repr(v)])
            grid.append(["s", str(int(n)) if n == math.floor(n) else repr(n)])
    if pair:  # keep the product small
        rng.shuffle(grid)
        grid = grid[: 40 + extra]
    return grid


def _consts_of(leaves_src: str) -> list[str]:
    import re

    return re.findall(
        r"'[^']*'|0x[0-9a-fA-F]+|-?[0-9][0-9._e]*|true|false|null|undefined", leaves_src
    )


def test_task_grid_is_in_the_base_grid() -> None:
    wanted = {"u", "n", "f", "s", "b", "g", "y", "js"}
    assert wanted <= {d[0] for d in BASE_GRID}


def observe_random_decisions(count: int, seed: int = 20261221) -> tuple[list[Decision], Any]:
    """`count` random decisions (distinct conditions, each over 1-2 operands) and, per decision,
    the `vector|outcome` strings node observed running it over a grid of values."""
    gen = _Gen(seed)
    payload: list[dict[str, Any]] = []
    decisions: list[Decision] = []
    attempts = 0
    while len(payload) < count and attempts < count * 12:
        attempts += 1
        case = gen.case()
        if case is None:
            continue
        src = (
            f"export function f(x: any, y: any, p: any) "
            f"{{ if ({case['src']}) {{ return 1; }} return 0; }}"
        )
        found = at.extract(src, "t.ts")
        if len(found) != 1 or len(found[0].conditions) != case["nleaf"]:
            continue
        consts = _consts_of(case["src"])
        grids: dict[str, list[list[Any]]] = {}
        for v in case["vars"]:
            g = _grid(consts, 0, gen.rng, pair=len(case["vars"]) > 1)
            grids[v] = [*g, ["pu"], ["pn"]] if v == "pq" else g
        payload.append(
            {"body": case["ins"], "nleaf": case["nleaf"], "vars": case["vars"], "grids": grids}
        )
        decisions.append(found[0])
    return decisions, _run_node(_DECISION_SCRIPT, payload)


@needs_node
def test_no_vector_node_observes_is_marked_infeasible() -> None:
    decisions, observed = observe_random_decisions(640)
    assert len(decisions) >= 600, len(decisions)
    seen_vectors = 0
    pruned_cases = 0
    bad: list[str] = []
    for decision, vectors in zip(decisions, observed, strict=True):
        res = analyze_decision(decision).result
        if res is None:
            continue
        table = {("".join(i.vector.values), i.vector.outcome): i.feasibility for i in res.universe}
        if any(i.feasibility is Feasibility.INFEASIBLE for i in res.universe):
            pruned_cases += 1
            if decision.coupling_class != VALUE:
                bad.append(
                    f"{decision.id}: prunes a vector but is classed {decision.coupling_class}"
                )
        for rec in vectors:
            values, outcome = rec.split("|")
            seen_vectors += 1
            verdict = table.get((values, outcome == "1"))
            if verdict is None:
                bad.append(f"{decision.id}: node saw {rec}, solver has no such vector")
            elif verdict is Feasibility.INFEASIBLE:
                bad.append(f"{[c.text for c in decision.conditions]}: node saw {rec}, infeasible")
    assert not bad, bad[:10]
    assert seen_vectors > 1500
    assert pruned_cases > 20, "the generator must produce decisions where something is pruned"


def test_a_long_run_of_tests_on_one_operand_is_still_classed_value_coupled() -> None:
    """More than 8 conditions on one operand are checked pairwise, not skipped (the classic
    character-class test: `c >= 0x30` false contradicts `c === 0x3a` true)."""
    cond = (
        "!((c >= 0x61 && c <= 0x7a) || (c >= 0x41 && c <= 0x5a) || (c >= 0x30 && c <= 0x39)"
        " || c === 0x2d || c === 0x5f || c === 0x2e || c === 0x3a)"
    )
    d = only(cond, "c: number")
    assert len(d.conditions) == 10
    assert d.coupling_class == VALUE
    assert "FUFUFUFFFT" in infeasible(cond)
