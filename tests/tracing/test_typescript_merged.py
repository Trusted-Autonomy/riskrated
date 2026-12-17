"""A boolean assigned and tested later (`const ok = a && b; ... if (ok)`) in the TypeScript tracer.

The scan merges the declaration and the test into one decision. The tracer records it at the
assignment, and only where it can prove from the source that the read is what runs next after every
execution of the assignment. These tests cover the rewrite alone, the shapes that must stay "not
traceable" each with its own reason (including decisions whose merge claim is forged), the
behavior of the rewritten program, and end-to-end `node --test` runs through the real gate.
"""

from __future__ import annotations

import dataclasses
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from riskrated.decisions.ir import Span
from riskrated.tracing.gate import DecisionResult, GateResult
from riskrated.tracing.plan import Untraceable

from .ts_fixture import case, requires_node, suite, trace, write_project

pytest.importorskip(
    "tree_sitter_typescript", reason="install the typescript extra: uv sync --extra typescript"
)

from riskrated.decisions.analyzer_typescript import extract  # noqa: E402
from riskrated.tracing.langs import typescript as tt  # noqa: E402

AND = ["and", [["c", 0], ["c", 1]]]
NOT_AND = ["not", AND]
NOT_OR = ["not", ["or", [["c", 0], ["c", 1]]]]
PARAMS = "a: any, b: any, c: any"
JOINED = "merged from two statements"
NESTED = "sits inside another statement"
BETWEEN = "sits between the assignment"
AGAIN = "appears again"


def fn(*lines: str, params: str = PARAMS, async_: bool = False) -> str:
    """A function `f` whose body is `lines` (the first one is on line 2)."""
    body = "\n".join(f"  {line}" for line in lines)
    return f"export {'async ' if async_ else ''}function f({params}) {{\n{body}\n}}\n"


def rewrite(source: str) -> tuple[str, tt.RewriteResult, list[str]]:
    decisions = extract(source, "t.ts")
    result = tt.rewrite_source(source, decisions, {d.id: i for i, d in enumerate(decisions)})
    return result.source, result, [d.id for d in decisions]


def reason(result: tt.RewriteResult, needle: str) -> bool:
    return any(needle in r for r in result.untraceable.values())


def by_id(gate: GateResult, did: str) -> DecisionResult:
    return next(d for d in gate.decisions if d.decision_id == did)


# --------------------------------------------------------------------------------------------
# What is rewritten
# --------------------------------------------------------------------------------------------


def test_the_thunk_sits_on_the_assignment_and_the_read_is_left_alone() -> None:
    source = fn("const ok = a && b;", "if (ok) {", "  return 1;", "}", "return 0;")
    new, result, _ = rewrite(source)
    assert result.untraceable == {}
    (plan,) = result.plans
    assert plan.tree == AND
    assert (plan.line_start, plan.line_end) == (2, 2)
    probed = "__rr.c(__rr_h, 0, (a)) && __rr.c(__rr_h, 1, (b))"
    assert f"  const ok = __rr.s(0, 0, (__rr_h) => ({probed}));\n  if (ok) {{\n" in new
    assert new.count("__rr.") == 3  # the thunk and the two conditions: nothing at the read
    assert new.count("\n") == source.count("\n")


def test_a_negated_read_records_the_negation_and_stores_a_boolean() -> None:
    source = fn("const bad = a || b;", "if (!bad) {", "  return 1;", "}", "return 0;")
    new, result, _ = rewrite(source)
    assert result.untraceable == {}
    (plan,) = result.plans
    assert plan.tree == NOT_OR  # the decision the lock holds is `!(a || b)`
    probed = "__rr.c(__rr_h, 0, (a)) || __rr.c(__rr_h, 1, (b))"
    assert f"  const bad = !__rr.s(0, 0, (__rr_h) => (!({probed})));\n  if (!bad) {{\n" in new


def test_a_value_read_keeps_the_stored_value_unchanged() -> None:
    new, result, _ = rewrite(fn("const r = a && b;", "return r;"))
    assert result.untraceable == {}
    assert "const r = __rr.s(0, 0, (__rr_h) => (__rr.c" in new  # no `!`: `return r` is the value


def test_an_awaiting_initializer_uses_the_boxed_thunk_in_both_forms() -> None:
    new, result, _ = rewrite(
        fn("const ok = a && (await c);", "if (ok) { return 1; }", "return 0;", async_=True)
    )
    assert result.untraceable == {}
    assert "const ok = (await __rr.a(0, 0, async (__rr_h) => [(__rr.c(" in new
    new, result, _ = rewrite(
        fn("const ok = a && (await c);", "if (!ok) { return 1; }", "return 0;", async_=True)
    )
    assert result.untraceable == {}
    assert "const ok = !(await __rr.a(0, 0, async (__rr_h) => [(!(__rr.c(" in new


@pytest.mark.parametrize(
    ("text", "tree"),
    [
        (fn("const ok = a && b;", "return ok;"), AND),
        (fn("const ok = a && b;", "return (ok);"), AND),
        (fn("const ok = a && b;", "return ok as boolean;"), AND),
        (fn("const ok = a && b;", "return !ok;"), NOT_AND),
        (fn("const ok = a && b;", "return !!ok;"), AND),
        (fn("const ok = a && b;", "return !!!ok;"), NOT_AND),
        (fn("const ok = a && b;", "if (!(ok)) return 1;", "return 0;"), NOT_AND),
        (
            fn(
                "const ok = a && b;", "if (ok) { return 1; } else if (c) { return 2; }", "return 0;"
            ),
            AND,
        ),
        (fn("const ok = a && b;", "while (ok) { return 1; }", "return 0;"), AND),
        (fn("const ok = a && b;", "for (let i = 0; ok; i++) { return 1; }", "return 0;"), AND),
        (fn("const ok = a && b;", "for (; ok; ) { return 1; }", "return 0;"), AND),
        (fn("const ok = a && b;", "return ok ? 7 : 8;"), AND),
        (fn("const ok = a && b;", "const r = ok ? 7 : 8;", "return r;"), AND),
        (fn("let r = 0;", "const ok = a && b;", "r = ok ? 7 : 8;", "return r;"), AND),
        (fn("const ok = a && b;", "ok ? c() : c(a);"), AND),
        (fn("let ok = a && b;", "if (ok) return 1;", "return 0;"), AND),
        (fn("const ok: boolean = a && b;", "if (ok) return 1;", "return 0;"), AND),
        (fn("const ok = (a && b) as boolean;", "if (ok) return 1;", "return 0;"), AND),
        (fn("const ok = (a && b)!;", "if (ok) return 1;", "return 0;"), AND),
        (fn("const ok = a && b;", "if (ok!) return 1;", "return 0;"), AND),
        (fn("const ok = !(a && b);", "if (ok) return 1;", "return 0;"), NOT_AND),
        (fn("const ok = !(a && b);", "if (!ok) return 1;", "return 0;"), ["not", NOT_AND]),
        (
            fn(
                "const ok = a && b;",
                "const n = 1;",
                "function g() {}",
                "if (ok) return n;",
                "return 0;",
            ),
            AND,
        ),
        (fn("const ok = a && b;", "const g = () => c();", "if (ok) return 1;", "return 0;"), AND),
        (fn("const ok = a && b; // note", "/* x */", "if (ok) return 1;", "return 0;"), AND),
        (
            fn("const ok = (a && b) || (c && a);", "if (ok) return 1;", "return 0;"),
            ["or", [AND, ["and", [["c", 2], ["c", 3]]]]],
        ),
        # the assignment repeated by a loop, each time followed by its read
        (
            fn(
                "let n = 0;",
                "for (let i = 0; i < c; i++) {",
                "  const ok = a && b;",
                "  if (ok) n++;",
                "}",
                "return n;",
            ),
            AND,
        ),
        (fn("const g = () => {", "  const ok = a && b;", "  return ok;", "};", "return g();"), AND),
    ],
)
def test_the_traceable_shapes(text: str, tree: list[object]) -> None:
    _, result, _ = rewrite(text)
    assert result.untraceable == {}
    assert [plan.tree for plan in result.plans] == [tree]


# --------------------------------------------------------------------------------------------
# What stays "not traceable", and why
# --------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "needle"),
    [
        # the boolean is one operand of a larger decision: one vector, two evaluations
        (fn("const ok = a && b;", "if (ok && c) return 1;", "return 0;"), JOINED),
        (fn("const ok = a && b;", "if (c || ok) return 1;", "return 0;"), JOINED),
        (
            fn("const ok = a && b;", "const ok2 = ok && c;", "if (ok2) return 1;", "return 0;"),
            JOINED,
        ),
        (fn("const ok = a && b;", "return ok && c;"), JOINED),
        # the read is not what runs right after the assignment
        (fn("const ok = a && b;", "if (c) { if (ok) return 1; }", "return 0;"), NESTED),
        (
            fn("const ok = a && b;", "if (c) { c(); } else { if (ok) return 1; }", "return 0;"),
            NESTED,
        ),
        (fn("const ok = a && b;", "{ if (ok) return 1; }", "return 0;"), NESTED),
        (
            fn("const ok = a && b;", "for (let i = 0; i < c; i++) { if (ok) c(); }", "return 0;"),
            NESTED,
        ),
        (fn("const ok = a && b;", "while (c) { if (ok) c(); }", "return 0;"), NESTED),
        (
            fn("const ok = a && b;", "if (c) return 2;", "else if (ok) return 1;", "return 0;"),
            NESTED,
        ),
        (fn("const ok = a && b;", "try { if (ok) return 1; } catch { }", "return 0;"), NESTED),
        (fn("const ok = a && b;", "do { c(); } while (ok);", "return 0;"), "do-while"),
        # anything that can throw or leave between the assignment and the read
        (fn("const ok = a && b;", "c();", "if (ok) return 1;", "return 0;"), BETWEEN),
        (fn("const ok = a && b;", "const v = c.x;", "if (ok) return 1;", "return 0;"), BETWEEN),
        (fn("const ok = a && b;", "const v = new c();", "if (ok) return 1;", "return 0;"), BETWEEN),
        (fn("const ok = a && b;", "const v = c + 1;", "if (ok) return 1;", "return 0;"), BETWEEN),
        (fn("const ok = a && b;", "if (c) return 2;", "if (ok) return 1;", "return 0;"), BETWEEN),
        (fn("const ok = a && b;", "throw c;", "if (ok) return 1;", "return 0;"), BETWEEN),
        (
            fn("const ok = a && b;", "await c;", "if (ok) return 1;", "return 0;", async_=True),
            BETWEEN,
        ),
        (fn("let ok = a && b;", "ok = c;", "if (ok) return 1;", "return 0;"), "unanalyzable"),
        (
            fn(
                "for (const i of c) {",
                "  const ok = a && b;",
                "  if (i) continue;",
                "  if (ok) c();",
                "}",
            ),
            BETWEEN,
        ),
        (
            fn("const ok = a && b;", "for (let i = c(); ok; i++) { return 1; }", "return 0;"),
            BETWEEN,
        ),
        # a declaration the tracer cannot follow
        (fn("var ok = a && b;", "if (ok) return 1;", "return 0;"), "declared with `var`"),
        (
            fn("const ok = a && b, other = c();", "if (ok) return other;", "return 0;"),
            "declares several names",
        ),
        # the value is used as something other than a test or a returned value
        (fn("const ok = a && b;", "return typeof ok;"), "unanalyzable"),
        (fn("const ok = a && b;", "return c(ok);"), "unanalyzable"),
        (fn("const ok = a && b;", "return { ok };"), "unanalyzable"),
        (fn("const ok = a && b;", "return ok ? c() : 0, 1;"), "ternary"),
        (fn("const ok = a && b;", "return (ok ? 1 : 2) + c;"), "ternary"),
    ],
)
def test_the_unprovable_shapes_stay_untraceable_with_their_reason(text: str, needle: str) -> None:
    new, result, ids = rewrite(text)
    assert result.plans == [], result.untraceable
    assert reason(result, needle), result.untraceable
    assert result.untraceable and set(result.untraceable) <= set(ids)
    assert new == text  # nothing is written for a file with no traced decision


# --------------------------------------------------------------------------------------------
# The tracer re-derives the proof: a merge claim the analyzer got wrong is refused
# --------------------------------------------------------------------------------------------


def span_of(text: str, needle: str, inside: str) -> Span:
    """The span of `needle` in the last `inside` of `text` (1-based line, 0-based column)."""
    at = text.rindex(inside) + inside.index(needle)
    line = text.count("\n", 0, at)
    col = at - (text.rfind("\n", 0, at) + 1)
    return Span(line + 1, col, line + 1, col + len(needle))


def forge(
    text: str, read_in: str, *, pick: str = "&&", name: str = "ok"
) -> tuple[tt.RewriteResult, str]:
    """Rewrite `text` with the `pick` decision claiming it was merged with the `ok` in `read_in`."""
    lines = text.splitlines()
    (decision,) = [d for d in extract(text, "t.ts") if pick in lines[d.span.start_line - 1]]
    forged = dataclasses.replace(
        decision,
        analyzable=True,
        unanalyzable_reason=None,
        merged_from=(span_of(text, name, read_in),),
    )
    return tt.rewrite_source(text, [forged], {forged.id: 0}), forged.id


@pytest.mark.parametrize(
    ("text", "read_in", "needle"),
    [
        # the analyzer refuses a name bound twice; the tracer must not rely on that
        (fn("let ok = a && b;", "if (ok) c();", "ok = c;", "return 0;"), "if (ok)", AGAIN),
        (fn("let ok = a && b;", "ok = c;", "if (ok) c();", "return 0;"), "if (ok)", BETWEEN),
        # ... or a name a closure also reads
        (
            fn("const ok = a && b;", "const g = () => ok;", "if (ok) c(g);", "return 0;"),
            "if (ok)",
            AGAIN,
        ),
        # ... or one read twice
        (fn("const ok = a && b;", "if (ok) c();", "return ok ? 1 : 2;"), "if (ok)", AGAIN),
        # ... or a name shadowed in an inner scope
        (
            fn("const ok = a && b;", "if (ok) { const ok = 1; return ok; }", "return 0;"),
            "if (ok)",
            AGAIN,
        ),
        # a read inside a callback that the scan did not see
        (fn("const ok = a && b;", "return c(() => ok ? 1 : 0);"), "ok ?", "ternary"),
        (fn("const ok = a && b;", "return () => ok;"), "ok;", "not as the test"),
        # a function that can reach the name without naming it
        (
            fn('eval("ok = 0");', "const ok = a && b;", "if (ok) c();", "return 0;"),
            "if (ok)",
            "`eval`",
        ),
        (
            fn("with (c) { a(); }", "const ok = a && b;", "if (ok) c();", "return 0;"),
            "if (ok)",
            "`with`",
        ),
        # a read that comes before the assignment
        (fn("if (c) c(ok);", "const ok = a && b;", "return 0;"), "c(ok)", "not as the test"),
        (fn("if (ok) c();", "const ok = a && b;", "return 0;"), "if (ok)", "does not follow"),
        # a read that is not a plain test
        (fn("const ok = a && b;", "c(ok);", "return 0;"), "c(ok)", "not as the test"),
        # a declaration that is not directly in a function's block
        (
            fn(
                "switch (c) {",
                "  case 1:",
                "    const ok = a && b;",
                "    if (ok) return 1;",
                "}",
                "return 0;",
            ),
            "if (ok)",
            "directly in a block",
        ),
        (
            "const ok = a && b;\nif (ok) { console.log(1); }\n",
            "if (ok)",
            "not declared inside a function",
        ),
        (
            fn("const ok = a && b;", "return c(ok);"),
            "c(ok)",
            "not as the test",
        ),
        (fn("const ok = a && b;", "return typeof ok;"), "typeof ok", "not as the test"),
    ],
)
def test_the_tracer_checks_the_merged_shape_itself(text: str, read_in: str, needle: str) -> None:
    result, did = forge(text, read_in)
    assert result.plans == []
    assert needle in result.untraceable.get(did, ""), result.untraceable


def test_a_nullish_decision_is_never_traced_as_merged() -> None:
    text = fn("const v = a ?? b;", "if (v) return 1;", "return 0;")
    result, did = forge(text, "if (v)", pick="??", name="v")
    assert result.plans == [] and "`??`" in result.untraceable[did]


def test_a_merged_read_that_is_not_a_plain_name_is_refused() -> None:
    text = fn("const ok = a && b;", "if (ok) return 1;", "return 0;")
    (decision,) = extract(text, "t.ts")
    for claim in ((decision.span,), (decision.span, decision.span)):
        forged = dataclasses.replace(decision, merged_from=claim)
        result = tt.rewrite_source(text, [forged], {forged.id: 0})
        assert result.plans == [] and reason(result, JOINED)


def test_a_source_edited_since_the_lock_is_not_traced_at_the_assignment() -> None:
    text = fn("const ok = a && b;", "if (ok) return 1;", "return 0;")
    (decision,) = extract(text, "t.ts")
    for edited, needle in (
        (text.replace("if (ok) return 1;", "if (!ok) return 1;"), JOINED),  # the read now negates
        (text.replace("a && b", "a || b"), "source_hash"),  # the initializer changed
    ):
        result = tt.rewrite_source(edited, [decision], {decision.id: 0})
        assert result.plans == []
        assert needle in result.untraceable[decision.id]


def test_the_scanned_analysis_and_the_tracer_agree_on_which_merges_are_traceable() -> None:
    # every decision the scan merges and the tracer accepts carries the negation the analyzer saw
    for bangs, tree in (("", AND), ("!", NOT_AND), ("!!", AND)):
        text = fn("const ok = a && b;", f"if ({bangs}ok) return 1;", "return 0;")
        (decision,) = extract(text, "t.ts")
        assert len(decision.merged_from) == 1
        _, result, _ = rewrite(text)
        assert [p.tree for p in result.plans] == [tree]


# --------------------------------------------------------------------------------------------
# The self-check: a rewrite whose negation is wrong is not accepted
# --------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("old", "new"),
    [
        # drop the outer `!`: the stored value would be the negation of the initializer
        ("= !__rr.s(", "= __rr.s("),
        # drop the inner `!`: the thunk would record the outcome the read does not see
        ("(__rr_h) => (!(", "(__rr_h) => (("),
    ],
)
def test_self_check_rejects_a_negated_rewrite_whose_shape_is_wrong(
    monkeypatch: pytest.MonkeyPatch, old: str, new: str
) -> None:
    text = fn("const bad = a || b;", "if (!bad) return 1;", "return 0;")
    real = tt._apply

    def corrupt(data: bytes, wraps: object) -> bytes:
        return real(data, wraps).replace(old.encode(), new.encode())  # type: ignore[arg-type]

    monkeypatch.setattr(tt, "_apply", corrupt)
    with pytest.raises(Untraceable, match="structural check"):
        rewrite(text)


def test_self_check_accepts_a_negated_rewrite_of_an_initializer_that_starts_with_a_bang() -> None:
    _, result, _ = rewrite(fn("const bad = !(a || b);", "if (!bad) return 1;", "return 0;"))
    assert result.untraceable == {} and len(result.plans) == 1


def test_mutation_of_a_merged_decision_changes_the_assignment_only() -> None:
    text = fn("const ok = a && b;", "if (ok) return 1;", "return 0;")
    (decision,) = extract(text, "t.ts")
    out = tt.TRACER.mutate(text, decision, decision.conditions[0].id)
    assert out == fn("const ok = (!(a)) && b;", "if (ok) return 1;", "return 0;")


def test_mutating_an_unprovable_merge_raises() -> None:
    text = fn("const ok = a && b;", "c();", "if (ok) return 1;", "return 0;")
    (decision,) = extract(text, "t.ts")
    with pytest.raises(Untraceable, match="sits between"):
        tt.TRACER.mutate(text, decision, decision.conditions[0].id)


# --------------------------------------------------------------------------------------------
# The rewritten program behaves exactly like the original
# --------------------------------------------------------------------------------------------

STUB = (
    "globalThis.__rr = Object.freeze({\n"
    "  s: (k, fam, fn) => fn(null),\n"
    "  a: async (k, fam, fn) => fn(null),\n"
    "  c: (h, pos, v) => v,\n"
    "});\n"
)

BEHAVIOR_SOURCE = """\
export function value(a: unknown, b: unknown): unknown { const r = a && b; return r; }
export function valueOr(a: unknown, b: unknown): unknown { const r = a || b; return r; }
export function negated(a: unknown, b: unknown): unknown { const r = a && b; return !r; }
export function twice(a: unknown, b: unknown): unknown { const r = a || b; return !!r; }
export function thrice(a: unknown, b: unknown): unknown { const r = a || b; return !!!r; }
export function branch(a: unknown, b: unknown): string {
  const r = a && b;
  if (!r) { return 'no'; }
  return 'yes';
}
export function tern(a: unknown, b: unknown): string { const r = a && b; return r ? 'y' : 'n'; }
export function ternNot(a: unknown, b: unknown): string { const r = a || b; return !r ? 'y' : 'n'; }
export function loop(a: unknown, b: unknown): number {
  const r = a && b;
  let n = 0;
  while (r) { n++; if (n > 2) break; }
  return n;
}
export function each(xs: unknown[], ys: unknown[]): number {
  let hits = 0;
  for (let i = 0; i < xs.length; i++) {
    const hit = xs[i] && ys[i];
    if (!hit) { hits += 10; } else { hits++; }
  }
  return hits;
}
export async function awaited(p: Promise<unknown>, q: unknown): Promise<unknown> {
  const r = (await p) && q;
  return !r;
}
export async function awaitedValue(p: Promise<unknown>, q: unknown): Promise<unknown> {
  const r = (await p) && q;
  return r;
}
"""

BEHAVIOR_DRIVER = """\
import * as m from './mod.ts';
const out: unknown[] = [];
const values = [0, 1, '', 'x', null, undefined, NaN, [], {}, false, true, 0n, -0, 5n];
for (const f of [m.value, m.valueOr, m.negated, m.twice, m.thrice, m.branch, m.tern, m.ternNot,
                 m.loop]) {
  for (const a of values) {
    for (const b of values) {
      const r = f(a, b);
      out.push(String(r) + typeof r);
    }
  }
}
const keep = {};
out.push(m.value(1, keep) === keep, m.valueOr(0, keep) === keep, m.value(0, keep) === 0);
out.push(m.each([1, 0, 'x'], [1, 1, 0]), m.each([], []));
for (const a of values) {
  out.push(String(await m.awaited(Promise.resolve(a), 3)));
  out.push(String(await m.awaitedValue(Promise.resolve(a), 3)));
}
const pv = Promise.resolve(keep);
out.push((await m.awaitedValue(pv, keep)) === keep);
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
    new, result, _ = rewrite(BEHAVIOR_SOURCE)
    assert result.untraceable == {} and len(result.plans) == 12
    assert new.count("= !__rr.s(") + new.count("= !(await __rr.a(") == 6  # negated reads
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
    assert len(json.loads(runs[0][1])) > 1000


# --------------------------------------------------------------------------------------------
# End to end: node --test, the real runtime, the real gate
# --------------------------------------------------------------------------------------------

RULES = """\
export function gate(active: boolean, admin: boolean): string {
  const ok = active && admin;
  if (ok) {
    return "yes";
  }
  return "no";
}

export function blocked(a: boolean, b: boolean): string {
  const bad = a || b;
  if (!bad) {
    return "clear";
  }
  return "blocked";
}

export function label(a: boolean, b: boolean): string {
  const both = a && b;
  return both ? "both" : "no";
}

export function value(a: number, b: number): number {
  const r = a && b;
  return r;
}

export function inverted(a: number, b: number): boolean {
  const r = a && b;
  return !r;
}

export function count(xs: boolean[], ys: boolean[]): number {
  let hits = 0;
  for (let i = 0; i < xs.length; i++) {
    const hit = xs[i] && ys[i];
    if (hit) {
      hits++;
    }
  }
  return hits;
}

export async function slow(p: Promise<boolean>, b: boolean): Promise<string> {
  const ok = (await p) && b;
  if (!ok) {
    return "no";
  }
  return "yes";
}

export function viaother(a: boolean, b: boolean, c: boolean): number {
  const ok = a && b;
  if (ok || c) {
    return 1;
  }
  return 0;
}

export function logged(a: boolean, b: boolean, log: string[]): number {
  const ok = a && b;
  log.push("x");
  if (ok) {
    return 1;
  }
  return 0;
}
"""

CASES: dict[str, dict[str, str]] = {
    "gate": {
        "both": "assert.equal(gate(true, true), 'yes');",
        "first off": "assert.equal(gate(false, true), 'no');",
        "second off": "assert.equal(gate(true, false), 'no');",
    },
    "blocked": {
        "neither": "assert.equal(blocked(false, false), 'clear');",
        "first": "assert.equal(blocked(true, false), 'blocked');",
        "second": "assert.equal(blocked(false, true), 'blocked');",
    },
    "label": {
        "both": "assert.equal(label(true, true), 'both');",
        "first off": "assert.equal(label(false, true), 'no');",
        "second off": "assert.equal(label(true, false), 'no');",
    },
    "value": {
        "both": "assert.equal(value(1, 7), 7);",
        "first off": "assert.equal(value(0, 7), 0);",
        "second off": "assert.equal(value(1, 0), 0);",
    },
    "inverted": {
        "both": "assert.equal(inverted(1, 7), false);",
        "first off": "assert.equal(inverted(0, 7), true);",
        "second off": "assert.equal(inverted(1, 0), true);",
    },
    "count": {
        "mixed": "assert.equal(count([true, true, false], [true, false, true]), 1);",
    },
    "slow": {},
    "viaother": {"c": "assert.equal(viaother(false, false, true), 1);"},
    "logged": {"both": "const log: string[] = []; assert.equal(logged(true, true, log), 1);"},
}

SLOW = """\
describe('slow', () => {
  // vv: req:REQ-1
  it('both', async () => { assert.equal(await slow(Promise.resolve(true), true), 'yes'); });
  // vv: req:REQ-1
  it('p false', async () => { assert.equal(await slow(Promise.resolve(false), true), 'no'); });
  // vv: req:REQ-1
  it('b false', async () => { assert.equal(await slow(Promise.resolve(true), false), 'no'); });
});
"""


def merged_tests(drop: tuple[str, ...] = ()) -> str:
    groups = [
        (name, [case(n, b) for n, b in cases.items() if f"{name} > {n}" not in drop])
        for name, cases in CASES.items()
        if cases
    ]
    names = ", ".join(CASES)
    return suite(f"import {{ {names} }} from '../src/rules.ts';", *groups) + "\n" + SLOW


TRACED = ("gate", "blocked", "label", "value", "inverted", "count", "slow")
ID = {name: f"rules.ts::{name}::1" for name in CASES}


def project(root: Path, tests: str | None = None) -> Path:
    return write_project(root, rules=RULES, tests=tests or merged_tests())


@pytest.fixture(scope="module")
def merged_green(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path, GateResult]:
    from .ts_fixture import node_skip_reason

    if (skip := node_skip_reason()) is not None:
        pytest.skip(skip)
    root = tmp_path_factory.mktemp("ts_merged_green")
    lock = project(root)
    run_dir, gate = trace(root, lock, flake_reruns=0)
    return root, run_dir, gate


def witnesses(gate: GateResult, name: str) -> set[str]:
    d = by_id(gate, ID[name])
    assert d.trace is not None
    return {t for c in d.trace.conditions for t in c.true_tests + c.false_tests}


@requires_node
def test_merged_booleans_are_traced_and_pass(merged_green: tuple[Path, Path, GateResult]) -> None:
    _, _, gate = merged_green
    for name in TRACED:
        result = by_id(gate, ID[name])
        assert result.status == "PASS", (name, result.reasons)
        assert result.trace is not None
        assert all(c.status == "PAIR" for c in result.trace.conditions), name
    assert witnesses(gate, "gate") == {
        "tests/rules.test.ts::gate > both",
        "tests/rules.test.ts::gate > first off",
        "tests/rules.test.ts::gate > second off",
    }
    assert witnesses(gate, "blocked") == {
        "tests/rules.test.ts::blocked > neither",
        "tests/rules.test.ts::blocked > first",
        "tests/rules.test.ts::blocked > second",
    }
    assert witnesses(gate, "count") == {"tests/rules.test.ts::count > mixed"}
    assert "tests/rules.test.ts::slow > both" in witnesses(gate, "slow")


@requires_node
def test_a_merged_boolean_combined_with_another_condition_still_fails_closed(
    merged_green: tuple[Path, Path, GateResult],
) -> None:
    _, _, gate = merged_green
    result = by_id(gate, ID["viaother"])
    assert result.status != "PASS"
    assert any(JOINED in r for r in gate.findings + result.reasons), result.reasons
    assert not gate.passed  # no waiver: these two decisions alone keep the gate red


@requires_node
def test_a_call_between_the_assignment_and_the_read_fails_closed(
    merged_green: tuple[Path, Path, GateResult],
) -> None:
    _, _, gate = merged_green
    result = by_id(gate, ID["logged"])
    assert result.status != "PASS"
    assert any(BETWEEN in r for r in gate.findings + result.reasons), result.reasons


@requires_node
def test_merged_instrumented_run_behaves_like_the_plain_run(
    merged_green: tuple[Path, Path, GateResult],
) -> None:
    root, run_dir, _ = merged_green
    from riskrated.tracing import evidence as ev

    record = ev.load_record(run_dir)
    plain, p1 = tt.TRACER.collect(run_dir, record, "plain")
    traced, p2 = tt.TRACER.collect(run_dir, record, "traced")
    assert not p1 and not p2 and plain is not None and traced is not None
    assert {n: (r.phases, r.xfail) for n, r in plain.results.items()} == {
        n: (r.phases, r.xfail) for n, r in traced.results.items()
    }
    assert all(r.phases for r in traced.results.values())
    assert "__rr" not in (root / "src" / "rules.ts").read_text(encoding="utf-8")


@requires_node
def test_merged_missing_pair_is_reported_not_hidden(tmp_path: Path) -> None:
    lock = project(tmp_path, merged_tests(drop=("gate > second off",)))
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    result = by_id(gate, ID["gate"])
    assert result.status != "PASS"
    assert result.trace is not None
    status = {c.condition: c.status for c in result.trace.conditions}
    assert status["A"] == "PAIR" and status["B"] != "PAIR"
    assert not any(JOINED in r or "not traceable" in r for r in result.reasons), result.reasons
    assert by_id(gate, ID["blocked"]).status == "PASS"


@requires_node
def test_merged_missing_pair_of_a_negated_read_is_reported(tmp_path: Path) -> None:
    lock = project(tmp_path, merged_tests(drop=("blocked > first",)))
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    result = by_id(gate, ID["blocked"])
    assert result.status != "PASS"
    assert result.trace is not None
    status = {c.condition: c.status for c in result.trace.conditions}
    assert status["A"] != "PAIR" and status["B"] == "PAIR"


@requires_node
def test_merged_decision_is_mutated_and_killed_through_the_assignment(tmp_path: Path) -> None:
    lock = project(tmp_path)
    _, gate = trace(
        tmp_path,
        lock,
        flake_reruns=0,
        mutation="listed",
        mutation_decisions=(ID["gate"], ID["blocked"], ID["value"], ID["inverted"]),
    )
    for name in ("gate", "blocked", "value", "inverted"):
        mutation = by_id(gate, ID[name]).mutation
        assert mutation is not None, name
        assert {v["status"] for v in mutation["conditions"].values()} == {"killed"}, name
