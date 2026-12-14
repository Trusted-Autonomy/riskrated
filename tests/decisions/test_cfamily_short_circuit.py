"""Differential test of the C and C++ short-circuit model against a real compiler.

Random `&&` / `||` / `!` expressions over side-effecting leaf calls are written as C (or C++),
compiled with clang, and run on every leaf assignment. The program records which leaves were
evaluated and the outcome. The analyzer reads the same source and the solver enumerates its
reachable condition vectors (`T` / `F` / `U`). The two sets must be equal for every expression.

This checks that what the analyzer extracts (tree shape, `!` handling, flattening, alternative
tokens) agrees with what the compiled code does, under the short-circuit model. It does not check
anything about types, overloaded operators or the preprocessor.
"""

from __future__ import annotations

import random
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("tree_sitter_c", reason="install the c extra: uv sync --extra c")
pytest.importorskip("tree_sitter_cpp", reason="install the cpp extra: uv sync --extra cpp")

from riskrated.decisions import analyzer_c as ac  # noqa: E402
from riskrated.decisions import analyzer_cpp as acpp  # noqa: E402
from riskrated.decisions.solver import EvalModel, enumerate_vectors  # noqa: E402

LEAVES = 5
TREES = 60

Tree = Any  # ("leaf", k) | ("not", t) | ("and", [t, t]) | ("or", [t, t])


def gen(rng: random.Random, depth: int) -> Tree:
    if depth == 0 or rng.random() < 0.25:
        return ("leaf", rng.randrange(LEAVES))
    pick = rng.random()
    if pick < 0.2:
        return ("not", gen(rng, depth - 1))
    kids = [gen(rng, depth - 1) for _ in range(rng.choice([2, 2, 3]))]
    return ("and" if pick < 0.6 else "or", kids)


def has_logic(tree: Tree) -> bool:
    if tree[0] == "leaf":
        return False
    return has_logic(tree[1]) if tree[0] == "not" else True


def render(tree: Tree, cpp: bool, rng: random.Random) -> str:
    kind = tree[0]
    if kind == "leaf":
        return f"v{tree[1]}()"
    if kind == "not":
        word = "not " if cpp and rng.random() < 0.5 else "!"
        return f"{word}({render(tree[1], cpp, rng)})"
    op = {"and": "&&", "or": "||"}[kind]
    if cpp and rng.random() < 0.5:
        op = kind
    return "(" + f" {op} ".join(render(k, cpp, rng) for k in tree[1]) + ")"


def leaves_of(tree: Tree, out: list[int] | None = None) -> list[int]:
    out = [] if out is None else out
    if tree[0] == "leaf":
        if tree[1] not in out:
            out.append(tree[1])
    elif tree[0] == "not":
        leaves_of(tree[1], out)
    else:
        for kid in tree[1]:
            leaves_of(kid, out)
    return out


def program(trees: list[tuple[Tree, str, str]], cpp: bool) -> str:
    lines = ["#include <stdio.h>", "static unsigned seen, val;"]
    for k in range(LEAVES):
        lines.append(f"static int v{k}(void) {{ seen |= {1 << k}u; return (val >> {k}) & 1u; }}")
    for i, (_, expr, form) in enumerate(trees):
        if form == "return":
            body = f"return {expr};"
        elif form == "ternary":
            body = f"return {expr} ? 1 : 0;"
        else:
            body = f"if ({expr}) {{ return 1; }} return 0;"
        lines.append(f"static int e{i}(void) {{ {body} }}")
    lines.append("int main(void) {")
    lines.append("    unsigned a; int r;")
    for i in range(len(trees)):
        lines.append(
            f"    for (a = 0; a < {1 << LEAVES}u; a++) {{ seen = 0; val = a; r = e{i}(); "
            f'printf("{i} %u %u %d\\n", a, seen, r != 0); }}'
        )
    lines.append("    return 0;\n}")
    return "\n".join(lines) + "\n"


def run_batch(
    tmp_path: Path, cpp: bool, extract: Callable[..., list[Any]], seed: int
) -> list[str]:
    rng = random.Random(seed)
    trees: list[tuple[Tree, str, str]] = []
    while len(trees) < TREES:
        tree = gen(rng, 4)
        if not has_logic(tree):
            continue  # a leaf, possibly negated, is not a decision
        form = rng.choice(["return", "ternary", "if"])
        trees.append((tree, render(tree, cpp, rng), form))
    src = program(trees, cpp)
    suffix = "cpp" if cpp else "c"
    path = tmp_path / f"batch.{suffix}"
    path.write_text(src, encoding="utf-8")
    exe = tmp_path / "batch"
    compiler = ["clang++", "-std=c++20", "-x", "c++"] if cpp else ["clang", "-std=c11", "-x", "c"]
    proc = subprocess.run(
        [*compiler, "-w", "-o", str(exe), str(path)], capture_output=True, text=True, check=False
    )
    assert proc.returncode == 0, proc.stderr[-1500:]
    out = subprocess.run([str(exe)], capture_output=True, text=True, check=True).stdout
    runs: dict[int, list[tuple[int, int, int]]] = {}
    for line in out.splitlines():
        i, a, seen, r = (int(x) for x in line.split())
        runs.setdefault(i, []).append((a, seen, r))

    decisions = extract(src, f"batch.{suffix}", condition_cap=12)
    by_fn: dict[str, Any] = {d.function: d for d in decisions}
    problems: list[str] = []
    for i, (tree, expr, _form) in enumerate(trees):
        d = by_fn[f"e{i}"]
        order = [int(c.text[1:-2]) for c in d.conditions]  # "v3()" -> 3
        assert sorted(order) == sorted(leaves_of(tree)), (expr, order)
        ran = {
            (
                tuple(("T" if (a >> k) & 1 else "F") if (seen >> k) & 1 else "U" for k in order),
                bool(r),
            )
            for a, seen, r in runs[i]
        }
        model = {
            (v.values, v.outcome)
            for v in enumerate_vectors(
                d.expression, [c.id for c in d.conditions], EvalModel.SHORT_CIRCUIT
            )
        }
        if ran != model:
            problems.append(f"{expr}: compiled={sorted(ran)} model={sorted(model)}")
    return problems


@pytest.mark.skipif(shutil.which("clang") is None, reason="clang is not installed")
@pytest.mark.parametrize("seed", [1, 2, 3])
def test_c_model_matches_compiled_behaviour(tmp_path: Path, seed: int) -> None:
    assert run_batch(tmp_path, False, ac.extract, seed) == []


@pytest.mark.skipif(shutil.which("clang++") is None, reason="clang++ is not installed")
@pytest.mark.parametrize("seed", [4, 5, 6])
def test_cpp_model_matches_compiled_behaviour(tmp_path: Path, seed: int) -> None:
    assert run_batch(tmp_path, True, acpp.extract, seed) == []
