"""Confidence labels and entry points on tiny invented TypeScript projects."""

from __future__ import annotations

import pytest

pytest.importorskip("tree_sitter_typescript", reason="needs the riskrated[typescript] extra")

from riskrated.graph.build import graph_from_sources  # noqa: E402
from riskrated.graph.model import CodeGraph  # noqa: E402

PROJECT = {
    "src/index.ts": "export { fetchUser } from './users'\nexport * from './math'\n",
    "src/math.ts": (
        "export const sum = (a: number, b: number) => a + b\n"
        "export function twice(n: number) { return sum(n, n) }\n"
    ),
    "src/users.ts": (
        "import { sum } from './math'\n"
        "export function fetchUser(id: number) { return render(id) + sum(1, 2) }\n"
        "function render(id: number) { return String(id) }\n"
        "export class Store {\n  load() { return this.read() }\n  read() { return 1 }\n}\n"
        "export class Cache extends Store {\n  load() { return super.load() }\n}\n"
    ),
    "src/app.ts": (
        "import { fetchUser, twice } from './index'\nimport express from 'express'\n"
        "const app = express()\n"
        "function handler(req: any, res: any) { return fetchUser(req.id) }\n"
        "app.get('/users', handler)\n"
        "app.post('/x', (req: any, res: any) => { return twice(2) })\n"
        "export function main(s: any) {\n  s.read()\n  s.map((x: number) => x)\n"
        "  return fetchUser(1)\n}\n"
    ),
}


def edges(graph: CodeGraph) -> dict[tuple[str, str], str]:
    return {(e.caller, e.callee): e.label for e in graph.edges}


def test_labels_for_local_imported_re_exported_self_and_by_name_calls() -> None:
    got = edges(graph_from_sources(PROJECT))
    assert got[("src/math.ts::twice", "src/math.ts::sum")] == "exact-local"
    assert got[("src/users.ts::fetchUser", "src/users.ts::render")] == "exact-local"
    assert got[("src/users.ts::fetchUser", "src/math.ts::sum")] == "imported"
    # `./index` re-exports `./users`: the call still lands on the real definition
    assert got[("src/app.ts::main", "src/users.ts::fetchUser")] == "imported"
    assert got[("src/app.ts::handler", "src/users.ts::fetchUser")] == "imported"
    assert got[("src/users.ts::Store.load", "src/users.ts::Store.read")] == "self-method"
    assert got[("src/users.ts::Cache.load", "src/users.ts::Store.load")] == "self-method"
    # `s` is a parameter of unknown type; `read` exists once in the project
    assert got[("src/app.ts::main", "src/users.ts::Store.read")] == "method-by-name"


def test_an_unknown_receiver_with_two_candidates_is_ambiguous() -> None:
    g2 = graph_from_sources({**PROJECT, "src/x.ts": "export function use(s: any) { s.load() }\n"})
    seen = {e.callee: e.label for e in g2.edges if e.caller == "src/x.ts::use"}
    assert seen == {
        "src/users.ts::Store.load": "ambiguous:2",
        "src/users.ts::Cache.load": "ambiguous:2",
    }


def test_array_methods_on_an_unknown_receiver_make_no_edge() -> None:
    g = graph_from_sources(PROJECT)
    assert not [e for e in g.edges if e.callee.endswith(".map")]
    assert g.stats["no_edge_by_reason"]["no-project-definition"] >= 1


def test_express_style_registrations_tag_the_handler_and_the_inline_callback_as_entries() -> None:
    g = graph_from_sources(PROJECT)
    tagged = {d.id: [t.kind for t in d.entry] for d in g.entry_points()}
    assert tagged["src/app.ts::handler"] == ["route-registration"]
    inline = [i for i in tagged if i.startswith("src/app.ts::<route POST /x")]
    assert len(inline) == 1
    reached = {r.id for r in g.reach("src/math.ts::twice", 4)}
    assert set(inline) <= reached
    assert "src/app.ts::handler" in {r.id for r in g.reach("src/users.ts::fetchUser", 4)}


def test_a_function_declared_after_its_use_in_an_anonymous_scope_still_binds() -> None:
    g = graph_from_sources({"src/c.ts": (
        "export const compose = () => {\n"
        "  return (n: number) => {\n    return dispatch(n)\n"
        "    function dispatch(i: number): number { return i ? dispatch(i - 1) : 0 }\n"
        "  }\n}\n"
    )})
    got = edges(g)
    assert got[("src/c.ts::compose", "src/c.ts::compose.dispatch")] == "exact-local"
    assert got[("src/c.ts::compose.dispatch", "src/c.ts::compose.dispatch")] == "exact-local"


def test_next_style_route_files_tag_the_exported_http_verbs() -> None:
    g = graph_from_sources({
        "app/api/users/route.ts": (
            "import { load } from '../../../lib/db'\n"
            "export async function GET() { return load() }\n"
            "function helper() { return 1 }\n"
        ),
        "lib/db.ts": "export function load() { return 1 }\n",
    })
    tags = {d.id: [t.kind for t in d.entry] for d in g.entry_points()}
    assert tags == {"app/api/users/route.ts::GET": ["route-convention"]}
    assert [r.id for r in g.reach("lib/db.ts::load", 3)] == ["app/api/users/route.ts::GET"]
