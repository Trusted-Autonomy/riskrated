"""Transitive callers and entry-point reachability: depth, cycles, recursion, label filters."""

from __future__ import annotations

import json

import pytest

from riskrated.graph.build import graph_from_sources
from riskrated.graph.model import CodeGraph, GraphError
from riskrated.graph.resolve import Settings

CHAIN = {
    "chain.py": (
        "def leaf():\n    return 1\n"
        "def mid():\n    return leaf()\n"
        "def top():\n    return mid()\n"
        "def other():\n    return top()\n"
    ),
}

CYCLES = {
    "cyc.py": (
        "def target():\n    return 1\n"
        "def a():\n    target()\n    return b()\n"
        "def b():\n    return c()\n"
        "def c():\n    return a()\n"
        "def rec(n):\n    target()\n    return rec(n - 1)\n"
    ),
}


def ids(rows: list) -> list[tuple[str, int]]:  # type: ignore[type-arg]
    return [(r.id, r.depth) for r in rows]


def test_callers_are_reported_at_their_shortest_distance_and_stop_at_depth() -> None:
    g = graph_from_sources(CHAIN)
    assert ids(g.callers("chain.py::leaf", 1)) == [("chain.py::mid", 1)]
    assert ids(g.callers("chain.py::leaf", 3)) == [
        ("chain.py::mid", 1), ("chain.py::top", 2), ("chain.py::other", 3),
    ]
    assert ids(g.callers("chain.py::leaf", 2)) == [("chain.py::mid", 1), ("chain.py::top", 2)]


def test_cycles_and_self_recursion_are_walked_once_and_never_list_the_target() -> None:
    g = graph_from_sources(CYCLES)
    rows = g.callers("cyc.py::target", 10)
    assert ids(rows) == [
        ("cyc.py::a", 1), ("cyc.py::rec", 1), ("cyc.py::c", 2), ("cyc.py::b", 3),
    ]
    # asking about a member of the cycle: the cycle comes back to the target, which is left out
    assert ids(g.callers("cyc.py::a", 10)) == [("cyc.py::c", 1), ("cyc.py::b", 2)]
    # a recursive function is not its own caller
    assert ids(g.callers("cyc.py::rec", 10)) == []


def test_depth_must_be_positive_and_the_target_must_exist() -> None:
    g = graph_from_sources(CHAIN)
    with pytest.raises(GraphError, match="depth"):
        g.callers("chain.py::leaf", 0)
    with pytest.raises(GraphError, match="no definition"):
        g.callers("chain.py::missing", 2)


def test_the_label_filter_walks_only_edges_of_those_labels() -> None:
    g = graph_from_sources({
        "w.py": "class W:\n    def run(self):\n        return 1\n",
        "use.py": "def via_name(w):\n    w.run()\ndef sure():\n    return via_name(1)\n",
    })
    assert ids(g.callers("w.py::W.run", 3)) == [("use.py::via_name", 1), ("use.py::sure", 2)]
    # the first hop is `method-by-name`, so keeping only exact edges stops the walk there
    assert g.callers("w.py::W.run", 3, labels={"exact-local", "imported"}) == []
    only_name = g.callers("w.py::W.run", 3, labels={"method-by-name"})
    assert ids(only_name) == [("use.py::via_name", 1)]


def test_the_chain_with_the_strongest_weakest_edge_wins_between_equal_distances() -> None:
    g = graph_from_sources({"p.py": (
        "class K:\n    def hit(self):\n        return 1\n"
        "def weak(x):\n    return x.hit()\n"
        "def strong():\n    return K.hit(None)\n"
        "def caller(x):\n    weak(x)\n    return strong()\n"
    )})
    row = {r.id: r for r in g.callers("p.py::K.hit", 3)}["p.py::caller"]
    assert row.depth == 2
    assert row.path == ("p.py::caller", "p.py::strong", "p.py::K.hit")
    assert row.labels == ("exact-local", "exact-local")
    assert row.weakest == "exact-local"
    weak_only = {r.id: r for r in g.callers("p.py::K.hit", 3, labels={"method-by-name"})}
    assert weak_only["p.py::weak"].weakest == "method-by-name"


def test_tests_can_be_left_out_of_callers() -> None:
    g = graph_from_sources({
        "lib.py": "def f():\n    return 1\n",
        "tests/test_lib.py": "from lib import f\ndef test_f():\n    f()\n",
        "app.py": "from lib import f\ndef use():\n    f()\n",
    })
    assert {r.id for r in g.callers("lib.py::f", 1)} == {
        "tests/test_lib.py::test_f", "app.py::use",
    }
    assert [r.id for r in g.callers("lib.py::f", 1, include_tests=False)] == ["app.py::use"]


ENTRY_PROJECT = {
    "svc/api.py": (
        "from fastapi import FastAPI\nimport click\nfrom svc.logic import compute\n"
        "from . import logic\napp = FastAPI()\n\n"
        "@app.get('/items')\ndef list_items():\n    return compute()\n\n"
        "@click.command()\ndef cli_cmd():\n    logic.step()\n\n"
        "def not_an_entry():\n    compute()\n\n"
        "if __name__ == '__main__':\n    cli_cmd()\n"
    ),
    "svc/logic.py": "def compute():\n    return step()\ndef step():\n    return 1\n",
    "svc/routes/home.py": "from svc.logic import step\ndef index():\n    return step()\n"
                          "def _private():\n    return step()\n",
    "svc/cli.py": "from svc.logic import compute\ndef main():\n    compute()\n",
    "tests/test_logic.py": "from svc.logic import compute\ndef test_compute():\n    compute()\n",
}


def entry_graph() -> CodeGraph:
    return graph_from_sources(
        ENTRY_PROJECT,
        Settings(route_globs=("svc/routes/**",), console_scripts=(("svc.cli", "main"),)),
    )


def test_entry_points_come_from_decorators_route_files_console_scripts_and_main_guards() -> None:
    kinds = {d.id: [(t.kind, t.declared) for t in d.entry] for d in entry_graph().entry_points()}
    assert kinds == {
        "svc/api.py::list_items": [("route-decorator", False)],
        "svc/api.py::cli_cmd": [("command-decorator", False)],
        "svc/api.py::<module>": [("main-guard", False)],
        "svc/cli.py::main": [("console-script", True)],
        "svc/routes/home.py::index": [("route-file", True)],  # `_private` is not public
    }


def test_reach_lists_the_entry_points_with_depth_and_the_chain_labels() -> None:
    g = entry_graph()
    rows = {r.id: r for r in g.reach("svc/logic.py::step", 6)}
    assert set(rows) == {
        "svc/api.py::cli_cmd", "svc/routes/home.py::index", "svc/api.py::<module>",
        "svc/api.py::list_items", "svc/cli.py::main",
    }
    assert rows["svc/api.py::list_items"].depth == 2
    assert rows["svc/api.py::list_items"].labels == ("exact-local", "imported")
    assert rows["svc/api.py::<module>"].path == (
        "svc/api.py::<module>", "svc/api.py::cli_cmd", "svc/logic.py::step",
    )
    assert "tests/test_logic.py::test_compute" not in rows  # a test is not an entry point


def test_reach_respects_depth_and_includes_a_target_that_is_itself_an_entry_point() -> None:
    g = entry_graph()
    assert {r.id for r in g.reach("svc/logic.py::step", 1)} == {
        "svc/api.py::cli_cmd", "svc/routes/home.py::index",
    }
    own = g.reach("svc/api.py::list_items", 1)
    assert [(r.id, r.depth) for r in own] == [("svc/api.py::list_items", 0)]
    assert g.reach("svc/api.py::not_an_entry", 5) == []


def test_reach_terminates_when_the_entry_point_sits_in_a_cycle() -> None:
    g = graph_from_sources({"loop.py": (
        "import click\n\ndef work():\n    return 1\n"
        "@click.command()\ndef cmd():\n    work()\n    return helper()\n"
        "def helper():\n    return cmd()\n"
    )})
    assert [(r.id, r.depth) for r in g.reach("loop.py::work", 9)] == [("loop.py::cmd", 1)]


def test_the_graph_json_round_trips_and_is_identical_on_a_rebuild() -> None:
    first = entry_graph().to_json()
    second = entry_graph().to_json()
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)
    loaded = CodeGraph.from_json(json.loads(json.dumps(first)), "x")
    assert loaded.to_json() == first
    assert [(r.id, r.depth) for r in loaded.reach("svc/logic.py::step", 6)] == [
        (r.id, r.depth) for r in entry_graph().reach("svc/logic.py::step", 6)
    ]


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.update(schema="other"),
        lambda d: d.update(schema_version=99),
        lambda d: d["edges"].append(
            {"caller": "nope::a", "callee": "nope::b", "label": "exact-local", "lines": [1]}
        ),
        lambda d: d["edges"][0].update(label="guess"),
    ],
)
def test_a_damaged_graph_file_is_refused(mutate) -> None:  # type: ignore[no-untyped-def]
    data = entry_graph().to_json()
    mutate(data)
    with pytest.raises(GraphError):
        CodeGraph.from_json(data, "g.json")
