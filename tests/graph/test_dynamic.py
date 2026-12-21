"""Calls whose target is a string: detection, `string-table` edges, and what the CLI says."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from riskrated.graph.build import graph_from_sources
from riskrated.graph.cli import main
from riskrated.graph.model import (
    DEFAULT_GRAPH,
    PARTIAL,
    RESOLVED,
    STRING_TABLE,
    UNRESOLVED,
    CodeGraph,
    GraphError,
    valid_label,
)
from riskrated.graph.resolve import Settings

# --- detection ----------------------------------------------------------------

PY_KINDS = {
    "import-module": "importlib.import_module(x)",
    "dunder-import": "__import__(x)",
    "getattr": "getattr(obj, x)",
    "globals-subscript": "globals()[x]()",
    "eval": "eval(x)",
    "exec": "exec(x)",
    "subscript-call": "HANDLERS[x](1)",
}
TS_KINDS = {
    "dynamic-import": "import(x);",
    "require": "require(x);",
    "computed-call": "obj[x]();",
    "new-function": "new Function(x);",
    "eval": "eval(x);",
}


@pytest.mark.parametrize("kind", sorted(PY_KINDS))
def test_every_python_dynamic_kind_is_recorded_with_where_and_what(kind: str) -> None:
    src = (
        "import importlib\nHANDLERS = make_handlers()\n"
        f"def run(x, obj):\n    return {PY_KINDS[kind]}\n"
    )
    graph = graph_from_sources({"m.py": src})
    [site] = graph.dynamic_sites
    assert (site.kind, site.path, site.line, site.function) == (kind, "m.py", 4, "m.py::run")
    assert site.resolution == UNRESOLVED and site.targets == []
    assert site.expr == PY_KINDS[kind] or PY_KINDS[kind].startswith(site.expr)
    assert not [e for e in graph.edges if e.label == STRING_TABLE]


@pytest.mark.parametrize("kind", sorted(TS_KINDS))
def test_every_typescript_dynamic_kind_is_recorded(kind: str) -> None:
    src = f"export function run(x: string, obj: any) {{\n  {TS_KINDS[kind]}\n}}\n"
    graph = graph_from_sources({"m.ts": src})
    [site] = graph.dynamic_sites
    assert (site.kind, site.path, site.line, site.function) == (kind, "m.ts", 2, "m.ts::run")
    assert site.resolution == UNRESOLVED


def test_getattr_is_a_site_called_or_not_and_the_get_forms_too() -> None:
    src = (
        "def run(x, obj):\n    a = getattr(obj, x)\n    getattr(obj, x)()\n"
        "    globals().get(x)\n    HANDLERS.get(x)(2)\n"
    )
    graph = graph_from_sources({"m.py": src})
    assert [(s.kind, s.line) for s in graph.dynamic_sites] == [
        ("getattr", 2), ("getattr", 3), ("globals-subscript", 4), ("subscript-call", 5),
    ]
    assert a_unused(graph)


def a_unused(graph: CodeGraph) -> bool:
    return all(s.function == "m.py::run" for s in graph.dynamic_sites)


def test_calls_with_a_literal_name_are_not_dynamic_sites_but_still_link() -> None:
    py = (
        "import importlib\nHANDLERS = make()\n"
        "def run(obj):\n    importlib.import_module('os')\n    getattr(obj, 'x', None)\n"
        "    eval('1 + 1')\n    HANDLERS['a']()\n    __import__('sys')\n"
    )
    ts = (
        "export function run(obj: any) {\n  require('./x');\n  obj['m']();\n  import('./x');\n"
        "  eval('1');\n}\n"
    )
    graph = graph_from_sources({"m.py": py, "m.ts": ts, "x.ts": "export const a = 1;\n"})
    assert graph.dynamic_sites == []
    link = {(e.caller, e.callee) for e in graph.edges if e.label == STRING_TABLE}
    assert link == {("m.ts::run", "x.ts::<module>")}  # `import('./x')` runs the module


def test_the_expression_text_is_bounded() -> None:
    arg = " + ".join(f"part{i}" for i in range(60))
    graph = graph_from_sources({"m.py": f"def run(f):\n    f.import_module({arg})\n"})
    assert len(graph.dynamic_sites[0].expr) <= 120


# --- resolving through tables -------------------------------------------------

DISPATCH = {
    "pkg/__init__.py": "",
    "pkg/graph.py": "def main():\n    return 1\n",
    "pkg/check.py": "def check_main():\n    return 2\ndef main():\n    return 3\n",
    "cli.py": (
        "import importlib\n"
        'FAMILIES = {"graph": "pkg.graph", "check": "pkg.check"}\n'
        'GATES = {"a": ("pkg.check", "check_main")}\n'
        "def route(name):\n"
        "    module = importlib.import_module(FAMILIES[name])\n"
        '    return getattr(module, "main")()\n'
        "def gate(k):\n"
        "    module_name, entry = GATES[k]\n"
        "    m = importlib.import_module(module_name)\n"
        "    return getattr(m, entry)()\n"
        "def main():\n    route('graph')\n    gate('a')\n"
    ),
}


def edges(graph: CodeGraph, label: str = STRING_TABLE) -> set[tuple[str, str]]:
    return {(e.caller, e.callee) for e in graph.edges if e.label == label}


def test_import_module_and_getattr_through_tables_give_string_table_edges() -> None:
    graph = graph_from_sources(DISPATCH)
    assert edges(graph) == {
        ("cli.py::route", "pkg/graph.py::<module>"),
        ("cli.py::route", "pkg/graph.py::main"),
        ("cli.py::gate", "pkg/check.py::<module>"),
        ("cli.py::gate", "pkg/check.py::check_main"),
    }
    sites = {(s.function, s.kind): s for s in graph.dynamic_sites}
    assert set(sites) == {("cli.py::route", "import-module"), ("cli.py::gate", "import-module"),
                          ("cli.py::gate", "getattr")}
    assert all(s.resolution == RESOLVED for s in sites.values())
    site = sites[("cli.py::route", "import-module")]
    assert site.candidates == ["pkg.graph"]  # the one call passes "graph"
    assert {(s["path"], s["what"]) for s in site.sources} >= {("cli.py", "FAMILIES")}
    assert graph.stats["dynamic"]["by_resolution"] == {"resolved": 3}


def test_a_dispatcher_connects_an_entry_point_to_the_function_it_loads() -> None:
    graph = graph_from_sources(DISPATCH, Settings(console_scripts=(("cli", "main"),)))
    reached = graph.reach("pkg/graph.py::main", 10)
    assert [r.id for r in reached] == ["cli.py::main"]
    assert reached[0].labels == (STRING_TABLE, "exact-local")
    assert graph.reach("pkg/graph.py::main", 10, labels={"exact-local", "imported"}) == []


def test_string_table_is_a_hint_label_ranked_between_self_method_and_by_name() -> None:
    from riskrated.graph.model import label_rank
    from riskrated.graph.resolve import RELIABLE

    assert valid_label(STRING_TABLE) and STRING_TABLE not in RELIABLE
    assert label_rank("self-method") < label_rank(STRING_TABLE) < label_rank("function-by-name")


def test_a_name_found_on_no_module_keeps_the_site_partial_but_links_the_rest() -> None:
    src = {
        "t.py": "def main():\n    return 1\n",
        "m.py": (
            "import t\nNAMES = ['main', 'ghost']\n"
            "def run():\n    for n in NAMES:\n        getattr(t, n)()\n"
        ),
    }
    graph = graph_from_sources(src)
    [site] = graph.dynamic_sites
    assert site.resolution == PARTIAL
    assert site.candidates == ["ghost", "main"]
    assert site.targets == ["t.py::main"]
    assert edges(graph) == {("m.py::run", "t.py::main")}


def test_an_unknown_source_stays_unresolved_with_no_edge() -> None:
    src = {
        "t.py": "def main():\n    return 1\n",
        "m.py": "import importlib, os\ndef run():\n    importlib.import_module(os.environ['X'])\n",
    }
    graph = graph_from_sources(src)
    [site] = graph.dynamic_sites
    assert (site.resolution, site.candidates, site.targets) == (UNRESOLVED, [], [])
    assert edges(graph) == set()


def test_a_table_of_functions_called_by_key_links_every_function_in_it() -> None:
    src = (
        "def a(x):\n    return x\ndef b(x):\n    return x\n"
        "HANDLERS = {'a': a, 'b': b}\n"
        "def run(kind):\n    return HANDLERS[kind](1)\n"
    )
    graph = graph_from_sources({"m.py": src})
    assert edges(graph) == {("m.py::run", "m.py::a"), ("m.py::run", "m.py::b")}
    assert graph.dynamic_sites[0].resolution == RESOLVED


def test_getattr_on_self_and_this_finds_the_methods_the_names_give() -> None:
    py = (
        "class C:\n    ACTIONS = ('start', 'stop')\n    def start(self):\n        pass\n"
        "    def stop(self):\n        pass\n    def go(self):\n"
        "        for a in self.ACTIONS:\n            getattr(self, a)()\n"
    )
    ts = (
        "class D {\n  static ACTIONS = ['start', 'stop'];\n  start() {}\n  stop() {}\n"
        "  go() {\n    for (const a of D.ACTIONS) {\n      this[a]();\n    }\n  }\n}\n"
    )
    graph = graph_from_sources({"m.py": py, "m.ts": ts})
    assert edges(graph) == {
        ("m.py::C.go", "m.py::C.start"), ("m.py::C.go", "m.py::C.stop"),
        ("m.ts::D.go", "m.ts::D.start"), ("m.ts::D.go", "m.ts::D.stop"),
    }
    assert all(s.resolution == RESOLVED for s in graph.dynamic_sites)


def test_typescript_object_of_functions_and_import_specifiers() -> None:
    src = {
        "h.ts": (
            "export const handlers = {\n  a() { return 1; },\n  b: () => 2,\n};\n"
            "export function run(kind: keyof typeof handlers) {\n  return handlers[kind]();\n}\n"
        ),
        "loader.ts": (
            "const PLUGINS = { x: './plug/x', y: './plug/y' };\n"
            "export async function load(n: keyof typeof PLUGINS) {\n"
            "  return import(PLUGINS[n]);\n}\n"
        ),
        "plug/x.ts": "export const x = 1;\n",
        "plug/y.ts": "export const y = 1;\n",
    }
    graph = graph_from_sources(src)
    assert edges(graph) == {
        ("h.ts::run", "h.ts::handlers.a"), ("h.ts::run", "h.ts::handlers.b"),
        ("loader.ts::load", "plug/x.ts::<module>"), ("loader.ts::load", "plug/y.ts::<module>"),
    }


# --- the graph file -----------------------------------------------------------


def test_the_json_shape_of_a_site_and_the_round_trip() -> None:
    graph = graph_from_sources(DISPATCH)
    data = graph.to_json()
    assert data["schema_version"] == 2
    site = data["dynamic_sites"][0]
    assert set(site) == {
        "path", "line", "col", "function", "kind", "expr", "resolution", "candidates", "sources",
        "targets",
    }
    assert set(site["sources"][0]) == {"path", "line", "what"}
    assert CodeGraph.from_json(json.loads(json.dumps(data)), "x").to_json() == data


def test_a_version_1_file_says_to_regenerate() -> None:
    data = graph_from_sources(DISPATCH).to_json()
    data["schema_version"] = 1
    del data["dynamic_sites"]
    with pytest.raises(GraphError, match=r"regenerate with `rr graph build`"):
        CodeGraph.from_json(data, "old.json")


def test_two_builds_of_the_same_sources_are_identical() -> None:
    first = json.dumps(graph_from_sources(DISPATCH).to_json(), sort_keys=True)
    second = json.dumps(graph_from_sources(dict(reversed(DISPATCH.items()))).to_json(),
                        sort_keys=True)
    assert first == second


# --- the CLI ------------------------------------------------------------------

APP = {
    "app/__init__.py": "",
    "app/plugins.py": (
        "import importlib\n"
        "def load(name):\n    return importlib.import_module(name)\n"
        "def helper():\n    return 1\n"
        "def use():\n    return helper()\n"
    ),
    "app/safe.py": "def _leaf():\n    return 1\ndef mid():\n    return _leaf()\n",
    "app/table.py": (
        "def a():\n    return 1\nH = {'a': a}\ndef pick(k):\n    return H[k]()\n"
        "def _target():\n    return 1\ndef caller():\n    return _target()\n"
    ),
    "app/cli.py": "from app.safe import mid\ndef main():\n    mid()\n",
    "pyproject.toml": '[project]\nname = "app"\n[project.scripts]\napp = "app.cli:main"\n',
}


def write(root: Path, files: dict[str, str]) -> None:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def run(*args: str) -> int:
    return main(list(args))


def built(tmp_path: Path, files: dict[str, str] | None = None) -> Path:
    write(tmp_path, files or APP)
    assert run("build", "--root", str(tmp_path), "--languages", "python") == 0
    return tmp_path


def test_build_says_how_many_sites_are_left_and_dynamic_lists_them(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write(tmp_path, APP)
    assert run("build", "--root", str(tmp_path), "--languages", "python", "--dynamic") == 0
    out = capsys.readouterr().out
    assert "1 unresolved dynamic call sites in 1 function (1 unresolved, 0 partly" in out
    assert "1 more resolved completely" in out
    assert "app/plugins.py:3  import-module  unresolved  in app/plugins.py::load" in out
    assert "app/table.py:5  subscript-call  resolved" in out


def test_the_warning_appears_only_when_a_site_could_change_the_answer(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = built(tmp_path)
    capsys.readouterr()
    warning = "WARNING: the answer may be incomplete: 1 dynamic call site could reach this"
    # same file as an unresolved site
    assert run("callers", "app/plugins.py::helper", "--root", str(root)) == 0
    assert warning in capsys.readouterr().out
    # a private function in another file, no site near it
    assert run("callers", "app/safe.py::_leaf", "--root", str(root)) == 0
    assert "WARNING" not in capsys.readouterr().out
    # a dynamic import can load any exported module, so an exported function is warned
    assert run("callers", "app/safe.py::mid", "--root", str(root)) == 0
    assert warning in capsys.readouterr().out
    # a completely resolved site never warns, even in the same file
    assert run("callers", "app/table.py::_target", "--root", str(root)) == 0
    assert "WARNING" not in capsys.readouterr().out
    assert run("reach", "app/safe.py::_leaf", "--root", str(root)) == 0
    assert "WARNING" not in capsys.readouterr().out


def test_reach_with_no_entry_point_says_whether_dynamic_sites_exist(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = built(tmp_path)
    capsys.readouterr()
    assert run("reach", "app/plugins.py::helper", "--root", str(root)) == 0
    out = capsys.readouterr().out
    assert "0 entry points reaching" in out
    assert "No entry point found. The graph has 2 dynamic call sites (1 not fully resolved); " \
           "1 could reach this." in out
    assert "WARNING: the answer may be incomplete" in out

    plain = {k: v for k, v in APP.items() if k not in ("app/plugins.py", "app/table.py")}
    other = tmp_path / "plain"
    write(other, plain | {"app/lone.py": "def lone():\n    return 1\n"})
    assert run("build", "--root", str(other), "--languages", "python") == 0
    capsys.readouterr()
    assert run("reach", "app/lone.py::lone", "--root", str(other)) == 0
    out = capsys.readouterr().out
    assert "No entry point found. The graph has no dynamic call sites." in out
    assert "WARNING" not in out


def test_dynamic_lists_only_the_sites_that_could_reach_the_target(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = built(tmp_path)
    capsys.readouterr()
    assert run("callers", "app/plugins.py::helper", "--root", str(root), "--dynamic") == 0
    out = capsys.readouterr().out
    assert "app/plugins.py:3  import-module  unresolved" in out
    assert "app/table.py" not in out


def test_json_output_carries_the_relevant_sites_and_totals(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = built(tmp_path)
    capsys.readouterr()
    assert run("callers", "app/plugins.py::helper", "--root", str(root), "--json") == 0
    data = json.loads(capsys.readouterr().out)
    assert data["dynamic"]["sites_in_graph"] == 2
    assert data["dynamic"]["unresolved_in_graph"] == 1
    [site] = data["dynamic"]["could_reach"]
    assert (site["kind"], site["resolution"], site["line"]) == ("import-module", "unresolved", 3)
    assert run("callers", "app/safe.py::_leaf", "--root", str(root), "--json") == 0
    assert json.loads(capsys.readouterr().out)["dynamic"]["could_reach"] == []


def test_the_cli_builds_the_same_bytes_twice_and_refuses_an_old_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = built(tmp_path)
    graph = root / DEFAULT_GRAPH
    first = graph.read_bytes()
    assert run("build", "--root", str(root), "--languages", "python") == 0
    assert graph.read_bytes() == first
    data = json.loads(first)
    data["schema_version"] = 1
    graph.write_text(json.dumps(data), encoding="utf-8")
    capsys.readouterr()
    assert run("callers", "app/safe.py::mid", "--root", str(root)) == 2
    assert "regenerate with `rr graph build`" in capsys.readouterr().err


def test_a_member_name_that_is_not_a_string_never_picks_members_of_the_class() -> None:
    ts = (
        "class D {\n  start() {}\n  stop() {}\n  go() {\n    return this[Symbol.iterator]();\n"
        "  }\n  pick(n: string) {\n    return this[n]();\n  }\n}\n"
    )
    py = (
        "class C:\n    def start(self):\n        pass\n    def go(self, n):\n"
        "        return getattr(self, n)()\n"
    )
    graph = graph_from_sources({"m.ts": ts, "m.py": py})
    assert edges(graph) == set()
    assert {s.resolution for s in graph.dynamic_sites} == {UNRESOLVED}
    assert len(graph.dynamic_sites) == 3
