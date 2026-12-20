"""Each confidence label, and each reason a call makes no edge, on tiny invented Python projects."""

from __future__ import annotations

from riskrated.graph.build import graph_from_sources
from riskrated.graph.model import CodeGraph


def edges(graph: CodeGraph) -> dict[tuple[str, str], str]:
    return {(e.caller, e.callee): e.label for e in graph.edges}


def test_exact_local_covers_module_functions_nested_functions_and_class_qualified_calls() -> None:
    g = graph_from_sources({"m.py": (
        "def helper():\n    return 1\n\n"
        "class Box:\n    @staticmethod\n    def make():\n        return 1\n\n"
        "def run():\n    def inner():\n        return helper()\n"
        "    Box.make()\n    return inner()\n"
    )})
    got = edges(g)
    assert got[("m.py::run.inner", "m.py::helper")] == "exact-local"
    assert got[("m.py::run", "m.py::run.inner")] == "exact-local"
    assert got[("m.py::run", "m.py::Box.make")] == "exact-local"


def test_imported_follows_relative_imports_aliases_re_exports_and_star_imports() -> None:
    g = graph_from_sources({
        "pkg/__init__.py": "from .core import api as public_api\nfrom .sub import *\n",
        "pkg/core.py": "def api():\n    return 1\n",
        "pkg/sub/__init__.py": "from .leaf import leafy\n",
        "pkg/sub/leaf.py": "def leafy():\n    return 1\n",
        "use.py": (
            "import pkg\nimport pkg.core as core\nfrom pkg import public_api, leafy as lf\n"
            "def go():\n    public_api()\n    pkg.public_api()\n    core.api()\n    lf()\n"
        ),
    })
    got = edges(g)
    assert got[("use.py::go", "pkg/core.py::api")] == "imported"
    assert got[("use.py::go", "pkg/sub/leaf.py::leafy")] == "imported"
    lines = {e.callee: e.lines for e in g.edges if e.caller == "use.py::go"}
    assert lines["pkg/core.py::api"] == [5, 6, 7]  # three routes to one function, one edge


def test_namespace_packages_without_init_files_still_resolve_absolute_imports() -> None:
    g = graph_from_sources({
        "svc/logic.py": "def compute():\n    return 1\n",
        "svc/api.py": "from svc.logic import compute\nfrom . import logic\n"
                      "def a():\n    compute()\n    logic.compute()\n",
    })
    assert edges(g)[("svc/api.py::a", "svc/logic.py::compute")] == "imported"


def test_self_method_walks_the_project_bases_and_super() -> None:
    g = graph_from_sources({"m.py": (
        "class Base:\n    def save(self):\n        return self.check()\n"
        "    def check(self):\n        return 1\n\n"
        "class Repo(Base):\n    def save(self):\n        super().save()\n"
        "        return self.load()\n    def load(self):\n        return self.check()\n"
    )})
    got = edges(g)
    assert got[("m.py::Base.save", "m.py::Base.check")] == "self-method"
    assert got[("m.py::Repo.save", "m.py::Base.save")] == "self-method"
    assert got[("m.py::Repo.save", "m.py::Repo.load")] == "self-method"
    assert got[("m.py::Repo.load", "m.py::Base.check")] == "self-method"  # found on a base


def test_a_self_call_is_not_pointed_at_a_subclass_override() -> None:
    """Overrides are invisible by name: the edge goes to the class's own method only."""
    g = graph_from_sources({"m.py": (
        "class A:\n    def run(self):\n        return self.step()\n"
        "    def step(self):\n        return 1\n\n"
        "class B(A):\n    def step(self):\n        return 2\n"
    )})
    assert ("m.py::A.run", "m.py::B.step") not in edges(g)
    assert edges(g)[("m.py::A.run", "m.py::A.step")] == "self-method"


def test_function_by_name_is_a_bare_name_with_no_binding_and_one_project_candidate() -> None:
    g = graph_from_sources({
        "lib/other.py": "def injected_helper():\n    return 1\n",
        "use.py": "from external_lib import *\ndef go():\n    injected_helper()\n",
    })
    assert edges(g)[("use.py::go", "lib/other.py::injected_helper")] == "function-by-name"


def test_method_by_name_is_an_unknown_receiver_with_one_project_method_of_that_name() -> None:
    g = graph_from_sources({
        "w.py": "class Widget:\n    def only_here(self):\n        return 1\n",
        "use.py": "def go(w):\n    w.only_here()\n",
    })
    assert edges(g)[("use.py::go", "w.py::Widget.only_here")] == "method-by-name"


def test_two_methods_of_one_name_give_one_ambiguous_edge_each() -> None:
    g = graph_from_sources({
        "a.py": "class A:\n    def save(self):\n        return 1\n"
                "class B:\n    def save(self):\n        return 2\n",
        "use.py": "def go(x):\n    x.save()\n",
    })
    got = {(e.callee, e.label) for e in g.edges if e.caller == "use.py::go"}
    assert got == {("a.py::A.save", "ambiguous:2"), ("a.py::B.save", "ambiguous:2")}


def test_calls_that_cannot_be_a_project_function_make_no_edge_and_are_counted() -> None:
    g = graph_from_sources({
        "m.py": (
            "import os\n\ndef helper():\n    return 1\n\n"
            "def go(helper, items):\n    helper()\n    items.append(1)\n    os.path.join('a')\n"
            "    print('x')\n    'a,b'.split(',')\n    missing()\n"
        ),
    })
    assert [e for e in g.edges if e.caller == "m.py::go"] == []
    reasons = g.stats["no_edge_by_reason"]
    assert reasons["shadowed-callable"] == 1  # the parameter hides the module-level helper
    assert reasons["builtin"] == 1
    assert reasons["external-receiver"] == 1  # `os.path.join`
    assert reasons["literal-receiver"] == 1
    assert reasons["no-project-definition"] >= 1  # `items.append` and `missing`


def test_constructor_calls_go_to_init_and_a_class_without_init_makes_no_edge() -> None:
    g = graph_from_sources({"m.py": (
        "class Made:\n    def __init__(self):\n        self.n = 1\n\n"
        "class Bare:\n    pass\n\n"
        "def go():\n    Made()\n    Bare()\n"
    )})
    assert edges(g) == {("m.py::go", "m.py::Made.__init__"): "exact-local"}
    assert g.stats["no_edge_by_reason"]["class-without-constructor"] == 1


def test_decorator_calls_belong_to_the_enclosing_scope_not_the_decorated_function() -> None:
    g = graph_from_sources({"m.py": (
        "def deco(f):\n    return f\n\n"
        "@deco\ndef wrapped():\n    return 1\n"
    )})
    assert edges(g)[("m.py::<module>", "m.py::deco")] == "exact-local"
    assert ("m.py::wrapped", "m.py::deco") not in edges(g)


def test_a_file_that_does_not_parse_is_listed_and_the_rest_is_built() -> None:
    g = graph_from_sources({
        "bad.py": "def (:\n",
        "ok.py": "def a():\n    return b()\ndef b():\n    return 1\n",
    })
    assert [f["path"] for f in g.parse_failures] == ["bad.py"]
    assert ("ok.py::a", "ok.py::b") in edges(g)
