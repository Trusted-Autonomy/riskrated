"""The string-table resolver: which strings a non-literal argument can have, and whether all."""

from __future__ import annotations

import pytest

from riskrated.graph import python_facts, typescript_facts
from riskrated.graph.dynamic import ProjectView
from riskrated.graph.facts import FileFacts
from riskrated.graph.resolve import Resolver
from riskrated.graph.strings import Solver, StringResult


def strings_at(sources: dict[str, str], path: str) -> StringResult:
    """Strings of the argument of the dynamic call marked `HERE` in `path`."""
    files: dict[str, FileFacts] = {}
    for p, text in sources.items():
        files[p] = (python_facts if p.endswith(".py") else typescript_facts).extract(text, p)
    resolver = Resolver(files)
    resolver.build()
    line = next(i for i, text in enumerate(sources[path].splitlines(), 1) if "HERE" in text)
    fact = next(f for f in files[path].dynamic if f.line == line)
    assert fact.arg is not None
    return Solver(ProjectView(resolver)).strings(path, fact.scope, fact.arg)


def py(body: str) -> StringResult:
    return strings_at({"m.py": "from importlib import import_module\n" + body}, "m.py")


def ts(body: str) -> StringResult:
    return strings_at({"m.ts": body}, "m.ts")


A_B = ("p.a", "p.b")

# --- (a) tables ---------------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        'T = {"a": "p.a", "b": "p.b"}\ndef f(k):\n    import_module(T[k])  # HERE\n',
        'T: dict[str, str] = {"a": "p.a", "b": "p.b"}\n'
        "def f(k):\n    import_module(T.get(k))  # HERE\n",
        'T = {"a": "p.a", "b": "p.b"}\ndef f():\n    for v in T.values():\n'
        "        import_module(v)  # HERE\n",
        'T = ["p.a", "p.b"]\ndef f():\n    for v in T:\n        import_module(v)  # HERE\n',
        'T = ("p.a", "p.b")\ndef f():\n    return [import_module(v) for v in T]  # HERE\n',
        'T = {"p.a", "p.b"}\ndef f():\n    for v in sorted(T):\n        import_module(v)  # HERE\n',
        'T = {"p.a": 1, "p.b": 2}\ndef f():\n    for v in T:\n        import_module(v)  # HERE\n',
        'T = (("a", "p.a"), ("b", "p.b"))\ndef f():\n    for n, m in T:\n'
        "        import_module(m)  # HERE\n",
        'T = {"a": ("p.a", "x"), "b": ("p.b", "y")}\ndef f():\n    for k, (m, _) in T.items():\n'
        "        import_module(m)  # HERE\n",
        'A = {"a": "p.a"}\nB = {"b": "p.b"}\nT = {**A, **B}\ndef f(k):\n'
        "    import_module(T[k])  # HERE\n",
    ],
)
def test_module_tables_give_every_string_in_them(body: str) -> None:
    got = py(body)
    assert got.values == A_B
    assert got.complete
    assert got.sources and all(s.path == "m.py" for s in got.sources)


def test_a_known_key_picks_one_value_and_provenance_says_where_the_table_is() -> None:
    got = py('T = {"a": "p.a", "b": "p.b"}\ndef f():\n    import_module(T["b"])  # HERE\n')
    assert got.values == ("p.b",)
    assert got.complete
    assert [(s.line, s.what) for s in got.sources] == [(2, "T")]


def test_a_table_the_file_changes_in_place_is_incomplete() -> None:
    got = py(
        'T = {"a": "p.a"}\nT["b"] = "p.b"\ndef f(k):\n    import_module(T[k])  # HERE\n'
    )
    assert "p.a" in got.values and not got.complete


@pytest.mark.parametrize("mutation", ["T.append('p.c')", "T.extend(['p.c'])", "T += ['p.c']"])
def test_list_mutation_makes_the_table_incomplete(mutation: str) -> None:
    got = py(
        f'T = ["p.a"]\n{mutation}\ndef f():\n    for v in T:\n        import_module(v)  # HERE\n'
    )
    assert not got.complete


# --- (b) parameters -----------------------------------------------------------


def test_a_parameter_whose_every_call_passes_a_literal_is_complete() -> None:
    got = py(
        "def load(name):\n    return import_module(name)  # HERE\n"
        'def a():\n    load("p.a")\n'
        'def b():\n    load(name="p.b")\n'
    )
    assert got.values == A_B and got.complete
    assert {s.what for s in got.sources} == {"argument name"}


def test_a_call_that_passes_something_else_makes_the_parameter_incomplete() -> None:
    got = py(
        "def load(name):\n    return import_module(name)  # HERE\n"
        'def a(x):\n    load("p.a")\n    load(x)\n'
    )
    assert got.values == ("p.a",) and not got.complete


def test_a_parameter_nobody_calls_is_unknown() -> None:
    got = py("def load(name):\n    return import_module(name)  # HERE\n")
    assert got.values == () and not got.complete


def test_a_default_fills_a_missing_argument_and_unpacked_arguments_are_unknown() -> None:
    got = py(
        'def load(name="p.a"):\n    return import_module(name)  # HERE\n'
        "def a():\n    load()\n"
    )
    assert got.values == ("p.a",) and got.complete
    got = py(
        "def load(name):\n    return import_module(name)  # HERE\n"
        'def a(xs):\n    load("p.a")\n    load(*xs)\n'
    )
    assert not got.complete


def test_a_call_resolved_only_by_name_is_not_trusted_for_arguments() -> None:
    got = strings_at(
        {
            "m.py": "from importlib import import_module\n"
                    "def load(name):\n    return import_module(name)  # HERE\n",
            "n.py": 'def go(obj):\n    obj.load("p.a")\n',
        },
        "m.py",
    )
    assert not got.complete


def test_a_literal_annotation_gives_the_strings_without_call_sites() -> None:
    got = py(
        "from typing import Literal\n"
        'def load(name: Literal["p.a", "p.b"]):\n    return import_module(name)  # HERE\n'
    )
    assert got.values == A_B and got.complete
    assert got.sources[0].what == "annotation of parameter name"


def test_a_type_alias_and_optional_annotation_are_followed() -> None:
    got = py(
        "from typing import Literal, Optional\n"
        'Kind = Literal["p.a", "p.b"]\n'
        "def load(name: Optional[Kind] = None):\n    return import_module(name)  # HERE\n"
    )
    assert got.values == A_B and got.complete


# --- (c) loops ----------------------------------------------------------------


def test_a_loop_variable_over_a_table_and_its_items() -> None:
    got = py(
        'T = {"a": "p.a", "b": "p.b"}\ndef f():\n    for key, mod in T.items():\n'
        "        import_module(mod)  # HERE\n"
    )
    assert got.values == A_B and got.complete
    got = py(
        'T = {"p.a": 1, "p.b": 2}\ndef f():\n    for key in T.keys():\n'
        "        import_module(key)  # HERE\n"
    )
    assert got.values == A_B and got.complete


# --- (d) constants ------------------------------------------------------------


def test_enum_members_and_their_value() -> None:
    body = 'from enum import Enum\nclass K(Enum):\n    A = "p.a"\n    B = "p.b"\n'
    assert py(body + "def f():\n    import_module(K.A.value)  # HERE\n").values == ("p.a",)
    got = py(body + "def f(k: K):\n    import_module(k.value)  # HERE\n")
    assert got.values == A_B and got.complete
    got = py(body + "def f():\n    for k in K:\n        import_module(k.value)  # HERE\n")
    assert got.values == A_B and got.complete


def test_class_constants_through_the_class_and_through_self() -> None:
    body = 'class C:\n    NAMES = ("p.a", "p.b")\n    MAIN = "p.a"\n'
    got = py(body + "    def go(self):\n        for n in self.NAMES:\n"
                    "            import_module(n)  # HERE\n")
    assert got.values == A_B and got.complete
    got = py(body + "def f():\n    import_module(C.MAIN)  # HERE\n")
    assert got.values == ("p.a",) and got.complete


def test_a_constant_imported_from_another_file() -> None:
    got = strings_at(
        {
            "consts.py": 'NAMES = {"a": "p.a", "b": "p.b"}\n',
            "m.py": "from importlib import import_module\nfrom consts import NAMES\n"
                    "def f(k):\n    import_module(NAMES[k])  # HERE\n",
        },
        "m.py",
    )
    assert got.values == A_B and got.complete
    assert got.sources[0].path == "consts.py"


# --- (e) chains ---------------------------------------------------------------


def test_assignment_chains_inside_a_function() -> None:
    got = py(
        'T = {"a": "p.a", "b": "p.b"}\ndef f(key):\n    x = T[key]\n    y = x\n'
        "    import_module(y)  # HERE\n"
    )
    assert got.values == A_B and got.complete
    got = py(
        'FAMILIES = {"a": "p.a", "b": "p.b"}\ndef f(name):\n    m = FAMILIES.get(name)\n'
        "    import_module(m)  # HERE\n"
    )
    assert got.values == A_B and got.complete


def test_every_assignment_to_a_name_counts_without_control_flow() -> None:
    got = py(
        'def f(c):\n    m = "p.a"\n    if c:\n        m = "p.b"\n    import_module(m)  # HERE\n'
    )
    assert got.values == A_B and got.complete


# --- where it stops -----------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        "import os\ndef f():\n    import_module(os.environ['X'])  # HERE\n",
        "def f(n):\n    import_module('p.' + n)  # HERE\n",
        "def f(n):\n    import_module(f'p.{n}')  # HERE\n",
        "def f():\n    import_module(read_name())  # HERE\n",
        "def read_name():\n    return 'p.a'\ndef f():\n    import_module(read_name())  # HERE\n",
    ],
)
def test_what_it_does_not_follow_is_incomplete_and_gives_no_invented_strings(body: str) -> None:
    got = py(body)
    assert not got.complete
    assert got.values == ()


def test_an_unknown_part_keeps_the_known_strings_and_says_incomplete() -> None:
    got = py(
        'T = ["p.a", "p.b", input()]\ndef f():\n    for v in T:\n        import_module(v)  # HERE\n'
    )
    assert got.values == A_B and not got.complete


def test_a_cycle_between_names_terminates() -> None:
    got = py("a = b\nb = a\ndef f():\n    import_module(a)  # HERE\n")
    assert not got.complete or got.values == ()


# --- TypeScript ---------------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        'const T = {a: "p.a", b: "p.b"};\nfunction f(k: string) {\n'
        "  return import(T[k]); // HERE\n}\n",
        'const T = {a: "p.a", b: "p.b"} as const;\nfunction f(k: keyof typeof T) {\n'
        "  return import(T[k]); // HERE\n}\n",
        'const T = ["p.a", "p.b"];\nfunction f() {\n  for (const v of T) {\n'
        "    import(v); // HERE\n  }\n}\n",
        'const T = ["p.a", "p.b"] as const;\nfunction f(v: (typeof T)[number]) {\n'
        "  return import(v); // HERE\n}\n",
        'const T = {a: "p.a", b: "p.b"};\nfunction f() {\n'
        "  for (const [k, v] of Object.entries(T)) {\n    import(v); // HERE\n  }\n}\n",
        'const T = new Map([["a", "p.a"], ["b", "p.b"]]);\nfunction f(k: string) {\n'
        "  return import(T.get(k)); // HERE\n}\n",
        'const T = new Set(["p.a", "p.b"]);\nfunction f() {\n  for (const v of T) {\n'
        "    import(v); // HERE\n  }\n}\n",
        'const T = ["p.a", "p.b"];\nfunction f() {\n  T.forEach((v) => {\n'
        "    import(v); // HERE\n  });\n}\n",
        'const T = ["p.a", "p.b"];\nfunction f() {\n  return T.map((v) => import(v)); // HERE\n}\n',
        'const T = {"p.a": 1, "p.b": 2};\nfunction f() {\n  for (const k in T) {\n'
        "    import(k); // HERE\n  }\n}\n",
        'type Kind = "p.a" | "p.b";\nfunction f(k: Kind) {\n  return import(k); // HERE\n}\n',
        'enum K { A = "p.a", B = "p.b" }\nfunction f(k: K) {\n  return import(k); // HERE\n}\n',
        'function f(v: string) {\n  return import(v); // HERE\n}\n'
        'function a() { f("p.a"); }\nfunction b() { f("p.b"); }\n',
        'class C {\n  static NAMES = ["p.a", "p.b"];\n  go() {\n'
        "    for (const n of C.NAMES) {\n      import(n); // HERE\n    }\n  }\n}\n",
        'const T = {a: "p.a", b: "p.b"};\nfunction f(key: string) {\n  const x = T[key];\n'
        "  return import(x); // HERE\n}\n",
    ],
)
def test_typescript_tables_aliases_enums_and_call_sites(body: str) -> None:
    got = ts(body)
    assert got.values == A_B
    assert got.complete


def test_typescript_unknown_source_is_incomplete() -> None:
    got = ts("function f() {\n  return import(process.env.X); // HERE\n}\n")
    assert got.values == () and not got.complete
    got = ts('function f(n: string) {\n  return import("p." + n); // HERE\n}\n')
    assert got.values == () and not got.complete


def test_typescript_mutated_table_is_incomplete() -> None:
    got = ts('const T = ["p.a"];\nT.push("p.b");\nfunction f() {\n'
             "  for (const v of T) {\n    import(v); // HERE\n  }\n}\n")
    assert not got.complete
