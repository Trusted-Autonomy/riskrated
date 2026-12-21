"""Turn per-file facts into a `CodeGraph`: look names up across files and label every edge.

How a call is resolved (first rule that applies wins):

* bare `f()`
    1. a parameter or local variable hides it: dropped (`shadowed`)
    2. a def or class in an enclosing function or the module: `exact-local`
    3. an import in this file: `imported` when it leads to a project definition, dropped when it
       leads outside the project or nowhere
    4. a language builtin: dropped
    5. otherwise the project-wide definitions of that name: one is `function-by-name`, several
       are `ambiguous:N`
* `self.f()`, `this.f()`, `super().f()`: the enclosing class, then its base classes resolved by
  name: `self-method`. A name found nowhere in a hierarchy with an external base is dropped;
  with a fully known hierarchy it falls through to the by-name rule below.
* `a.b.f()`: when `a` is a class or an import that leads into the project, walk the chain:
  `imported` (or `exact-local` for a class in this file). When `a` is outside the project, dropped.
* `x.f()` with any other receiver: the project's methods called `f`: one is `method-by-name`,
  several are `ambiguous:N`.

A class called like a function resolves to its constructor (`__init__`, `constructor`).

Calls whose target is a string (`import_module(x)`, `getattr(m, n)`, `T[k]()`, ...) are not calls
in the sense above; `dynamic.py` follows them through string tables afterwards and adds edges
labelled `string-table`, or reports them as `dynamic_sites`.
"""

from __future__ import annotations

import posixpath
from collections import defaultdict
from dataclasses import dataclass

from ..draft.languages import is_test_path
from ..pathglob import matches_any
from . import python_facts
from .dynamic import count_sites, resolve_dynamic
from .facts import CallFact, FileFacts, ImportFact
from .model import (
    AMBIGUOUS,
    EXACT_LOCAL,
    FUNCTION_BY_NAME,
    IMPORTED,
    METHOD_BY_NAME,
    MODULE_NAME,
    SELF_METHOD,
    CodeGraph,
    Definition,
    Edge,
    EntryTag,
    ambiguous_label,
    count_labels,
)

_EXTERNAL = ("ext",)
Entity = tuple[str, ...]  # ("mod", path) | ("def", id) | ("class", path, qualname) | ("ext",)
_TS_RESOLVE_SUFFIXES = (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs")
_JS_TO_TS = {".js": (".ts", ".tsx"), ".jsx": (".tsx",), ".mjs": (".mts",), ".cjs": (".cts",)}
_HTTP_UPPER = frozenset({"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"})
_CONSTRUCTORS = {"python": "__init__", "typescript": "constructor"}
RELIABLE = frozenset({EXACT_LOCAL, IMPORTED})


@dataclass(frozen=True, slots=True)
class Settings:
    route_globs: tuple[str, ...] = ()
    route_exclude: tuple[str, ...] = ()
    console_scripts: tuple[tuple[str, str], ...] = ()  # (module, function qualname)


class Resolver:
    def __init__(self, files: dict[str, FileFacts], settings: Settings | None = None) -> None:
        self.files = files
        self.settings = settings or Settings()
        self.graph = CodeGraph()
        self._def_id: dict[tuple[str, str], str] = {}
        self._py_paths: set[str] = set()
        self._py_modules: dict[str, str | None] = {}  # dotted name -> path (None: two files)
        self.dropped: dict[str, int] = defaultdict(int)
        self._edges: dict[tuple[str, str, str], set[int]] = defaultdict(set)
        self._functions_by_name: dict[str, list[str]] = defaultdict(list)
        self._methods_by_name: dict[str, list[str]] = defaultdict(list)
        # for the string solver: where a definition's name sits, and every resolved call of it
        self._pos_def: dict[tuple[str, int, int], str] = {}
        self._call_sites: dict[str, list[tuple[FileFacts, CallFact, str]]] = defaultdict(list)

    # --- definitions -----------------------------------------------------------------------------

    def build(self) -> CodeGraph:
        for path in sorted(self.files):
            self._add_defs(self.files[path])
        self._index_python_modules()
        self._index_names()
        for path in sorted(self.files):
            facts = self.files[path]
            for call in facts.calls:
                self._resolve_call_site(facts, call)
        resolve_dynamic(self)
        self._entries()
        self._finish()
        return self.graph

    def _add_defs(self, facts: FileFacts) -> None:
        test = is_test_path(facts.path, facts.language)
        for d in sorted(facts.defs, key=lambda d: (d.start, d.qualname)):
            id_ = f"{facts.path}::{d.qualname}"
            first = (facts.path, d.qualname) not in self._def_id
            if not first:
                n = 2
                while f"{id_}#{n}" in self.graph.definitions:
                    n += 1
                id_ = f"{id_}#{n}"
            else:
                self._def_id[(facts.path, d.qualname)] = id_
            self.graph.definitions[id_] = Definition(
                id_, facts.path, facts.language, d.name, d.qualname, d.kind, d.start, d.end,
                d.name_line, d.name_col, d.class_name, test, list(d.entry),
            )
            self._pos_def[(facts.path, d.name_line, d.name_col)] = id_

    def _module_def(self, facts: FileFacts) -> str:
        id_ = f"{facts.path}::{MODULE_NAME}"
        if id_ not in self.graph.definitions:
            self.graph.definitions[id_] = Definition(
                id_, facts.path, facts.language, MODULE_NAME, MODULE_NAME, "module", 1,
                facts.line_count, 1, 0, None, is_test_path(facts.path, facts.language), [],
            )
        return id_

    def _index_names(self) -> None:
        for path in sorted(self.files):
            facts = self.files[path]
            seen: set[str] = set()
            for d in facts.defs:
                id_ = self._def_id[(path, d.qualname)]
                if id_ in seen:
                    continue
                seen.add(id_)
                if d.kind == "method" and d.class_name is not None:
                    if not (d.name.startswith("__") and d.name.endswith("__")):
                        self._methods_by_name[d.name].append(id_)
                elif d.kind == "function" and d.class_name is None and d.parent is None:
                    self._functions_by_name[d.name].append(id_)
            for cq, cls in facts.classes.items():
                if cq == cls.name and cq in facts.top_level:  # a module-level class
                    ctor = cls.methods.get(_CONSTRUCTORS[facts.language])
                    if ctor is not None:
                        self._functions_by_name[cls.name].append(self._def_id[(path, ctor)])

    # --- module lookup ---------------------------------------------------------------------------

    def _index_python_modules(self) -> None:
        """A module is known by its dotted path through `__init__.py` packages (`pkg.mod`), and,
        where that is not taken, by every dotted tail of its path, so a folder without
        `__init__.py` (a namespace package, or a script folder) still resolves `svc.logic`."""
        self._py_paths = {p for p, f in self.files.items() if f.language == "python"}
        strict: dict[str, list[str]] = defaultdict(list)
        loose: dict[str, list[str]] = defaultdict(list)
        for path in sorted(self._py_paths):
            parts = path[:-3].split("/")
            is_init = parts[-1] == "__init__"
            module = parts[:-1] if is_init else parts
            dirs = parts[:-1]
            chain: list[str] = []
            i = len(dirs) - 1
            while i >= 0 and "/".join([*dirs[: i + 1], "__init__.py"]) in self._py_paths:
                chain.insert(0, dirs[i])
                i -= 1
            strict_name = ".".join([*chain, *([] if is_init else [parts[-1]])])
            if strict_name:
                strict[strict_name].append(path)
            for k in range(len(module)):
                loose[".".join(module[k:])].append(path)
        for dotted, paths in loose.items():
            self._py_modules[dotted] = paths[0] if len(paths) == 1 else None
        for dotted, paths in strict.items():
            self._py_modules[dotted] = paths[0] if len(paths) == 1 else None

    def _py_file(self, stem: str) -> str | None:
        for candidate in (f"{stem}.py", f"{stem}/__init__.py"):
            if candidate in self._py_paths:
                return candidate
        return None

    @staticmethod
    def _py_relative_base(imp: ImportFact, from_path: str) -> str | None:
        base = posixpath.dirname(from_path)
        for _ in range(imp.level - 1):
            if not base:
                return None
            base = posixpath.dirname(base)
        return base

    def _py_module(self, imp: ImportFact, from_path: str) -> str | None | tuple[str]:
        """Path of the project file an import names, `_EXTERNAL` for a module outside it."""
        if imp.level:
            base = self._py_relative_base(imp, from_path)
            if base is None:
                return None
            return self._py_file(posixpath.join(base, imp.module.replace(".", "/")).rstrip("/"))
        if imp.module in self._py_modules:
            return self._py_modules[imp.module]
        return _EXTERNAL

    def _ts_module(self, spec: str, from_path: str) -> str | None | tuple[str]:
        if not spec.startswith("."):
            return _EXTERNAL
        base = posixpath.normpath(posixpath.join(posixpath.dirname(from_path), spec))
        candidates = [base]
        ext = posixpath.splitext(base)[1]
        if ext in _JS_TO_TS:
            stem = base[: -len(ext)]
            candidates = [stem + e for e in _JS_TO_TS[ext]] + candidates
        candidates += [base + e for e in _TS_RESOLVE_SUFFIXES]
        candidates += [f"{base}/index{e}" for e in _TS_RESOLVE_SUFFIXES]
        for c in candidates:
            if c in self.files:
                return c
        return None

    def _module_of(self, imp: ImportFact, from_path: str) -> str | None | tuple[str]:
        if self.files[from_path].language == "python":
            return self._py_module(imp, from_path)
        return self._ts_module(imp.module, from_path)

    # --- entities --------------------------------------------------------------------------------

    def _top_entity(self, path: str, qual: str) -> Entity | None:
        facts = self.files[path]
        if qual in facts.classes:
            return ("class", path, qual)
        id_ = self._def_id.get((path, qual))
        return ("def", id_) if id_ else None

    def _import_entity(
        self, path: str, imp: ImportFact, seen: frozenset[tuple[str, str]]
    ) -> Entity | None:
        target = self._module_of(imp, path)
        if target == _EXTERNAL:
            return _EXTERNAL
        if not isinstance(target, str):
            if imp.level and not imp.module and imp.name is not None:  # `from . import mod`
                base = self._py_relative_base(imp, path)
                sub = self._py_file(posixpath.join(base, imp.name)) if base is not None else None
                return ("mod", sub) if sub else None
            return None
        if imp.name is None:
            return ("mod", target)
        if imp.name == "default" and self.files[target].language == "typescript":
            local = self.files[target].default_export
            return self._top_entity(target, local) if local else None
        return self._lookup_in_module(target, imp.name, seen)

    def _lookup_in_module(
        self, path: str, name: str, seen: frozenset[tuple[str, str]] = frozenset()
    ) -> Entity | None:
        if (path, name) in seen:
            return None
        seen = seen | {(path, name)}
        facts = self.files[path]
        local = name
        if facts.language == "typescript" and name in facts.exports:
            local = facts.exports[name]
        if local in facts.top_level:
            ent = self._top_entity(path, facts.top_level[local])
            if ent is not None:
                return ent
        for imp in reversed(facts.imports):
            if imp.local == local and not imp.star:
                return self._import_entity(path, imp, seen)
        for imp in facts.imports:
            if imp.star:
                target = self._module_of(imp, path)
                if isinstance(target, str):
                    ent = self._lookup_in_module(target, name, seen)
                    if ent is not None:
                        return ent
        if facts.language == "python":
            if path.endswith("__init__.py"):
                sub = self._py_file(posixpath.join(posixpath.dirname(path), name))
                if sub is not None:
                    return ("mod", sub)
        return None

    def _name_entity(self, path: str, name: str) -> tuple[Entity | None, bool]:
        """What a name used at module level of `path` stands for, and whether it came through an
        import: a definition here, else an import binding."""
        facts = self.files[path]
        if name in facts.top_level:
            return self._top_entity(path, facts.top_level[name]), False
        for imp in reversed(facts.imports):
            if imp.local == name and not imp.star:
                return self._import_entity(path, imp, frozenset()), True
        for imp in facts.imports:
            if imp.star:
                target = self._module_of(imp, path)
                if isinstance(target, str):
                    ent = self._lookup_in_module(target, name)
                    if ent is not None:
                        return ent, True
        return None, False

    def _chain_entity(self, path: str, chain: tuple[str, ...]) -> tuple[Entity | None, bool, bool]:
        """(entity, via an import, root name known) for a dotted name used in `path`."""
        ent, via_import = self._name_entity(path, chain[0])
        known = ent is not None
        for seg in chain[1:]:
            if ent is None or ent == _EXTERNAL:
                break
            if ent[0] == "mod":
                ent = self._lookup_in_module(ent[1], seg)
            elif ent[0] == "class":
                inner = f"{ent[2]}.{seg}"
                ent = ("class", ent[1], inner) if inner in self.files[ent[1]].classes else None
            else:
                ent = None
        return ent, via_import, known

    def _method(
        self, path: str, class_qual: str, name: str, seen: set[tuple[str, str]]
    ) -> tuple[str | None, bool]:
        """(definition id of method `name` in the class or its project bases, a base lies
        outside the project or could not be resolved)."""
        if (path, class_qual) in seen:
            return None, False
        seen.add((path, class_qual))
        cls = self.files[path].classes[class_qual]
        if name in cls.methods:
            return self._def_id[(path, cls.methods[name])], False
        unknown = False
        for base in cls.bases:
            ent, _, _ = self._chain_entity(path, base)
            if ent is not None and ent[0] == "class":
                found, base_unknown = self._method(ent[1], ent[2], name, seen)
                if found is not None:
                    return found, False
                unknown = unknown or base_unknown
            else:
                unknown = True
        return None, unknown

    def _constructor(self, ent: Entity) -> str | None:
        path, qual = ent[1], ent[2]
        ctor = _CONSTRUCTORS[self.files[path].language]
        return self._method(path, qual, ctor, set())[0]

    def _as_callable(self, ent: Entity | None) -> list[str] | None:
        """Definition ids a call of this entity runs (a class runs its constructor)."""
        if ent is None:
            return None
        if ent[0] == "def":
            return [ent[1]]
        if ent[0] == "class":
            ctor = self._constructor(ent)
            return [ctor] if ctor else []
        return None

    # --- call sites ------------------------------------------------------------------------------

    def _drop(self, why: str) -> None:
        self.dropped[why] += 1

    def _edge(self, facts: FileFacts, call: CallFact, callee: str, label: str) -> None:
        caller = self._def_id.get((facts.path, call.caller)) if call.caller != MODULE_NAME \
            else self._module_def(facts)
        if caller is None:  # pragma: no cover - an extractor always emits the def first
            self._drop("unknown-caller")
            return
        self._edges[(caller, callee, label)].add(call.line)

    def _emit(self, facts: FileFacts, call: CallFact, ids: list[str], label: str) -> None:
        for id_ in ids:
            self._edge(facts, call, id_, label)

    def resolve_call(self, facts: FileFacts, call: CallFact) -> tuple[list[str], str] | str:
        """(callee definition ids, label) or the reason the call produced no edge."""
        if call.receiver is None:
            return self._resolve_bare(facts, call)
        kind = call.receiver.kind
        if kind in ("self", "super"):
            return self._resolve_self(facts, call, kind == "super")
        if kind == "chain":
            return self._resolve_chain(facts, call)
        return self._by_name_method(call)

    def _resolve_call_site(self, facts: FileFacts, call: CallFact) -> None:
        got = self.resolve_call(facts, call)
        if isinstance(got, str):
            self._drop(got)
            return
        ids, label = got
        self._emit(facts, call, ids, label)
        for id_ in ids:
            self._call_sites[id_].append((facts, call, label))

    def _resolve_bare(self, facts: FileFacts, call: CallFact) -> tuple[list[str], str] | str:
        if call.shadowed:
            return "shadowed-callable"
        if call.bound is not None:
            ent = self._top_entity(facts.path, call.bound)
            ids = self._as_callable(ent)
            if ids:
                return ids, EXACT_LOCAL
            if ids is not None:
                return "class-without-constructor"
        ent, via_import = self._name_entity(facts.path, call.name)
        if ent == _EXTERNAL:
            return "external-import"
        if via_import or ent is not None:
            ids = self._as_callable(ent)
            if ids:
                return ids, IMPORTED if via_import else EXACT_LOCAL
            if ids is not None:
                return "class-without-constructor"
            if ent is None or ent[0] == "mod":
                return "import-unresolved"
        if facts.language == "python" and call.name in python_facts.BUILTINS:
            return "builtin"
        return self._by_name(self._functions_by_name.get(call.name, []), FUNCTION_BY_NAME)

    def _resolve_self(
        self, facts: FileFacts, call: CallFact, is_super: bool
    ) -> tuple[list[str], str] | str:
        if call.self_class is None or call.self_class not in facts.classes:
            return self._by_name_method(call)
        seen: set[tuple[str, str]] = set()
        if is_super:
            cls = facts.classes[call.self_class]
            seen.add((facts.path, call.self_class))
            unknown = False
            for base in cls.bases:
                ent, _, _ = self._chain_entity(facts.path, base)
                if ent is not None and ent[0] == "class":
                    found, base_unknown = self._method(ent[1], ent[2], call.name, seen)
                    if found is not None:
                        return [found], SELF_METHOD
                    unknown = unknown or base_unknown
                else:
                    unknown = True
            return "external-base" if unknown or not cls.bases else "super-not-found"
        found, unknown = self._method(facts.path, call.self_class, call.name, seen)
        if found is not None:
            return [found], SELF_METHOD
        if unknown:
            return "external-base"
        return self._by_name_method(call)

    def _resolve_chain(self, facts: FileFacts, call: CallFact) -> tuple[list[str], str] | str:
        rec = call.receiver
        assert rec is not None
        ent, via_import, known = self._chain_entity(facts.path, rec.chain)
        if ent == _EXTERNAL:
            return "external-receiver"
        if ent is None:
            if known or any(i.local == rec.chain[0] for i in facts.imports):
                return "import-unresolved"
            return self._by_name_method(call)
        label = IMPORTED if via_import else EXACT_LOCAL
        if ent[0] == "mod":
            target = self._lookup_in_module(ent[1], call.name)
            ids = self._as_callable(target)
            if ids:
                return ids, IMPORTED
            return "import-unresolved" if ids is None else "class-without-constructor"
        if ent[0] == "class":
            found, unknown = self._method(ent[1], ent[2], call.name, set())
            if found is not None:
                return [found], label
            return "external-base" if unknown else "method-not-found"
        return self._by_name_method(call)

    def _by_name_method(self, call: CallFact) -> tuple[list[str], str] | str:
        return self._by_name(self._methods_by_name.get(call.name, []), METHOD_BY_NAME)

    def _by_name(self, ids: list[str], unique_label: str) -> tuple[list[str], str] | str:
        if not ids:
            return "no-project-definition"
        if len(ids) == 1:
            return ids, unique_label
        return list(ids), ambiguous_label(len(ids))

    # --- entry points ----------------------------------------------------------------------------

    def _tag(self, id_: str, tag: EntryTag) -> None:
        d = self.graph.definitions[id_]
        if tag not in d.entry:
            d.entry.append(tag)

    def _entries(self) -> None:
        s = self.settings
        for path in sorted(self.files):
            facts = self.files[path]
            if s.route_globs and matches_any(path, s.route_globs) and not matches_any(
                path, s.route_exclude
            ):
                tag = EntryTag("route-file", "file matches [routes].globs", True)
                for d in facts.defs:
                    public = not d.name.startswith("_")
                    top = d.parent is None and (d.class_name is None or "." not in d.class_name)
                    if public and top and d.kind in ("function", "method"):
                        self._tag(self._def_id[(path, d.qualname)], tag)
            if facts.has_main_guard:
                self._tag(self._module_def(facts), EntryTag(
                    "main-guard", 'if __name__ == "__main__"', False))
            if (facts.language == "typescript"
                    and posixpath.basename(path).rsplit(".", 1)[0] == "route"
                    and "app" in path.split("/")):
                for d in facts.defs:
                    if d.parent is None and d.class_name is None and d.name in _HTTP_UPPER:
                        self._tag(self._def_id[(path, d.qualname)], EntryTag(
                            "route-convention", f"export {d.name} in app/**/route", False))
            for call, tag in facts.entry_refs:
                got = self.resolve_call(facts, call)
                if not isinstance(got, str) and got[1] in RELIABLE:
                    for id_ in got[0]:
                        self._tag(id_, tag)
        for module, qual in s.console_scripts:
            mod_path = self._py_modules.get(module)
            if mod_path and (mod_path, qual) in self._def_id:
                self._tag(self._def_id[(mod_path, qual)], EntryTag(
                    "console-script", f"[project.scripts] {module}:{qual}", True))

    # --- result ----------------------------------------------------------------------------------

    def _finish(self) -> None:
        g = self.graph
        for (caller, callee, label), lines in sorted(self._edges.items()):
            g.edges.append(Edge(caller, callee, label, sorted(lines)))
        used = (
            {e.caller for e in g.edges} | {e.callee for e in g.edges}
            | {x.function for x in g.dynamic_sites}
            | {d.id for d in g.definitions.values() if d.entry}
        )
        for id_ in [i for i, d in g.definitions.items() if d.kind == "module" and i not in used]:
            del g.definitions[id_]
        dropped = dict(self.dropped)
        sites = 0
        for facts in self.files.values():
            sites += len(facts.calls)
            for why, n in facts.dropped.items():
                dropped[why] = dropped.get(why, 0) + n
        g.stats = {
            "files": len(self.files),
            "definitions": len(g.definitions),
            "call_sites_read": sites,
            "edges": len(g.edges),
            "edges_by_label": count_labels(g.edges),
            "ambiguous_edges_by_n": _ambiguous_histogram(g.edges),
            "entry_points": len(g.entry_points()),
            "no_edge_by_reason": dict(sorted(dropped.items())),
            "dynamic": count_sites(g.dynamic_sites),
        }


def _ambiguous_histogram(edges: list[Edge]) -> dict[str, int]:
    out: dict[str, int] = defaultdict(int)
    for e in edges:
        if e.label.startswith(AMBIGUOUS + ":"):
            out[e.label] += 1
    return dict(sorted(out.items(), key=lambda kv: int(kv[0].split(":")[1])))

