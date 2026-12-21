"""Dynamic call sites: follow strings through tables where the source shows them; report the rest.

For every `DynamicFact` an extractor found, the string-table solver (`strings.py`) lists the
candidate strings. What they name becomes an edge labelled `string-table`, from the definition the
site sits in:

* `import_module(x)`, `__import__(x)`, `import(x)`, `require(x)`: an edge to the `<module>`
  definition of each project file the candidates name (the module's top-level code runs). A name
  outside the project gives no edge and does not make the site partial.
* `getattr(obj, n)`, `globals()[n]`, `sys.modules[__name__]` + name: when `obj` is a project module
  or class, an edge to the function (or constructor) or method each candidate names.
* `T[k](...)`, `T.get(k)(...)`, `obj[k](...)`: an edge to each function or class the table holds
  for the candidate keys; on `this` / `self` the method each key names.
* `eval`, `exec`, `new Function`: nothing to look up; always unresolved.

A site with a literal name makes its edge and is not reported. Every other site is kept in
`CodeGraph.dynamic_sites` with how far it got: `resolved` (every candidate known and followed),
`partial` (some known, edges for those only), `unresolved`.
"""

from __future__ import annotations

from collections import defaultdict
from typing import TYPE_CHECKING

from .facts import CallFact, DynamicFact, FileFacts
from .model import (
    EXACT_LOCAL,
    IMPORT_KINDS,
    IMPORTED,
    PARTIAL,
    RESOLVED,
    SELF_METHOD,
    STRING_TABLE,
    UNRESOLVED,
    DynamicSite,
)
from .strings import (
    EXT,
    CallSite,
    FileStrings,
    Solver,
    Sub,
    Val,
    VCls,
    VFn,
    VMod,
)

if TYPE_CHECKING:
    from .resolve import Resolver

_TRUSTED = frozenset({EXACT_LOCAL, IMPORTED, SELF_METHOD})
_MEMBER_KINDS = frozenset({"getattr", "globals-subscript"})
_NEVER = frozenset({"eval", "exec", "new-function"})
MAX_LISTED = 20  # candidates and sources kept per site in the graph file


class ProjectView:
    """What the solver reads from the resolver (the `strings.Project` interface)."""

    def __init__(self, r: Resolver) -> None:
        self.r = r

    def strings_of(self, path: str) -> FileStrings | None:
        facts = self.r.files.get(path)
        return facts.strings if facts is not None else None

    def local_entity(self, path: str, name: str) -> Val | None:
        facts = self.r.files[path]
        mod = facts.strings.scopes.get("")
        if mod is not None and name in mod.assigns:  # a table or alias beats a class-like object
            return None
        qual = facts.top_level.get(name)
        if qual is None:  # a TypeScript `enum` is a scope of members but no definition
            return VCls(path, name) if f"class {name}" in facts.strings.scopes else None
        if qual in facts.classes:
            return VCls(path, qual)
        return VFn(path, qual) if (path, qual) in self.r._def_id else None

    def import_target(self, path: str, local: str) -> tuple[str, ...] | None:
        facts = self.r.files[path]
        for imp in reversed(facts.imports):
            if imp.local != local or imp.star:
                continue
            target = self.r._module_of(imp, path)
            if not isinstance(target, str):
                ent = self.r._import_entity(path, imp, frozenset())  # `from . import mod`
                return ("mod", ent[1]) if ent is not None and ent[0] == "mod" else (
                    ("ext",) if target is not None else None)
            if imp.name is None:
                return ("mod", target)
            ent = self.r._lookup_in_module(target, imp.name)
            if ent is not None and ent[0] == "mod":
                return ("mod", ent[1])
            if ent is not None and ent[0] == "ext":
                return ("ext",)
            return ("name", target, imp.name)
        return None

    def star_targets(self, path: str) -> list[str]:
        out = []
        for imp in self.r.files[path].imports:
            if imp.star:
                target = self.r._module_of(imp, path)
                if isinstance(target, str):
                    out.append(target)
        return out

    def export_local(self, path: str, name: str) -> str:
        facts = self.r.files[path]
        if facts.language != "typescript":
            return name
        if name == "default" and facts.default_export:
            return facts.default_export
        return facts.exports.get(name, name)

    def class_method(self, path: str, qual: str, name: str) -> Val | None:
        if qual not in self.r.files[path].classes:
            return None
        found, _ = self.r._method(path, qual, name, set())
        if found is None:
            return None
        d = self.r.graph.definitions[found]
        return VFn(d.path, d.qualname)

    def load_module(self, path: str, spec: str) -> Val | None:
        r = self.r
        if r.files[path].language == "python":
            if spec.startswith(".") or not spec:
                return None  # relative to a package the string does not name
            if spec in r._py_modules:
                target = r._py_modules[spec]
                return VMod(target) if target else None
            return EXT
        found = r._ts_module(spec, path)
        if isinstance(found, str):
            return VMod(found)
        return EXT if found is not None else None

    def call_sites(self, path: str, name_pos: tuple[int, int]) -> list[CallSite]:
        r = self.r
        id_ = r._pos_def.get((path, name_pos[0], name_pos[1]))
        if id_ is None:
            return []
        out: list[CallSite] = []
        for facts, call, label in r._call_sites.get(id_, ()):
            args = facts.strings.call_args.get((call.line, call.col))
            if args is None:
                out.append(CallSite(facts.path, call.line, "", (), (), True, False))
                continue
            trusted = label in _TRUSTED and not self._through_class(facts, call)
            out.append(CallSite(
                facts.path, call.line, args.scope, args.args, args.kwargs, args.star, trusted,
            ))
        if r.graph.definitions[id_].entry:  # a framework or the OS calls it with other arguments
            out.append(CallSite(path, 0, "", (), (), True, False))
        return out

    def _through_class(self, facts: FileFacts, call: CallFact) -> bool:
        """`Class.method(obj, x)`: the first argument is `self`, which positions do not count."""
        rec = call.receiver
        if facts.language != "python" or rec is None or rec.kind != "chain":
            return False
        ent = self.r._chain_entity(facts.path, rec.chain)[0]
        return ent is not None and ent[0] == "class"


def resolve_dynamic(r: Resolver) -> None:
    """Add the `string-table` edges to `r` and fill `r.graph.dynamic_sites`."""
    view = ProjectView(r)
    solver = Solver(view)
    sites: list[DynamicSite] = []
    for path in sorted(r.files):
        facts = r.files[path]
        for fact in sorted(facts.dynamic, key=lambda f: (f.line, f.col, f.kind)):
            site = _resolve_site(r, solver, view, facts, fact)
            if site is not None:
                sites.append(site)
    r.graph.dynamic_sites = sites


def _owner(r: Resolver, facts: FileFacts, line: int) -> str:
    """The innermost definition whose lines hold `line`, else the file's module-level code."""
    best = None
    for d in facts.defs:
        if d.start <= line <= d.end and (
            best is None or (d.start, -d.end) > (best.start, -best.end)
        ):
            best = d
    if best is not None and (facts.path, best.qualname) in r._def_id:
        return r._def_id[(facts.path, best.qualname)]
    return r._module_def(facts)


def _resolve_site(
    r: Resolver, solver: Solver, view: ProjectView, facts: FileFacts, f: DynamicFact
) -> DynamicSite | None:
    path = facts.path
    fn = _owner(r, facts, f.line)
    targets: set[str] = set()
    candidates: list[str] = []
    sources: set[tuple[str, int, str]] = set()
    unknown = False

    def keep_sources() -> None:
        for p in solver.sources():
            sources.add((p.path, p.line, p.what))

    if f.kind in _NEVER or f.arg is None:
        unknown = True
    elif f.kind in IMPORT_KINDS:
        res = solver.strings(path, f.scope, f.arg)
        keep_sources()
        candidates = list(res.values)
        unknown = not res.complete
        for spec in res.values:
            mod = view.load_module(path, spec)
            if isinstance(mod, VMod):
                targets.add(r._module_def(r.files[mod.path]))
            elif mod is None:
                unknown = True
    elif f.kind in _MEMBER_KINDS and f.base is not None:
        res = solver.strings(path, f.scope, f.arg)
        keep_sources()
        candidates = list(res.values)
        unknown = not res.complete
        bases = solver.values(path, f.scope, f.base)
        keep_sources()
        seen: set[str] = set()  # names found on at least one base
        for base in bases:
            if isinstance(base, VMod):
                for name in res.values:
                    ent = r._lookup_in_module(base.path, name)
                    if ent is not None and ent[0] == "ext":
                        seen.add(name)
                        continue
                    ids = r._as_callable(ent)
                    if ids is not None:
                        targets.update(ids)
                    if ent is not None:
                        seen.add(name)
            elif isinstance(base, VCls):
                for name in res.values:
                    found, _ = r._method(base.path, base.qual, name, set())
                    if found is not None:
                        targets.add(found)
                        seen.add(name)
            elif base is not EXT:
                unknown = True
            else:
                seen.update(res.values)
        # Modules and names come from separate tables, so a name missing on one base is a pair
        # the program never makes; a name found on no base at all is not understood.
        if not bases or any(n not in seen for n in res.values):
            unknown = True
    elif f.base is not None:  # subscript-call, computed-call
        keys = solver.strings(path, f.scope, f.arg)
        candidates = list(keys.values)
        keep_sources()
        values = solver.values(path, f.scope, Sub(f.base, f.arg))
        keep_sources()
        for v in values:
            if isinstance(v, VFn) and (v.path, v.qual) in r._def_id:
                targets.add(r._def_id[(v.path, v.qual)])
            elif isinstance(v, VCls):
                ctor = r._constructor(("class", v.path, v.qual))
                if ctor:
                    targets.add(ctor)
            elif v is not EXT:
                unknown = True
        if not values:
            unknown = True
    else:
        unknown = True

    for t in sorted(targets):
        r._edges[(fn, t, STRING_TABLE)].add(f.line)
    if f.literal:
        return None
    if not unknown and (candidates or targets):
        resolution = RESOLVED
    elif targets or (candidates and f.kind in IMPORT_KINDS):
        resolution = PARTIAL
    else:
        resolution = UNRESOLVED
    return DynamicSite(
        path, f.line, f.col, fn, f.kind, f.text, resolution, candidates[:MAX_LISTED],
        [{"path": p, "line": ln, "what": w} for p, ln, w in sorted(sources)[:MAX_LISTED]],
        sorted(targets),
    )


def count_sites(sites: list[DynamicSite]) -> dict[str, object]:
    by_kind: dict[str, int] = defaultdict(int)
    by_resolution: dict[str, int] = defaultdict(int)
    for s in sites:
        by_kind[s.kind] += 1
        by_resolution[s.resolution] += 1
    return {
        "sites": len(sites),
        "by_kind": dict(sorted(by_kind.items())),
        "by_resolution": dict(sorted(by_resolution.items())),
    }
