"""Possible values of a string expression, when they come from a table the source shows.

`importlib.import_module(name)` and `getattr(mod, name)` name their target with a string. When
that string comes from a constant table (`FAMILIES = {"graph": "pkg.graph", ...}`) the candidates
can be listed. This module does that and nothing more; it is not data-flow analysis.

Two parts:

* The **expression IR** (`Lit`, `Name`, `Sub`, `Get`, `View`, `Elem`, `Part`, `Alt`, `SeqE`, `MapE`,
  ...): what a backend reads from source. `python_strings` (stdlib `ast`) and `typescript_strings`
  (tree-sitter) turn one file into a `FileStrings`: lexical scopes with their parameters and
  assignments, type aliases, and the arguments of every call. Anything a backend does not
  understand becomes `Unknown`.
* The **solver** (`Solver`): evaluates an expression in a scope to a set of strings, a flag
  `complete` (True only when every possible value is known) and a provenance (where each table
  is). It reads only what the IR holds, through a small `Project` interface that the graph
  resolver implements (imports, definitions, call sites).

Cases the solver follows (everything else makes the result incomplete):

a. a module-level or class-level `dict`, `list`, `tuple`, `set` literal (object, array, `new Map`,
   `new Set` in TypeScript), keys or values, nested containers (tuples of tuples), `{**A, **B}`;
b. a parameter: its `Literal[...]` / string-union annotation, else the arguments of every call site
   the graph resolved with a trusted label (a call site with a weaker label, an unpacked `*args`,
   or no call site at all makes it incomplete); a default fills a missing argument;
c. a loop or comprehension variable over such a table (`.items()`, `.keys()`, `.values()`, tuple
   unpacking, `Object.entries`, `for ... of`, `for ... in`, `.forEach`/`.map` callbacks);
d. `Enum` members and class constants (`Kind.A`, `Kind.A.value`, `self.TABLE`), TypeScript
   `enum`, `type Kind = 'a' | 'b'`, `as const` objects and arrays, `keyof typeof T`;
e. assignment chains inside a function: `x = TABLE[key]`, `m = FAMILIES.get(name)`; every
   assignment to the name in the scope counts (no control flow), `a or b` and `a if c else b`.

A table that the same file mutates (`T[k] = v`, `T.update(...)`, `T.push(...)`) is incomplete.
Mutation from another file, string building (`"pkg." + name`, f-strings), inheritance of class
constants, reassignment through aliases and any call result are not followed.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Protocol

# --- expression IR ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SExpr:
    """Base of the expression IR."""


@dataclass(frozen=True, slots=True)
class Lit(SExpr):
    value: str


@dataclass(frozen=True, slots=True)
class Other(SExpr):
    """A constant that is not a string (number, boolean, None): contributes no string."""


@dataclass(frozen=True, slots=True)
class Unknown(SExpr):
    """Something the backend does not follow."""


@dataclass(frozen=True, slots=True)
class Name(SExpr):
    """A name, or a dotted name rooted at one (`TABLE`, `Kind.A`, `mod.TABLE`). `types`: a name
    used in a type annotation, looked up among type aliases first."""

    id: str
    types: bool = False


@dataclass(frozen=True, slots=True)
class Sub(SExpr):
    """`base[key]`: a value of the table; the key narrows it when its strings are known."""

    base: SExpr
    key: SExpr | None = None


@dataclass(frozen=True, slots=True)
class Get(SExpr):
    """`base.get(key, default)`."""

    base: SExpr
    key: SExpr | None = None
    default: SExpr | None = None


@dataclass(frozen=True, slots=True)
class View(SExpr):
    """`base.keys()`, `.values()`, `.items()`, `Object.keys(...)`: a sequence."""

    base: SExpr
    mode: str  # keys | values | items


@dataclass(frozen=True, slots=True)
class Elem(SExpr):
    """What iterating `base` yields: keys of a dict, items of a sequence, members of an enum."""

    base: SExpr


@dataclass(frozen=True, slots=True)
class Part(SExpr):
    """Component `index` of a tuple-like value (unpacking)."""

    base: SExpr
    index: int


@dataclass(frozen=True, slots=True)
class Alt(SExpr):
    items: tuple[SExpr, ...]


@dataclass(frozen=True, slots=True)
class SeqE(SExpr):
    items: tuple[SExpr, ...]


@dataclass(frozen=True, slots=True)
class MapE(SExpr):
    pairs: tuple[tuple[SExpr | None, SExpr], ...]  # key None: `**spread`


@dataclass(frozen=True, slots=True)
class ImportMod(SExpr):
    """The module `import_module(arg)` / `import(arg)` / `require(arg)` returns."""

    arg: SExpr
    head: bool = False  # `__import__("a.b")` returns `a`


@dataclass(frozen=True, slots=True)
class ThisModule(SExpr):
    """The module the expression sits in (`globals()`, `sys.modules[__name__]`)."""


@dataclass(frozen=True, slots=True)
class ClassRef(SExpr):
    qual: str


@dataclass(frozen=True, slots=True)
class DefRef(SExpr):
    qual: str


# --- per-file facts --------------------------------------------------------------------------


@dataclass(slots=True)
class Scope:
    """One lexical scope: the module (key ``""``), a function, a lambda or comprehension, or a class
    (key ``class <qual>``, which only holds members for `Class.NAME`)."""

    key: str
    kind: str  # module | class | func | anon
    parent: str | None = None
    name_pos: tuple[int, int] | None = None  # (line, col) of the def's name: finds call sites
    pos: list[str] = field(default_factory=list)  # positional parameters, `self` left out
    params: set[str] = field(default_factory=set)
    varparams: set[str] = field(default_factory=set)  # *args, **kwargs
    defaults: dict[str, SExpr] = field(default_factory=dict)
    annotations: dict[str, SExpr] = field(default_factory=dict)
    ann_lines: dict[str, int] = field(default_factory=dict)
    assigns: dict[str, list[tuple[SExpr, int]]] = field(default_factory=dict)
    opaque: set[str] = field(default_factory=set)  # bound in a way no expression describes
    is_enum: bool = False
    line: int = 0


@dataclass(frozen=True, slots=True)
class CallArgs:
    scope: str  # scope key the call sits in
    args: tuple[SExpr, ...]
    kwargs: tuple[tuple[str, SExpr], ...]
    star: bool  # `*xs` or `**kw` among the arguments


@dataclass(slots=True)
class FileStrings:
    scopes: dict[str, Scope] = field(default_factory=dict)
    types: dict[str, list[SExpr]] = field(default_factory=dict)  # type alias -> expressions
    mutated: set[str] = field(default_factory=set)  # dotted names a statement changes in place
    call_args: dict[tuple[int, int], CallArgs] = field(default_factory=dict)  # (line, col) -> args


# --- what the solver reads from the graph resolver -------------------------------------------


@dataclass(frozen=True, slots=True)
class CallSite:
    path: str
    line: int
    scope: str
    args: tuple[SExpr, ...]
    kwargs: tuple[tuple[str, SExpr], ...]
    star: bool
    trusted: bool  # the graph resolved the call with a label that needs no guess
    shift: int = 0  # 1: `Class.method(obj, ...)`, the first argument is the instance


class Project(Protocol):
    def strings_of(self, path: str) -> FileStrings | None: ...

    def local_entity(self, path: str, name: str) -> Val | None:
        """A top-level definition or class of the file, as `VFn` / `VCls`."""

    def import_target(self, path: str, local: str) -> tuple[str, ...] | None:
        """`("mod", path)`, `("name", path, name)`, `("ext",)` or None, for an import binding."""

    def star_targets(self, path: str) -> list[str]: ...

    def export_local(self, path: str, name: str) -> str: ...

    def class_method(self, path: str, qual: str, name: str) -> Val | None: ...

    def load_module(self, path: str, spec: str) -> Val | None:
        """`VMod`, `EXT` (outside the project) or None (cannot tell) for a module name."""

    def call_sites(self, path: str, name_pos: tuple[int, int]) -> list[CallSite]: ...


# --- values ----------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Val:
    """An abstract value. `Alt` only appears inside containers; evaluation returns flat sets."""


@dataclass(frozen=True, slots=True)
class VStr(Val):
    s: str


@dataclass(frozen=True, slots=True)
class VSeq(Val):
    items: tuple[Val, ...]


@dataclass(frozen=True, slots=True)
class VMap(Val):
    pairs: tuple[tuple[Val, Val], ...]


@dataclass(frozen=True, slots=True)
class VAlt(Val):
    alts: frozenset[Val]


@dataclass(frozen=True, slots=True)
class VMod(Val):
    path: str


@dataclass(frozen=True, slots=True)
class VFn(Val):
    path: str
    qual: str


@dataclass(frozen=True, slots=True)
class VCls(Val):
    path: str
    qual: str


@dataclass(frozen=True, slots=True)
class VAtom(Val):
    name: str  # TOP unknown, EXT outside the project, NONSTR a constant that is no string


TOP = VAtom("unknown")
EXT = VAtom("external")
NONSTR = VAtom("non-string")
_TOPS: frozenset[Val] = frozenset({TOP})

MAX_DEPTH = 8
MAX_STEPS = 20000
MAX_VALUES = 400
ENUM_BASES = frozenset({"Enum", "StrEnum", "IntEnum", "Flag", "IntFlag", "ReprEnum"})


@dataclass(frozen=True, slots=True)
class Provenance:
    path: str
    line: int
    what: str


@dataclass(frozen=True, slots=True)
class StringResult:
    values: tuple[str, ...]  # sorted
    complete: bool  # True only if every possible value is in `values`
    sources: tuple[Provenance, ...]  # sorted: the tables, annotations and call sites read


def _flat(v: Val) -> Iterable[Val]:
    if isinstance(v, VAlt):
        for a in v.alts:
            yield from _flat(a)
    else:
        yield v


def _join(vals: Iterable[Val]) -> Val:
    leaves = {x for v in vals for x in _flat(v)}
    if len(leaves) == 1:
        return next(iter(leaves))
    return VAlt(frozenset(leaves))


def string_values(vals: Iterable[Val]) -> tuple[list[str], bool]:
    """The strings among `vals`, and whether they are all there is."""
    out: set[str] = set()
    complete = True
    for v in vals:
        for leaf in _flat(v):
            if isinstance(leaf, VStr):
                out.add(leaf.s)
            elif leaf is not NONSTR:
                complete = False
    return sorted(out), complete


class Solver:
    def __init__(self, project: Project) -> None:
        self.p = project
        self._steps = 0
        self._prov: set[Provenance] = set()
        self._active: set[tuple[str, ...]] = set()

    # --- public ----------------------------------------------------------------------------------

    def values(self, path: str, scope: str, expr: SExpr) -> frozenset[Val]:
        """Every value `expr` can have in `scope` of `path`, flat; `TOP` stands for "not known"."""
        self._steps = 0
        self._prov = set()
        self._active = set()
        return self._flatten(self._ev(expr, path, scope, 0))

    def sources(self) -> tuple[Provenance, ...]:
        """The provenance gathered by the last `values` call."""
        return tuple(sorted(self._prov, key=lambda p: (p.path, p.line, p.what)))

    def strings(self, path: str, scope: str, expr: SExpr) -> StringResult:
        values, complete = string_values(self.values(path, scope, expr))
        if len(values) > MAX_VALUES:
            values, complete = values[:MAX_VALUES], False
        return StringResult(tuple(values), complete, self.sources())

    # --- evaluation ------------------------------------------------------------------------------

    @staticmethod
    def _flatten(vals: Iterable[Val]) -> frozenset[Val]:
        return frozenset(x for v in vals for x in _flat(v))

    def _ev(self, e: SExpr, path: str, scope: str, depth: int) -> frozenset[Val]:
        self._steps += 1
        if self._steps > MAX_STEPS or depth > MAX_DEPTH * 4:
            return _TOPS
        if isinstance(e, Lit):
            return frozenset({VStr(e.value)})
        if isinstance(e, Other):
            return frozenset({NONSTR})
        if isinstance(e, Name):
            return self._name(e, path, scope, depth)
        if isinstance(e, Alt):
            return self._flatten(
                x for item in e.items for x in self._ev(item, path, scope, depth + 1)
            )
        if isinstance(e, SeqE):
            return frozenset({VSeq(tuple(
                _join(self._ev(item, path, scope, depth + 1)) for item in e.items
            ))})
        if isinstance(e, MapE):
            return frozenset({self._map(e, path, scope, depth)})
        if isinstance(e, Sub):
            return self._sub(e.base, e.key, None, path, scope, depth)
        if isinstance(e, Get):
            return self._sub(e.base, e.key, e.default, path, scope, depth, get=True)
        if isinstance(e, View):
            return self._view(e, path, scope, depth)
        if isinstance(e, Elem):
            out: set[Val] = set()
            for v in self._ev(e.base, path, scope, depth + 1):
                out |= self._elem(v, depth)
            return frozenset(out)
        if isinstance(e, Part):
            out = set()
            for v in self._ev(e.base, path, scope, depth + 1):
                if isinstance(v, VSeq) and len(v.items) > e.index:
                    out |= self._flatten([v.items[e.index]])
                else:
                    out.add(TOP)
            return frozenset(out)
        if isinstance(e, ImportMod):
            return self._import_mod(e, path, scope, depth)
        if isinstance(e, ThisModule):
            return frozenset({VMod(path)})
        if isinstance(e, ClassRef):
            fs = self.p.strings_of(path)
            if fs is not None and f"class {e.qual}" in fs.scopes:
                return frozenset({VCls(path, e.qual)})
            return _TOPS
        if isinstance(e, DefRef):
            return frozenset({VFn(path, e.qual)})
        return _TOPS

    def _map(self, e: MapE, path: str, scope: str, depth: int) -> Val:
        pairs: list[tuple[Val, Val]] = []
        for key, value in e.pairs:
            vv = self._ev(value, path, scope, depth + 1)
            if key is None:  # **spread
                for v in vv:
                    if isinstance(v, VMap):
                        pairs.extend(v.pairs)
                    else:
                        pairs.append((TOP, TOP))
                continue
            pairs.append((_join(self._ev(key, path, scope, depth + 1)), _join(vv)))
        return VMap(tuple(pairs))

    def _sub(
        self, base: SExpr, key: SExpr | None, default: SExpr | None, path: str, scope: str,
        depth: int, get: bool = False,
    ) -> frozenset[Val]:
        keys: set[str] | None = None
        if key is not None:
            ks, ok = string_values(self._ev(key, path, scope, depth + 1))
            keys = set(ks) if ok and ks else None
        out: set[Val] = set()
        for v in self._ev(base, path, scope, depth + 1):
            if isinstance(v, VMap):
                for k, val in v.pairs:
                    kl = list(_flat(k))
                    if keys is None or TOP in kl or any(
                        isinstance(x, VStr) and x.s in keys for x in kl
                    ):
                        out |= self._flatten([val])
            elif isinstance(v, VSeq):
                out |= self._flatten(v.items)
            elif isinstance(v, VCls):
                if keys is None:  # an unknown member name could be anything on the class
                    out.add(TOP)
                else:
                    out |= self._class_members(v, keys, depth, member=True)
            else:
                out.add(TOP)
        if default is not None:
            out |= self._ev(default, path, scope, depth + 1)
        return frozenset(out)

    def _view(self, e: View, path: str, scope: str, depth: int) -> frozenset[Val]:
        out: set[Val] = set()
        for v in self._ev(e.base, path, scope, depth + 1):
            if not isinstance(v, VMap):
                out.add(TOP)
            elif e.mode == "keys":
                out.add(VSeq(tuple(k for k, _ in v.pairs)))
            elif e.mode == "values":
                out.add(VSeq(tuple(val for _, val in v.pairs)))
            else:
                out.add(VSeq(tuple(VSeq((k, val)) for k, val in v.pairs)))
        return frozenset(out)

    def _elem(self, v: Val, depth: int) -> frozenset[Val]:
        if isinstance(v, VMap):
            return self._flatten(k for k, _ in v.pairs)
        if isinstance(v, VSeq):
            return self._flatten(v.items)
        if isinstance(v, VCls):
            return self._class_members(v, None, depth, enum_only=True)
        return _TOPS

    def _import_mod(self, e: ImportMod, path: str, scope: str, depth: int) -> frozenset[Val]:
        specs, ok = string_values(self._ev(e.arg, path, scope, depth + 1))
        out: set[Val] = set() if ok else {TOP}
        for spec in specs:
            target = self.p.load_module(path, spec.split(".")[0] if e.head else spec)
            out.add(target if target is not None else TOP)
        return frozenset(out)

    # --- names -----------------------------------------------------------------------------------

    def _name(self, e: Name, path: str, scope: str, depth: int) -> frozenset[Val]:
        if e.types:
            return self._type_name(e.id, path, depth)
        root, *rest = e.id.split(".")
        vals = self._root(root, path, scope, depth)
        for seg in rest:
            nxt: set[Val] = set()
            for v in vals:
                nxt |= self._member(v, seg, depth)
            vals = frozenset(nxt)
        return vals

    def _root(self, name: str, path: str, scope: str, depth: int) -> frozenset[Val]:
        fs = self.p.strings_of(path)
        if fs is None:
            return _TOPS
        key: str | None = scope
        while key is not None:
            sc = fs.scopes.get(key)
            if sc is None or sc.kind == "module":
                break
            if name in sc.params or name in sc.assigns or name in sc.opaque:
                return self._local(name, sc, path, depth)
            key = sc.parent
        got = self._global(path, name, depth)
        return _TOPS if got is None else got

    def _local(self, name: str, sc: Scope, path: str, depth: int) -> frozenset[Val]:
        guard = ("local", path, sc.key, name)
        if guard in self._active:
            return frozenset()
        self._active.add(guard)
        try:
            out: set[Val] = set()
            if name in sc.params:
                out |= self._param(name, sc, path, depth)
            for expr, _ in sc.assigns.get(name, ()):
                out |= self._ev(expr, path, sc.key, depth + 1)
            if name in sc.opaque:
                out.add(TOP)
            fs = self.p.strings_of(path)
            if fs is not None and name in fs.mutated:
                out.add(TOP)
            return frozenset(out) if out else _TOPS
        finally:
            self._active.discard(guard)

    def _param(self, name: str, sc: Scope, path: str, depth: int) -> frozenset[Val]:
        if name in sc.varparams:
            return _TOPS
        ann = sc.annotations.get(name)
        if ann is not None:
            vals = self._ev(ann, path, sc.parent or "", depth + 1)
            strs, ok = string_values(vals)
            if ok and strs:
                self._prov.add(Provenance(path, sc.ann_lines.get(name, sc.line),
                                          f"annotation of parameter {name}"))
                return frozenset(VStr(s) for s in strs)
        if sc.name_pos is None or depth > MAX_DEPTH:
            return _TOPS
        sites = self.p.call_sites(path, sc.name_pos)
        if not sites:
            return _TOPS
        guard = ("param", path, sc.key, name)
        if guard in self._active:
            return frozenset()
        self._active.add(guard)
        try:
            out: set[Val] = set()
            for site in sites:
                if not site.trusted or site.star:
                    out.add(TOP)
                    continue
                expr: SExpr | None = dict(site.kwargs).get(name)
                if expr is None and name in sc.pos:
                    i = sc.pos.index(name) + site.shift
                    if 0 <= i < len(site.args):
                        expr = site.args[i]
                if expr is None:
                    default = sc.defaults.get(name)
                    if default is None:
                        out.add(TOP)
                    else:
                        out |= self._ev(default, path, sc.parent or "", depth + 1)
                    continue
                self._prov.add(Provenance(site.path, site.line, f"argument {name}"))
                out |= self._ev(expr, site.path, site.scope, depth + 2)
            return frozenset(out)
        finally:
            self._active.discard(guard)

    def _global(self, path: str, name: str, depth: int) -> frozenset[Val] | None:
        """Values of a module-level name; None when the file does not bind it at all."""
        guard = ("global", path, name)
        if guard in self._active:
            return frozenset()
        self._active.add(guard)
        try:
            fs = self.p.strings_of(path)
            if fs is None:
                return None
            mod = fs.scopes.get("")
            out: set[Val] = set()
            found = False
            binds = mod.assigns.get(name) if mod is not None else None
            if binds:
                found = True
                for expr, line in binds:
                    out |= self._ev(expr, path, "", depth + 1)
                    self._prov.add(Provenance(path, line, name))
            if mod is not None and name in mod.opaque:
                found = True
                out.add(TOP)
            if found and name in fs.mutated:
                out.add(TOP)
            ent = self.p.local_entity(path, name)
            if ent is not None:
                found = True
                out.add(ent)
            if found:
                return frozenset(out)
            imp = self.p.import_target(path, name)
            if imp is not None:
                if imp[0] == "mod":
                    return frozenset({VMod(imp[1])})
                if imp[0] == "ext":
                    return frozenset({EXT})
                got = self._global(imp[1], self.p.export_local(imp[1], imp[2]), depth + 1)
                return _TOPS if got is None else got
            for target in self.p.star_targets(path):
                got = self._global(target, self.p.export_local(target, name), depth + 1)
                if got is not None:
                    return got
            return None
        finally:
            self._active.discard(guard)

    def _type_name(self, name: str, path: str, depth: int) -> frozenset[Val]:
        fs = self.p.strings_of(path)
        if fs is not None and name in fs.types:
            return self._flatten(
                x for e in fs.types[name] for x in self._ev(e, path, "", depth + 1)
            )
        imp = self.p.import_target(path, name)
        if imp is not None and imp[0] == "name":
            return self._type_name(imp[2], imp[1], depth + 1) if depth < MAX_DEPTH else _TOPS
        return self._ev(Elem(Name(name)), path, "", depth + 1)  # an Enum used as the type

    def _member(self, v: Val, seg: str, depth: int) -> frozenset[Val]:
        if isinstance(v, VStr):
            return frozenset({v}) if seg == "value" else _TOPS
        if v is EXT:
            return frozenset({EXT})
        if isinstance(v, VMap):
            hit = [val for k, val in v.pairs
                   if any(isinstance(x, VStr) and x.s == seg for x in _flat(k))]
            if any(TOP in set(_flat(k)) for k, _ in v.pairs):
                hit.append(TOP)
            return self._flatten(hit) if hit else _TOPS
        if isinstance(v, VMod):
            got = self._global(v.path, self.p.export_local(v.path, seg), depth + 1)
            return _TOPS if got is None else got
        if isinstance(v, VCls):
            return self._class_members(v, {seg}, depth, member=True)
        return _TOPS

    def _class_members(
        self, c: VCls, names: set[str] | None, depth: int, enum_only: bool = False,
        member: bool = False,
    ) -> frozenset[Val]:
        fs = self.p.strings_of(c.path)
        sc = fs.scopes.get(f"class {c.qual}") if fs is not None else None
        if fs is None or sc is None or (enum_only and not sc.is_enum):
            return _TOPS
        out: set[Val] = set()
        for attr in sorted(names) if names is not None else sorted(sc.assigns):
            if f"{c.qual}.{attr}" in fs.mutated:
                out.add(TOP)
            binds = sc.assigns.get(attr)
            if binds:
                for expr, line in binds:
                    out |= self._ev(expr, c.path, sc.key, depth + 1)
                    self._prov.add(Provenance(c.path, line, f"{c.qual}.{attr}"))
                continue
            if not member:
                continue
            if f"class {c.qual}.{attr}" in fs.scopes:
                out.add(VCls(c.path, f"{c.qual}.{attr}"))
                continue
            method = self.p.class_method(c.path, c.qual, attr)
            out.add(method if method is not None else TOP)
        if names is None and sc.opaque:
            out.add(TOP)
        return frozenset(out) if out else _TOPS
