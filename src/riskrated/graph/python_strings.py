"""Python backend of `strings.py`: scopes, tables, call arguments and dynamic call sites of a file.

A second pass over the `ast` tree that `python_facts` already read. It finds:

* the lexical scopes (module, class, function, lambda, comprehension) with their parameters,
  annotations, defaults and every assignment to each name (flow-insensitive: all of them count);
* type aliases (`Kind = Literal["a", "b"]`, `type Kind = ...`);
* names a statement changes in place (`T[k] = v`, `T.update(...)`);
* the arguments of every call, keyed by the position of the callee name (the key `CallFact` has);
* dynamic call sites: `importlib.import_module(x)`, `__import__(x)`, `getattr(o, n)`,
  `globals()[n]`, `eval`, `exec`, and `T[k](...)` / `T.get(k)(...)`.

A site whose target string is a literal is kept with `literal` set: it makes a `string-table` edge
but is not reported as an unresolved dynamic call.
"""

from __future__ import annotations

import ast
from collections.abc import Callable

from .facts import DynamicFact
from .strings import (
    ENUM_BASES,
    Alt,
    CallArgs,
    ClassRef,
    Elem,
    FileStrings,
    Get,
    ImportMod,
    Lit,
    MapE,
    Name,
    Other,
    Part,
    Scope,
    SeqE,
    SExpr,
    Sub,
    ThisModule,
    Unknown,
    View,
)

TEXT_LIMIT = 120
_MUTATORS = frozenset({
    "update", "append", "extend", "add", "setdefault", "pop", "popitem", "insert", "remove",
    "clear", "discard", "sort", "reverse", "__setitem__",
})
_TRANSPARENT = frozenset({"list", "tuple", "sorted", "set", "frozenset", "reversed", "dict"})
_PLAIN_TYPES = frozenset({"str", "int", "float", "bool", "bytes", "object", "Any", "None"})
_MODULE_NAME = "<module>"


def bounded(text: str) -> str:
    one = " ".join(text.split())
    return one if len(one) <= TEXT_LIMIT else one[: TEXT_LIMIT - 3] + "..."


def _chain(node: ast.expr) -> tuple[str, ...] | None:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return tuple(reversed(parts))
    return None


def _last(node: ast.expr) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _is_str(node: ast.expr | None) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def callee_pos(call: ast.Call) -> tuple[int, int] | None:
    """(line, col) `python_facts` gives the `CallFact` of this call, or None if it has none."""
    func = call.func
    if isinstance(func, ast.Name):
        return func.lineno, func.col_offset
    if isinstance(func, ast.Attribute):
        return func.end_lineno or func.lineno, (func.end_col_offset or 0) - len(func.attr)
    return None


class _Collector(ast.NodeVisitor):
    def __init__(self, tree: ast.Module) -> None:
        self.fs = FileStrings()
        self.dynamic: list[DynamicFact] = []
        module = Scope("", "module", None, line=1)
        self.fs.scopes[""] = module
        self.scope = module  # where names are bound
        self.func_scope = module  # nearest non-class scope: parent of what is created inside
        self.classes: list[str] = []  # qualified names of the class bodies being read
        self.selfs: list[tuple[str | None, str | None]] = []  # (self name, class qual)
        self.globals: list[set[str]] = []
        for stmt in tree.body:
            self.visit(stmt)

    # --- expressions -----------------------------------------------------------------------------

    def _self(self) -> tuple[str | None, str | None]:
        return self.selfs[-1] if self.selfs else (None, None)

    def _dotted(self, chain: tuple[str, ...]) -> str | None:
        name, cls = self._self()
        if name is not None and chain[0] == name:
            return f"{cls}.{'.'.join(chain[1:])}" if cls and len(chain) > 1 else None
        return ".".join(chain)

    def conv(self, n: ast.expr | None) -> SExpr:  # noqa: C901 - one case per node type
        if n is None:
            return Unknown()
        if isinstance(n, ast.Constant):
            return Lit(n.value) if isinstance(n.value, str) else Other()
        if isinstance(n, ast.Name):
            name, cls = self._self()
            if n.id == name:
                return ClassRef(cls) if cls else Unknown()
            return Name(n.id)
        if isinstance(n, ast.Attribute):
            chain = _chain(n)
            if chain is not None:
                dotted = self._dotted(chain)
                return Name(dotted) if dotted else Unknown()
            if n.attr == "value":
                return self.conv(n.value)
            return Unknown()
        if isinstance(n, ast.Subscript):
            return self._subscript(n)
        if isinstance(n, ast.Dict):
            return MapE(tuple((self.conv(k) if k is not None else None, self.conv(v))
                              for k, v in zip(n.keys, n.values, strict=True)))
        if isinstance(n, ast.List | ast.Tuple | ast.Set):
            return SeqE(tuple(Unknown() if isinstance(e, ast.Starred) else self.conv(e)
                              for e in n.elts))
        if isinstance(n, ast.IfExp):
            return Alt((self.conv(n.body), self.conv(n.orelse)))
        if isinstance(n, ast.BoolOp):
            return Alt(tuple(self.conv(v) for v in n.values))
        if isinstance(n, ast.NamedExpr | ast.Await):
            return self.conv(n.value)
        if isinstance(n, ast.Call):
            return self._call_expr(n)
        return Unknown()

    def _subscript(self, n: ast.Subscript) -> SExpr:
        chain = _chain(n.value)
        if chain == ("sys", "modules") and isinstance(n.slice, ast.Name) \
                and n.slice.id == "__name__":
            return ThisModule()
        if isinstance(n.slice, ast.Slice | ast.Tuple):
            return Unknown()
        return Sub(self.conv(n.value), self.conv(n.slice))

    def _call_expr(self, n: ast.Call) -> SExpr:
        func = n.func
        args = n.args
        plain = not any(isinstance(a, ast.Starred) for a in args) \
            and all(k.arg is not None for k in n.keywords)
        if isinstance(func, ast.Attribute) and plain:
            recv = self.conv(func.value)
            if func.attr == "get" and 1 <= len(args) <= 2 and not n.keywords:
                return Get(recv, self.conv(args[0]), self.conv(args[1]) if len(args) == 2
                           else None)
            if func.attr in ("keys", "values", "items") and not args and not n.keywords:
                return View(recv, func.attr)
        name = _last(func)
        if name in ("import_module", "__import__") and args and plain:
            return ImportMod(self.conv(args[0]), head=name == "__import__"
                             and len(args) < 4 and not n.keywords)
        if isinstance(func, ast.Name) and plain:
            if func.id in _TRANSPARENT and len(args) == 1:
                return self.conv(args[0])
            if func.id == "dict" and not args and n.keywords:
                return MapE(tuple((Lit(str(k.arg)), self.conv(k.value)) for k in n.keywords))
        return Unknown()

    def ann(self, n: ast.expr | None) -> SExpr:
        """A type annotation read as the strings it allows (`Literal[...]`, aliases, Enums)."""
        if n is None:
            return Unknown()
        if isinstance(n, ast.Constant):
            if n.value is None:
                return Other()
            if isinstance(n.value, str) and n.value.isidentifier():
                return Name(n.value, types=True)
            return Unknown()
        if isinstance(n, ast.Name):
            return Unknown() if n.id in _PLAIN_TYPES else Name(n.id, types=True)
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.BitOr):
            return Alt((self.ann(n.left), self.ann(n.right)))
        if isinstance(n, ast.Subscript):
            head = _last(n.value)
            inner = n.slice
            items = list(inner.elts) if isinstance(inner, ast.Tuple) else [inner]
            if head == "Literal":
                return Alt(tuple(
                    Lit(e.value) if isinstance(e, ast.Constant) and isinstance(e.value, str)
                    else Other() if isinstance(e, ast.Constant) else self.ann(e)
                    for e in items
                ))
            if head in ("Optional", "Annotated") and items:
                return self.ann(items[0])
            if head == "Union":
                return Alt(tuple(self.ann(e) for e in items))
        return Unknown()

    # --- binding ---------------------------------------------------------------------------------

    def _bind_name(self, name: str, expr: SExpr | None, line: int) -> None:
        if self.globals and name in self.globals[-1]:
            self.fs.mutated.add(name)
            return
        if expr is None:
            self.scope.opaque.add(name)
        else:
            self.scope.assigns.setdefault(name, []).append((expr, line))

    def _bind(self, target: ast.expr, expr: SExpr | None, line: int) -> None:
        if isinstance(target, ast.Name):
            self._bind_name(target.id, expr, line)
        elif isinstance(target, ast.Tuple | ast.List):
            elts = target.elts
            starred = any(isinstance(e, ast.Starred) for e in elts)
            for i, e in enumerate(elts):
                if isinstance(e, ast.Starred):
                    self._bind(e.value, None, line)
                    continue
                if expr is None or starred:
                    sub: SExpr | None = None
                elif isinstance(expr, SeqE) and len(expr.items) == len(elts):
                    sub = expr.items[i]
                else:
                    sub = Part(expr, i)
                self._bind(e, sub, line)
        elif isinstance(target, ast.Starred):
            self._bind(target.value, None, line)
        else:
            self._mutated(target)

    def _mutated(self, target: ast.expr) -> None:
        """A store through `target` (`T[k] = v`, `a.b = v`) or a call that changes it in place."""
        node = target
        while isinstance(node, ast.Subscript):
            node = node.value
        chain = _chain(node)
        if chain is not None:
            dotted = self._dotted(chain)
            if dotted:
                self.fs.mutated.add(dotted)

    # --- statements ------------------------------------------------------------------------------

    def visit_Assign(self, node: ast.Assign) -> None:
        self.visit(node.value)
        expr = self.conv(node.value)
        for target in node.targets:
            self._bind(target, expr, node.lineno)
            if isinstance(target, ast.Name) and self.scope.kind == "module":
                self._type_alias(target.id, node.value)
            if not isinstance(target, ast.Name):
                self.visit(target)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self.visit(node.value)
            self._bind(node.target, self.conv(node.value), node.lineno)
            if isinstance(node.target, ast.Name) and self.scope.kind == "module" \
                    and _last(node.annotation) == "TypeAlias":
                self.fs.types.setdefault(node.target.id, []).append(self.ann(node.value))
            elif isinstance(node.target, ast.Name) and self.scope.kind == "module":
                self._type_alias(node.target.id, node.value)
        if not isinstance(node.target, ast.Name):
            self.visit(node.target)

    def _type_alias(self, name: str, value: ast.expr) -> None:
        if isinstance(value, ast.Subscript) and _last(value.value) in ("Literal", "Union",
                                                                        "Optional"):
            self.fs.types.setdefault(name, []).append(self.ann(value))

    def visit_TypeAlias(self, node: ast.stmt) -> None:  # `type Kind = Literal[...]`, 3.12+
        name = getattr(node, "name", None)
        value = getattr(node, "value", None)
        if isinstance(name, ast.Name) and isinstance(value, ast.expr):
            self.fs.types.setdefault(name.id, []).append(self.ann(value))

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        self.visit(node.value)
        if isinstance(node.target, ast.Name):
            self.scope.opaque.add(node.target.id)
            self.fs.mutated.add(node.target.id)
        else:
            self._mutated(node.target)
            self.visit(node.target)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self.visit(node.value)
        self._bind(node.target, self.conv(node.value), node.lineno)

    def visit_For(self, node: ast.For) -> None:
        self.visit(node.iter)
        self._bind(node.target, Elem(self.conv(node.iter)), node.lineno)
        for stmt in (*node.body, *node.orelse):
            self.visit(stmt)

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self.visit_For(node)  # type: ignore[arg-type]

    def visit_With(self, node: ast.With) -> None:
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars is not None:
                self._bind(item.optional_vars, None, node.lineno)
        for stmt in node.body:
            self.visit(stmt)

    def visit_AsyncWith(self, node: ast.AsyncWith) -> None:
        self.visit_With(node)  # type: ignore[arg-type]

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.name:
            self.scope.opaque.add(node.name)
        self.generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        if self.scope.kind != "module":
            for alias in node.names:
                self.scope.opaque.add(alias.asname or alias.name.split(".")[0])

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if self.scope.kind != "module":
            for alias in node.names:
                self.scope.opaque.add(alias.asname or alias.name)

    def visit_Global(self, node: ast.Global) -> None:
        if self.globals:
            self.globals[-1].update(node.names)

    def visit_Nonlocal(self, node: ast.Nonlocal) -> None:
        self.scope.opaque.update(node.names)

    def visit_Delete(self, node: ast.Delete) -> None:
        for target in node.targets:
            if isinstance(target, ast.Subscript | ast.Attribute):
                self._mutated(target)

    def visit_MatchAs(self, node: ast.AST) -> None:
        name = getattr(node, "name", None)
        if isinstance(name, str):
            self.scope.opaque.add(name)
        self.generic_visit(node)

    visit_MatchStar = visit_MatchAs  # noqa: N815

    def visit_MatchMapping(self, node: ast.AST) -> None:
        rest = getattr(node, "rest", None)
        if isinstance(rest, str):
            self.scope.opaque.add(rest)
        self.generic_visit(node)

    # --- scopes ----------------------------------------------------------------------------------

    def _function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        for dec in node.decorator_list:
            self.visit(dec)
        for default in (*node.args.defaults, *(d for d in node.args.kw_defaults if d)):
            self.visit(default)
        if self.scope.kind != "module":
            self.scope.opaque.add(node.name)
        in_class = self.scope.kind == "class"
        static = any(isinstance(d, ast.Name) and d.id == "staticmethod"
                     for d in node.decorator_list)
        a = node.args
        positional = [*a.posonlyargs, *a.args]
        self_arg = positional[0] if positional and in_class and not static else None
        if self_arg is not None:
            positional = positional[1:]
        key = f"def {node.lineno}:{node.col_offset}"
        prefix = "async def " if isinstance(node, ast.AsyncFunctionDef) else "def "
        sc = Scope(key, "func", self.func_scope.key,
                   (node.lineno, node.col_offset + len(prefix)), line=node.lineno)
        sc.pos = [p.arg for p in positional]
        for arg in (*positional, *a.kwonlyargs):
            sc.params.add(arg.arg)
            if arg.annotation is not None:
                sc.annotations[arg.arg] = self.ann(arg.annotation)
                sc.ann_lines[arg.arg] = arg.annotation.lineno
        for rest in (a.vararg, a.kwarg):
            if rest is not None:
                sc.params.add(rest.arg)
                sc.varparams.add(rest.arg)
        for arg, default in zip(reversed(positional), reversed(a.defaults), strict=False):
            sc.defaults[arg.arg] = self.conv(default)
        for arg, kw_default in zip(a.kwonlyargs, a.kw_defaults, strict=True):
            if kw_default is not None:
                sc.defaults[arg.arg] = self.conv(kw_default)
        self.fs.scopes[key] = sc
        cls_qual = self.classes[-1] if in_class and self.classes else None
        if in_class:
            self_name, self_cls = (self_arg.arg if self_arg else None), cls_qual
        else:
            self_name, self_cls = self._self() if self.selfs else (None, None)
        outer, outer_func = self.scope, self.func_scope
        self.scope = self.func_scope = sc
        self.selfs.append((self_name, self_cls))
        self.globals.append(set())
        for stmt in node.body:
            self.visit(stmt)
        self.globals.pop()
        self.selfs.pop()
        self.scope, self.func_scope = outer, outer_func

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._function(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for dec in node.decorator_list:
            self.visit(dec)
        for base in (*node.bases, *(k.value for k in node.keywords)):
            self.visit(base)
        static = self.func_scope.kind == "module"
        outer_qual = self.classes[-1] if self.classes else None
        qual = f"{outer_qual}.{node.name}" if outer_qual else node.name
        key = f"class {qual}" if static else f"class @{node.lineno}:{node.col_offset}"
        sc = Scope(key, "class", self.func_scope.key, line=node.lineno)
        sc.is_enum = any((_last(b) in ENUM_BASES) for b in node.bases)
        self.fs.scopes[key] = sc
        if self.scope.kind != "module":
            self.scope.opaque.add(node.name)
        outer = self.scope
        self.scope = sc
        self.classes.append(qual if static else "")
        for stmt in node.body:
            self.visit(stmt)
        self.classes.pop()
        self.scope = outer

    def _anon(self, node: ast.AST, params: set[str]) -> Scope:
        key = f"anon {getattr(node, 'lineno', 0)}:{getattr(node, 'col_offset', 0)}"
        sc = Scope(key, "anon", self.func_scope.key, line=getattr(node, "lineno", 0))
        sc.params = set(params)
        sc.varparams = set(params)
        self.fs.scopes[key] = sc
        return sc

    def visit_Lambda(self, node: ast.Lambda) -> None:
        for default in (*node.args.defaults, *(d for d in node.args.kw_defaults if d)):
            self.visit(default)
        a = node.args
        names = {x.arg for x in (*a.posonlyargs, *a.args, *a.kwonlyargs)}
        names.update(x.arg for x in (a.vararg, a.kwarg) if x is not None)
        sc = self._anon(node, names)
        self._enter(sc, lambda: self.visit(node.body))

    def _enter(self, sc: Scope, run: Callable[[], None]) -> None:
        outer, outer_func = self.scope, self.func_scope
        self.scope = self.func_scope = sc
        run()
        self.scope, self.func_scope = outer, outer_func

    def _comprehension(self, node: ast.ListComp | ast.SetComp | ast.GeneratorExp
                       | ast.DictComp) -> None:
        sc = self._anon(node, set())

        def run() -> None:
            for gen in node.generators:
                self.visit(gen.iter)
                self._bind(gen.target, Elem(self.conv(gen.iter)), node.lineno)
                for cond in gen.ifs:
                    self.visit(cond)
            if isinstance(node, ast.DictComp):
                self.visit(node.key)
                self.visit(node.value)
            else:
                self.visit(node.elt)

        self._enter(sc, run)

    def visit_ListComp(self, node: ast.ListComp) -> None:
        self._comprehension(node)

    def visit_SetComp(self, node: ast.SetComp) -> None:
        self._comprehension(node)

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
        self._comprehension(node)

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self._comprehension(node)

    # --- calls and dynamic sites -----------------------------------------------------------------

    def _site(self, node: ast.expr, kind: str, arg: SExpr | None, base: SExpr | None,
              literal: bool = False) -> None:
        self.dynamic.append(DynamicFact(
            node.lineno, node.col_offset, kind, bounded(ast.unparse(node)), self.scope.key,
            arg, base, literal,
        ))

    def visit_Call(self, node: ast.Call) -> None:
        self._register_args(node)
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr in _MUTATORS:
            self._mutated(func.value)
        self._dynamic_call(node)
        self.generic_visit(node)

    def _register_args(self, node: ast.Call) -> None:
        pos = callee_pos(node)
        if pos is None:
            return
        star = any(isinstance(a, ast.Starred) for a in node.args) \
            or any(k.arg is None for k in node.keywords)
        self.fs.call_args[pos] = CallArgs(
            self.scope.key,
            tuple(self.conv(a) for a in node.args if not isinstance(a, ast.Starred)),
            tuple((k.arg, self.conv(k.value)) for k in node.keywords if k.arg is not None),
            star,
        )

    def _first_arg(self, node: ast.Call, keyword: str, index: int = 0) -> ast.expr | None:
        if any(isinstance(a, ast.Starred) for a in node.args):
            return None
        if len(node.args) > index:
            return node.args[index]
        for k in node.keywords:
            if k.arg == keyword:
                return k.value
        return None

    def _dynamic_call(self, node: ast.Call) -> None:
        func = node.func
        name = _last(func)
        if name == "import_module" or (isinstance(func, ast.Name) and func.id == "__import__"):
            kind = "import-module" if name == "import_module" else "dunder-import"
            arg = self._first_arg(node, "name")
            if arg is not None:
                self._site(node, kind, self.conv(arg), None, _is_str(arg))
            elif name == "import_module" or node.args or node.keywords:
                self._site(node, kind, Unknown(), None)
            return
        if isinstance(func, ast.Name) and func.id == "getattr" and len(node.args) >= 2 \
                and not any(isinstance(a, ast.Starred) for a in node.args):
            self._site(node, "getattr", self.conv(node.args[1]), self.conv(node.args[0]),
                       _is_str(node.args[1]))
            return
        if isinstance(func, ast.Name) and func.id in ("eval", "exec") and node.args \
                and not _is_str(node.args[0]):
            self._site(node, func.id, None, None)
            return
        if isinstance(func, ast.Attribute) and func.attr == "get" \
                and _is_globals(func.value) and node.args:
            self._site(node, "globals-subscript", self.conv(node.args[0]), ThisModule(),
                       _is_str(node.args[0]))
            return
        callee = func
        if isinstance(callee, ast.Subscript) and not _is_globals(callee.value):
            if not isinstance(callee.slice, ast.Constant | ast.Slice | ast.Tuple):
                self._site(node, "subscript-call", self.conv(callee.slice),
                           self.conv(callee.value))
        elif (isinstance(callee, ast.Call) and isinstance(callee.func, ast.Attribute)
              and callee.func.attr == "get" and 1 <= len(callee.args) <= 2
              and not _is_globals(callee.func.value)
              and not isinstance(callee.args[0], ast.Constant)):
            self._site(node, "subscript-call", self.conv(callee.args[0]),
                       self.conv(callee.func.value))

    def visit_Subscript(self, node: ast.Subscript) -> None:
        if _is_globals(node.value) and not isinstance(node.slice, ast.Slice) \
                and isinstance(node.ctx, ast.Load):
            self._site(node, "globals-subscript", self.conv(node.slice), ThisModule(),
                       _is_str(node.slice))
        self.generic_visit(node)


def _is_globals(node: ast.expr) -> bool:
    return (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
            and node.func.id == "globals" and not node.args)


def collect(tree: ast.Module) -> tuple[FileStrings, list[DynamicFact]]:
    """Scopes, tables, call arguments and dynamic sites of one parsed Python file."""
    c = _Collector(tree)
    return c.fs, c.dynamic
