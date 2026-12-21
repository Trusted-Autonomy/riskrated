"""Definitions, call sites and imports of one Python file, from the standard `ast` module.

Scoping follows Python: a bare name looks at the enclosing functions (their parameters, local
assignments and nested `def`/`class`), then the module, never at class bodies. A call whose
callee is a parameter or a local variable is dropped (`shadowed`): it calls whatever the caller
passed in, which no name can tell.

Calls in a decorator count as calls made where the decorated function is defined, and a bare
decorator (`@cache`) is a call to `cache`. Calls inside a lambda or comprehension belong to the
enclosing definition. Calls in a class body belong to the definition the class sits in.
"""

from __future__ import annotations

import ast
import builtins

from . import python_strings
from .facts import CallFact, ClassFact, DefFact, FileFacts, ImportFact, Receiver
from .model import MODULE_NAME, EntryTag

LANGUAGE = "python"
BUILTINS = frozenset(dir(builtins))
_ROUTE_ATTRS = frozenset(
    {"get", "post", "put", "delete", "patch", "head", "options", "route", "api_route",
     "websocket", "websocket_route"}
)
_COMMAND_ATTRS = frozenset({"command", "group", "task", "shared_task", "callback"})
_LITERALS = (ast.Constant, ast.JoinedStr, ast.List, ast.Dict, ast.Set, ast.Tuple,
             ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


class _Frame:
    __slots__ = ("kind", "qual", "def_qual", "class_qual", "self_name", "locals", "defs")

    def __init__(
        self, kind: str, qual: str, def_qual: str, class_qual: str | None,
        self_name: str | None, local_names: set[str], defs: dict[str, str],
    ) -> None:
        self.kind = kind  # module | class | func | lambda
        self.qual = qual
        self.def_qual = def_qual
        self.class_qual = class_qual
        self.self_name = self_name
        self.locals = local_names
        self.defs = defs  # name -> qualname of a def or class bound directly in this scope


def _shallow(body: list[ast.stmt]) -> list[ast.AST]:
    """Every node of a scope's body that belongs to that scope: nested function, class and
    lambda bodies are not entered (their own name is yielded, not what is inside)."""
    out: list[ast.AST] = []
    stack: list[ast.AST] = list(body)
    while stack:
        node = stack.pop()
        out.append(node)
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            stack.extend(node.decorator_list)
            continue
        if isinstance(node, ast.Lambda):
            continue
        stack.extend(ast.iter_child_nodes(node))
    return out


def _scope_names(
    nodes: list[ast.AST], prefix: str, params: set[str]
) -> tuple[set[str], dict[str, str]]:
    local_names = set(params)
    defs: dict[str, str] = {}
    globals_: set[str] = set()
    for node in nodes:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            defs[node.name] = f"{prefix}{node.name}"
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store | ast.Del):
            local_names.add(node.id)
        elif isinstance(node, ast.Global | ast.Nonlocal):
            globals_.update(node.names)
    local_names -= set(defs)
    local_names -= globals_
    return local_names, defs


def _params(args: ast.arguments) -> list[str]:
    names = [a.arg for a in (*args.posonlyargs, *args.args, *args.kwonlyargs)]
    if args.vararg:
        names.append(args.vararg.arg)
    if args.kwarg:
        names.append(args.kwarg.arg)
    return names


def _chain(node: ast.expr) -> tuple[str, ...] | None:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return tuple(reversed(parts))
    return None


class _Extractor(ast.NodeVisitor):
    def __init__(self, tree: ast.Module, path: str, source: str) -> None:
        self.facts = FileFacts(path, LANGUAGE, source.count("\n") + 1)
        self.frames: list[_Frame] = []
        self.module_entry: list[EntryTag] = []
        nodes = _shallow(tree.body)
        local_names, defs = _scope_names(nodes, "", set())
        self.facts.top_level = dict(defs)
        self.frames.append(_Frame("module", "", MODULE_NAME, None, None, local_names, defs))
        for node in tree.body:
            if (isinstance(node, ast.If) and isinstance(node.test, ast.Compare)
                    and isinstance(node.test.left, ast.Name) and node.test.left.id == "__name__"):
                self.facts.has_main_guard = True
        self.visit_body(tree.body)

    # --- helpers ---------------------------------------------------------------------------------

    @property
    def top(self) -> _Frame:
        return self.frames[-1]

    def visit_body(self, body: list[ast.stmt]) -> None:
        for stmt in body:
            self.visit(stmt)

    def _self_frame(self) -> _Frame | None:
        for frame in reversed(self.frames):
            if frame.self_name is not None:
                return frame
        return None

    def _lookup(self, name: str) -> tuple[str | None, bool]:
        """(qualname a lexical scope binds `name` to, whether a local variable hides it)."""
        for frame in reversed(self.frames):
            if frame.kind == "class":
                continue
            if name in frame.defs:
                return frame.defs[name], False
            if name in frame.locals:
                return None, True
        return None, False

    def _emit(self, node: ast.expr, name: str, receiver: Receiver | None, line: int, col: int,
              self_class: str | None = None) -> None:
        bound, shadowed = (None, False)
        if receiver is None:
            bound, shadowed = self._lookup(name)
        self.facts.calls.append(CallFact(
            self.top.def_qual, line, col, name, receiver, False, bound, shadowed, self_class,
        ))

    def _callee(self, func: ast.expr) -> None:
        if isinstance(func, ast.Name):
            self._emit(func, func.id, None, func.lineno, func.col_offset)
            return
        if not isinstance(func, ast.Attribute):
            return
        line = func.end_lineno or func.lineno
        col = (func.end_col_offset or 0) - len(func.attr)
        recv = func.value
        if isinstance(recv, _LITERALS):
            dropped = self.facts.dropped
            dropped["literal-receiver"] = dropped.get("literal-receiver", 0) + 1
            return
        sf = self._self_frame()
        if isinstance(recv, ast.Name) and sf is not None and recv.id == sf.self_name:
            self._emit(func, func.attr, Receiver("self"), line, col, sf.class_qual)
            return
        if (isinstance(recv, ast.Call) and isinstance(recv.func, ast.Name)
                and recv.func.id == "super" and sf is not None):
            self._emit(func, func.attr, Receiver("super"), line, col, sf.class_qual)
            return
        chain = _chain(recv)
        if chain is not None:
            # a local variable, a parameter or `self.attr` at the root is an unknown object
            _, root_shadowed = self._lookup(chain[0])
            if root_shadowed or (sf is not None and chain[0] == sf.self_name):
                self._emit(func, func.attr, Receiver("other"), line, col)
            else:
                self._emit(func, func.attr, Receiver("chain", chain), line, col)
            return
        self._emit(func, func.attr, Receiver("other"), line, col)

    # --- visitors --------------------------------------------------------------------------------

    def visit_Call(self, node: ast.Call) -> None:
        self._callee(node.func)
        self.generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.asname:
                self.facts.imports.append(ImportFact(alias.asname, alias.name))
            else:
                root = alias.name.split(".")[0]  # `import a.b.c` binds `a`; `a.b.c` is a chain walk
                self.facts.imports.append(ImportFact(root, root))

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        for alias in node.names:
            if alias.name == "*":
                self.facts.imports.append(ImportFact("", module, None, node.level, star=True))
            else:
                self.facts.imports.append(ImportFact(
                    alias.asname or alias.name, module, alias.name, node.level
                ))

    def _decorators(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[EntryTag]:
        tags: list[EntryTag] = []
        for dec in node.decorator_list:
            target = dec.func if isinstance(dec, ast.Call) else dec
            if isinstance(target, ast.Attribute):
                kind = None
                if target.attr in _ROUTE_ATTRS and isinstance(dec, ast.Call):
                    kind = "route-decorator"
                elif target.attr in _COMMAND_ATTRS:
                    kind = "command-decorator"
                if kind:
                    tags.append(EntryTag(kind, "@" + ast.unparse(dec)[:80], False))
            elif isinstance(target, ast.Name) and target.id in ("shared_task",):
                tags.append(EntryTag("command-decorator", "@" + ast.unparse(dec)[:80], False))
        return tags

    def _visit_decorators(
        self, node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef
    ) -> None:
        for dec in node.decorator_list:
            if isinstance(dec, ast.Call):
                self.visit(dec)
            else:
                self._callee(dec)
                self.generic_visit(dec)

    def _function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self._visit_decorators(node)
        for default in (*node.args.defaults, *(d for d in node.args.kw_defaults if d)):
            self.visit(default)
        outer = self.top
        in_class = outer.kind == "class"
        prefix = f"{outer.qual}." if outer.qual else ""
        qual = f"{prefix}{node.name}"
        parent = outer.def_qual if outer.def_qual != MODULE_NAME else None
        static = any(isinstance(d, ast.Name) and d.id == "staticmethod"
                     for d in node.decorator_list)
        params = _params(node.args)
        first = params[0] if params and in_class and not static else None
        body_nodes = _shallow(node.body)
        local_names, defs = _scope_names(body_nodes, f"{qual}.", set(params))
        self_frame = self._self_frame()
        self_name = first
        class_qual = outer.qual if in_class else (self_frame.class_qual if self_frame else None)
        if self_name is None and self_frame is not None:
            self_name = self_frame.self_name  # a closure inside a method still sees `self`
            local_names.discard(self_name or "")
        elif self_name is not None:
            local_names.discard(self_name)
        first_line = min([node.lineno, *(d.lineno for d in node.decorator_list)])
        kind = "method" if in_class else "function"
        if in_class and node.name == "__init__":
            kind = "constructor"
        d = DefFact(
            qual, node.name, kind, first_line, node.end_lineno or node.lineno, node.lineno,
            node.col_offset + (len("async def ") if isinstance(node, ast.AsyncFunctionDef)
                               else len("def ")),
            outer.qual if in_class else None, parent, self._decorators(node),
        )
        self.facts.defs.append(d)
        if in_class:
            self.facts.classes[outer.qual].methods[node.name] = qual
        self.frames.append(_Frame("func", qual, qual, class_qual, self_name, local_names, defs))
        self.visit_body(node.body)
        self.frames.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._function(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._visit_decorators(node)
        for base in (*node.bases, *(k.value for k in node.keywords)):
            self.visit(base)
        outer = self.top
        prefix = f"{outer.qual}." if outer.qual else ""
        qual = f"{prefix}{node.name}"
        bases = [c for b in node.bases if (c := _chain(b)) is not None]
        self.facts.classes[qual] = ClassFact(qual, node.name, bases)
        body_nodes = _shallow(node.body)
        local_names, defs = _scope_names(body_nodes, f"{qual}.", set())
        self.frames.append(_Frame("class", qual, outer.def_qual, qual, None, local_names, defs))
        self.visit_body(node.body)
        self.frames.pop()

    def visit_Lambda(self, node: ast.Lambda) -> None:
        for default in (*node.args.defaults, *(d for d in node.args.kw_defaults if d)):
            self.visit(default)
        outer = self.top
        sf = self._self_frame()
        names = set(_params(node.args))
        self.frames.append(_Frame(
            "lambda", outer.qual, outer.def_qual, sf.class_qual if sf else None,
            sf.self_name if sf else None, names - {sf.self_name if sf and sf.self_name else ""}, {},
        ))
        self.visit(node.body)
        self.frames.pop()


def extract(source: str, path: str) -> FileFacts:
    """Facts of one file. Raises `SyntaxError` (or `ValueError` for NUL bytes) on bad source."""
    tree = ast.parse(source)
    ex = _Extractor(tree, path, source)
    ex.facts.strings, ex.facts.dynamic = python_strings.collect(tree)
    return ex.facts
