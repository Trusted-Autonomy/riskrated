"""A read-only index of the Python files of a project, built with `ast` only.

Nothing is imported or executed. A file that cannot be read or parsed is recorded in
`ProjectIndex.failures` (the caller reports it and fails closed); it is never skipped silently.

The index answers: which symbols (functions, classes, methods, module-level names) does a file
define, what does a name inside a given function resolve to through the file's imports, and
(`facts`) which calls, references, HTTP requests and patches does a function contain.
Resolution is syntactic: dynamic dispatch, `getattr`, decorators that wrap and `import_module`
are not followed (docs/how-it-maps-tests.md lists the limits).
"""

from __future__ import annotations

import ast
import hashlib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from riskrated.mapping.model import Symbol
from riskrated.mapping.sanitize import clean, exception_line

EXCLUDE_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".riskrated",
        ".tox",
        ".eggs",
        "build",
        "dist",
        "site-packages",
    }
)
HTTP_METHODS = frozenset({"get", "post", "put", "delete", "patch", "head", "options"})


@dataclass(frozen=True, slots=True)
class Binding:
    kind: str  # "import" | "from"
    module: str  # dotted module (may be "" for `from . import x`)
    name: str | None  # imported member for "from"
    level: int  # relative-import level (0 = absolute)


@dataclass(frozen=True, slots=True)
class Target:
    kind: str  # "module" | "symbol"
    path: str  # module: file or directory; symbol: file
    qual: str = ""

    def symbol(self) -> Symbol:
        return (self.path, self.qual)


@dataclass(slots=True)
class DefInfo:
    qual: str
    kind: str  # "function" | "class"
    start: int  # first decorator line (or the def line)
    lineno: int
    end: int
    stmt_lines: frozenset[int]  # lines on which statements of the body start
    node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef


@dataclass(slots=True)
class FileInfo:
    path: str
    sha256: str
    tree: ast.Module
    is_source: bool
    defs: dict[str, DefInfo] = field(default_factory=dict)
    module_assigns: dict[str, ast.expr] = field(default_factory=dict)
    imports: dict[str, Binding] = field(default_factory=dict)
    star_imports: list[Binding] = field(default_factory=list)
    module_imports: list[Binding] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class CallFact:
    target: Symbol
    line: int
    is_class: bool
    framework: bool  # reached through Depends(...)/Security(...), i.e. called by the framework
    detail: str


@dataclass(frozen=True, slots=True)
class RequestFact:
    method: str | None
    segments: tuple[str | None, ...]  # None = wildcard segment
    text: str
    line: int


@dataclass(frozen=True, slots=True)
class PatchFact:
    target: Symbol | None
    dotted: str
    line: int


@dataclass(slots=True)
class FuncFacts:
    calls: list[CallFact] = field(default_factory=list)
    refs: list[tuple[Symbol, int]] = field(default_factory=list)
    requests: list[RequestFact] = field(default_factory=list)
    patches: list[PatchFact] = field(default_factory=list)
    imports: list[tuple[Target, int]] = field(default_factory=list)  # function-local imports
    nested: list[Symbol] = field(default_factory=list)


def chain_of(expr: ast.AST) -> list[str] | None:
    """`a.b.c` -> ['a', 'b', 'c']; None unless the base is a plain name."""
    parts: list[str] = []
    while isinstance(expr, ast.Attribute):
        parts.append(expr.attr)
        expr = expr.value
    if isinstance(expr, ast.Name):
        parts.append(expr.id)
        return parts[::-1]
    return None


def _stmt_lines(nodes: list[ast.stmt]) -> frozenset[int]:
    lines: set[int] = set()
    for top in nodes:
        for node in ast.walk(top):
            if isinstance(node, ast.stmt):
                lines.add(node.lineno)
    return frozenset(lines)


class ProjectIndex:
    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self.files: dict[str, FileInfo] = {}
        self.failures: list[tuple[str, str]] = []
        self.source_roots: tuple[str, ...] = ()
        self._import_roots: list[str] = []
        self._dirs: set[str] = set()
        self._facts: dict[Symbol, FuncFacts] = {}
        self._module_facts: dict[str, FuncFacts] = {}
        self._attempted: set[str] = set()

    # ------------------------------------------------------------------ building

    def add_file(self, rel: str, *, is_source: bool) -> FileInfo | None:
        """Parse one file (idempotent). Failures go to `failures`, the file stays absent."""
        if rel in self.files:
            if is_source:
                self.files[rel].is_source = True
            return self.files[rel]
        if rel in self._attempted:
            return None
        self._attempted.add(rel)
        path = self.root / rel
        try:
            raw = path.read_bytes()
            text = raw.decode("utf-8")
            tree = ast.parse(text, filename=rel)
        except (OSError, UnicodeDecodeError) as exc:
            self.failures.append((rel, f"cannot read: {exception_line(exc, {'root': self.root})}"))
            return None
        except (SyntaxError, ValueError) as exc:
            lineno = getattr(exc, "lineno", None)
            msg = clean(getattr(exc, "msg", str(exc)), {"root": self.root})
            self.failures.append(
                (rel, f"syntax error: {msg}" + (f" (line {lineno})" if lineno else ""))
            )
            return None
        info = FileInfo(rel, hashlib.sha256(raw).hexdigest(), tree, is_source)
        _collect_module(info)
        self.files[rel] = info
        return info

    def add_tree(self, rel_dir: str, *, is_source: bool) -> None:
        base = self.root / rel_dir if rel_dir not in ("", ".") else self.root
        if not base.is_dir():
            return
        for path in sorted(base.rglob("*.py")):
            rel_parts = path.relative_to(base).parts
            if any(part in EXCLUDE_DIRS for part in rel_parts[:-1]):
                continue
            self.add_file(path.relative_to(self.root).as_posix(), is_source=is_source)

    def finalize(self, source_roots: tuple[str, ...]) -> None:
        """Compute import roots and directories once all files are added."""
        self.source_roots = source_roots
        self._dirs = set()
        roots: set[str] = set()
        for rel in self.files:
            parent = str(PurePosixPath(rel).parent)
            while parent not in (".", ""):
                self._dirs.add(parent)
                parent = str(PurePosixPath(parent).parent)
            roots.add(self._sys_path_root(rel))
        ordered = list(source_roots) + sorted(r for r in roots if r not in source_roots)
        self._import_roots = ordered

    def _sys_path_root(self, rel: str) -> str:
        parent = PurePosixPath(rel).parent
        while str(parent) != "." and f"{parent}/__init__.py" in self.files:
            parent = parent.parent
        return "" if str(parent) == "." else str(parent)

    # ------------------------------------------------------------------ module resolution

    def _join(self, base: str, parts: list[str]) -> str:
        return "/".join(p for p in (base, *parts) if p)

    def _module_at(self, path: str) -> Target | None:
        if f"{path}.py" in self.files:
            return Target("module", f"{path}.py")
        if f"{path}/__init__.py" in self.files:
            return Target("module", f"{path}/__init__.py")
        if path in self._dirs:
            return Target("module", path)
        return None

    def resolve_module(self, dotted: str, level: int, from_file: str) -> Target | None:
        parts = [p for p in dotted.split(".") if p] if dotted else []
        if level > 0:
            base = PurePosixPath(from_file).parent
            for _ in range(level - 1):
                base = base.parent
            base_s = "" if str(base) == "." else str(base)
            return self._module_at(self._join(base_s, parts)) if parts else self._module_at(base_s)
        if not parts:
            return None
        for root in self._import_roots:
            found = self._module_at(self._join(root, parts))
            if found is not None:
                return found
        return None

    def lookup_in_module(self, mod: Target, name: str, depth: int = 0) -> Target | None:
        if mod.path.endswith(".py"):
            info = self.files.get(mod.path)
            if info is not None:
                if name in info.defs and "." not in name:
                    return Target("symbol", mod.path, name)
                if name in info.module_assigns:
                    return Target("symbol", mod.path, name)
                binding = info.imports.get(name)
                if binding is not None and depth < 6:
                    hit = self.resolve_binding(mod.path, binding, depth + 1)
                    if hit is not None:
                        return hit
                if depth < 6:
                    for star in info.star_imports:
                        star_mod = self.resolve_module(star.module, star.level, mod.path)
                        if star_mod is not None:
                            hit = self.lookup_in_module(star_mod, name, depth + 1)
                            if hit is not None:
                                return hit
            pkg_dir = (
                str(PurePosixPath(mod.path).parent) if mod.path.endswith("__init__.py") else None
            )
        else:
            pkg_dir = mod.path
        if pkg_dir is not None:
            pkg_dir = "" if pkg_dir == "." else pkg_dir
            return self._module_at(self._join(pkg_dir, [name]))
        return None

    def resolve_binding(self, from_file: str, binding: Binding, depth: int = 0) -> Target | None:
        mod = self.resolve_module(binding.module, binding.level, from_file)
        if binding.kind == "import":
            return mod
        if mod is None:
            return None
        assert binding.name is not None
        return self.lookup_in_module(mod, binding.name, depth)

    # ------------------------------------------------------------------ name resolution

    def resolve_chain(self, ctx: _Ctx, chain: list[str]) -> Target | None:
        local_type = ctx.local_types.get(chain[0])
        if local_type is not None:
            cur: Target | None = Target("symbol", local_type[0], local_type[1])
        else:
            cur = self._resolve_name(ctx, chain[0])
        for part in chain[1:]:
            if cur is None:
                return None
            if cur.kind == "module":
                cur = self.lookup_in_module(cur, part)
                continue
            info = self.files.get(cur.path)
            d = info.defs.get(cur.qual) if info else None
            if d is not None and d.kind == "class":
                cand = f"{cur.qual}.{part}"
                if info is not None and cand in info.defs:
                    cur = Target("symbol", cur.path, cand)
                    continue
            break
        return cur

    def _resolve_name(self, ctx: _Ctx, name: str) -> Target | None:
        binding = ctx.local_imports.get(name)
        if binding is None and name in ctx.shadow:
            return None
        info = self.files.get(ctx.file)
        if binding is None and info is not None:
            binding = info.imports.get(name)
            if binding is None:
                if name in info.defs and "." not in name:
                    return Target("symbol", ctx.file, name)
                if name in info.module_assigns:
                    return Target("symbol", ctx.file, name)
                return None
        if binding is None:
            return None
        return self.resolve_binding(ctx.file, binding)

    # ------------------------------------------------------------------ facts

    def facts(self, symbol: Symbol) -> FuncFacts | None:
        cached = self._facts.get(symbol)
        if cached is not None:
            return cached
        info = self.files.get(symbol[0])
        d = info.defs.get(symbol[1]) if info else None
        if info is None or d is None or d.kind != "function":
            return None
        out = _extract(self, info, [d.node], class_qual=_class_of(symbol[1], info), skip_defs=False)
        for qual, inner in info.defs.items():
            if qual.startswith(symbol[1] + ".") and inner.kind == "function":
                out.nested.append((info.path, qual))
        self._facts[symbol] = out
        return out

    def module_facts(self, path: str) -> FuncFacts:
        cached = self._module_facts.get(path)
        if cached is not None:
            return cached
        info = self.files[path]
        out = _extract(self, info, list(info.tree.body), class_qual=None, skip_defs=True)
        self._module_facts[path] = out
        return out


def _class_of(qual: str, info: FileInfo) -> str | None:
    parts = qual.split(".")
    for i in range(len(parts) - 1, 0, -1):
        cand = ".".join(parts[:i])
        d = info.defs.get(cand)
        if d is not None and d.kind == "class":
            return cand
    return None


# ---------------------------------------------------------------------------------------------
# Module collection
# ---------------------------------------------------------------------------------------------


def _bind_import(
    info: FileInfo, node: ast.stmt, into: dict[str, Binding], stars: list[Binding]
) -> None:
    if isinstance(node, ast.Import):
        for alias in node.names:
            if into is info.imports:  # module level only: kept for import-only links
                info.module_imports.append(Binding("import", alias.name, None, 0))
            if alias.asname:
                into[alias.asname] = Binding("import", alias.name, None, 0)
            else:
                top = alias.name.split(".")[0]
                into[top] = Binding("import", top, None, 0)
    elif isinstance(node, ast.ImportFrom):
        module = node.module or ""
        for alias in node.names:
            if alias.name == "*":
                stars.append(Binding("from", module, "*", node.level))
            else:
                into[alias.asname or alias.name] = Binding("from", module, alias.name, node.level)


def _collect_module(info: FileInfo) -> None:
    assigned_counts: dict[str, int] = {}

    def walk_body(body: list[ast.stmt], prefix: str, in_class: bool) -> None:
        for node in body:
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                qual = f"{prefix}{node.name}"
                first = min([node.lineno, *(d.lineno for d in node.decorator_list)])
                info.defs[qual] = DefInfo(
                    qual,
                    "function",
                    first,
                    node.lineno,
                    node.end_lineno or node.lineno,
                    _stmt_lines(node.body),
                    node,
                )
                walk_body(node.body, f"{qual}.", False)
            elif isinstance(node, ast.ClassDef):
                qual = f"{prefix}{node.name}"
                first = min([node.lineno, *(d.lineno for d in node.decorator_list)])
                info.defs[qual] = DefInfo(
                    qual,
                    "class",
                    first,
                    node.lineno,
                    node.end_lineno or node.lineno,
                    frozenset(),
                    node,
                )
                walk_body(node.body, f"{qual}.", True)
            elif prefix == "":
                if isinstance(node, ast.Import | ast.ImportFrom):
                    _bind_import(info, node, info.imports, info.star_imports)
                elif isinstance(node, ast.Assign):
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            assigned_counts[target.id] = assigned_counts.get(target.id, 0) + 1
                            info.module_assigns[target.id] = node.value
                elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                    if node.value is not None:
                        assigned_counts[node.target.id] = assigned_counts.get(node.target.id, 0) + 1
                        info.module_assigns[node.target.id] = node.value
                elif isinstance(node, ast.If | ast.Try | ast.With):
                    # imports/definitions under `if TYPE_CHECKING`, `try:` etc. still bind names
                    for sub in _sub_bodies(node):
                        walk_body(sub, prefix, in_class)
            if isinstance(node, ast.If | ast.Try) and prefix != "":
                for sub in _sub_bodies(node):
                    walk_body(sub, prefix, in_class)

    walk_body(info.tree.body, "", False)
    # a name assigned more than once is not a reliable constant
    for name, count in assigned_counts.items():
        if count > 1:
            info.module_assigns[name] = ast.Constant(value=None)
    # class stmt_lines = union of its member functions' statement lines
    for qual, d in info.defs.items():
        if d.kind == "class":
            lines: set[int] = set()
            for q2, d2 in info.defs.items():
                if q2.startswith(qual + ".") and d2.kind == "function":
                    lines |= d2.stmt_lines
            d.stmt_lines = frozenset(lines)


def _sub_bodies(node: ast.stmt) -> list[list[ast.stmt]]:
    out: list[list[ast.stmt]] = []
    if isinstance(node, ast.If):
        out += [node.body, node.orelse]
    elif isinstance(node, ast.Try):
        out += [node.body, node.orelse, node.finalbody]
        out += [h.body for h in node.handlers]
    elif isinstance(node, ast.With):
        out.append(node.body)
    return out


# ---------------------------------------------------------------------------------------------
# Fact extraction
# ---------------------------------------------------------------------------------------------


@dataclass(slots=True)
class _Ctx:
    file: str
    local_imports: dict[str, Binding] = field(default_factory=dict)
    local_types: dict[str, Symbol] = field(default_factory=dict)
    local_consts: dict[str, list[tuple[str, str | None]]] = field(default_factory=dict)
    shadow: set[str] = field(default_factory=set)


_PieceList = list[tuple[str, str | None]]  # ("lit", text) | ("wild", None)
_FRAMEWORK_WRAPPERS = frozenset({"Depends", "Security"})


def _params(node: ast.AST) -> set[str]:
    out: set[str] = set()
    if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
        a = node.args
        for arg in [*a.posonlyargs, *a.args, *a.kwonlyargs]:
            out.add(arg.arg)
        if a.vararg:
            out.add(a.vararg.arg)
        if a.kwarg:
            out.add(a.kwarg.arg)
    return out


def _extract(
    index: ProjectIndex,
    info: FileInfo,
    roots: list[ast.AST],
    *,
    class_qual: str | None,
    skip_defs: bool,
) -> FuncFacts:
    ctx = _Ctx(info.path)
    if not skip_defs:
        for root in roots:
            ctx.shadow |= _params(root)
            for node in ast.walk(root):
                if isinstance(node, ast.Import | ast.ImportFrom):
                    _bind_import(info, node, ctx.local_imports, [])
                if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                    ctx.shadow.add(node.id)
    # a locally bound name hides a module-level import of the same name unless re-imported
    out = FuncFacts()
    _scan_locals(index, info, ctx, roots, class_qual)
    for binding in ctx.local_imports.values():
        target = index.resolve_binding(info.path, binding)
        if target is not None:
            out.imports.append((target, 0))
    visitor = _Visitor(index, info, ctx, out, class_qual, skip_defs)
    for root in roots:
        visitor.visit_root(root)
    return out


def _scan_locals(
    index: ProjectIndex,
    info: FileInfo,
    ctx: _Ctx,
    roots: list[ast.AST],
    class_qual: str | None,
) -> None:
    counts: dict[str, int] = {}
    candidates: dict[str, ast.AST] = {}
    for root in roots:
        for node in ast.walk(root):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        counts[target.id] = counts.get(target.id, 0) + 1
                        candidates[target.id] = node.value
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                counts[node.target.id] = counts.get(node.target.id, 0) + 1
                if node.value is not None:
                    candidates[node.target.id] = node.value
            elif isinstance(node, ast.For | ast.AsyncFor | ast.comprehension):
                for sub in ast.walk(node.target):
                    if isinstance(sub, ast.Name):
                        counts[sub.id] = counts.get(sub.id, 0) + 2
            elif isinstance(node, ast.With | ast.AsyncWith):
                for item in node.items:
                    if item.optional_vars is not None:
                        for sub in ast.walk(item.optional_vars):
                            if isinstance(sub, ast.Name):
                                counts[sub.id] = counts.get(sub.id, 0) + 2
    for name, value in candidates.items():
        if counts.get(name) != 1:
            continue
        inner = value.value if isinstance(value, ast.Await) else value
        pieces = const_pieces(index, info, ctx, inner)
        if pieces is not None:
            ctx.local_consts[name] = pieces
        if isinstance(inner, ast.Call):
            chain = chain_of(inner.func)
            if chain:
                tgt = index.resolve_chain(ctx, chain)
                if tgt is not None and tgt.kind == "symbol":
                    d = index.files[tgt.path].defs.get(tgt.qual)
                    if d is not None and d.kind == "class":
                        ctx.local_types[name] = tgt.symbol()


def const_pieces(
    index: ProjectIndex, info: FileInfo, ctx: _Ctx, node: ast.AST, depth: int = 0
) -> _PieceList | None:
    """Evaluate a string expression into literal and wildcard pieces; None = not a string."""
    if depth > 4:
        return None
    if isinstance(node, ast.Constant):
        return [("lit", node.value)] if isinstance(node.value, str) else None
    if isinstance(node, ast.JoinedStr):
        pieces: _PieceList = []
        for part in node.values:
            if isinstance(part, ast.Constant) and isinstance(part.value, str):
                pieces.append(("lit", part.value))
            elif isinstance(part, ast.FormattedValue):
                inner = const_pieces(index, info, ctx, part.value, depth + 1)
                pieces.extend(inner if inner is not None else [("wild", ast.unparse(part.value))])
        return pieces
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = const_pieces(index, info, ctx, node.left, depth + 1)
        right = const_pieces(index, info, ctx, node.right, depth + 1)
        if left is None and right is None:
            return None
        return (left if left is not None else [("wild", ast.unparse(node.left))]) + (
            right if right is not None else [("wild", ast.unparse(node.right))]
        )
    if isinstance(node, ast.Name):
        if node.id in ctx.local_consts:
            return ctx.local_consts[node.id]
        if node.id not in ctx.shadow and node.id in info.module_assigns:
            return const_pieces(index, info, ctx, info.module_assigns[node.id], depth + 1)
    return None


class _Visitor:
    def __init__(
        self,
        index: ProjectIndex,
        info: FileInfo,
        ctx: _Ctx,
        out: FuncFacts,
        class_qual: str | None,
        skip_defs: bool,
    ) -> None:
        self.index = index
        self.info = info
        self.ctx = ctx
        self.out = out
        self.class_qual = class_qual
        self.skip_defs = skip_defs

    def visit_root(self, root: ast.AST) -> None:
        if self.skip_defs:
            self._visit_module_stmt(root)
        else:
            self.visit(root)

    def _visit_module_stmt(self, node: ast.AST) -> None:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            for dec in node.decorator_list:
                self.visit(dec)
            for default in [*node.args.defaults, *node.args.kw_defaults]:
                if default is not None:
                    self.visit(default)
            return
        if isinstance(node, ast.ClassDef):
            for dec in node.decorator_list:
                self.visit(dec)
            for base in node.bases:
                self.visit(base)
            for stmt in node.body:
                self._visit_module_stmt(stmt)
            return
        if isinstance(node, ast.Import | ast.ImportFrom):
            return
        self.visit(node)

    # -- dispatch
    def visit(self, node: ast.AST) -> None:
        if isinstance(node, ast.Call):
            self._call(node)
            return
        if isinstance(node, ast.Attribute | ast.Name):
            if isinstance(node.ctx, ast.Load):
                self._reference(node)
                return
        if isinstance(node, ast.Assign):
            self._override_assign(node)
        for child in ast.iter_child_nodes(node):
            self.visit(child)

    def _reference(self, node: ast.Attribute | ast.Name) -> None:
        chain = chain_of(node)
        if chain is None:
            if isinstance(node, ast.Attribute):
                self.visit(node.value)
            return
        target = self._resolve(chain)
        if target is not None and target.kind == "symbol":
            self.out.refs.append((target.symbol(), getattr(node, "lineno", 0)))

    def _resolve(self, chain: list[str]) -> Target | None:
        if chain[0] == "self" and self.class_qual is not None and len(chain) >= 2:
            cand = f"{self.class_qual}.{chain[1]}"
            if cand in self.info.defs:
                return Target("symbol", self.info.path, cand)
            return None
        return self.index.resolve_chain(self.ctx, chain)

    # -- calls
    def _call_on_instance(self, inner: ast.Call, attr: str, line: int) -> None:
        """`Class(...).method(...)`: link the method, not just the constructor."""
        chain = chain_of(inner.func)
        if chain is None:
            return
        target = self._resolve(chain)
        if target is None or target.kind != "symbol":
            return
        defs = self.index.files[target.path].defs
        d = defs.get(target.qual)
        member = f"{target.qual}.{attr}"
        if d is not None and d.kind == "class" and member in defs:
            detail = f"{'.'.join(chain)}(...).{attr}"
            self.out.calls.append(CallFact((target.path, member), line, False, False, detail))

    def _call(self, node: ast.Call) -> None:
        func = node.func
        chain = chain_of(func)
        framework = False
        if chain is not None:
            last = chain[-1]
            if last in _FRAMEWORK_WRAPPERS:
                framework = True
            self._patch(node, chain)
            self._request(node, chain)
            target = self._resolve(chain)
            if target is not None and target.kind == "symbol":
                d = self.index.files[target.path].defs.get(target.qual)
                if d is not None:
                    self.out.calls.append(
                        CallFact(
                            target.symbol(),
                            node.lineno,
                            d.kind == "class",
                            False,
                            ".".join(chain),
                        )
                    )
        else:
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Call):
                self._call_on_instance(func.value, func.attr, func.lineno)
            self.visit(func)
        for arg in [*node.args, *(k.value for k in node.keywords)]:
            if framework:
                arg_chain = chain_of(arg)
                if arg_chain is not None:
                    t = self._resolve(arg_chain)
                    if t is not None and t.kind == "symbol":
                        d = self.index.files[t.path].defs.get(t.qual)
                        if d is not None:
                            self.out.calls.append(
                                CallFact(
                                    t.symbol(),
                                    node.lineno,
                                    d.kind == "class",
                                    True,
                                    f"Depends({'.'.join(arg_chain)})",
                                )
                            )
                        continue
            self.visit(arg)

    # -- HTTP requests
    def _request(self, node: ast.Call, chain: list[str]) -> None:
        if len(chain) < 2:
            return
        attr = chain[-1]
        method: str | None
        path_node: ast.AST | None = None
        if attr in HTTP_METHODS:
            method = attr.upper()
            if node.args:
                path_node = node.args[0]
            else:
                path_node = next((k.value for k in node.keywords if k.arg in ("url", "path")), None)
        elif attr == "request":
            method_node: ast.AST | None = (
                node.args[0]
                if node.args
                else next((k.value for k in node.keywords if k.arg == "method"), None)
            )
            if len(node.args) >= 2:
                path_node = node.args[1]
            else:
                path_node = next((k.value for k in node.keywords if k.arg in ("url", "path")), None)
            method = None
            if isinstance(method_node, ast.Constant) and isinstance(method_node.value, str):
                method = method_node.value.upper()
            else:
                return
        else:
            return
        if path_node is None:
            return
        pieces = const_pieces(self.index, self.info, self.ctx, path_node)
        if pieces is None:
            return
        segments = pieces_to_segments(pieces)
        if segments is None:
            return
        text = "".join(p if k == "lit" and p else "{}" for k, p in pieces)
        self.out.requests.append(RequestFact(method, segments, text, node.lineno))

    # -- patches
    def _patch(self, node: ast.Call, chain: list[str]) -> None:
        last = chain[-1]
        if last == "setattr" and len(chain) >= 2 and len(node.args) >= 2:
            if chain[-2] in ("monkeypatch", "mp") or "monkeypatch" in chain[0]:
                self._patch_attr(node)
        elif last == "patch" or (last == "object" and len(chain) >= 2 and chain[-2] == "patch"):
            if last == "object" and len(node.args) >= 2:
                self._patch_attr(node)
            elif (
                node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
            ):
                dotted = node.args[0].value
                self.out.patches.append(PatchFact(self._dotted_symbol(dotted), dotted, node.lineno))

    def _patch_attr(self, node: ast.Call) -> None:
        first, second = node.args[0], node.args[1]
        if isinstance(second, ast.Constant) and isinstance(second.value, str):
            attr = second.value
            chain = chain_of(first)
            if chain is not None:
                base = self._resolve(chain)
                if base is not None and base.kind == "module":
                    hit = self.index.lookup_in_module(base, attr)
                    target = hit.symbol() if hit is not None and hit.kind == "symbol" else None
                elif base is not None and base.kind == "symbol":
                    cand = f"{base.qual}.{attr}"
                    info = self.index.files.get(base.path)
                    target = (base.path, cand) if info is not None and cand in info.defs else None
                else:
                    target = None
                self.out.patches.append(PatchFact(target, ".".join([*chain, attr]), node.lineno))
        elif isinstance(first, ast.Constant) and isinstance(first.value, str):
            dotted = first.value
            self.out.patches.append(PatchFact(self._dotted_symbol(dotted), dotted, node.lineno))

    def _override_assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            if isinstance(target, ast.Subscript) and isinstance(target.value, ast.Attribute):
                if target.value.attr == "dependency_overrides":
                    chain = chain_of(target.slice)
                    if chain is not None:
                        t = self._resolve(chain)
                        sym = t.symbol() if t is not None and t.kind == "symbol" else None
                        self.out.patches.append(
                            PatchFact(sym, f"dependency_overrides[{'.'.join(chain)}]", node.lineno)
                        )

    def _dotted_symbol(self, dotted: str) -> Symbol | None:
        parts = dotted.split(".")
        for cut in range(len(parts) - 1, 0, -1):
            mod = self.index.resolve_module(".".join(parts[:cut]), 0, self.info.path)
            if mod is None:
                continue
            cur: Target | None = mod
            for part in parts[cut:]:
                if cur is None:
                    break
                if cur.kind == "module":
                    cur = self.index.lookup_in_module(cur, part)
                else:
                    cand = f"{cur.qual}.{part}"
                    fi = self.index.files.get(cur.path)
                    cur = Target("symbol", cur.path, cand) if fi and cand in fi.defs else None
            if cur is not None and cur.kind == "symbol":
                return cur.symbol()
        return None


def pieces_to_segments(pieces: _PieceList) -> tuple[str | None, ...] | None:
    """Turn string pieces into path segments (None = wildcard). None if no usable path."""
    parts: list[str | None] = [v if k == "lit" else None for k, v in pieces]
    # a leading wildcard directly followed by a literal "/..." is a base URL: drop it
    if len(parts) > 1 and parts[0] is None:
        nxt = parts[1]
        name = (pieces[0][1] or "").lower()
        if (
            nxt is not None
            and nxt.startswith("/")
            and any(w in name for w in ("url", "base", "host"))
        ):
            parts = parts[1:]
    if not parts or parts[0] is None or not parts[0].startswith("/"):
        return None
    flat = "".join("\x00" if p is None else (p or "") for p in parts)
    for stop in ("?", "#"):
        flat = flat.split(stop, 1)[0]
    segments: list[str | None] = []
    for seg in flat.split("/"):
        if seg == "":
            continue
        segments.append(None if "\x00" in seg else seg)
    return tuple(segments)
