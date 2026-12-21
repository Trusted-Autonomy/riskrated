"""Definitions, call sites and imports of one TypeScript or JavaScript file, from tree-sitter.

Read: function and class declarations, methods, `const f = () => ...`, object-literal methods
(`const api = { f() {} }` is a class-like `api`), `exports.f = function`, `C.prototype.m =
function`, `import` and `export ... from`, and `require`. Calls are `f()`, `a.b.f()`, `this.f()`,
`super.f()`, `super()` and `new F()`. Anonymous functions belong to the enclosing definition,
except the inline handler of a route registration (`app.get('/x', (req, res) => ...)`), which
is a definition of its own and an entry point.

Not read: type-level references, tagged templates, `a[b]()`, computed method names, `import x =
require()`, `export =`, assignments through aliases (`const g = f`), and any import whose
specifier is not relative (packages, tsconfig `paths`).
"""

from __future__ import annotations

import importlib
from typing import Any

from ..errors import GrammarMissingError
from . import typescript_strings
from .facts import CallFact, ClassFact, DefFact, FileFacts, ImportFact, Receiver
from .model import MODULE_NAME, EntryTag

LANGUAGE = "typescript"
INSTALL_HINT = 'pip install "riskrated[typescript]"'
SUFFIXES = (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs")
GLOBALS = frozenset({
    "require", "console", "setTimeout", "setInterval", "clearTimeout", "clearInterval",
    "parseInt", "parseFloat", "isNaN", "String", "Number", "Boolean", "Array", "Object", "Promise",
    "Symbol", "Error", "Math", "JSON", "Date", "RegExp", "Map", "Set", "WeakMap", "Buffer",
    "process", "fetch", "queueMicrotask", "structuredClone", "encodeURIComponent",
    "decodeURIComponent", "BigInt", "Reflect", "Proxy", "Intl", "URL", "TextEncoder",
    "TextDecoder", "AbortController", "Uint8Array", "describe", "it", "test", "expect",
    "beforeEach", "afterEach", "beforeAll", "afterAll", "jest", "vi",
})
_FUNCTION_NODES = frozenset({
    "arrow_function", "function_expression", "function", "generator_function",
})
_DECLARATIONS = frozenset({"function_declaration", "generator_function_declaration"})
_CLASS_NODES = frozenset({"class_declaration", "abstract_class_declaration", "class"})
_SCOPE_BREAK = _FUNCTION_NODES | _DECLARATIONS | _CLASS_NODES | frozenset({"method_definition"})
_VERBS = frozenset({"get", "post", "put", "delete", "patch", "all", "head", "options", "use"})
_ROUTE_DECORATORS = frozenset({
    "Get", "Post", "Put", "Delete", "Patch", "All", "Options", "Head", "Sse",
    "MessagePattern", "EventPattern", "Cron", "Query", "Mutation", "Subscription",
})
_LITERAL_NODES = frozenset({
    "string", "template_string", "number", "array", "object", "regex", "true", "false", "null",
})
_WRAPPERS = frozenset({
    "parenthesized_expression", "non_null_expression", "as_expression", "satisfies_expression",
    "type_assertion",
})
_PARSERS: dict[str, Any] = {}


def _parser(grammar: str) -> Any:
    cached = _PARSERS.get(grammar)
    if cached is not None:
        return cached
    try:
        ts = importlib.import_module("tree_sitter")
        mod = importlib.import_module("tree_sitter_typescript")
        lang = mod.language_tsx() if grammar == "tsx" else mod.language_typescript()
        parser = ts.Parser(ts.Language(lang))
    except ImportError as exc:
        raise GrammarMissingError(
            "cannot read TypeScript files for the code graph: the optional grammar packages "
            f"(tree-sitter, tree-sitter-typescript) are not installed. Install them with: "
            f"{INSTALL_HINT}, or pass --languages python"
        ) from exc
    _PARSERS[grammar] = parser
    return parser


def _text(node: Any) -> str:
    return str(node.text.decode("utf-8", "replace"))


def _unwrap(node: Any) -> Any:
    while node is not None and node.type in _WRAPPERS and node.named_child_count:
        node = node.named_children[0]
    return node


def _string_value(node: Any) -> str | None:
    if node is None or node.type != "string":
        return None
    return "".join(_text(c) for c in node.children if c.type == "string_fragment")


def _chain(node: Any) -> tuple[str, ...] | None:
    node = _unwrap(node)
    parts: list[str] = []
    while node is not None and node.type == "member_expression":
        prop = node.child_by_field_name("property")
        if prop is None:
            return None
        parts.append(_text(prop))
        node = _unwrap(node.child_by_field_name("object"))
    if node is not None and node.type == "identifier":
        parts.append(_text(node))
        return tuple(reversed(parts))
    return None


def _pattern_names(node: Any) -> list[str]:
    if node is None:
        return []
    if node.type in ("identifier", "shorthand_property_identifier_pattern"):
        return [_text(node)]
    out: list[str] = []
    if node.type == "pair_pattern":
        return _pattern_names(node.child_by_field_name("value"))
    for child in node.named_children:
        if child.type in ("type_annotation", "string", "property_identifier"):
            continue
        out.extend(_pattern_names(child))
    return out


def _param_names(params: Any) -> set[str]:
    out: set[str] = set()
    if params is None:
        return out
    if params.type == "identifier":  # arrow function with one bare parameter
        return {_text(params)}
    for p in params.named_children:
        pat = p.child_by_field_name("pattern") or p.child_by_field_name("name")
        if pat is None and p.type == "identifier":
            pat = p
        out.update(_pattern_names(pat) if pat is not None else [])
    out.discard("this")
    return out


def _function_params(fn: Any) -> Any:
    return fn.child_by_field_name("parameters") or fn.child_by_field_name("parameter")


class _Frame:
    __slots__ = ("kind", "qual", "def_qual", "class_qual", "locals", "defs")

    def __init__(self, kind: str, qual: str, def_qual: str, class_qual: str | None,
                 local_names: set[str], defs: dict[str, str]) -> None:
        self.kind = kind  # module | class | func | lambda
        self.qual = qual
        self.def_qual = def_qual
        self.class_qual = class_qual  # what `this` is: set in methods, inherited by closures
        self.locals = local_names
        self.defs = defs


def _declared_function(declarator: Any) -> tuple[Any, Any] | None:
    """(identifier, function node) of `name = () => ...` and `name = function () {}`."""
    name = declarator.child_by_field_name("name")
    value = declarator.child_by_field_name("value")
    value = _unwrap(value)
    if name is not None and name.type == "identifier" and value is not None \
            and value.type in _FUNCTION_NODES:
        return name, value
    return None


def _scope_names(body: list[Any], prefix: str, params: set[str]) -> tuple[set[str], dict[str, str]]:
    """Names a scope binds: (variables and parameters, nested definitions -> qualname).
    Nested function and class bodies are not entered."""
    local_names = set(params)
    defs: dict[str, str] = {}
    stack = list(body)
    while stack:
        node = stack.pop()
        t = node.type
        if not node.is_named:
            continue
        if t in _DECLARATIONS or t in _CLASS_NODES:
            ident = node.child_by_field_name("name")
            if ident is not None:
                defs[_text(ident)] = f"{prefix}{_text(ident)}"
            continue
        if t == "variable_declarator":
            name = node.child_by_field_name("name")
            value = _unwrap(node.child_by_field_name("value"))
            if (name is not None and name.type == "identifier" and value is not None
                    and (value.type in _FUNCTION_NODES or value.type in _CLASS_NODES
                         or (value.type == "object" and value.named_child_count))):
                defs[_text(name)] = f"{prefix}{_text(name)}"
            else:
                local_names.update(_pattern_names(name))
        elif t == "catch_clause":
            local_names.update(_pattern_names(node.child_by_field_name("parameter")))
        elif t in _SCOPE_BREAK:
            continue
        stack.extend(node.children)
    for name in defs:
        local_names.discard(name)
    return local_names, defs


class _Extractor:
    def __init__(self, root: Any, path: str, source: bytes) -> None:
        self.path = path
        self.facts = FileFacts(path, LANGUAGE, source.count(b"\n") + 1)
        self.frames: list[_Frame] = []
        self._counter = 0
        local_names, defs = _scope_names(list(root.children), "", set())
        self.facts.top_level = dict(defs)
        self.frames.append(_Frame("module", "", MODULE_NAME, None, local_names, defs))
        self.visit_children(root)

    # --- helpers ---------------------------------------------------------------------------------

    @property
    def top(self) -> _Frame:
        return self.frames[-1]

    def _lookup(self, name: str) -> tuple[str | None, bool]:
        for frame in reversed(self.frames):
            if frame.kind == "class":
                continue
            if name in frame.defs:
                return frame.defs[name], False
            if name in frame.locals:
                return None, True
        return None, False

    def _this_class(self) -> str | None:
        for frame in reversed(self.frames):
            if frame.class_qual is not None:
                return frame.class_qual
        return None

    def _call(
        self, name: str, receiver: Receiver | None, node: Any, construct: bool = False
    ) -> CallFact:
        bound, shadowed = self._lookup(name) if receiver is None else (None, False)
        self_class = self._this_class() if receiver and receiver.kind in ("self", "super") else None
        fact = CallFact(
            self.top.def_qual, node.start_point[0] + 1, node.start_point[1], name, receiver,
            construct, bound, shadowed, self_class,
        )
        return fact

    def _drop(self, why: str) -> None:
        self.facts.dropped[why] = self.facts.dropped.get(why, 0) + 1

    def _callee(self, func: Any, construct: bool) -> CallFact | None:
        func = _unwrap(func)
        if func is None:
            return None
        if func.type == "identifier":
            name = _text(func)
            if name in GLOBALS and self._lookup(name) == (None, False):
                self._drop("builtin")
                return None
            return self._call(name, None, func, construct)
        if func.type == "super":
            return self._call("constructor", Receiver("super"), func, True)
        if func.type != "member_expression":
            return None
        prop = func.child_by_field_name("property")
        obj = _unwrap(func.child_by_field_name("object"))
        if prop is None or obj is None:
            return None
        if obj.type in _LITERAL_NODES:
            self._drop("literal-receiver")
            return None
        name = _text(prop)
        if obj.type == "this":
            return self._call(name, Receiver("self"), prop, construct)
        if obj.type == "super":
            return self._call(name, Receiver("super"), prop, construct)
        chain = _chain(obj)
        if chain is not None:
            _, shadowed = self._lookup(chain[0])
            if shadowed:
                return self._call(name, Receiver("other"), prop, construct)
            if chain[0] in GLOBALS and chain[0] not in self.facts.top_level:
                self._drop("builtin")
                return None
            return self._call(name, Receiver("chain", chain), prop, construct)
        return self._call(name, Receiver("other"), prop, construct)

    # --- traversal -------------------------------------------------------------------------------

    def visit_children(self, node: Any) -> None:
        pending: list[Any] = []
        for child in node.children:
            if child.type == "decorator":
                pending.append(child)
                self.visit(child)
                continue
            self.visit(child, pending)
            pending = []

    def visit(self, node: Any, decorators: list[Any] | None = None) -> None:
        t = node.type
        if t == "import_statement":
            self._import(node)
        elif t == "export_statement":
            self._export(node)
        elif t in _DECLARATIONS:
            self._function(node.child_by_field_name("name"), node, node, [])
        elif t in _CLASS_NODES and node.is_named:
            self._class(node, node.child_by_field_name("name"))
        elif t == "method_definition":
            self._method(node, decorators or [])
        elif t == "public_field_definition":
            self._field(node, decorators or [])
        elif t == "variable_declarator":
            self._declarator(node)
        elif t == "assignment_expression":
            self._assignment(node)
        elif t == "call_expression":
            self._call_expression(node)
        elif t == "new_expression":
            fact = self._callee(node.child_by_field_name("constructor"), True)
            if fact is not None:
                self.facts.calls.append(fact)
            self.visit_children(node)
        elif t == "decorator":
            self._decorator(node)
        elif t in _FUNCTION_NODES and node.is_named:
            self._anonymous(node)
        else:
            self.visit_children(node)

    def _decorator(self, node: Any) -> None:
        inner = node.named_children[0] if node.named_child_count else None
        if inner is not None and inner.type in ("identifier", "member_expression"):
            fact = self._callee(inner, False)
            if fact is not None:
                self.facts.calls.append(fact)
        self.visit_children(node)

    def _call_expression(self, node: Any) -> None:
        func = node.child_by_field_name("function")
        args = node.child_by_field_name("arguments")
        if func is not None and func.type == "import":
            self.visit_children(node)
            return
        if self._route_registration(node, func, args):
            return
        fact = self._callee(func, False)
        if fact is not None:
            self.facts.calls.append(fact)
        self.visit_children(node)

    def _route_registration(self, node: Any, func: Any, args: Any) -> bool:
        func = _unwrap(func)
        if func is None or func.type != "member_expression" or args is None:
            return False
        prop = func.child_by_field_name("property")
        if prop is None or _text(prop) not in _VERBS:
            return False
        items = list(args.named_children)
        if not items:
            return False
        first = items[0]
        route = _string_value(first)
        if route is None and first.type == "template_string":
            route = _text(first).strip("`")
        if route is None or not route.startswith("/"):
            return False
        handlers = [a for a in items[1:]
                    if _unwrap(a).type in _FUNCTION_NODES | {"identifier", "member_expression"}]
        if not handlers:
            return False
        verb = _text(prop)
        label = f"{verb.upper()} {route}"
        evidence = f"{_text(func.child_by_field_name('object'))[:30]}.{verb}({route!r}, ...)"
        tag = EntryTag("route-registration", evidence, False)
        callee_fact = self._callee(func, False)
        if callee_fact is not None:
            self.facts.calls.append(callee_fact)
        self.visit(func.child_by_field_name("object"))
        for item in items:
            inner = _unwrap(item)
            if inner.type in _FUNCTION_NODES:
                self._counter += 1
                self._callback(inner, f"<route {label}#{self._counter}>", [tag])
            elif inner.type in ("identifier", "member_expression") and item in handlers:
                fact = self._callee_ref(inner)
                if fact is not None:
                    self.facts.entry_refs.append((fact, tag))
            else:
                self.visit(item)
        return True

    def _callee_ref(self, node: Any) -> CallFact | None:
        """A function named without being called (a handler): resolved like a call to it."""
        if node.type == "identifier":
            return self._call(_text(node), None, node)
        chain = _chain(node)
        prop = node.child_by_field_name("property")
        obj = _unwrap(node.child_by_field_name("object"))
        if prop is None or obj is None:
            return None
        if obj.type == "this":
            return self._call(_text(prop), Receiver("self"), prop)
        if chain is None:
            return None
        return self._call(_text(prop), Receiver("chain", chain[:-1]), prop)

    # --- definitions -----------------------------------------------------------------------------

    def _entry_from_decorators(self, decorators: list[Any]) -> list[EntryTag]:
        tags: list[EntryTag] = []
        for dec in decorators:
            inner = dec.named_children[0] if dec.named_child_count else None
            if inner is None:
                continue
            head = inner.child_by_field_name("function") if inner.type == "call_expression" \
                else inner
            if head is not None and head.type == "identifier" and _text(head) in _ROUTE_DECORATORS:
                tags.append(EntryTag("route-decorator", _text(dec)[:80], False))
        return tags

    def _make_def(
        self, qual: str, name: str, kind: str, span: Any, name_node: Any,
        class_name: str | None, entry: list[EntryTag], start_node: Any | None = None,
    ) -> DefFact:
        parent = self.top.def_qual if self.top.def_qual != MODULE_NAME else None
        start = (start_node or span).start_point[0] + 1
        d = DefFact(
            qual, name, kind, start, span.end_point[0] + 1,
            name_node.start_point[0] + 1, name_node.start_point[1], class_name, parent, entry,
        )
        self.facts.defs.append(d)
        return d

    def _enter_function(self, fn: Any, qual: str, class_qual: str | None) -> None:
        params = _param_names(_function_params(fn))
        body = fn.child_by_field_name("body")
        nodes = [body] if body is not None else []
        local_names, defs = _scope_names(nodes, f"{qual}.", params)
        self.frames.append(_Frame("func", qual, qual, class_qual or self._this_class(),
                                  local_names, defs))
        if body is not None:
            self.visit(body)
        self.frames.pop()

    def _function(self, name_node: Any, span: Any, fn: Any, entry: list[EntryTag]) -> None:
        if name_node is None:
            self._anonymous(fn)
            return
        name = _text(name_node)
        outer = self.top
        prefix = f"{outer.qual}." if outer.qual else ""
        qual = f"{prefix}{name}"
        self._make_def(qual, name, "function", span, name_node, None, entry)
        self._enter_function(fn, qual, None)

    def _callback(self, fn: Any, qual: str, entry: list[EntryTag]) -> None:
        outer = self.top
        parent = outer.def_qual if outer.def_qual != MODULE_NAME else None
        self.facts.defs.append(DefFact(
            qual, qual, "callback", fn.start_point[0] + 1, fn.end_point[0] + 1,
            fn.start_point[0] + 1, fn.start_point[1], None, parent, entry,
        ))
        self._enter_function(fn, qual, None)

    def _anonymous(self, fn: Any) -> None:
        params = _param_names(_function_params(fn))
        body = fn.child_by_field_name("body")
        outer = self.top
        prefix = f"{outer.qual}." if outer.qual else ""
        local_names, defs = _scope_names([body] if body is not None else [], prefix, params)
        self.frames.append(_Frame("lambda", outer.qual, outer.def_qual, None, local_names, defs))
        if body is not None:
            self.visit(body)
        self.frames.pop()

    def _class(self, node: Any, name_node: Any, as_name: str | None = None) -> None:
        name = as_name or (_text(name_node) if name_node is not None else None)
        outer = self.top
        prefix = f"{outer.qual}." if outer.qual else ""
        body = node.child_by_field_name("body")
        for child in node.children:
            if child.type == "decorator":
                self.visit(child)
        if name is None:
            if body is not None:
                self.visit_children(body)
            return
        qual = f"{prefix}{name}"
        bases: list[tuple[str, ...]] = []
        for child in node.children:
            if child.type == "class_heritage":
                for clause in child.children:
                    if clause.type == "extends_clause":
                        for value in clause.named_children:
                            chain = _chain(value)
                            if chain:
                                bases.append(chain)
        self.facts.classes[qual] = ClassFact(qual, name, bases)
        self._class_body(body, qual)

    def _class_body(self, body: Any, qual: str) -> None:
        if body is None:
            return
        local_names: set[str] = set()
        self.frames.append(_Frame("class", qual, self.top.def_qual, qual, local_names, {}))
        self.visit_children(body)
        self.frames.pop()

    def _method(self, node: Any, decorators: list[Any]) -> None:
        name_node = node.child_by_field_name("name")
        outer = self.top
        if outer.kind != "class" or name_node is None or name_node.type in (
            "computed_property_name", "string", "number"
        ):
            self._anonymous(node)
            return
        name = _text(name_node)
        qual = f"{outer.qual}.{name}"
        kind = "constructor" if name == "constructor" else "method"
        start_node = decorators[0] if decorators else None
        entry = self._entry_from_decorators(decorators)
        self._make_def(qual, name, kind, node, name_node, outer.qual, entry, start_node)
        self.facts.classes[outer.qual].methods.setdefault(name, qual)
        self._enter_function(node, qual, outer.qual)

    def _field(self, node: Any, decorators: list[Any]) -> None:
        name_node = node.child_by_field_name("name")
        value = _unwrap(node.child_by_field_name("value"))
        outer = self.top
        if (outer.kind == "class" and name_node is not None and value is not None
                and value.type in _FUNCTION_NODES and name_node.type != "computed_property_name"):
            name = _text(name_node)
            qual = f"{outer.qual}.{name}"
            start_node = decorators[0] if decorators else None
            self._make_def(qual, name, "method", node, name_node, outer.qual,
                           self._entry_from_decorators(decorators), start_node)
            self.facts.classes[outer.qual].methods.setdefault(name, qual)
            self._enter_function(value, qual, outer.qual)
            return
        self.visit_children(node)

    def _declarator(self, node: Any) -> None:
        name = node.child_by_field_name("name")
        value = _unwrap(node.child_by_field_name("value"))
        required = self._require(node, name, value)
        if required:
            return
        declared = _declared_function(node)
        if declared is not None:
            ident, fn = declared
            span = node.parent if node.parent is not None and node.parent.type in (
                "lexical_declaration", "variable_declaration") else node
            self._function(ident, span, fn, [])
            return
        if name is not None and name.type == "identifier" and value is not None:
            if value.type == "object" and value.named_child_count:
                self._object(value, _text(name))
                return
            if value.type in _CLASS_NODES:
                self._class(value, None, as_name=_text(name))
                return
        self.visit_children(node)

    def _object(self, obj: Any, name: str) -> None:
        outer = self.top
        prefix = f"{outer.qual}." if outer.qual else ""
        qual = f"{prefix}{name}"
        self.facts.classes[qual] = ClassFact(qual, name, [])
        self.frames.append(_Frame("class", qual, outer.def_qual, qual, set(), {}))
        for child in obj.children:
            if child.type == "method_definition":
                self._method(child, [])
            elif child.type == "pair":
                key = child.child_by_field_name("key")
                value = _unwrap(child.child_by_field_name("value"))
                if (key is not None and key.type in ("property_identifier", "identifier")
                        and value is not None and value.type in _FUNCTION_NODES):
                    kname = _text(key)
                    kqual = f"{qual}.{kname}"
                    self._make_def(kqual, kname, "method", child, key, qual, [])
                    self.facts.classes[qual].methods.setdefault(kname, kqual)
                    self._enter_function(value, kqual, qual)
                else:
                    self.visit_children(child)
            else:
                self.visit(child)
        self.frames.pop()

    def _assignment(self, node: Any) -> None:
        left = _unwrap(node.child_by_field_name("left"))
        right = _unwrap(node.child_by_field_name("right"))
        if (left is not None and right is not None and left.type == "member_expression"
                and right.type in _FUNCTION_NODES and self.top.kind == "module"):
            prop = left.child_by_field_name("property")
            obj = _unwrap(left.child_by_field_name("object"))
            chain = _chain(obj) if obj is not None else None
            if prop is not None and chain is not None:
                name = _text(prop)
                if chain in (("exports",), ("module", "exports")):
                    self.facts.top_level.setdefault(name, name)
                    self.facts.exports[name] = name
                    self._make_def(name, name, "function", node, prop, None, [])
                    self._enter_function(right, name, None)
                    return
                if len(chain) == 2 and chain[1] == "prototype":
                    cls = chain[0]
                    qual = f"{cls}.{name}"
                    self._make_def(qual, name, "method", node, prop, cls, [])
                    if cls in self.facts.classes:
                        self.facts.classes[cls].methods.setdefault(name, qual)
                    self._enter_function(right, qual, cls)
                    return
        self.visit_children(node)

    # --- imports and exports ---------------------------------------------------------------------

    def _require(self, node: Any, name: Any, value: Any) -> bool:
        if value is None or value.type != "call_expression" or name is None:
            return False
        func = value.child_by_field_name("function")
        args = value.child_by_field_name("arguments")
        if func is None or func.type != "identifier" or _text(func) != "require" or args is None:
            return False
        spec = _string_value(args.named_children[0] if args.named_child_count else None)
        if spec is None:
            return False
        if name.type == "identifier":
            self.facts.imports.append(ImportFact(_text(name), spec))
        elif name.type == "object_pattern":
            for part in name.named_children:
                if part.type == "shorthand_property_identifier_pattern":
                    self.facts.imports.append(ImportFact(_text(part), spec, _text(part)))
                elif part.type == "pair_pattern":
                    key = part.child_by_field_name("key")
                    val = part.child_by_field_name("value")
                    if key is not None and val is not None and val.type == "identifier":
                        self.facts.imports.append(ImportFact(_text(val), spec, _text(key)))
        return True

    def _import(self, node: Any) -> None:
        spec = _string_value(node.child_by_field_name("source"))
        if spec is None:
            return
        for clause in node.children:
            if clause.type != "import_clause":
                continue
            for part in clause.children:
                if part.type == "identifier":
                    self.facts.imports.append(ImportFact(_text(part), spec, "default"))
                elif part.type == "namespace_import":
                    ident = next((c for c in part.children if c.type == "identifier"), None)
                    if ident is not None:
                        self.facts.imports.append(ImportFact(_text(ident), spec))
                elif part.type == "named_imports":
                    for spec_node in part.named_children:
                        names = [c for c in spec_node.children if c.type == "identifier"]
                        if names:
                            imported = _text(names[0])
                            local = _text(names[-1])
                            self.facts.imports.append(ImportFact(local, spec, imported))

    def _export(self, node: Any) -> None:
        source = _string_value(node.child_by_field_name("source"))
        decl = node.child_by_field_name("declaration")
        is_default = any(c.type == "default" for c in node.children)
        if source is not None:
            for child in node.children:
                if child.type == "export_clause":
                    for spec in child.named_children:
                        names = [c for c in spec.children if c.type == "identifier"]
                        if names:
                            self.facts.imports.append(ImportFact(
                                _text(names[-1]), source, _text(names[0]), reexport=True
                            ))
                elif child.type == "namespace_export":
                    ident = next((c for c in child.children if c.type == "identifier"), None)
                    if ident is not None:
                        self.facts.imports.append(ImportFact(
                            _text(ident), source, None, reexport=True
                        ))
                elif child.type == "*":
                    self.facts.imports.append(ImportFact("", source, None, star=True,
                                                         reexport=True))
            return
        if decl is not None:
            self.visit(decl)
            for name in self._declared_names(decl):
                self.facts.exports[name] = name
                if is_default:
                    self.facts.default_export = name
            return
        for child in node.children:
            if child.type == "export_clause":
                for spec in child.named_children:
                    names = [c for c in spec.children if c.type == "identifier"]
                    if not names:
                        continue
                    local, exported = _text(names[0]), _text(names[-1])
                    self.facts.exports[exported] = local
                    if exported == "default":
                        self.facts.default_export = local
        value = node.child_by_field_name("value")
        if value is not None:
            inner = _unwrap(value)
            if is_default and inner is not None and inner.type == "identifier":
                self.facts.default_export = _text(inner)
            else:
                self.visit(value)

    def _declared_names(self, decl: Any) -> list[str]:
        if decl.type in _DECLARATIONS or decl.type in _CLASS_NODES:
            name = decl.child_by_field_name("name")
            return [_text(name)] if name is not None else []
        out: list[str] = []
        for child in decl.named_children:
            if child.type == "variable_declarator":
                out.extend(_pattern_names(child.child_by_field_name("name")))
        return out


def extract(source: str, path: str) -> FileFacts:
    """Facts of one file. A file with syntax errors is read as far as tree-sitter recovers."""
    data = source.encode("utf-8")
    lower = path.lower()
    parser = _parser("tsx" if lower.endswith((".tsx", ".jsx")) else "typescript")
    tree = parser.parse(data)
    facts = _Extractor(tree.root_node, path, data).facts
    facts.strings, facts.dynamic = typescript_strings.collect(tree.root_node)
    return facts
