"""TypeScript/JavaScript backend of `strings.py` (tree-sitter): the counterpart of `python_strings`.

Reads, per file: scopes with parameters (type annotations and defaults), `const` tables (object and
array literals, `as const`, `new Map([...])`, `Object.keys/values/entries`), `enum`, class fields,
`type Kind = 'a' | 'b'` aliases, `keyof typeof T`, `typeof T[number]`, `for ... of/in` and
`.forEach/.map/...` callbacks over a table, mutations (`T[k] = v`, `T.push(...)`), the arguments of
every call, and the dynamic sites: `import(x)`, `require(x)`, `obj[name](...)`, `new Function`,
`eval`. A `require` with a literal is a static import, not a site.
"""

from __future__ import annotations

from typing import Any

from .facts import DynamicFact
from .strings import (
    Alt,
    CallArgs,
    ClassRef,
    DefRef,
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
    Unknown,
    View,
)

TEXT_LIMIT = 120
_WRAPPERS = frozenset({
    "parenthesized_expression", "non_null_expression", "as_expression", "satisfies_expression",
    "type_assertion",
})
_FUNCTIONS = frozenset({"arrow_function", "function_expression", "function", "generator_function"})
_DECLARATIONS = frozenset({"function_declaration", "generator_function_declaration"})
_CLASSES = frozenset({"class_declaration", "abstract_class_declaration", "class"})
_ARRAY_CALLBACKS = frozenset({"forEach", "map", "flatMap", "filter", "some", "every", "find"})
_MUTATORS = frozenset({
    "push", "pop", "shift", "unshift", "splice", "set", "add", "delete", "clear", "sort",
    "reverse", "fill", "copyWithin",
})
_PRIMITIVES = frozenset({"number", "true", "false", "null", "undefined"})


def _text(node: Any) -> str:
    return str(node.text.decode("utf-8", "replace"))


def bounded(text: str) -> str:
    one = " ".join(text.split())
    return one if len(one) <= TEXT_LIMIT else one[: TEXT_LIMIT - 3] + "..."


def _unwrap(node: Any) -> Any:
    while node is not None and node.type in _WRAPPERS and node.named_child_count:
        node = node.named_children[0]
    return node


def _string(node: Any) -> str | None:
    """Value of a string literal or a template without substitutions, else None."""
    if node is None:
        return None
    if node.type == "string":
        return "".join(_text(c) for c in node.children if c.type == "string_fragment")
    if node.type == "template_string" and not any(
        c.type == "template_substitution" for c in node.children
    ):
        return "".join(_text(c) for c in node.children if c.type == "string_fragment")
    return None


def _chain(node: Any) -> tuple[str, ...] | None:
    """`a.b.c` as names; the root may be `this`."""
    node = _unwrap(node)
    parts: list[str] = []
    while node is not None and node.type == "member_expression":
        prop = node.child_by_field_name("property")
        if prop is None:
            return None
        parts.append(_text(prop))
        node = _unwrap(node.child_by_field_name("object"))
    if node is not None and node.type in ("identifier", "this"):
        parts.append(_text(node))
        return tuple(reversed(parts))
    return None


def callee_pos(node: Any) -> tuple[int, int] | None:
    """(line, col) `typescript_facts` gives the `CallFact` of a call or `new`, or None."""
    func = _unwrap(node.child_by_field_name("function") or node.child_by_field_name("constructor"))
    if func is None:
        return None
    if func.type == "identifier":
        return func.start_point[0] + 1, func.start_point[1]
    if func.type == "member_expression":
        prop = func.child_by_field_name("property")
        if prop is not None:
            return prop.start_point[0] + 1, prop.start_point[1]
    return None


def _pattern_names(node: Any) -> list[str]:
    if node is None:
        return []
    if node.type in ("identifier", "shorthand_property_identifier_pattern"):
        return [_text(node)]
    if node.type == "pair_pattern":
        return _pattern_names(node.child_by_field_name("value"))
    out: list[str] = []
    for child in node.named_children:
        if child.type in ("type_annotation", "string", "property_identifier"):
            continue
        out.extend(_pattern_names(child))
    return out


class _Collector:
    def __init__(self, root: Any) -> None:
        self.fs = FileStrings()
        self.dynamic: list[DynamicFact] = []
        module = Scope("", "module", None, line=1)
        self.fs.scopes[""] = module
        self.scope = module
        self.func_scope = module
        self.classes: list[str] = []  # qualified class names; "" for a class inside a function
        self.selfs: list[str | None] = []  # class qual `this` stands for
        self.visit_children(root)

    # --- expressions -----------------------------------------------------------------------------

    def _this(self) -> str | None:
        return self.selfs[-1] if self.selfs else None

    def conv(self, node: Any, obj_qual: str | None = None) -> SExpr:  # noqa: C901
        node = _unwrap(node)
        if node is None:
            return Unknown()
        t = node.type
        if t == "string" or t == "template_string":
            value = _string(node)
            return Lit(value) if value is not None else Unknown()
        if t in _PRIMITIVES:
            return Other()
        if t == "identifier":
            text = _text(node)
            return Other() if text == "undefined" else Name(text)
        if t == "this":
            cls = self._this()
            return ClassRef(cls) if cls else Unknown()
        if t == "member_expression":
            chain = _chain(node)
            if chain is None:
                return Unknown()
            if chain[0] == "this":
                cls = self._this()
                return Name(f"{cls}.{'.'.join(chain[1:])}") if cls and len(chain) > 1 \
                    else Unknown()
            return Name(".".join(chain))
        if t == "subscript_expression":
            return Sub(self.conv(node.child_by_field_name("object")),
                       self.conv(node.child_by_field_name("index")))
        if t == "object":
            return self._object(node, obj_qual)
        if t == "array":
            return SeqE(tuple(
                Unknown() if c.type == "spread_element" else self.conv(c)
                for c in node.named_children
            ))
        if t == "ternary_expression":
            return Alt((self.conv(node.child_by_field_name("consequence")),
                        self.conv(node.child_by_field_name("alternative"))))
        if t == "binary_expression":
            op = node.child_by_field_name("operator")
            if op is not None and _text(op) in ("||", "??", "&&"):
                return Alt((self.conv(node.child_by_field_name("left")),
                            self.conv(node.child_by_field_name("right"))))
            return Unknown()
        if t == "await_expression":
            return self.conv(node.named_children[0]) if node.named_child_count else Unknown()
        if t == "new_expression":
            return self._new(node)
        if t == "call_expression":
            return self._call_expr(node)
        return Unknown()

    def _object(self, node: Any, obj_qual: str | None) -> SExpr:
        pairs: list[tuple[SExpr | None, SExpr]] = []
        for child in node.named_children:
            ct = child.type
            if ct == "spread_element":
                pairs.append((None, self.conv(child.named_children[0]
                                              if child.named_child_count else None)))
            elif ct == "shorthand_property_identifier":
                pairs.append((Lit(_text(child)), Name(_text(child))))
            elif ct in ("method_definition", "pair"):
                key = child.child_by_field_name("name" if ct == "method_definition" else "key")
                k = self._key(key)
                if ct == "method_definition":
                    value: SExpr = DefRef(f"{obj_qual}.{_text(key)}") \
                        if obj_qual and key is not None and key.type == "property_identifier" \
                        else Unknown()
                else:
                    val = _unwrap(child.child_by_field_name("value"))
                    if val is not None and val.type in _FUNCTIONS:
                        value = DefRef(f"{obj_qual}.{_text(key)}") \
                            if obj_qual and key is not None \
                            and key.type in ("property_identifier", "identifier") else Unknown()
                    else:
                        value = self.conv(val)
                pairs.append((k, value))
        return MapE(tuple(pairs))

    def _key(self, key: Any) -> SExpr:
        if key is None:
            return Unknown()
        if key.type in ("property_identifier", "identifier", "number"):
            return Lit(_text(key))
        if key.type == "string":
            value = _string(key)
            return Lit(value) if value is not None else Unknown()
        if key.type == "computed_property_name" and key.named_child_count:
            return self.conv(key.named_children[0])
        return Unknown()

    def _new(self, node: Any) -> SExpr:
        ctor = node.child_by_field_name("constructor")
        args = node.child_by_field_name("arguments")
        items = list(args.named_children) if args is not None else []
        name = _text(ctor) if ctor is not None and ctor.type == "identifier" else ""
        if name == "Set" and len(items) == 1:
            return self.conv(items[0])
        if name == "Map" and len(items) == 1 and _unwrap(items[0]).type == "array":
            pairs: list[tuple[SExpr | None, SExpr]] = []
            for entry in _unwrap(items[0]).named_children:
                inner = _unwrap(entry)
                if inner.type != "array" or inner.named_child_count != 2:
                    return Unknown()
                k, v = inner.named_children
                pairs.append((self.conv(k), self.conv(v)))
            return MapE(tuple(pairs))
        return Unknown()

    def _call_expr(self, node: Any) -> SExpr:
        func = _unwrap(node.child_by_field_name("function"))
        args = node.child_by_field_name("arguments")
        items = [a for a in (args.named_children if args is not None else [])]
        if func is None:
            return Unknown()
        if func.type == "import" and items:
            return ImportMod(self.conv(items[0]))
        if func.type == "identifier" and _text(func) == "require" and items:
            return ImportMod(self.conv(items[0]))
        if func.type != "member_expression":
            return Unknown()
        prop = func.child_by_field_name("property")
        obj = func.child_by_field_name("object")
        if prop is None or obj is None:
            return Unknown()
        name = _text(prop)
        chain = _chain(obj)
        if chain == ("Object",) and len(items) == 1:
            if name in ("keys", "values"):
                return View(self.conv(items[0]), name)
            if name == "entries":
                return View(self.conv(items[0]), "items")
            if name == "freeze":
                return self.conv(items[0])
        if chain == ("Array",) and name == "from" and len(items) == 1:
            return self.conv(items[0])
        if name == "get" and len(items) == 1:
            return Get(self.conv(obj), self.conv(items[0]))
        if name in ("keys", "values", "entries") and not items:
            return View(self.conv(obj), "items" if name == "entries" else name)
        return Unknown()

    def tann(self, node: Any) -> SExpr:
        """A type read as the strings it allows."""
        if node is None:
            return Unknown()
        t = node.type
        if t == "type_annotation" and node.named_child_count:
            return self.tann(node.named_children[0])
        if t == "literal_type" and node.named_child_count:
            inner = node.named_children[0]
            value = _string(inner)
            if value is not None:
                return Lit(value)
            return Other() if inner.type in _PRIMITIVES | {"unary_expression"} else Unknown()
        if t == "union_type":
            return Alt(tuple(self.tann(c) for c in node.named_children))
        if t == "parenthesized_type" and node.named_child_count:
            return self.tann(node.named_children[0])
        if t == "type_identifier":
            return Name(_text(node), types=True)
        if t == "lookup_type" and node.named_child_count:
            return Sub(self._tbase(node.named_children[0]))
        if t == "index_type_query" and node.named_child_count:
            return Elem(self._tbase(node.named_children[0]))
        return Unknown()

    def _tbase(self, node: Any) -> SExpr:
        if node.type == "parenthesized_type" and node.named_child_count:
            return self._tbase(node.named_children[0])
        if node.type == "type_query" and node.named_child_count:
            inner = node.named_children[0]
            chain = _chain(inner) if inner.type == "member_expression" else (
                (_text(inner),) if inner.type == "identifier" else None)
            return Name(".".join(chain)) if chain else Unknown()
        if node.type == "index_type_query":
            return Unknown()
        return Unknown()

    # --- binding ---------------------------------------------------------------------------------

    def _assign(self, name: str, expr: SExpr, line: int) -> None:
        self.scope.assigns.setdefault(name, []).append((expr, line))

    def _bind_pattern(self, pat: Any, expr: SExpr | None, line: int) -> None:
        if pat is None:
            return
        if pat.type == "identifier":
            if expr is None:
                self.scope.opaque.add(_text(pat))
            else:
                self._assign(_text(pat), expr, line)
        elif pat.type == "array_pattern":
            idx = 0
            for child in pat.children:
                if child.type in ("[", "]"):
                    continue
                if child.type == ",":
                    idx += 1
                    continue
                inner = child.child_by_field_name("left") if child.type == "assignment_pattern" \
                    else child
                if child.type == "rest_pattern":
                    self._bind_pattern(child, None, line)
                else:
                    self._bind_pattern(inner, None if expr is None else Part(expr, idx), line)
        else:
            self.scope.opaque.update(_pattern_names(pat))

    def _mutated(self, target: Any) -> None:
        node = _unwrap(target)
        while node is not None and node.type == "subscript_expression":
            node = _unwrap(node.child_by_field_name("object"))
        chain = _chain(node) if node is not None else None
        if chain is None:
            return
        if chain[0] == "this":
            cls = self._this()
            if cls and len(chain) > 1:
                self.fs.mutated.add(f"{cls}.{'.'.join(chain[1:])}")
            return
        self.fs.mutated.add(".".join(chain))

    # --- traversal -------------------------------------------------------------------------------

    def visit_children(self, node: Any) -> None:
        for child in node.children:
            self.visit(child)

    def visit(self, node: Any) -> None:  # noqa: C901
        if not node.is_named:
            return
        t = node.type
        if t in _DECLARATIONS:
            name = node.child_by_field_name("name")
            if self.scope.kind != "module" and name is not None:
                self.scope.opaque.add(_text(name))
            self._function(node, name)
        elif t in _FUNCTIONS:
            self._function(node, None)
        elif t == "method_definition":
            self._function(node, node.child_by_field_name("name"), is_method=True)
        elif t in _CLASSES:
            self._class(node)
        elif t == "enum_declaration":
            self._enum(node)
        elif t == "type_alias_declaration":
            name = node.child_by_field_name("name")
            if name is not None:
                self.fs.types.setdefault(_text(name), []).append(
                    self.tann(node.child_by_field_name("value")))
        elif t == "variable_declarator":
            self._declarator(node)
        elif t == "assignment_expression":
            self._assignment(node)
        elif t == "augmented_assignment_expression":
            left = _unwrap(node.child_by_field_name("left"))
            if left is not None and left.type == "identifier":
                self.scope.opaque.add(_text(left))
                self.fs.mutated.add(_text(left))
            else:
                self._mutated(left)
            self.visit_children(node)
        elif t == "for_in_statement":
            self._for_in(node)
        elif t == "catch_clause":
            self.scope.opaque.update(_pattern_names(node.child_by_field_name("parameter")))
            self.visit_children(node)
        elif t == "call_expression":
            self._call(node)
        elif t == "new_expression":
            self._new_site(node)
            self._register_args(node)
            self.visit_children(node)
        elif t == "subscript_expression":
            self.visit_children(node)
        elif t == "public_field_definition":
            self._field(node)
        elif t in ("import_statement", "interface_declaration", "type_annotation"):
            return
        else:
            self.visit_children(node)

    def _declarator(self, node: Any) -> None:
        name = node.child_by_field_name("name")
        value = _unwrap(node.child_by_field_name("value"))
        if name is None:
            return
        line = node.start_point[0] + 1
        if value is None:
            if name.type != "identifier":
                self._bind_pattern(name, None, line)
            return
        if name.type == "identifier" and value.type in _FUNCTIONS:
            self._function(value, name)
            return
        if name.type == "identifier" and value.type in _CLASSES:
            self._class(value, as_name=_text(name))
            return
        if name.type == "identifier":
            obj_qual = _text(name) if value.type == "object" and self.scope.kind == "module" \
                else None
            self._assign(_text(name), self.conv(value, obj_qual), line)
        else:
            self._bind_pattern(name, self.conv(value), line)
        self.visit(value)

    def _assignment(self, node: Any) -> None:
        left = _unwrap(node.child_by_field_name("left"))
        right = node.child_by_field_name("right")
        if left is not None and left.type == "identifier" and right is not None:
            self._assign(_text(left), self.conv(right), node.start_point[0] + 1)
        elif left is not None and left.type in ("member_expression", "subscript_expression"):
            self._mutated(left)
        self.visit_children(node)

    def _for_in(self, node: Any) -> None:
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        is_of = any(c.type == "of" for c in node.children)
        src = self.conv(right)
        expr: SExpr = Elem(src) if is_of else Elem(View(src, "keys"))
        self._bind_pattern(left, expr, node.start_point[0] + 1)
        self.visit_children(node)

    def _enter(self, sc: Scope) -> tuple[Scope, Scope]:
        outer = (self.scope, self.func_scope)
        self.scope = self.func_scope = sc
        return outer

    def _leave(self, outer: tuple[Scope, Scope]) -> None:
        self.scope, self.func_scope = outer

    def _params(self, fn: Any, sc: Scope) -> None:
        params = fn.child_by_field_name("parameters") or fn.child_by_field_name("parameter")
        if params is None:
            return
        if params.type == "identifier":
            sc.params.add(_text(params))
            sc.pos.append(_text(params))
            return
        for p in params.named_children:
            pat = p.child_by_field_name("pattern") or p.child_by_field_name("name")
            if pat is None and p.type == "identifier":
                pat = p
            if pat is None or pat.type == "this":
                continue
            if pat.type == "identifier":
                name = _text(pat)
                sc.params.add(name)
                sc.pos.append(name)
                typ = p.child_by_field_name("type")
                if typ is not None:
                    sc.annotations[name] = self.tann(typ)
                    sc.ann_lines[name] = typ.start_point[0] + 1
                default = p.child_by_field_name("value")
                if default is not None:
                    sc.defaults[name] = self.conv(default)
            else:  # destructuring, rest: no expression describes them
                for name in _pattern_names(pat):
                    sc.params.add(name)
                    sc.varparams.add(name)

    def _function(self, fn: Any, name_node: Any, is_method: bool = False,
                  elem: SExpr | None = None) -> None:
        """A function-like node. `elem`: it is an array-method callback whose first parameter is
        each element of the table the method is called on."""
        key = f"def {fn.start_point[0] + 1}:{fn.start_point[1]}"
        pos = (name_node.start_point[0] + 1, name_node.start_point[1]) \
            if name_node is not None and name_node.type in (
                "identifier", "property_identifier") else None
        sc = Scope(key, "func", self.func_scope.key, pos, line=fn.start_point[0] + 1)
        self.fs.scopes[key] = sc
        self._params(fn, sc)
        outer = self._enter(sc)
        if is_method:
            in_class = outer[0].kind == "class" and self.classes
            self.selfs.append(self.classes[-1] or None if in_class else None)
        elif fn.type != "arrow_function":
            self.selfs.append(None)
        else:
            self.selfs.append(self._this())
        if elem is not None:
            pat = first_param(fn)
            for n in _pattern_names(pat):
                sc.params.discard(n)
                sc.varparams.discard(n)
                if n in sc.pos:
                    sc.pos.remove(n)
            self._bind_pattern(pat, elem, fn.start_point[0] + 1)
        body = fn.child_by_field_name("body")
        if body is not None:
            self.visit(body)
        self.selfs.pop()
        self._leave(outer)

    def _class(self, node: Any, as_name: str | None = None) -> None:
        name_node = node.child_by_field_name("name")
        name = as_name or (_text(name_node) if name_node is not None else None)
        static = self.func_scope.kind == "module" and name is not None
        outer_qual = self.classes[-1] if self.classes else None
        qual = f"{outer_qual}.{name}" if outer_qual and name else (name or "")
        where = f"{node.start_point[0] + 1}:{node.start_point[1]}"
        key = f"class {qual}" if static else f"class @{where}"
        sc = Scope(key, "class", self.func_scope.key, line=node.start_point[0] + 1)
        self.fs.scopes[key] = sc
        if name and self.scope.kind != "module":
            self.scope.opaque.add(name)
        body = node.child_by_field_name("body")
        outer = self.scope
        self.scope = sc
        self.classes.append(qual if static else "")
        if body is not None:
            self.visit_children(body)
        self.classes.pop()
        self.scope = outer

    def _field(self, node: Any) -> None:
        name_node = node.child_by_field_name("name")
        value = _unwrap(node.child_by_field_name("value"))
        if name_node is not None and name_node.type != "computed_property_name" \
                and self.scope.kind == "class" and value is not None:
            if value.type in _FUNCTIONS:
                self._function(value, name_node, is_method=True)
                return
            self._assign(_text(name_node), self.conv(value), node.start_point[0] + 1)
        self.visit_children(node)

    def _enum(self, node: Any) -> None:
        name_node = node.child_by_field_name("name")
        body = node.child_by_field_name("body")
        if name_node is None or body is None or self.func_scope.kind != "module":
            return
        qual = _text(name_node)
        sc = Scope(f"class {qual}", "class", self.func_scope.key, is_enum=True,
                   line=node.start_point[0] + 1)
        self.fs.scopes[sc.key] = sc
        for member in body.named_children:
            mname = member.child_by_field_name("name") if member.type == "enum_assignment" \
                else member if member.type == "property_identifier" else None
            if mname is None:
                continue
            value = member.child_by_field_name("value") if member.type == "enum_assignment" \
                else None
            expr: SExpr
            if value is None:
                expr = Unknown()
            else:
                s = _string(_unwrap(value))
                expr = Lit(s) if s is not None else Other() if value.type == "number" \
                    else Unknown()
            sc.assigns.setdefault(_text(mname), []).append((expr, member.start_point[0] + 1))

    # --- calls and dynamic sites -----------------------------------------------------------------

    def _site(self, node: Any, kind: str, arg: SExpr | None, base: SExpr | None,
              literal: bool = False) -> None:
        self.dynamic.append(DynamicFact(
            node.start_point[0] + 1, node.start_point[1], kind, bounded(_text(node)),
            self.scope.key, arg, base, literal,
        ))

    def _register_args(self, node: Any) -> None:
        pos = callee_pos(node)
        args = node.child_by_field_name("arguments")
        if pos is None or args is None:
            return
        items = list(args.named_children)
        star = any(a.type == "spread_element" for a in items)
        self.fs.call_args[pos] = CallArgs(
            self.scope.key,
            tuple(self.conv(a) for a in items if a.type != "spread_element"),
            (), star,
        )

    def _new_site(self, node: Any) -> None:
        ctor = node.child_by_field_name("constructor")
        if ctor is not None and ctor.type == "identifier" and _text(ctor) == "Function":
            self._site(node, "new-function", None, None)

    def _call(self, node: Any) -> None:
        func = _unwrap(node.child_by_field_name("function"))
        args = node.child_by_field_name("arguments")
        items = list(args.named_children) if args is not None else []
        self._register_args(node)
        callback: Any = None
        elem: SExpr | None = None
        if func is not None:
            if func.type == "import" and items:
                lit = _string(_unwrap(items[0])) is not None
                self._site(node, "dynamic-import", self.conv(items[0]), None, lit)
            elif func.type == "identifier":
                fname = _text(func)
                if fname == "require" and items and _string(_unwrap(items[0])) is None:
                    self._site(node, "require", self.conv(items[0]), None)
                elif fname == "eval" and items and _string(_unwrap(items[0])) is None:
                    self._site(node, "eval", None, None)
            elif func.type == "subscript_expression":
                index = _unwrap(func.child_by_field_name("index"))
                if index is not None and index.type not in ("string", "number") \
                        and _string(index) is None:
                    self._site(node, "computed-call", self.conv(index),
                               self.conv(func.child_by_field_name("object")))
            elif func.type == "member_expression":
                prop = func.child_by_field_name("property")
                obj = func.child_by_field_name("object")
                if prop is not None and obj is not None:
                    if _text(prop) in _MUTATORS:
                        self._mutated(obj)
                    if _chain(obj) == ("Object",) and _text(prop) in ("assign",
                                                                        "defineProperty") \
                            and items:
                        self._mutated(items[0])
                    if _text(prop) in _ARRAY_CALLBACKS and items:
                        cb = _unwrap(items[0])
                        if cb is not None and cb.type in _FUNCTIONS and first_param(cb):
                            callback, elem = cb, Elem(self.conv(obj))
        for child in node.children:
            if callback is not None and child == args:
                for arg in child.children:
                    if arg.is_named and _unwrap(arg) == callback:
                        self._function(callback, None, elem=elem)
                    else:
                        self.visit(arg)
            else:
                self.visit(child)


def first_param(fn: Any) -> Any:
    params = fn.child_by_field_name("parameters") or fn.child_by_field_name("parameter")
    if params is None:
        return None
    if params.type == "identifier":
        return params
    for p in params.named_children:
        pat = p.child_by_field_name("pattern") or p.child_by_field_name("name")
        if pat is None and p.type == "identifier":
            pat = p
        return pat
    return None


def collect(root: Any) -> tuple[FileStrings, list[DynamicFact]]:
    """Scopes, tables, call arguments and dynamic sites of one parsed TypeScript/JS file."""
    c = _Collector(root)
    return c.fs, c.dynamic
