"""Rules about which fields of a data object cross the application boundary.

Languages: Python (syntax tree) and JavaScript/TypeScript (lexed, so comments and strings do not
count). `asvsgfields.no-all-fields-serializer` is Python only (Django, Django REST framework and
Flask style code); `asvsgfields.no-request-body-splat` reads both. Nothing is run; a request
object is recognised by the names `request`, `req` and `ctx.request` only.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable, Iterable

from ..monitorkit import Finding, Rule, Scan, SourceFile
from ..monitorkit.model import KIND_SOURCE
from ..monitorkit.x_g import (
    calls,
    const,
    dotted,
    functions,
    keyword,
    last_name,
    own_walk,
    request_source,
    split_args,
)

# ---------------------------------------------------------------- whole-object output

_SERIAL_BASES = re.compile(r"(Serializer|ModelForm|ModelSchema|AutoSchema|ModelAdmin)\Z")
_RESPONSE_CALLS = frozenset({"jsonify", "JsonResponse", "Response", "JSONResponse", "dumps"})


def _meta_fields(cls: ast.ClassDef) -> Iterable[tuple[int, str]]:
    for stmt in cls.body:
        if isinstance(stmt, ast.ClassDef) and stmt.name == "Meta":
            for a in stmt.body:
                if not isinstance(a, ast.Assign):
                    continue
                names = [t.id for t in a.targets if isinstance(t, ast.Name)]
                if "fields" in names and const(a.value) == "__all__":
                    yield a.lineno, "fields = '__all__' exposes every field of the model"
                elif "exclude" in names:
                    yield (
                        a.lineno,
                        "exclude lists the fields to hide, so every field added later is exposed",
                    )


def _whole_object(node: ast.AST) -> str | None:
    if isinstance(node, ast.Attribute) and node.attr == "__dict__":
        return "an object's __dict__"
    if isinstance(node, ast.Call):
        name = last_name(node.func)
        if name == "vars" and len(node.args) == 1:
            return "vars(object)"
        if name == "model_to_dict" and keyword(node, "fields") is None and len(node.args) < 2:
            return "model_to_dict without fields="
    return None


def _all_fields(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        assert f.tree is not None
        for node in ast.walk(f.tree):
            if isinstance(node, ast.ClassDef):
                bases = [last_name(b) for b in node.bases]
                if any(_SERIAL_BASES.search(b) for b in bases):
                    for line, why in _meta_fields(node):
                        yield Finding(f.path, line, f"{node.name}.Meta: {why}")
            elif isinstance(node, ast.Call):
                name = last_name(node.func)
                if name in _RESPONSE_CALLS:
                    for arg in node.args:
                        what = _whole_object(arg)
                        if what:
                            yield Finding(
                                f.path,
                                node.lineno,
                                f"{name}() is given {what}: every attribute is sent",
                            )
                elif name == "serialize" and dotted(node.func).endswith("serializers.serialize"):
                    if keyword(node, "fields") is None and len(node.args) < 3:
                        yield Finding(
                            f.path,
                            node.lineno,
                            "serializers.serialize() without fields= sends every model field",
                        )
            elif isinstance(node, ast.Return) and node.value is not None:
                what = _whole_object(node.value)
                if what:
                    yield Finding(f.path, node.lineno, f"returns {what}: every attribute is sent")


# ---------------------------------------------------------------- request body into a model

_PY_SINKS = frozenset(
    {
        "create",
        "update",
        "get_or_create",
        "update_or_create",
        "insert",
        "insert_one",
        "insert_many",
        "replace_one",
        "update_one",
        "update_many",
        "bulk_create",
        "from_dict",
        "build",
    }
)
_DTO_SUFFIX = ("Schema", "Request", "Payload", "DTO", "Input", "Body", "Params", "Args", "Form")


def _py_taint(f: SourceFile) -> Iterable[tuple[int, str]]:
    assert f.tree is not None
    scopes: list[ast.AST] = [f.tree, *functions(f.tree)]
    for scope in scopes:
        nodes = list(own_walk(scope))
        aliases: set[str] = set()
        for n in nodes:
            if isinstance(n, ast.Assign) and request_source(n.value):
                aliases.update(t.id for t in n.targets if isinstance(t, ast.Name))

        def tainted(expr: ast.AST, aliases: set[str] = aliases) -> bool:
            if request_source(expr):
                return True
            return isinstance(expr, ast.Name) and expr.id in aliases

        def over_items(it: ast.AST, tainted: Callable[[ast.AST], bool] = tainted) -> bool:
            """`for k, v in <request data>.items():`"""
            return (
                isinstance(it, ast.Call)
                and isinstance(it.func, ast.Attribute)
                and it.func.attr == "items"
                and tainted(it.func.value)
            )

        for n in nodes:
            if isinstance(n, ast.Call):
                name = last_name(n.func)
                splat = [k.value for k in n.keywords if k.arg is None and tainted(k.value)]
                if splat:
                    is_class = (
                        isinstance(n.func, ast.Name)
                        and n.func.id[:1].isupper()
                        and not n.func.id.endswith(_DTO_SUFFIX)
                    )
                    if name in _PY_SINKS or is_class:
                        yield n.lineno, f"{name}(**request data) binds every submitted field"
                elif (
                    name == "update"
                    and n.args
                    and tainted(n.args[0])
                    and re.search(r"(__dict__|objects|query)", dotted(n.func))
                ):
                    yield (
                        n.lineno,
                        "update(request data) writes every submitted field to the object",
                    )
            elif isinstance(n, ast.For) and over_items(n.iter):
                for sub in own_walk(n):
                    if isinstance(sub, ast.Call) and last_name(sub.func) == "setattr":
                        yield (
                            sub.lineno,
                            "setattr in a loop over request data sets every submitted field",
                        )
                        break


_JS_SOURCE = r"(?:req|request|ctx\.request)\s*\.\s*(?:body|query|params)"
_JS_SINK = re.compile(
    r"(?<![\w$])(?:Object\s*\.\s*assign|[\w$]+\s*\.\s*(?:create|update|updateOne|updateMany|"
    r"findByIdAndUpdate|findOneAndUpdate|insertOne|insertMany|insert|build|bulkCreate|upsert)"
    r"|new\s+[A-Z][\w$]*)\s*\("
)
_JS_ALIAS = re.compile(
    rf"(?:const|let|var)\s+([\w$]+)\s*(?::[^=;]+)?=\s*(?:await\s+)?{_JS_SOURCE}\s*;?"
)


_JS_BUILTINS = frozenset(
    {"Map", "Set", "URLSearchParams", "Date", "Error", "Buffer", "Promise", "FormData", "Headers"}
    | {"Request", "Response", "Array", "RegExp", "WeakMap", "WeakSet", "URL", "Object"}
)
_JS_NEW = re.compile(r"new\s+([A-Z][\w$]*)")


def _js_taint(f: SourceFile) -> Iterable[tuple[int, str]]:
    assert f.lexed is not None
    code = f.lexed.code
    aliases = {m.group(1) for m in _JS_ALIAS.finditer(code)}
    sources = "|".join([_JS_SOURCE, *map(re.escape, sorted(aliases))])
    exact = re.compile(rf"\A\s*(?:{sources})\s*\Z")
    spread = re.compile(rf"\.\.\.\s*(?:{sources})(?![\w$])")
    for m, open_idx, close in calls(code, _JS_SINK):
        new = _JS_NEW.match(m.group(0))
        if new and (new.group(1) in _JS_BUILTINS or new.group(1).endswith(_DTO_SUFFIX + ("Dto",))):
            continue
        for s, e in split_args(code, open_idx + 1, close):
            text = code[s:e]
            if exact.match(text) or (text.lstrip().startswith("{") and spread.search(text)):
                yield (
                    f.lexed.line_of(m.start()),
                    (
                        "request data is passed whole to a create or update call: every submitted "
                        "field is bound"
                    ),
                )
                break


def _splat(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        hits = _py_taint(f) if f.tree is not None else _js_taint(f)
        for line, why in sorted(set(hits)):
            yield Finding(f.path, line, why)


RULES: tuple[Rule, ...] = (
    Rule(
        id="asvsgfields.no-all-fields-serializer",
        title="Serializers and responses do not send every field of a model",
        kind=KIND_SOURCE,
        languages=("python",),
        detect=_all_fields,
        blind_spots=(
            "Python only, and only these shapes: Django and Django REST framework Meta classes "
            "with fields = '__all__' or exclude, __dict__, vars() and model_to_dict without "
            "fields passed to a response, and serializers.serialize without fields. A serializer "
            "from another framework, a JavaScript response, or an explicit field list that "
            "still includes a field the caller must not see are not judged."
        ),
        remedy="List the fields each response needs and return only those.",
    ),
    Rule(
        id="asvsgfields.no-request-body-splat",
        title="Request data is not bound whole into a model create or update",
        kind=KIND_SOURCE,
        languages=("python", "javascript", "typescript"),
        detect=_splat,
        blind_spots=(
            "Sees request data passed directly (or through one local variable) to create, update "
            "and constructor calls, as **kwargs, a spread or Object.assign. A copy made field by "
            "field, a validated schema object that itself declares every field, a loop that "
            "builds the arguments, or data fetched through a helper function is not seen; "
            "request objects are recognised only by the names request and req."
        ),
        remedy="Bind only an explicit list of fields for each create and update action.",
    ),
)
