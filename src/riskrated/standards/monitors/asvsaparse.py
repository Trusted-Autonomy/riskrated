"""Rules about code that reads or runs untrusted input: dynamic code execution, XML entity
processing, unsafe deserialization and regular expressions that backtrack badly (OWASP ASVS
chapters 1.3 and 1.5).

Languages: Python (syntax tree) and JavaScript/TypeScript (lexed, so comments and string contents
never count). The XML rule reports only explicit unsafe settings; a library default that is unsafe
in an old version is not seen.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field

from ..monitorkit import Finding, Rule, Scan, SourceFile
from ..monitorkit.model import KIND_SOURCE
from ..monitorkit.x_a import (
    JsInfo,
    js_args,
    js_calls,
    js_imported_qual,
    js_imports,
    js_modules,
    py_arg,
    py_constant_string,
    py_imported_qual,
    py_imports,
    py_kwarg,
    py_last,
    py_qualname,
    py_walk,
)

_LANGS = ("python", "javascript", "typescript")


def _unparse(node: ast.AST) -> str:
    text = ast.unparse(node)
    return text if len(text) <= 40 else text[:37] + "..."


# ------------------------------------------------------------------------------ dynamic code

_PY_EVAL = frozenset({"eval", "exec", "builtins.eval", "builtins.exec"})
_JS_EVAL = frozenset({"eval", "window.eval", "globalThis.eval", "global.eval"})
_JS_TIMERS = frozenset({"setTimeout", "setInterval", "setImmediate"})
_JS_VM = frozenset(
    {
        "vm.runInNewContext", "vm.runInThisContext", "vm.runInContext", "vm.compileFunction",
        "vm.Script",
    }
)  # fmt: skip


def _eval_py(f: SourceFile) -> Iterator[Finding]:
    assert f.tree is not None
    imports = py_imports(f.tree)
    for node, env in py_walk(f.tree):
        if not isinstance(node, ast.Call):
            continue
        qual = py_qualname(node.func, imports)
        if qual not in _PY_EVAL:
            continue
        arg = py_arg(node, 0, "source")
        if arg is None or py_constant_string(arg, env):
            continue
        yield Finding(
            f.path,
            node.lineno,
            f"{qual}() runs text that is not a constant ({_unparse(arg)})",
        )


def _eval_js(f: SourceFile) -> Iterator[Finding]:
    assert f.lexed is not None
    imports = {k: v.removeprefix("node:") for k, v in js_imports(f.lexed).items()}
    info = JsInfo(f.lexed)
    for call in js_calls(f.lexed):
        spans = js_args(f.lexed.code, call.open)
        if not spans:
            continue
        qual = js_imported_qual(call.callee, imports)
        name = call.callee
        if call.chained and qual not in _JS_VM:
            continue
        if name in _JS_EVAL or qual in _JS_VM:
            exprs = [info.expr(*spans[0])]
        elif name == "Function":
            exprs = [info.expr(s, e) for s, e in spans]
        elif name in _JS_TIMERS:
            first = info.expr(*spans[0])
            text = info.text(*spans[0])
            if not (text[:1] in "'\"`" and first.composed):
                continue
            exprs = [first]
        else:
            continue
        if all(e.known and not e.dynamic for e in exprs):
            continue
        shown = next((e.dynamic[0] for e in exprs if e.dynamic), info.text(*spans[0])[:40])
        yield Finding(
            f.path,
            call.line,
            f"{call.callee}() runs text that is not a constant ({shown})",
        )


def _eval(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        if f.tree is not None:
            yield from _eval_py(f)
        elif f.lexed is not None:
            yield from _eval_js(f)


# ------------------------------------------------------------------------------ XML

_LXML_BAD = (("resolve_entities", True), ("load_dtd", True), ("no_network", False))
_SAX_FEATURES = frozenset({"feature_external_ges", "feature_external_pes"})
_SAX_NAMES = ("external-general-entities", "external-parameter-entities")
_LIBXML_BAD = re.compile(r"\b(?:noent|dtdload)\s*:\s*true\b")


def _const(node: ast.expr | None, value: object) -> bool:
    return isinstance(node, ast.Constant) and node.value is value


def _xml_py(f: SourceFile) -> Iterator[Finding]:
    assert f.tree is not None
    imports = py_imports(f.tree)
    for node, _ in py_walk(f.tree):
        if not isinstance(node, ast.Call):
            continue
        qual = py_imported_qual(node.func, imports)
        name = py_last(node.func)
        if name == "XMLParser" and qual.startswith("lxml"):
            for kw, bad in _LXML_BAD:
                if _const(py_kwarg(node, kw), bad):
                    yield Finding(
                        f.path,
                        node.lineno,
                        f"an lxml XMLParser is created with {kw}={bad}: external entities or "
                        "DTDs are processed",
                    )
        elif name == "setFeature" and len(node.args) >= 2 and _const(node.args[1], True):
            feature = node.args[0]
            attr = feature.attr if isinstance(feature, ast.Attribute) else ""
            text = feature.value if isinstance(feature, ast.Constant) else ""
            if attr in _SAX_FEATURES or any(n in str(text) for n in _SAX_NAMES):
                yield Finding(
                    f.path,
                    node.lineno,
                    "an XML parser feature enables external entity processing",
                )
        elif qual.startswith("xmltodict") and _const(py_kwarg(node, "disable_entities"), False):
            yield Finding(f.path, node.lineno, "xmltodict is called with disable_entities=False")


def _xml_js(f: SourceFile) -> Iterator[Finding]:
    assert f.lexed is not None
    if not any(m.startswith("libxmljs") for m in js_modules(f.lexed)):
        return
    imports = js_imports(f.lexed)
    for call in js_calls(f.lexed):
        qual = js_imported_qual(call.callee, imports)
        if not qual.startswith("libxmljs"):
            continue
        spans = js_args(f.lexed.code, call.open)
        if spans and _LIBXML_BAD.search(f.lexed.code[call.open : spans[-1][1]]):
            yield Finding(
                f.path,
                call.line,
                f"{call.callee}() is called with noent or dtdload set to true: external "
                "entities or DTDs are processed",
            )


def _xml(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        if f.tree is not None:
            yield from _xml_py(f)
        elif f.lexed is not None:
            yield from _xml_js(f)


# ------------------------------------------------------------------------------ deserialization

_UNSAFE_PY = frozenset(
    {
        "pickle.load", "pickle.loads", "pickle.Unpickler", "cPickle.load", "cPickle.loads",
        "_pickle.load", "_pickle.loads", "dill.load", "dill.loads", "cloudpickle.load",
        "cloudpickle.loads", "marshal.load", "marshal.loads", "shelve.open", "jsonpickle.decode",
        "jsonpickle.unpickler.decode", "pandas.read_pickle", "joblib.load", "yaml.unsafe_load",
        "yaml.unsafe_load_all", "yaml.full_load", "yaml.full_load_all",
    }
)  # fmt: skip
_YAML_LOAD = frozenset({"yaml.load", "yaml.load_all"})
_YAML_SAFE = frozenset({"SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"})
_JS_UNSAFE_YAML = re.compile(r"\bDEFAULT_FULL_SCHEMA\b|\bDEFAULT_UNSAFE_SCHEMA\b")


def _deser_py(f: SourceFile) -> Iterator[Finding]:
    assert f.tree is not None
    imports = py_imports(f.tree)
    for node, _ in py_walk(f.tree):
        if not isinstance(node, ast.Call):
            continue
        qual = py_imported_qual(node.func, imports)
        if qual in _UNSAFE_PY:
            yield Finding(
                f.path,
                node.lineno,
                f"{qual}() can run code chosen by whoever wrote the data it reads",
            )
        elif qual in _YAML_LOAD:
            loader = py_kwarg(node, "Loader") or py_arg(node, 1)
            if loader is None or py_last(loader) not in _YAML_SAFE:
                yield Finding(
                    f.path,
                    node.lineno,
                    f"{qual}() is called without a safe loader (use yaml.safe_load)",
                )
        elif qual == "torch.load" and not _const(py_kwarg(node, "weights_only"), True):
            yield Finding(f.path, node.lineno, "torch.load() is called without weights_only=True")
        elif qual in ("numpy.load", "numpy.lib.npyio.load") and _const(
            py_kwarg(node, "allow_pickle"), True
        ):
            yield Finding(f.path, node.lineno, "numpy.load() is called with allow_pickle=True")


def _deser_js(f: SourceFile) -> Iterator[Finding]:
    assert f.lexed is not None
    modules = js_modules(f.lexed)
    imports = js_imports(f.lexed)
    for call in js_calls(f.lexed):
        qual = js_imported_qual(call.callee, imports)
        if qual == "node-serialize.unserialize":
            yield Finding(
                f.path, call.line, "node-serialize unserialize() can run code held in the data"
            )
        elif qual in ("js-yaml.load", "js-yaml.loadAll") or (
            "js-yaml" in modules and call.callee.rsplit(".", 1)[-1] in ("load", "loadAll")
        ):
            spans = js_args(f.lexed.code, call.open)
            if spans and _JS_UNSAFE_YAML.search(f.lexed.code[call.open : spans[-1][1]]):
                yield Finding(
                    f.path,
                    call.line,
                    "js-yaml is called with a schema that builds functions or arbitrary types",
                )


def _deser(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        if f.tree is not None:
            yield from _deser_py(f)
        elif f.lexed is not None:
            yield from _deser_js(f)


# ------------------------------------------------------------------------------ regex backtracking


@dataclass
class _Node:
    lo: int
    hi: int | None  # None: unbounded
    alts: list[list[_Node]] = field(default_factory=list)  # a group's alternatives
    possessive: bool = False
    group: bool = False


_BRACES = re.compile(r"\{(\d+)(,(\d*))?\}")


def _parse_seq(p: str, i: int, depth: int) -> tuple[list[list[_Node]], int]:
    alts: list[list[_Node]] = [[]]
    n = len(p)
    while i < n:
        c = p[i]
        if c == ")" and depth > 0:
            return alts, i
        if c == "|":
            alts.append([])
            i += 1
            continue
        node: _Node | None
        if c == "\\":
            node = _Node(1, 1)
            i += 2
        elif c == "[":
            j = i + 1
            if j < n and p[j] == "^":
                j += 1
            if j < n and p[j] == "]":
                j += 1
            while j < n and p[j] != "]":
                j += 2 if p[j] == "\\" else 1
            node = _Node(1, 1)
            i = j + 1
        elif c == "(":
            j = i + 1
            kind = ""
            if p.startswith("?", j):
                m = re.match(r"\?(?:<=|<!|P?<[^>]*>|:|=|!|>|#[^)]*|[a-zA-Z-]+:?)", p[j:])
                if m:
                    kind = m.group(0)
                    j += len(kind)
            body, j = _parse_seq(p, j, depth + 1)
            i = j + 1
            if kind in ("?=", "?!", "?<=", "?<!") or kind.startswith("?#"):
                node = None  # zero width
            else:
                node = _Node(1, 1, body, group=True, possessive=kind == "?>")
        elif c in "^$":
            node = None
            i += 1
        else:
            node = _Node(1, 1)
            i += 1
        # quantifier
        lo: int = 1
        hi: int | None = 1
        if i < n:
            q = p[i]
            if q == "*":
                lo, hi, i = 0, None, i + 1
            elif q == "+":
                lo, hi, i = 1, None, i + 1
            elif q == "?":
                lo, hi, i = 0, 1, i + 1
            elif q == "{":
                m = _BRACES.match(p, i)
                if m:
                    lo = int(m.group(1))
                    hi = lo if m.group(2) is None else (int(m.group(3)) if m.group(3) else None)
                    i = m.end()
            if i < n and (lo, hi) != (1, 1) and p[i] == "?":
                i += 1  # lazy
            elif i < n and (lo, hi) != (1, 1) and p[i] == "+" and node is not None:
                node.possessive = True
                i += 1
        if node is not None:
            node.lo, node.hi = lo, hi
            alts[-1].append(node)
    return alts, i


def _ambiguous(nodes: Iterable[_Node]) -> bool:
    for node in nodes:
        if not node.group:
            continue
        if _walk_alts(node.alts):
            return True
        if node.hi is None and not node.possessive and len(node.alts) == 1:
            body = node.alts[0]
            required = [n for n in body if n.lo >= 1]
            optional = [n for n in body if n.lo == 0]
            if (len(required) == 1 and required[0].hi is None and not required[0].possessive) or (
                not required and any(n.hi is None for n in optional)
            ):
                return True
    return False


def _walk_alts(alts: list[list[_Node]]) -> bool:
    return any(_ambiguous(seq) for seq in alts)


def nested_quantifier(pattern: str) -> bool:
    """True if the regex has a repeated group whose body can match the same text in many ways
    (for example `(a+)+` or `(\\w+\\s?)*`)."""
    if len(pattern) > 2000:
        return False
    try:
        alts, _ = _parse_seq(pattern, 0, 0)
    except (IndexError, RecursionError):
        return False
    return _walk_alts(alts)


_RE_FUNCS = frozenset(
    {"compile", "match", "search", "fullmatch", "sub", "subn", "split", "findall", "finditer"}
)


def _backtrack_py(f: SourceFile) -> Iterator[Finding]:
    assert f.tree is not None
    imports = py_imports(f.tree)
    for node, _ in py_walk(f.tree):
        if not isinstance(node, ast.Call):
            continue
        module, _, func = py_imported_qual(node.func, imports).rpartition(".")
        if module not in ("re", "regex") or func not in _RE_FUNCS:
            continue
        arg = py_arg(node, 0, "pattern")
        if (
            isinstance(arg, ast.Constant)
            and isinstance(arg.value, str)
            and nested_quantifier(arg.value)
        ):
            yield Finding(
                f.path,
                node.lineno,
                f"regex {arg.value[:40]!r} repeats a group that can match the same text in "
                "many ways, so a failing match can take exponential time",
            )


def _backtrack_js(f: SourceFile) -> Iterator[Finding]:
    assert f.lexed is not None
    lexed = f.lexed
    constructed: set[int] = set()
    for call in js_calls(lexed):
        if call.callee != "RegExp" or call.chained:
            continue
        spans = js_args(lexed.code, call.open)
        if not spans:
            continue
        lits = lexed.strings_between(*spans[0])
        if len(lits) == 1 and lits[0].kind in ("single", "double") and not lits[0].interpolated:
            constructed.add(lits[0].offset)
    for lit in lexed.strings:
        if lit.kind == "regex":
            pattern = lit.value
        elif lit.offset in constructed:
            pattern = lit.value.replace("\\\\", "\\")
        else:
            continue
        if nested_quantifier(pattern):
            yield Finding(
                f.path,
                lit.line,
                f"regex {pattern[:40]!r} repeats a group that can match the same text in many "
                "ways, so a failing match can take exponential time",
            )


def _backtrack(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        if f.tree is not None:
            yield from _backtrack_py(f)
        elif f.lexed is not None:
            yield from _backtrack_js(f)


RULES: tuple[Rule, ...] = (
    Rule(
        id="asvsaparse.dynamic-code-execution",
        title="Code does not run text built at run time (eval, exec, Function, vm)",
        kind=KIND_SOURCE,
        languages=_LANGS,
        detect=_eval,
        blind_spots=(
            "Finds eval and exec in Python and eval, new Function, string timers and vm.run* "
            "in Node whose argument is not a constant string. ast.literal_eval is allowed. "
            "It does not see code run through compile plus exec of a name, importlib, a "
            "shell, an expression language, or any other language, and it cannot judge whether "
            "a flagged value could come from an attacker."
        ),
        remedy="Parse the data with a data parser, or map allowed names to functions.",
    ),
    Rule(
        id="asvsaparse.xml-entities-enabled",
        title="XML parsers are not configured to resolve external entities or load DTDs",
        kind=KIND_SOURCE,
        languages=_LANGS,
        detect=_xml,
        blind_spots=(
            "Reports only explicit unsafe settings: lxml XMLParser with resolve_entities, "
            "load_dtd or no_network=False, a SAX external-entity feature set true, xmltodict "
            "disable_entities=False and libxmljs noent or dtdload true. A library default that "
            "is unsafe in an old release, entity expansion limits and other languages are not "
            "covered."
        ),
        remedy="Leave entity and DTD processing off, or use a hardened parser such as defusedxml.",
    ),
    Rule(
        id="asvsaparse.unsafe-deserialization",
        title="Data is not read with formats that can run code (pickle, unsafe YAML)",
        kind=KIND_SOURCE,
        languages=_LANGS,
        detect=_deser,
        blind_spots=(
            "Finds pickle, marshal, shelve, dill, jsonpickle, yaml.load without a safe loader, "
            "torch.load without weights_only, numpy.load with allow_pickle, joblib, and Node "
            "node-serialize and js-yaml full schemas. It cannot tell trusted from untrusted data, "
            "so a pickle of data the program wrote itself is flagged, and other languages are not "
            "read."
        ),
        remedy="Read untrusted data as JSON or another data-only format, or yaml.safe_load.",
    ),
    Rule(
        id="asvsaparse.regex-backtracking",
        title="Regular expressions do not repeat a group that can match the same text many ways",
        kind=KIND_SOURCE,
        languages=_LANGS,
        detect=_backtrack,
        blind_spots=(
            "Reads constant patterns passed to re/regex calls and RegExp, and JavaScript regex "
            "literals. Flags an unbounded group whose body is one unbounded part, such as (a+)+ "
            "or (\\w+\\s?)*. Alternation overlap like (a|aa)+, a pattern built at run time, "
            "quantified "
            "back-references, and engines with linear-time matching (such as RE2) are not judged."
        ),
        remedy="Rewrite the group so each character matches one way, or use a linear-time engine.",
    ),
)
