"""Rules about JavaScript/TypeScript request handling and parameter sources.

Languages: JavaScript and TypeScript (lexed, so comments and strings do not count), plus Python for
the merged-parameter-source rule (syntax tree). A request is recognised by the names `req`,
`request` and `ctx.request` only. Nothing is run.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable, Iterator

from ..monitorkit import Finding, Rule, Scan, SourceFile
from ..monitorkit.model import KIND_SOURCE
from ..monitorkit.x_g import calls, close_of, dotted, split_args

# ---------------------------------------------------------------- strict equality

_LOOSE = re.compile(r"(?<![=!<>])(==|!=)(?!=)")
_NULLISH = re.compile(r"\s*(?:null|undefined|void\s+0)(?![\w$])")
_TYPEOF = re.compile(r"typeof\b[^=!;{}]*\Z")
_MAX_PER_FILE = 10


def _loose(f: SourceFile) -> Iterator[tuple[int, str]]:
    assert f.lexed is not None
    code = f.lexed.code
    count = 0
    for m in _LOOSE.finditer(code):
        left = code[max(0, m.start() - 80) : m.start()]
        right = code[m.end() : m.end() + 40]
        if _NULLISH.match(right) or re.search(r"(?:null|undefined)\s*\Z", left):
            continue  # `x == null` is the deliberate "null or undefined" test
        if _TYPEOF.search(left):
            continue  # typeof results are always strings
        count += 1
        if count > _MAX_PER_FILE:
            return
        yield (
            f.lexed.line_of(m.start()),
            f"loose comparison {m.group(1)}: types are coerced; use {m.group(1)}=",
        )


def _strict_equality(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        for line, why in _loose(f):
            yield Finding(f.path, line, why)


# ---------------------------------------------------------------- prototype pollution

_SOURCE = r"(?:req|request|ctx\s*\.\s*request)\s*\.\s*(?:body|query|params)"
_REQUEST_KEYED = re.compile(rf"\[\s*{_SOURCE}[^\]]*\]\s*(?:\[[^\]]*\]\s*)*=(?!=)")
_ALIAS_DEF = re.compile(
    rf"(?:const|let|var)\s+([\w$]+)\s*(?::[^=;]+)?=\s*(?:await\s+)?{_SOURCE}\s*(?:\.\s*[\w$]+|\[[^\]]*\])"
)
_MERGE_SINK = re.compile(
    r"(?<![\w$])(?:(?:_|lodash|\$)\s*\.\s*(?:merge|mergeWith|defaultsDeep|set|setWith|zipObjectDeep|extend)"
    r"|(?:deepmerge|deepMerge|mergeDeep|merge|deepExtend|defaultsDeep|setValue|dset|setByPath)\w*)\s*\("
)
_MERGE_NAME = re.compile(
    r"(merge|extend|deepassign|deepcopy|deepclone|mixin|defaults|setpath|setvalue|deepset|"
    r"setbypath|assigndeep)",
    re.I,
)
_FN_DEF = re.compile(
    r"(?:function\s+([\w$]+)\s*\(|(?:const|let|var)\s+([\w$]+)\s*=\s*(?:async\s*)?"
    r"(?:function\s*\(|\([^)]*\)\s*(?::[^=]+)?=>|[\w$]+\s*=>))"
)
_COMPUTED_WRITE = re.compile(r"[\w$\]\)]\s*\[\s*([A-Za-z_$][\w$]*)\s*\]\s*=(?!=)")
_GUARD = re.compile(
    r"__proto__|prototype|constructor|hasOwn|Object\s*\.\s*create\s*\(\s*null|new\s+Map\b|"
    r"isSafeKey|isUnsafeKey|isPlainObject|Reflect\s*\.\s*defineProperty|Object\s*\.\s*defineProperty"
)


def _pollution(f: SourceFile) -> Iterator[tuple[int, str]]:
    assert f.lexed is not None
    lexed = f.lexed
    code = lexed.code
    aliases = {m.group(1) for m in _ALIAS_DEF.finditer(code)}
    for m in _REQUEST_KEYED.finditer(code):
        yield lexed.line_of(m.start()), "a property named by request data is written to an object"
    if aliases:
        names = "|".join(map(re.escape, sorted(aliases)))
        keyed = re.compile(rf"\[\s*(?:{names})\s*\]\s*(?:\[[^\]]*\]\s*)*=(?!=)")
        for m in keyed.finditer(code):
            yield (
                lexed.line_of(m.start()),
                "a property named by request data is written to an object",
            )
    for m in re.finditer(r"__proto__\s*(?:\]\s*)?=(?!=)", code):
        yield lexed.line_of(m.start()), "__proto__ is assigned directly"
    for m, open_idx, close in calls(code, _MERGE_SINK):
        for s, e in split_args(code, open_idx + 1, close):
            if re.search(_SOURCE, code[s:e]):
                yield (
                    lexed.line_of(m.start()),
                    ("request data is deep-merged or set by path into an object"),
                )
                break
    for m in _FN_DEF.finditer(code):
        name = m.group(1) or m.group(2)
        if not _MERGE_NAME.search(name):
            continue
        brace = code.find("{", m.end())
        if brace < 0 or code.find(";", m.end(), brace) >= 0:
            continue
        end = close_of(code, brace) + 1
        body = code[brace:end]
        quoted = {x.value for x in lexed.strings_between(brace, end)}
        guarded = _GUARD.search(body) or quoted & {"__proto__", "constructor", "prototype"}
        if _COMPUTED_WRITE.search(body) and not guarded:
            yield (
                lexed.line_of(m.start()),
                (f"{name}() writes computed keys without checking for __proto__ or constructor"),
            )


def _prototype(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        for line, why in sorted(set(_pollution(f))):
            yield Finding(f.path, line, why)


# ---------------------------------------------------------------- merged parameter sources

_PY_MERGED = ("request.values", "request.REQUEST", "self.request.values", "flask.request.values")
_PY_BOTTLE = frozenset({"pyramid", "webob", "bottle"})
_JS_PARAM = re.compile(r"(?<![\w$.])(?:req|request)\s*\.\s*param\s*\(")
_JS_SRC = re.compile(r"(?:req|request)\s*\.\s*(body|query|params)(?![\w$])")
_JS_FIELD_TWICE = re.compile(
    r"(?:req|request)\s*\.\s*(body|query|params)\s*\.\s*([\w$]+)\s*(?:\|\||\?\?)\s*"
    r"(?:req|request)\s*\.\s*(body|query|params)\s*\.\s*\2(?![\w$])"
)


def _py_merged(f: SourceFile) -> Iterator[tuple[int, str]]:
    assert f.tree is not None
    mods = {
        (a.name if isinstance(n, ast.Import) else (n.module or "")).split(".")[0]
        for n in ast.walk(f.tree)
        if isinstance(n, (ast.Import, ast.ImportFrom))
        for a in (n.names if isinstance(n, ast.Import) else [ast.alias(name="")])
    }
    for n in ast.walk(f.tree):
        if isinstance(n, ast.Attribute):
            name = dotted(n)
            if name in _PY_MERGED or (name == "request.params" and mods & _PY_BOTTLE):
                yield n.lineno, f"{name} merges query and body parameters into one lookup"


def _js_merged(f: SourceFile) -> Iterator[tuple[int, str]]:
    assert f.lexed is not None
    code = f.lexed.code
    for m in _JS_PARAM.finditer(code):
        yield f.lexed.line_of(m.start()), "req.param() reads route, body and query values in turn"
    for m in _JS_FIELD_TWICE.finditer(code):
        if m.group(1) != m.group(3):
            yield (
                f.lexed.line_of(m.start()),
                (f"the same field is read from req.{m.group(1)} or else req.{m.group(3)}"),
            )
    for m, open_idx, close in calls(code, re.compile(r"(?<![\w$.])Object\s*\.\s*assign\s*\(")):
        sources = {x.group(1) for x in _JS_SRC.finditer(code[open_idx:close])}
        if len(sources) > 1:
            yield (
                f.lexed.line_of(m.start()),
                "values from several request sources are merged into one object",
            )
    for m in re.finditer(
        r"\{[^{}]*\.\.\.\s*(?:req|request)\s*\.\s*(?:body|query|params)[^{}]*\}", code
    ):
        sources = {x.group(1) for x in _JS_SRC.finditer(m.group(0))}
        if len(sources) > 1:
            yield (
                f.lexed.line_of(m.start()),
                "values from several request sources are merged into one object",
            )


def _merged(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        hits = _py_merged(f) if f.tree is not None else _js_merged(f)
        for line, why in sorted(set(hits)):
            yield Finding(f.path, line, why)


RULES: tuple[Rule, ...] = (
    Rule(
        id="asvsgweb.strict-equality",
        title="JavaScript and TypeScript compare with === and !==",
        kind=KIND_SOURCE,
        languages=("javascript", "typescript"),
        detect=_strict_equality,
        blind_spots=(
            "Finds the loose operators == and != in code (not in comments or strings), except "
            "comparisons with null or undefined and typeof tests. It does not follow whether a "
            "value was type-checked before use, and Python and other languages are not read "
            "(Python has no implicit equality coercion); a linter rule (eqeqeq) is not read."
        ),
        remedy="Use === and !== and check input types explicitly.",
    ),
    Rule(
        id="asvsgweb.no-prototype-pollution-sinks",
        title="JavaScript does not write request-named keys or merge request data into objects",
        kind=KIND_SOURCE,
        languages=("javascript", "typescript"),
        detect=_prototype,
        blind_spots=(
            "Finds four shapes: a property named by request data (or one local alias of it) on the "
            "left of an assignment; a direct __proto__ assignment; request data passed to a deep "
            "merge or set-by-path call (lodash, jQuery extend, deepmerge and similarly named "
            "functions); and a merge/extend/clone/set-path function that writes computed keys "
            "with no __proto__, constructor, hasOwn or Map guard. Whether the library version is "
            "patched, keys that reach a merge through other variables, and Object.create(null) "
            "objects used elsewhere are not seen."
        ),
        remedy="Hold dynamic keys in a Map, reject __proto__ and constructor keys.",
    ),
    Rule(
        id="asvsgweb.no-merged-parameter-sources",
        title="Request parameters are read from a named source, not a merged lookup",
        kind=KIND_SOURCE,
        languages=("python", "javascript", "typescript"),
        detect=_merged,
        blind_spots=(
            "Finds reads of a framework's merged parameter lookup (Flask request.values, Django "
            "request.REQUEST, Pyramid, WebOb and Bottle request.params, Express req.param) and "
            "objects or fallbacks that combine several of req.body, req.query and req.params. It "
            "does not check how repeated parameters in one source (an array in Express) are "
            "handled, so a query value that arrives as an array is not seen."
        ),
        remedy="Read each parameter from the one source that should supply it and reject repeats.",
    ),
)
