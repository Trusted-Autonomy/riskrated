"""Rules about data written into HTML, scripts and JSON (OWASP ASVS chapters 1.2 and 1.3).

Languages: Python (syntax tree) and JavaScript/TypeScript (lexed, so comments and string contents
never count). The rules look for the constructs that put a run-time value into markup without
encoding it: template autoescape switched off, a value marked "safe", a raw HTML sink, markup or
JSON built by formatting strings, and Markdown rendered to HTML with no sanitizer in the file.
Template files (Jinja2, Django, EJS, Handlebars) are not read: `|safe`, `{% autoescape off %}`
and `<%-` in them are not seen.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from ..monitorkit import Finding, Rule, Scan, SourceFile
from ..monitorkit.model import KIND_SOURCE
from ..monitorkit.x_a import (
    Env,
    JsInfo,
    PyExpr,
    js_args,
    js_calls,
    js_imported_qual,
    js_imports,
    js_modules,
    py_constant_string,
    py_expr,
    py_imported_qual,
    py_imports,
    py_kwarg,
    py_last,
    py_walk,
)

_LANGS = ("python", "javascript", "typescript")
_TAG = re.compile(
    r"(?i)<(?:p|div|span|a|b|i|u|h[1-6]|ul|ol|li|table|tr|td|th|script|img|br|strong|em|form|"
    r"input|html|body|head|title|style|button|label|option|select|pre|textarea|iframe)[\s>/]"
)
_ESCAPING_PY = re.compile(
    r"(?i)escape|sanitiz|purif|bleach|nh3|cleaner|format_html|html_sanitizer|quote_plus"
)
_SANITIZING_PY = re.compile(r"(?i)sanitiz|purif|bleach|nh3|cleaner|html_sanitizer")
_ESCAPING_JS = re.compile(
    r"(?:[\w$]+\s*\.\s*)*(?:\w*(?:[Ee]scape|[Ss]anitiz|[Pp]urif)\w*|xss|filterXSS|encode\w*|"
    r"textContent)\s*\("
)
_SANITIZING_JS = re.compile(
    r"(?:[\w$]+\s*\.\s*)*(?:\w*[Ss]anitiz\w*|\w*[Pp]urif\w*|xss|filterXSS)\s*\("
)
_SAFE_MARKERS = frozenset({"mark_safe", "SafeString", "SafeText", "Markup"})
_SAFE_ROOTS = frozenset({"django", "markupsafe", "jinja2", "flask", "werkzeug"})
_ENV_NAMES = frozenset(
    {"jinja2.Environment", "jinja2.environment.Environment", "jinja2.sandbox.SandboxedEnvironment"}
)
_RESPONSE_CALLS = frozenset(
    {"HttpResponse", "HTMLResponse", "Response", "make_response", "write", "send", "Markup"}
)


def _escaping_py(call: ast.Call) -> bool:
    return bool(_ESCAPING_PY.search(ast.unparse(call.func)))


def _sanitizing_py(call: ast.Call) -> bool:
    return bool(_SANITIZING_PY.search(ast.unparse(call.func)))


def _value_ok_py(node: ast.expr, env: Env, safe: re.Pattern[str], depth: int = 0) -> bool:
    """A constant string, an escaped or sanitized value, or a composition of such parts."""
    if depth > 4:
        return False
    if py_constant_string(node, env):
        return True
    if isinstance(node, ast.Call):
        return bool(safe.search(ast.unparse(node.func)))
    if isinstance(node, ast.Name):
        values = env.find(node.id)
        return bool(values) and all(_value_ok_py(v, env, safe, depth + 1) for v in values or [])
    expr = py_expr(node, env, lambda c: bool(safe.search(ast.unparse(c.func))))
    return expr.known and not expr.dynamic


@dataclass(frozen=True)
class _Sink:
    line: int
    kind: str  # "raw": a marker or sink that writes the value as HTML; "html": HTML text built
    what: str
    ok_escaped: bool  # the value is constant or escaped
    ok_sanitized: bool  # the value is constant or sanitized


def _sinks_py(f: SourceFile) -> Iterator[_Sink]:
    assert f.tree is not None
    imports = py_imports(f.tree)
    covered: set[int] = set()
    for node, env in py_walk(f.tree):
        if id(node) in covered:
            continue
        if isinstance(node, ast.Call):
            qual = py_imported_qual(node.func, imports)
            name = py_last(node.func)
            root = qual.split(".", 1)[0]
            if name in _SAFE_MARKERS and root in _SAFE_ROOTS and node.args:
                arg = node.args[0]
                yield _Sink(
                    node.lineno,
                    "raw",
                    f"{name}({ast.unparse(arg)[:30]}) marks a value as already-safe HTML",
                    _value_ok_py(arg, env, _ESCAPING_PY),
                    _value_ok_py(arg, env, _SANITIZING_PY),
                )
                continue
            if name in _RESPONSE_CALLS and node.args:
                found = _html_string(node.args[0], env)
                if found is not None:
                    covered.update(id(n) for n in ast.walk(node.args[0]))
                    yield _Sink(node.lineno, "html", found, False, False)
        elif isinstance(node, ast.Return) and node.value is not None:
            found = _html_string(node.value, env)
            if found is not None:
                covered.update(id(n) for n in ast.walk(node.value))
                yield _Sink(node.lineno, "html", found, False, False)


def _html_string(node: ast.expr, env: Env) -> str | None:
    """Text of the problem when `node` is HTML built from values that are not escaped."""
    if not isinstance(node, (ast.JoinedStr, ast.BinOp, ast.Call)):
        return None
    expr: PyExpr = py_expr(node, env, _escaping_py)
    if expr.composed and _TAG.search(expr.literal):
        shown = ", ".join(ast.unparse(d)[:30] for d in expr.dynamic[:2])
        return f"HTML text is built from a value ({shown}) that is not escaped"
    return None


def _autoescape_py(f: SourceFile) -> Iterator[Finding]:
    assert f.tree is not None
    imports = py_imports(f.tree)
    for node, _ in py_walk(f.tree):
        if isinstance(node, ast.Call):
            if py_imported_qual(node.func, imports) not in _ENV_NAMES:
                continue
            if any(k.arg is None for k in node.keywords):
                continue
            value = py_kwarg(node, "autoescape")
            if value is None or (isinstance(value, ast.Constant) and not value.value):
                yield Finding(
                    f.path,
                    node.lineno,
                    "a Jinja2 Environment is created with autoescape off (the default)",
                )
        elif isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values, strict=True):
                if (
                    isinstance(key, ast.Constant)
                    and key.value == "autoescape"
                    and isinstance(value, ast.Constant)
                    and value.value is False
                ):
                    yield Finding(f.path, node.lineno, "template option autoescape is set to False")


# ---- JavaScript / TypeScript

_INNER_HTML = re.compile(r"\.\s*(?:innerHTML|outerHTML)\s*\+?=(?!=)\s*")
_DANGEROUS = re.compile(r"\bdangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*")
_NO_ESCAPE = re.compile(r"\bnoEscape\s*:\s*true\b")
_RAW_CALLS = {
    "insertAdjacentHTML": 1,
    "write": 0,
    "writeln": 0,
}
_SERVER_CALLS = frozenset(
    {"res.send", "res.write", "res.end", "response.send", "response.write", "reply.send"}
)


def _value_ok_js(info: JsInfo, start: int, end: int, safe: re.Pattern[str]) -> bool:
    expr = info.expr(start, end, safe)
    text = info.text(start, end)
    if expr.known and not expr.dynamic:
        return True
    if safe.match(text):
        return True
    if re.fullmatch(r"[A-Za-z_$][\w$]*", text):
        spans = info.assigns().get(text)
        if not spans:
            return False
        return all(_value_ok_js(info, s, e, safe) for s, e in spans if (s, e) != (start, end))
    return False


def _sinks_js(f: SourceFile) -> Iterator[_Sink]:
    assert f.lexed is not None
    info = JsInfo(f.lexed)
    code = f.lexed.code
    line_of = f.lexed.line_of

    def raw(start: int, end: int, label: str, offset: int) -> _Sink:
        return _Sink(
            line_of(offset),
            "raw",
            label,
            _value_ok_js(info, start, end, _ESCAPING_JS),
            _value_ok_js(info, start, end, _SANITIZING_JS),
        )

    for m in _INNER_HTML.finditer(code):
        end = info._statement_end(m.end())
        yield raw(m.end(), end, "a value is assigned to innerHTML or outerHTML", m.start())
    for m in _DANGEROUS.finditer(code):
        close = code.find("}", m.end())
        depth_end = _find_close(code, m.end())
        yield raw(
            m.end(),
            depth_end if depth_end > 0 else close,
            "a value is passed to dangerouslySetInnerHTML",
            m.start(),
        )
    imports = js_imports(f.lexed)
    for call in js_calls(f.lexed):
        name = call.callee.rsplit(".", 1)[-1]
        spans = js_args(code, call.open)
        if not spans:
            continue
        if name == "insertAdjacentHTML" and len(spans) > 1:
            yield raw(*spans[1], "a value is passed to insertAdjacentHTML", call.start)
        elif name in ("write", "writeln") and call.callee.startswith("document."):
            yield raw(*spans[0], f"a value is passed to {call.callee}", call.start)
        elif (
            name == "html"
            and call.chained
            and re.search(r"(?:\$|jQuery)\s*\(", code[max(0, call.start - 160) : call.start])
        ):
            yield raw(*spans[0], "a value is passed to jQuery .html()", call.start)
        elif (
            js_imported_qual(call.callee, imports) in _SERVER_CALLS or call.callee in _SERVER_CALLS
        ):
            expr = info.expr(*spans[0], _ESCAPING_JS)
            if expr.composed and _TAG.search(expr.literal):
                yield _Sink(
                    call.line,
                    "html",
                    f"HTML text is built from a value ({', '.join(expr.dynamic[:2])}) "
                    "that is not escaped",
                    False,
                    False,
                )


def _find_close(code: str, i: int) -> int:
    depth = 0
    for j in range(i, min(len(code), i + 20_000)):
        c = code[j]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                return j
            depth -= 1
    return -1


def _no_escape_js(f: SourceFile) -> Iterator[Finding]:
    assert f.lexed is not None
    for m in _NO_ESCAPE.finditer(f.lexed.code):
        yield Finding(
            f.path,
            f.lexed.line_of(m.start()),
            "a template engine option noEscape is set to true",
        )


def _bypassed(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        if f.tree is not None:
            yield from _autoescape_py(f)
            sinks = _sinks_py(f)
        elif f.lexed is not None:
            yield from _no_escape_js(f)
            sinks = _sinks_js(f)
        else:
            continue
        for sink in sinks:
            if not sink.ok_escaped:
                yield Finding(f.path, sink.line, sink.what + ": escape it first")


def _unsanitized(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        if f.tree is not None:
            sinks = _sinks_py(f)
        elif f.lexed is not None:
            sinks = _sinks_js(f)
        else:
            continue
        for sink in sinks:
            if sink.kind == "raw" and not sink.ok_sanitized:
                yield Finding(
                    f.path,
                    sink.line,
                    sink.what + " and no sanitizer call is applied to it first",
                )


# ------------------------------------------------------------------------------ JSON and script

_JSON_PART = re.compile(r'\{\s*"[^"\\\n]*"\s*:|<script\b', re.IGNORECASE)
_MESSAGE_CALLS = frozenset(
    {"print", "echo", "secho", "debug", "info", "warning", "warn", "error", "exception", "critical"}
)
_JSON_SAFE_PY = re.compile(r"(?i)dumps|tojson|to_json|json_script|escapejs|jsonify|\bdump\b")
_JSON_SAFE_JS = re.compile(
    r"(?:[\w$]+\s*\.\s*)*(?:JSON\s*\.\s*stringify|serialize\w*|encodeURIComponent|"
    r"\w*[Ee]scape\w*)\s*\("
)


def _prose(literal: str) -> bool:
    """Text around a JSON example that reads as a sentence (a prompt or a message)."""
    if re.search(r'"<[^"\n]*>"', literal):  # a schema example: "name": "<the name>"
        return True
    words = re.findall(r"\b[A-Za-z]{3,}\b", re.sub(r'"[^"\n]*"', " ", literal))
    return len(words) > 6


def _json_safe_py(call: ast.Call) -> bool:
    return bool(_JSON_SAFE_PY.search(py_last(call.func)))


def _json_py(f: SourceFile) -> Iterator[Finding]:
    assert f.tree is not None
    covered: set[int] = set()
    for node in ast.walk(f.tree):  # messages that quote JSON are not JSON being built
        if isinstance(node, ast.Raise) or (
            isinstance(node, ast.Call) and py_last(node.func) in _MESSAGE_CALLS
        ):
            covered.update(id(n) for n in ast.walk(node))
    for node, env in py_walk(f.tree):
        if id(node) in covered or not isinstance(node, (ast.JoinedStr, ast.BinOp, ast.Call)):
            continue
        if isinstance(node, ast.Call) and py_last(node.func) not in ("format", "format_map"):
            continue
        expr = py_expr(node, env, _json_safe_py)
        if not expr.known:
            continue
        covered.update(id(n) for n in ast.walk(node))
        if expr.composed and _JSON_PART.search(expr.literal) and not _prose(expr.literal):
            shown = ", ".join(ast.unparse(d)[:30] for d in expr.dynamic[:2])
            yield Finding(
                f.path,
                node.lineno,
                f"JSON or an inline script is built as text from a value ({shown}) "
                "not passed through a JSON encoder",
            )


def _json_js(f: SourceFile) -> Iterator[Finding]:
    assert f.lexed is not None
    info = JsInfo(f.lexed)
    for offset, expr in info.compositions(_JSON_SAFE_JS):
        if expr.composed and _JSON_PART.search(expr.literal) and not _prose(expr.literal):
            yield Finding(
                f.path,
                f.lexed.line_of(offset),
                f"JSON or an inline script is built as text from a value "
                f"({', '.join(expr.dynamic[:2])}) not passed through a JSON encoder",
            )


def _json(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        if f.tree is not None:
            yield from _json_py(f)
        elif f.lexed is not None:
            yield from _json_js(f)


# ------------------------------------------------------------------------------ Markdown

_SANITIZER_PY = frozenset({"bleach", "nh3", "html_sanitizer", "lxml_html_clean", "django_bleach"})
_SANITIZER_JS = frozenset(
    {"dompurify", "isomorphic-dompurify", "sanitize-html", "xss", "js-xss", "sanitizer"}
)
_MD_RAW_PY = frozenset({"markdown", "commonmark"})
_MD_RAW_JS = frozenset({"marked", "showdown", "snarkdown", "markdown"})
_DOM_PURIFY = re.compile(r"\bDOMPurify\b|\bsanitizeHtml\s*\(")


def _markdown_py(f: SourceFile) -> Iterator[Finding]:
    assert f.tree is not None
    imports = py_imports(f.tree)
    roots = {v.lstrip(".").split(".", 1)[0] for v in imports.values()}
    if roots & _SANITIZER_PY:
        return
    for node, _ in py_walk(f.tree):
        if not isinstance(node, ast.Call):
            continue
        qual = py_imported_qual(node.func, imports)
        root = qual.split(".", 1)[0]
        raw = False
        if root in _MD_RAW_PY and "." in qual:
            raw = True
        elif root == "markdown2" and "." in qual:
            raw = py_kwarg(node, "safe_mode") is None
        elif root == "mistune" and "." in qual:
            esc = py_kwarg(node, "escape")
            raw = isinstance(esc, ast.Constant) and esc.value is False
        elif root == "markdown_it" and qual.endswith("MarkdownIt"):
            opt = py_kwarg(node, "html")
            raw = isinstance(opt, ast.Constant) and opt.value is True
        if raw:
            yield Finding(
                f.path,
                node.lineno,
                f"Markdown is rendered to HTML with {qual}() and this file imports no HTML "
                "sanitizer: raw HTML in the input passes through",
            )


def _markdown_js(f: SourceFile) -> Iterator[Finding]:
    assert f.lexed is not None
    modules = js_modules(f.lexed)
    if modules & _SANITIZER_JS or _DOM_PURIFY.search(f.lexed.code):
        return
    imports = js_imports(f.lexed)
    code = f.lexed.code
    for call in js_calls(f.lexed):
        if call.chained:
            continue
        qual = js_imported_qual(call.callee, imports)
        root = qual.split(".", 1)[0]
        if root in _MD_RAW_JS and (qual == root or qual.startswith(root + ".")):
            yield Finding(
                f.path,
                call.line,
                f"Markdown is rendered to HTML with {call.callee}() and this file uses no HTML "
                "sanitizer: raw HTML in the input passes through",
            )
        elif root in ("markdown-it", "remarkable") and re.search(
            r"\bhtml\s*:\s*true\b", code[call.open : call.open + 300]
        ):
            yield Finding(
                f.path,
                call.line,
                f"Markdown is rendered with raw HTML enabled ({call.callee}) and this file uses "
                "no HTML sanitizer",
            )
        elif root in ("micromark", "remark-rehype", "mdast-util-to-hast") and re.search(
            r"\ballowDangerousHtml\s*:\s*true\b", code[call.open : call.open + 300]
        ):
            yield Finding(
                f.path,
                call.line,
                f"Markdown is rendered with raw HTML enabled ({call.callee}) and this file uses "
                "no HTML sanitizer",
            )


def _markdown(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        if f.tree is not None:
            yield from _markdown_py(f)
        elif f.lexed is not None:
            yield from _markdown_js(f)


RULES: tuple[Rule, ...] = (
    Rule(
        id="asvsaoutput.html-escaping-bypassed",
        title="HTML is not built from unescaped values and autoescape is not switched off",
        kind=KIND_SOURCE,
        languages=_LANGS,
        detect=_bypassed,
        blind_spots=(
            "Finds a Jinja2 Environment without autoescape, autoescape False in a settings "
            "dictionary, mark_safe and Markup on values, innerHTML, insertAdjacentHTML, "
            "document.write, dangerouslySetInnerHTML and jQuery html() with a non-constant "
            "value, noEscape, and HTML text built by formatting in a return or a response call. "
            "Template files, a value escaped in another function, and other languages are not read."
        ),
        remedy="Keep autoescape on and escape or sanitize a value before it is marked as HTML.",
    ),
    Rule(
        id="asvsaoutput.raw-html-sanitized",
        title="Values written as raw HTML pass through a sanitizer first",
        kind=KIND_SOURCE,
        languages=_LANGS,
        detect=_unsanitized,
        blind_spots=(
            "Looks at the same raw-HTML sinks as the escaping rule and accepts only a call "
            "whose name says it sanitizes (bleach, nh3, DOMPurify, sanitize-html and similar), "
            "directly or through a name assigned from one. It cannot tell a real sanitizer from "
            "a function with that name, or whether its configuration is safe, and reads no "
            "template files or other languages."
        ),
        remedy="Pass the HTML through a maintained sanitizer library before writing it.",
    ),
    Rule(
        id="asvsaoutput.json-or-script-built",
        title="JSON and inline scripts are not built as text from values",
        kind=KIND_SOURCE,
        languages=_LANGS,
        detect=_json,
        blind_spots=(
            "Flags an f-string, concatenation, % or template literal whose constant text holds "
            'a JSON key (for example {"name":) or a script tag and that interpolates a value '
            "not passed through a JSON encoder. Text inside raise, print and logging calls is "
            "skipped, as is text with more than six plain words around the JSON or a "
            '"<placeholder>" value (prompts, messages). JSON built by joining list items, XML, '
            "YAML and other languages are not read, and a flagged value may be a trusted number."
        ),
        remedy="Build a data structure and serialize it with a JSON encoder.",
    ),
    Rule(
        id="asvsaoutput.markdown-html-unsanitized",
        title="Markdown rendered to HTML is sanitized or has raw HTML switched off",
        kind=KIND_SOURCE,
        languages=_LANGS,
        detect=_markdown,
        blind_spots=(
            "Finds python-markdown, commonmark, markdown2, mistune, markdown-it-py, marked, "
            "showdown and similar calls in a file that imports no sanitizer (bleach, nh3, "
            "DOMPurify, sanitize-html). A sanitizer in another file is not seen, nor is "
            "whether it is applied to this output. CSS, XSL and BBCode are not read."
        ),
        remedy="Sanitize the rendered HTML, or use a renderer option that escapes raw HTML.",
    ),
)
