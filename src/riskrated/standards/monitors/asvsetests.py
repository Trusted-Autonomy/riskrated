"""Rule: a test named for a hostile OAuth or token case expects a refusal.

Kind: test. Languages: Python, JavaScript/TypeScript test files. Tests are read, never run.

The pack names a topic as a list of word groups. A test counts when its name (with the names of the
classes or `describe` blocks around it, and a Python docstring) matches every group, and its body
expects a refusal:

* Python: `pytest.raises` or `assertRaises`, an assertion or comparison with an HTTP status in
  400-499, or an OAuth error code (`invalid_grant`, `access_denied` ...) in a string.
* JavaScript/TypeScript: `toThrow`, `rejects`, `assert.throws`, a 4xx status in `expect(...)` or a
  comparison, or an OAuth error code in a string.

A group is alternatives separated by `|`; each alternative matches the start of a word of the test
name (camelCase and snake_case are split), and a trailing `$` makes it match a whole word. For
example `["code|grant", "twice|reuse|replay|redeem"]`.

That the test passes, and that its assertions are the right ones, is not known.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable
from dataclasses import dataclass

from ..monitorkit import Arg, Finding, Rule, Scan, SourceFile
from ..monitorkit.model import KIND_TEST
from ..monitorkit.x_e import in_code, js_text, match_paren

_OAUTH_ERRORS = (
    "invalid_grant|invalid_request|invalid_token|invalid_client|invalid_scope|access_denied|"
    "unauthorized_client|unsupported_grant_type|unsupported_response_type|login_required|"
    "insufficient_scope|invalid_dpop_proof|invalid_redirect_uri|invalid_target|consent_required|"
    "interaction_required|invalid_request_object|invalid_authorization_details"
)
_ERROR_RE = re.compile(_OAUTH_ERRORS)
_RAISES = {
    "raises",
    "assertRaises",
    "assertRaisesRegex",
    "assertRaisesRegexp",
    "assertRaisesMessage",
}
_STATUS_NAMES = re.compile(
    r"HTTP_4\d\d|BAD_REQUEST|UNAUTHORIZED|FORBIDDEN|UNPROCESSABLE|TOO_MANY_REQUESTS|NOT_FOUND"
)


@dataclass(frozen=True)
class _Test:
    title: str
    line: int
    refuses: bool


def _words(text: str) -> str:
    text = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", text)
    return " " + re.sub(r"[^a-z0-9]+", " ", text.lower()).strip() + " "


def _matches(title: str, groups: list[str]) -> bool:
    text = _words(title)
    for group in groups:
        ok = False
        for alt in group.split("|"):
            alt = alt.strip().lower()
            if not alt:
                continue
            whole = alt.endswith("$")
            body = re.escape(alt.rstrip("$").replace("_", " "))
            if re.search(rf"(?<![a-z0-9]){body}{'(?![a-z0-9])' if whole else ''}", text):
                ok = True
                break
        if not ok:
            return False
    return True


def _is_status(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return (
            isinstance(node.value, int)
            and not isinstance(node.value, bool)
            and 400 <= node.value <= 499
        )
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return any(_is_status(e) for e in node.elts)
    name = (
        node.attr
        if isinstance(node, ast.Attribute)
        else node.id
        if isinstance(node, ast.Name)
        else ""
    )
    return bool(_STATUS_NAMES.search(name))


def _py_refuses(func: ast.AST) -> bool:
    for n in ast.walk(func):
        if isinstance(n, ast.Call):
            callee = (
                n.func.attr
                if isinstance(n.func, ast.Attribute)
                else n.func.id
                if isinstance(n.func, ast.Name)
                else ""
            )
            if callee in _RAISES:
                return True
            if callee.startswith("assert") and any(_is_status(a) for a in n.args):
                return True
        elif isinstance(n, ast.Compare):
            if _is_status(n.left) or any(_is_status(c) for c in n.comparators):
                return True
        elif isinstance(n, ast.Constant) and isinstance(n.value, str) and _ERROR_RE.search(n.value):
            return True
    return False


def _python_tests(f: SourceFile) -> list[_Test]:
    assert f.tree is not None
    out: list[_Test] = []

    def visit(node: ast.AST, owners: tuple[str, ...]) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef):
                visit(child, (*owners, child.name))
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if child.name.lower().startswith("test"):
                    doc = ast.get_docstring(child) or ""
                    title = " ".join((*owners, child.name, doc.splitlines()[0] if doc else ""))
                    out.append(_Test(title, child.lineno, _py_refuses(child)))
                visit(child, owners)
            else:
                visit(child, owners)

    visit(f.tree, ())
    return out


_JS_TEST = re.compile(
    r"(?<![\w$.])(?:it|test)(?:\s*\.\s*(?:only|skip|concurrent|each\s*\([^)]*\)))?\s*\("
)
_JS_DESCRIBE = re.compile(r"(?<![\w$.])describe(?:\s*\.\s*(?:only|skip))?\s*\(")
_JS_REFUSAL = re.compile(
    r"\.toThrow\w*|\.rejects\b|\.throws\b|assert\s*\.\s*(?:throws|rejects|throwsAsync)\b"
    r"|\.expect\(\s*4\d\d\s*\)|\.(?:toBe|toEqual|toStrictEqual)\(\s*4\d\d\s*\)"
    r"|(?:status|statusCode|code)\w*\s*(?:===|==)\s*4\d\d"
    r"|(?:equal|strictEqual)\(\s*[\w$.]*(?:status|code)\w*\s*,\s*4\d\d"
    r"|" + _OAUTH_ERRORS
)


def _first_string(f: SourceFile, start: int, end: int) -> str:
    assert f.lexed is not None
    strs = f.lexed.strings_between(start, end)
    return strs[0].value if strs else ""


def _js_tests(f: SourceFile) -> list[_Test]:
    assert f.lexed is not None
    text = js_text(f)
    blocks: list[tuple[int, int, str]] = []
    for m in _JS_DESCRIBE.finditer(text):
        if not in_code(f, m.start()):
            continue
        close = match_paren(text, m.end() - 1)
        if close > 0:
            blocks.append((m.start(), close, _first_string(f, m.end() - 1, m.end() + 80)))
    out: list[_Test] = []
    for m in _JS_TEST.finditer(text):
        if not in_code(f, m.start()):
            continue
        open_idx = m.end() - 1
        close = match_paren(text, open_idx)
        if close < 0:
            continue
        title = _first_string(f, open_idx, min(close, open_idx + 200))
        around = " ".join(t for (a, b, t) in blocks if a < m.start() < b)
        out.append(
            _Test(
                f"{around} {title}",
                f.lexed.line_of(m.start()),
                bool(_JS_REFUSAL.search(text[open_idx:close])),
            )
        )
    return out


def _refusal_test(scan: Scan) -> Iterable[Finding]:
    groups = [str(g) for g in scan.list_arg("topic")]
    label = str(scan.arg("label", "the case"))
    named = 0
    for f in scan.files:
        for t in _python_tests(f) if f.tree is not None else _js_tests(f):
            if _matches(t.title, groups):
                named += 1
                if t.refuses:
                    return
    if named:
        yield Finding(
            "",
            0,
            f"{named} test(s) are named for {label}, but none expects a refusal "
            "(an exception, a 4xx status or an OAuth error code)",
        )
    else:
        yield Finding("", 0, f"no test is named for {label}")


RULES: tuple[Rule, ...] = (
    Rule(
        id="asvsetests.refusal-test-present",
        title="A test named for a hostile OAuth or token case expects a refusal",
        kind=KIND_TEST,
        languages=("python", "javascript", "typescript"),
        args=(
            Arg("label", "short description of the case, used in messages", required=True),
            Arg(
                "topic",
                "list of word groups; each group is alternatives separated by |, all groups "
                "must match the test name",
                required=True,
            ),
        ),
        detect=_refusal_test,
        blind_spots=(
            "Reads test files only and never runs them: it sees a test whose name (and docstring, "
            "class or describe title) uses the words of the case and whose body expects an "
            "exception, a 4xx status or an OAuth error code. That the test passes, that it "
            "exercises the right input, and tests named with other words or in other languages "
            "are not seen; a missing test is reported even if the behaviour is covered elsewhere."
        ),
        remedy="Add a test that sends the hostile input and expects the request to be refused.",
    ),
)
