"""The `// vv:` tag grammar (the Rust workspace harness) for Rust, TS and Python.

The Rust workspace harness defines a tag as the literal ``// vv:`` followed by comma-separated ids,
found anywhere on a line, and *attached* only when it sits on an `mcdc_table!` row line or
is followed (after blank lines, comments and attributes) by a test function. This module ports
those rules and adds the fail-closed behavior the harness leaves open (docs/vv-tags.md lists every
difference):

* near-miss markers (``//vv:``, ``// VV:``, ``// vv :``, ``#vv:``) are errors, not silently ignored;
* an empty tag or an empty item (``a,,b``) is an error;
* an id that fits no id shape is an error at its own line and column;
* a repeated id inside one tag is an error;
* the marker is only looked for in real comments (Python: `tokenize`; Rust/TypeScript: a light
  lexer that skips strings and block comments). A marker-looking text inside a string or block
  comment is reported (`ignored-marker`), never counted and never silent.

Languages: Rust (`.rs`), TypeScript (`.ts`, `.tsx`) use ``// vv:``; Python (`.py`) uses ``# vv:``.
Nothing is imported or executed; a Python file that does not parse is an error
(`unparseable-source`).
"""

from __future__ import annotations

import ast
import io
import re
import tokenize
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

RUST = "rust"
TYPESCRIPT = "typescript"
PYTHON = "python"
LANGUAGES = (PYTHON, RUST, TYPESCRIPT)

EXTENSIONS: dict[str, str] = {
    ".rs": RUST,
    ".ts": TYPESCRIPT,
    ".tsx": TYPESCRIPT,
    ".py": PYTHON,
}
# directories the harness skips (the harness's directory walk) plus the usual Python/VCS noise
SKIP_DIRS = frozenset(
    {
        "target",
        "node_modules",
        ".next",
        ".git",
        "fuzz_target_corpus",
        "__pycache__",
        ".venv",
        "venv",
        ".tox",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        "site-packages",
        ".riskrated",
    }
)

MARKER_SLASH = "// vv:"
MARKER_HASH = "# vv:"

# error / warning codes (stable; documented in docs/vv-tags.md)
NEAR_MISS = "near-miss-marker"
EMPTY_TAG = "empty-tag"
EMPTY_ITEM = "empty-item"
MALFORMED_ID = "malformed-id"
DETACHED = "detached-tag"
DUPLICATE_IN_TAG = "duplicate-id-in-tag"
UNPARSEABLE = "unparseable-source"
UNREADABLE = "unreadable-file"
IGNORED_MARKER = "ignored-marker"


# Rust `char::is_whitespace` (the Unicode White_Space property). Python's `str.strip()` also strips
# U+001C..U+001F, which Rust's `trim` does not, so the ports must not use bare `.strip()`.
RUST_WS = (
    "\t\n\x0b\x0c\r \x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009"
    "\u200a\u2028\u2029\u202f\u205f\u3000"
)
UNCOLLECTED = "uncollected-test"
SKIPPED = "skipped-test"


def rs_strip(s: str) -> str:
    return s.strip(RUST_WS)


def rs_lstrip(s: str) -> str:
    return s.lstrip(RUST_WS)


# ---- id shapes -------------------------------------------------------------------------------

HARNESS_ID = re.compile(r"[PD][0-9]+b?(?:\.[A-Za-z][A-Za-z0-9_]*)*")
_NAME = r"[A-Za-z0-9][A-Za-z0-9._-]*"
ROW_ID = re.compile(rf"row:({_NAME})")
REQ_ID = re.compile(rf"req:({_NAME})")
DEC_ID = re.compile(r"dec:([^\s,@#]+)(?:@([0-9a-f]{8,64}))?(?:#(v[0-9]+))?")

KIND_HARNESS = "harness"
KIND_ROW = "row"
KIND_REQ = "req"
KIND_DEC = "dec"


@dataclass(frozen=True, slots=True)
class Ref:
    """One id item of a tag."""

    raw: str
    kind: str  # harness | row | req | dec
    name: str  # harness id / register row id / requirement id / decision id from the lock
    col: int  # 1-based column of the item in its line
    pin: str | None = None  # dec only: source_hash prefix the claim was written against
    vector: str | None = None  # dec only: "v3"


@dataclass(frozen=True, slots=True)
class RowLiteral:
    """`label => [true, false] => true` on a Rust `mcdc_table!` row line."""

    label: str
    values: tuple[bool, ...]
    expected: bool


@dataclass(frozen=True, slots=True)
class Attachment:
    kind: str  # test | class | row
    name: str  # function / class name, or the row label
    qualname: str  # Python: Class.method; others: the name
    line: int  # 1-based line of the attached construct


@dataclass(frozen=True, slots=True)
class Tag:
    path: str
    line: int
    col: int  # 1-based column of the marker
    language: str
    refs: tuple[Ref, ...]
    attached: Attachment
    row: RowLiteral | None = None


@dataclass(frozen=True, slots=True)
class ScanProblem:
    path: str
    line: int
    col: int
    code: str
    message: str
    severity: str = "error"  # error | warn


@dataclass(slots=True)
class ScanResult:
    path: str
    language: str
    tags: list[Tag] = field(default_factory=list)
    problems: list[ScanProblem] = field(default_factory=list)


# ---- id items --------------------------------------------------------------------------------


def parse_ref(item: str, col: int) -> Ref | None:
    """One trimmed, non-empty item -> `Ref`, or None if it fits no id shape."""
    if HARNESS_ID.fullmatch(item):
        return Ref(item, KIND_HARNESS, item, col)
    m = ROW_ID.fullmatch(item)
    if m:
        return Ref(item, KIND_ROW, m.group(1), col)
    m = REQ_ID.fullmatch(item)
    if m:
        return Ref(item, KIND_REQ, m.group(1), col)
    m = DEC_ID.fullmatch(item)
    if m:
        return Ref(item, KIND_DEC, m.group(1), col, pin=m.group(2), vector=m.group(3))
    return None


def parse_items(
    text: str, path: str, line: int, text_col: int
) -> tuple[tuple[Ref, ...], list[ScanProblem]]:
    """Parse the text after a marker. `text_col` is the 1-based column of `text[0]`."""
    problems: list[ScanProblem] = []
    refs: list[Ref] = []
    if not rs_strip(text):
        problems.append(
            ScanProblem(
                path, line, text_col, EMPTY_TAG, "a vv tag names no id (`vv:` then nothing)"
            )
        )
        return (), problems
    offset = 0
    seen: set[str] = set()
    for part in text.split(","):
        stripped = rs_strip(part)
        col = text_col + offset + (len(part) - len(rs_lstrip(part)))
        offset += len(part) + 1
        if not stripped:
            problems.append(
                ScanProblem(
                    path,
                    line,
                    text_col + offset - 1,
                    EMPTY_ITEM,
                    "empty id between commas (or a trailing comma) in a vv tag",
                )
            )
            continue
        ref = parse_ref(stripped, col)
        if ref is None:
            problems.append(
                ScanProblem(
                    path,
                    line,
                    col,
                    MALFORMED_ID,
                    f"`{stripped}` is not a valid vv id (expected a spec id such as `D8`, `D8.S1`, "
                    "`P12.read`, or `row:ID`, `req:ID`, `dec:DECISION-ID[@HASH][#vN]`)",
                )
            )
            continue
        if ref.raw in seen:
            problems.append(
                ScanProblem(
                    path, line, col, DUPLICATE_IN_TAG, f"`{ref.raw}` is named twice in one vv tag"
                )
            )
            continue
        seen.add(ref.raw)
        refs.append(ref)
    return tuple(refs), problems


# ---- shared helpers --------------------------------------------------------------------------


def _lines(text: str) -> list[str]:
    """Rust `str::lines`: split on `\\n`, drop one trailing `\\r` per line and a final empty one."""
    parts = text.split("\n")
    if parts and parts[-1] == "":
        parts.pop()
    return [p[:-1] if p.endswith("\r") else p for p in parts]


_NEAR_SLASH = re.compile(r"//\s*[vV][vV]\s*:")
_NEAR_HASH = re.compile(r"#\s*[vV][vV]\s*:")
_ROW = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*=>\s*\[([^\]]*)\]\s*=>\s*(true|false)\b")


def row_literal(prefix: str) -> RowLiteral | None:
    """The `label => [bool, ...] => bool` row before a trailing tag (all values literals)."""
    m = _ROW.search(prefix)
    if m is None:
        return None
    values: list[bool] = []
    for part in m.group(2).split(","):
        v = part.strip()
        if v not in ("true", "false"):
            return None
        values.append(v == "true")
    return RowLiteral(m.group(1), tuple(values), m.group(3) == "true")


def attached_to_test(rest: list[str]) -> tuple[bool, str]:
    """Port of the harness's attached-to-test rule. Returns (attached, test name)."""
    test_attr = False
    for line in rest:
        t = rs_strip(line)
        if not t or t.startswith("//"):
            continue
        if t.startswith("#["):
            test_attr = test_attr or "test" in t
            continue
        if t.startswith(("it(", "test(", "it.each")):
            return True, t.split("(")[0]
        is_fn = t.startswith(("fn ", "async fn ", "pub fn "))
        if not is_fn:
            return False, ""
        after = t.split("fn ", 1)[1] if "fn " in t else ""
        name = re.split(r"[(<\s]", after, maxsplit=1)[0]
        return (test_attr or after.startswith("test_") or " in " in t), name
    return False, ""


# ---- Rust / TypeScript -----------------------------------------------------------------------


def _skip_block_comment(text: str, i: int, nested: bool) -> int:
    depth = 1
    i += 2
    n = len(text)
    while i < n:
        if text.startswith("*/", i):
            depth -= 1
            i += 2
            if depth == 0:
                return i
        elif nested and text.startswith("/*", i):
            depth += 1
            i += 2
        else:
            i += 1
    return n


def _skip_quoted(text: str, i: int, quote: str, multiline: bool) -> int:
    """`i` is just after the opening quote. Returns the index after the closing quote."""
    n = len(text)
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if c == quote:
            return i + 1
        if c == "\n" and not multiline:
            return i  # unterminated on this line: stop at the newline
        i += 1
    return n


def _scan_template(text: str, i: int) -> tuple[int, bool]:
    """Inside a TS template literal. Returns (index, entered_expression)."""
    n = len(text)
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
        elif c == "`":
            return i + 1, False
        elif c == "$" and text.startswith("${", i):
            return i + 2, True
        else:
            i += 1
    return n, False


def _raw_string_end(text: str, i: int) -> int | None:
    """At `r`/`br` of a Rust raw string (`r#"..."#`): index after it, or None if not one."""
    j = i + 1 if text[i] == "b" else i
    if j >= len(text) or text[j] != "r":
        return None
    k = j + 1
    hashes = 0
    while k < len(text) and text[k] == "#":
        hashes += 1
        k += 1
    if k >= len(text) or text[k] != '"':
        return None
    closing = '"' + "#" * hashes
    end = text.find(closing, k + 1)
    return len(text) if end < 0 else end + len(closing)


_REGEX_PREV = frozenset("(,=:[!&|?{};")


def _skip_regex(text: str, i: int) -> int | None:
    """TypeScript: `text[i]` is `/`. If it starts a regex literal (the previous token cannot end an
    expression), the index after the literal, else None. A `'` or `"` inside the literal must not
    start a string."""
    j = i - 1
    while j >= 0 and text[j] in " \t":
        j -= 1
    prev = text[j] if j >= 0 else "\n"
    if prev != "\n" and prev not in _REGEX_PREV and not text[: j + 1].endswith("return"):
        return None
    k = i + 1
    in_class = False
    n = len(text)
    while k < n:
        c = text[k]
        if c == "\n":
            return None
        if c == "\\":
            k += 2
            continue
        if c == "[":
            in_class = True
        elif c == "]":
            in_class = False
        elif c == "/" and not in_class:
            k += 1
            while k < n and (text[k].isalpha()):
                k += 1
            return k
        k += 1
    return None


def line_comments(text: str, rust: bool) -> list[tuple[int, int]]:
    """Offsets (start, end) of every `//` line comment outside strings and block comments."""
    out: list[tuple[int, int]] = []
    n = len(text)
    i = 0
    tmpl: list[int] = []  # TS: brace depth inside each open `${ ... }`
    while i < n:
        c = text[i]
        if c == "/" and i + 1 < n:
            d = text[i + 1]
            if d == "/":
                j = text.find("\n", i)
                j = n if j < 0 else j
                out.append((i, j))
                i = j
                continue
            if d == "*":
                i = _skip_block_comment(text, i, nested=rust)
                continue
            if not rust:
                end = _skip_regex(text, i)
                if end is not None:
                    i = end
                    continue
        if c == '"':
            i = _skip_quoted(text, i + 1, '"', multiline=rust)
            continue
        if rust:
            if c in "rb" and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
                end = _raw_string_end(text, i)
                if end is not None:
                    i = end
                    continue
            if c == "'":
                if i + 1 < n and text[i + 1] == "\\":
                    i = _skip_quoted(text, i + 1, "'", multiline=False)
                elif i + 2 < n and text[i + 2] == "'":
                    i += 3
                else:
                    i += 1  # a lifetime or loop label
                continue
        else:
            if c == "'":
                i = _skip_quoted(text, i + 1, "'", multiline=False)
                continue
            if c == "`":
                i, entered = _scan_template(text, i + 1)
                if entered:
                    tmpl.append(0)
                continue
            if tmpl:
                if c == "{":
                    tmpl[-1] += 1
                elif c == "}":
                    if tmpl[-1] == 0:
                        tmpl.pop()
                        i, entered = _scan_template(text, i + 1)
                        if entered:
                            tmpl.append(0)
                        continue
                    tmpl[-1] -= 1
        i += 1
    return out


def _scan_c_like(text: str, path: str, language: str) -> ScanResult:
    result = ScanResult(path, language)
    lines = _lines(text)
    rust = language == RUST
    starts: list[int] = []
    pos = 0
    for raw in text.split("\n"):
        starts.append(pos)
        pos += len(raw) + 1

    def locate(offset: int) -> tuple[int, int]:
        lo, hi = 0, len(starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if starts[mid] <= offset:
                lo = mid
            else:
                hi = mid - 1
        return lo, offset - starts[lo]

    comment_ranges: dict[int, list[tuple[int, int]]] = {}
    for start, end in line_comments(text, rust):
        li, col0 = locate(start)
        comment_ranges.setdefault(li, []).append((col0, col0 + (end - start)))

    for li, line in enumerate(lines):
        naive = line.find(MARKER_SLASH)
        spans = comment_ranges.get(li, [])
        if naive >= 0 and not any(a <= naive < b for a, b in spans):
            result.problems.append(
                ScanProblem(
                    path,
                    li + 1,
                    naive + 1,
                    IGNORED_MARKER,
                    "`// vv:` appears inside a string or block comment (or before a `*/`); "
                    "the Rust workspace's `vv-trace` would read it as a tag and rustc would not. "
                    "Rewrite the text so it does not contain the marker",
                )
            )
        for a, b in spans:
            comment = line[a:b]
            idx = comment.find(MARKER_SLASH)
            if idx < 0:
                m = _NEAR_SLASH.search(comment)
                if m:
                    result.problems.append(
                        ScanProblem(
                            path,
                            li + 1,
                            a + m.start() + 1,
                            NEAR_MISS,
                            f"`{m.group(0)}` looks like a vv tag but is not spelled exactly "
                            f"`{MARKER_SLASH}` (one space after the slashes, none before the "
                            "colon); "
                            "the harness would silently ignore it",
                        )
                    )
                continue
            marker_col = a + idx
            refs, problems = parse_items(
                comment[idx + len(MARKER_SLASH) :],
                path,
                li + 1,
                marker_col + len(MARKER_SLASH) + 1,
            )
            result.problems.extend(problems)
            prefix = line[:marker_col]
            row = row_literal(prefix) if "=> [" in prefix else None
            if "=> [" in prefix:
                attachment: Attachment | None = Attachment(
                    "row", row.label if row else "", row.label if row else "", li + 1
                )
            else:
                ok, name = attached_to_test(lines[li + 1 :])
                attachment = Attachment("test", name, name, li + 1) if ok else None
            if attachment is None:
                result.problems.append(
                    ScanProblem(
                        path,
                        li + 1,
                        marker_col + 1,
                        DETACHED,
                        "a vv tag that is not attached to a test function (or an `mcdc_table!` "
                        "row) does not count",
                    )
                )
                continue
            if refs:
                result.tags.append(
                    Tag(path, li + 1, marker_col + 1, language, refs, attachment, row)
                )
    return result


# ---- Python ----------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _PyTest:
    kind: str  # test | class
    name: str
    qualname: str
    first_line: int  # first decorator line, else the def line
    header_line: int  # the `def` / `class` line
    collected: bool = True  # would pytest collect it?
    why: str = ""  # why not
    skipped: bool = False  # unconditionally skipped (`@pytest.mark.skip`, `@unittest.skip`)


_NOT_TEST_CLASS = (
    "its class `{}` is not collected by pytest (the name does not start with `Test` and it is "
    "not a unittest.TestCase)"
)


def _is_testcase(node: ast.ClassDef) -> bool:
    for base in node.bases:
        name = (
            base.attr
            if isinstance(base, ast.Attribute)
            else base.id
            if isinstance(base, ast.Name)
            else ""
        )
        if name.endswith("TestCase"):
            return True
    return False


def _is_skip(dec: ast.expr) -> bool:
    target = dec.func if isinstance(dec, ast.Call) else dec
    if isinstance(target, ast.Attribute):
        return target.attr == "skip"
    return isinstance(target, ast.Name) and target.id == "skip"


def _py_tests(tree: ast.Module) -> tuple[list[_PyTest], set[str]]:
    """Every `test*` function and `Test*` class, with whether pytest would collect it, and the
    names used in the decorators of the collected ones (ties `pytest.param` constants to tests)."""
    found: list[_PyTest] = []
    decorator_names: set[str] = set()

    def walk(body: list[ast.stmt], scope: tuple[str, ...], ok: bool, why: str) -> None:
        for node in body:
            if isinstance(node, ast.ClassDef):
                qual = ".".join((*scope, node.name))
                looks = node.name.startswith("Test")
                class_ok = ok and (looks or _is_testcase(node))
                if looks or _is_testcase(node):
                    first = min([d.lineno for d in node.decorator_list] + [node.lineno])
                    found.append(
                        _PyTest("class", node.name, qual, first, node.lineno, ok, "" if ok else why)
                    )
                walk(
                    node.body,
                    (*scope, node.name),
                    class_ok,
                    why if not ok else _NOT_TEST_CLASS.format(node.name),
                )
            elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                if node.name.startswith("test"):
                    qual = ".".join((*scope, node.name))
                    first = min([d.lineno for d in node.decorator_list] + [node.lineno])
                    skipped = any(_is_skip(d) for d in node.decorator_list)
                    found.append(
                        _PyTest(
                            "test",
                            node.name,
                            qual,
                            first,
                            node.lineno,
                            ok,
                            "" if ok else why,
                            skipped,
                        )
                    )
                    if ok:
                        for d in node.decorator_list:
                            decorator_names.update(
                                n.id for n in ast.walk(d) if isinstance(n, ast.Name)
                            )
                walk(node.body, (*scope, node.name), False, f"it is nested inside `{node.name}`")

    walk(tree.body, (), True, "")
    return found, decorator_names


def _py_assigns(tree: ast.Module) -> list[tuple[int, int, str]]:
    """(first line, last line, name) of module-level and class-level `NAME = ...` statements."""
    out: list[tuple[int, int, str]] = []

    def visit(body: list[ast.stmt]) -> None:
        for node in body:
            if isinstance(node, ast.ClassDef):
                visit(node.body)
            targets: list[ast.expr] = []
            if isinstance(node, ast.Assign):
                targets = list(node.targets)
            elif isinstance(node, ast.AnnAssign):
                targets = [node.target]
            for t in targets:
                if isinstance(t, ast.Name):
                    out.append((node.lineno, node.end_lineno or node.lineno, t.id))

    visit(tree.body)
    return out


def _py_comments(text: str) -> Iterator[tuple[int, int, str]]:
    """(1-based line, 0-based col, text) of every comment token."""
    for tok in tokenize.generate_tokens(io.StringIO(text).readline):
        if tok.type == tokenize.COMMENT:
            yield tok.start[0], tok.start[1], tok.string


def _scan_python(text: str, path: str) -> ScanResult:
    result = ScanResult(path, PYTHON)
    try:
        tree = ast.parse(text, filename=path)
        comments = list(_py_comments(text))
    except (SyntaxError, ValueError, tokenize.TokenError, IndentationError) as exc:
        line = getattr(exc, "lineno", None) or 1
        col = getattr(exc, "offset", None) or 1
        msg = getattr(exc, "msg", None) or str(exc)
        result.problems.append(
            ScanProblem(path, line, col, UNPARSEABLE, f"cannot parse the Python source: {msg}")
        )
        return result
    lines = _lines(text)
    tests, decorator_names = _py_tests(tree)
    assigns = _py_assigns(tree)
    comment_lines = {ln for ln, _c, _t in comments}
    comment_spans = {ln: (c, c + len(t)) for ln, c, t in comments}
    by_first = {t.first_line: t for t in tests}

    def next_code_line(after: int) -> int | None:
        for ln in range(after + 1, len(lines) + 1):
            stripped = lines[ln - 1].strip()
            if not stripped or (stripped.startswith("#") and ln in comment_lines):
                continue
            return ln
        return None

    def attach(test: _PyTest, ln: int, col: int) -> Attachment | None:
        if not test.collected:
            result.problems.append(
                ScanProblem(
                    path,
                    ln,
                    col,
                    UNCOLLECTED,
                    f"`{test.qualname}` is not collected by pytest ({test.why}); a tag on it is "
                    "evidence for nothing",
                )
            )
            return None
        if test.skipped:
            result.problems.append(
                ScanProblem(
                    path,
                    ln,
                    col,
                    SKIPPED,
                    f"`{test.qualname}` is unconditionally skipped; it never runs, so a tag on it "
                    "does not count",
                )
            )
            return None
        return Attachment(test.kind, test.name, test.qualname, test.header_line)

    for ln, col0, ctext in comments:
        line = lines[ln - 1]
        idx = ctext.find(MARKER_HASH)
        if idx < 0:
            m = _NEAR_HASH.search(ctext)
            if m:
                result.problems.append(
                    ScanProblem(
                        path,
                        ln,
                        col0 + m.start() + 1,
                        NEAR_MISS,
                        f"`{m.group(0)}` looks like a vv tag but is not spelled exactly "
                        f"`{MARKER_HASH}` (one space after the hash, none before the colon)",
                    )
                )
            continue
        marker_col0 = col0 + idx
        refs, problems = parse_items(
            ctext[idx + len(MARKER_HASH) :], path, ln, marker_col0 + len(MARKER_HASH) + 1
        )
        result.problems.extend(problems)
        code_before = line[:col0].strip()
        attachment: Attachment | None = None
        reported = False
        if not code_before:
            target = next_code_line(ln)
            test = by_first.get(target) if target is not None else None
            if test is not None:
                attachment = attach(test, ln, marker_col0 + 1)
                reported = attachment is None
        else:
            for test in tests:
                if test.first_line <= ln <= test.header_line:
                    attachment = attach(test, ln, marker_col0 + 1)
                    reported = attachment is None
                    break
            if attachment is None and not reported and "pytest.param(" in code_before:
                tied = any(a <= ln <= b and name in decorator_names for a, b, name in assigns)
                if tied:
                    attachment = Attachment("row", "", "", ln)
        if attachment is None:
            if not reported:
                result.problems.append(
                    ScanProblem(
                        path,
                        ln,
                        marker_col0 + 1,
                        DETACHED,
                        "a vv tag that is not attached to a test function or class (or a "
                        "`pytest.param(...)` row of a parametrize decorator, or of a constant a "
                        "collected test's decorator names) does not count",
                    )
                )
            continue
        if refs:
            result.tags.append(Tag(path, ln, marker_col0 + 1, PYTHON, refs, attachment))
    # marker text that is not a comment (string, docstring)
    for ln, line in enumerate(lines, start=1):
        naive = line.find(MARKER_HASH)
        span = comment_spans.get(ln)
        if naive >= 0 and not (span is not None and span[0] <= naive < span[1]):
            result.problems.append(
                ScanProblem(
                    path,
                    ln,
                    naive + 1,
                    IGNORED_MARKER,
                    "`# vv:` appears inside a string or docstring; it is not a tag and is not "
                    "counted. Rewrite the text so it does not contain the marker",
                )
            )
    return result


# ---- entry points ----------------------------------------------------------------------------


def language_of(path: Path | str) -> str | None:
    return EXTENSIONS.get(Path(path).suffix)


def scan_text(text: str, path: str, language: str) -> ScanResult:
    """Scan one source text. `path` is only used in locations."""
    if language == PYTHON:
        return _scan_python(text, path)
    if language in (RUST, TYPESCRIPT):
        return _scan_c_like(text, path, language)
    raise ValueError(f"unsupported language {language!r}")


def scan_file(root: Path, rel: str, language: str) -> ScanResult:
    try:
        raw = (root / rel).read_bytes()
        # a BOM is legal in a Python source file (ast.parse(str) rejects U+FEFF); Rust and
        # TypeScript keep it, as the harness's `read_to_string` does
        text = raw.decode("utf-8-sig" if language == PYTHON else "utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        result = ScanResult(rel, language)
        result.problems.append(ScanProblem(rel, 1, 1, UNREADABLE, f"cannot read the file: {exc}"))
        return result
    return scan_text(text, rel, language)


def discover_files(
    root: Path, scan_roots: tuple[str, ...], languages: tuple[str, ...], exclude: frozenset[str]
) -> list[tuple[str, str]]:
    """(project-relative posix path, language) of every candidate source file, sorted."""
    found: dict[str, str] = {}
    skip = SKIP_DIRS | exclude
    for rel_root in scan_roots:
        base = root / rel_root if rel_root not in ("", ".") else root
        if base.is_file():
            lang = language_of(base)
            if lang in languages:
                found[base.relative_to(root).as_posix()] = lang
            continue
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            if not path.is_file():
                continue
            rel_parts = path.relative_to(base).parts
            if any(part in skip for part in rel_parts[:-1]):
                continue
            lang = language_of(path)
            if lang is not None and lang in languages:
                found[path.relative_to(root).as_posix()] = lang
    return sorted(found.items())
