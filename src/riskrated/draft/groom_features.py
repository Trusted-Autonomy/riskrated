"""Deterministic features for `rr draft groom`: plain code, no model.

For each candidate (a drafted risk) this reads the source tree the candidate cites and computes:

* a snippet: the cited lines (`path:line`) with a few lines around them, scrubbed;
* `no_callers`: the function or type the cited lines sit in is not named anywhere else in the
  tree, outside test code (a token search, not a call graph). Each cited definition also gets a
  visibility read from its definition line (`public`). No callers for a public, exported or
  unknown-visibility definition is `unwired_public` (ready but not wired in yet), not dead code;
  only a private one with no callers can argue for `likely-dead-code`;
* `test_only`: every cited line is inside test code;
* `docs_intent`: nearby comments and repo docs that say "by design", "intentional", "not a
  security boundary", "out of scope", "known limitation", "TODO" and a few more, with the phrase
  and `file:line`;
* duplicate clusters: candidates whose title and mechanism share most of their words, or that
  cite overlapping lines and share some.

Every feature records the evidence it used, so a person can check it. All of it is heuristic text
matching and says so: a name can be called through a macro, reflection or another repository, and
a phrase in a doc can be about something else.
"""

from __future__ import annotations

import os
import re
from collections import defaultdict
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from riskrated.decisions.suffixes import LANGUAGES
from riskrated.llm.egress import scrub
from riskrated.skipdirs import draft_names

SOURCE_SUFFIXES = frozenset(LANGUAGES) - {".sql"}
MAX_FILE_BYTES = 1_000_000
DOC_SUFFIXES = frozenset({".md", ".rst", ".txt"})
DOC_ROOT_NAMES = ("readme", "architecture", "security", "design", "contributing")
MAX_LINE_CHARS = 240
DEF_SCAN_LINES = 400

# --- intent phrases ----------------------------------------------------------------------------

INTENT_PHRASES: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (name, re.compile(rx, re.IGNORECASE))
    for name, rx in (
        ("by design", r"\bby[- ]design\b"),
        ("intentional", r"\bintentional(?:ly)?\b"),
        ("not a security boundary", r"\bnot\s+a\s+security\s+boundary\b"),
        ("out of scope", r"\bout[- ]of[- ]scope\b"),
        ("known limitation", r"\bknown\s+limitations?\b"),
        ("TODO", r"\bTODO\b"),
        ("deliberate", r"\bdeliberate(?:ly)?\b"),
        ("non-goal", r"\bnon-?goals?\b"),
        ("accepted risk", r"\baccepted\s+risk\b"),
    )
)


def intent_phrase(text: str) -> str | None:
    for name, rx in INTENT_PHRASES:
        if rx.search(text):
            return name
    return None


# --- definitions and tests ---------------------------------------------------------------------

_KEYWORDS = frozenset({
    "if", "for", "while", "switch", "catch", "return", "else", "match", "loop", "sizeof", "do",
    "try", "new", "throw", "await", "yield", "with", "assert", "elif", "when", "where", "in",
    "defer", "go", "select", "fn", "def", "func", "function", "use", "let", "var", "const",
})
_RUST = (
    re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:default\s+)?(?:async\s+)?(?:unsafe\s+)?"
               r"(?:const\s+)?(?:extern\s+\"[^\"]*\"\s+)?fn\s+(?P<n>[A-Za-z_]\w*)"),
    re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum|trait|union|type|static|mod)\s+"
               r"(?P<n>[A-Za-z_]\w*)"),
)
_PYTHON = (
    re.compile(r"^\s*(?:async\s+)?def\s+(?P<n>[A-Za-z_]\w*)"),
    re.compile(r"^\s*class\s+(?P<n>[A-Za-z_]\w*)"),
)
_GO = (
    re.compile(r"^\s*func\s+(?:\([^)]*\)\s*)?(?P<n>[A-Za-z_]\w*)"),
    re.compile(r"^\s*type\s+(?P<n>[A-Za-z_]\w*)\s+(?:struct|interface)"),
)
_JS = (
    re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*"
               r"(?P<n>[A-Za-z_$]\w*)"),
    re.compile(r"^\s*(?:export\s+)?(?:abstract\s+)?(?:class|interface|enum)\s+"
               r"(?P<n>[A-Za-z_$]\w*)"),
    re.compile(r"^\s*(?:export\s+)?(?:const|let|var)\s+(?P<n>[A-Za-z_$]\w*)\s*(?::[^=]+)?=\s*"
               r"(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$]\w*)\s*(?::[^=]+)?=>"),
)
# C family and JVM: a return type, a name, an opening parenthesis, no semicolon on the line.
_CLIKE = (
    re.compile(r"^\s*(?!(?:return|else|new|throw|await|yield|case|delete|goto|typeof)\b)"
               r"(?:(?:public|private|protected|static|final|virtual|inline|override|abstract|"
               r"synchronized|extern|async)\s+)*"
               r"[A-Za-z_][\w<>\[\],.:*&?\s]*?[\s*&](?P<n>[A-Za-z_]\w*)\s*\([^;]*$"),
    re.compile(r"^\s*(?:public\s+|private\s+|internal\s+)?(?:abstract\s+|sealed\s+|final\s+)?"
               r"(?:class|interface|struct|enum)\s+(?P<n>[A-Za-z_]\w*)"),
)
_PATTERNS_BY_SUFFIX: dict[str, tuple[re.Pattern[str], ...]] = {
    ".rs": _RUST, ".py": _PYTHON, ".pyi": _PYTHON, ".go": _GO,
    **{s: _JS for s in (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")},
}
_COMMENT_START = ("//", "#", "*", "/*", '"""', "'''", "--")
_RUST_TEST_ATTR = re.compile(
    r"^\s*#\[(?:cfg\((?:all\(|any\()?test\b|(?:[A-Za-z_]\w*::)*test(?:\]|\())"
)
_PY_TEST_DEF = re.compile(r"^(\s*)(?:async\s+)?def\s+test_\w*|^(\s*)class\s+Test\w*")
_TEST_DIRS = frozenset({"tests", "test", "__tests__", "spec", "specs", "testdata", "fixtures"})


def is_test_path(rel: str) -> bool:
    p = PurePosixPath(rel)
    name = p.name.lower()
    if any(part.lower() in _TEST_DIRS for part in p.parts[:-1]):
        return True
    stem = p.stem.lower()
    return (
        stem.startswith("test_") or stem.endswith(("_test", "_tests", ".test", ".spec"))
        or name in ("conftest.py",) or ".test." in name or ".spec." in name
    )


def definition_name(line: str, suffix: str) -> str | None:
    for rx in _PATTERNS_BY_SUFFIX.get(suffix, _CLIKE):
        m = rx.match(line)
        if m and m["n"] not in _KEYWORDS:
            return m["n"]
    return None


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))


def enclosing_definition(
    lines: Sequence[str], lineno: int, suffix: str
) -> tuple[str, int] | None:
    """The name and 1-based line of the definition the cited line sits in (or is): the nearest
    definition above it that is less indented, or the line itself when it is a definition."""
    if not 1 <= lineno <= len(lines):
        return None
    here = lines[lineno - 1]
    own = definition_name(here, suffix)
    if own:
        return own, lineno
    base = _indent(here)
    if base == 0:  # a top-level line that is not a definition belongs to no definition
        return None
    floor = max(0, lineno - 1 - DEF_SCAN_LINES)
    for i in range(lineno - 2, floor - 1, -1):
        text = lines[i]
        if not text.strip() or _indent(text) >= base:
            continue
        name = definition_name(text, suffix)
        if name:
            return name, i + 1
    return None


def _brace_end(lines: Sequence[str], start: int) -> int:
    """0-based index of the line that closes the first `{ ... }` block at or after `start`, or
    of the line that ends an item with no block (`;`). A light lexer: skips strings, char
    literals and comments, so braces inside them do not count."""
    depth = 0
    seen_open = False
    in_block_comment = False
    for i in range(start, len(lines)):
        line = lines[i]
        j = 0
        in_str = False
        while j < len(line):
            c = line[j]
            two = line[j:j + 2]
            if in_block_comment:
                if two == "*/":
                    in_block_comment = False
                    j += 1
            elif in_str:
                if c == "\\":
                    j += 1
                elif c == '"':
                    in_str = False
            elif two == "//":
                break
            elif two == "/*":
                in_block_comment = True
                j += 1
            elif c == '"':
                in_str = True
            elif c == "'":
                m = re.match(r"'(?:\\.|[^\\'])'", line[j:])
                if m:
                    j += len(m[0]) - 1
            elif c == "{":
                depth += 1
                seen_open = True
            elif c == "}":
                depth -= 1
                if seen_open and depth <= 0:
                    return i
            elif c == ";" and not seen_open:
                return i
            j += 1
    return len(lines) - 1


def test_regions(rel: str, lines: Sequence[str]) -> list[tuple[int, int]]:
    """1-based inclusive line ranges that are test code. Rust: items under `#[cfg(test)]` or
    `#[test]`-like attributes. Python: `def test_*` and `class Test*` blocks. Any file whose path
    says it is a test is one whole range. Other languages: path rules only."""
    if is_test_path(rel):
        return [(1, max(len(lines), 1))]
    suffix = PurePosixPath(rel).suffix
    out: list[tuple[int, int]] = []
    if suffix == ".rs":
        i = 0
        while i < len(lines):
            if _RUST_TEST_ATTR.match(lines[i]):
                end = _brace_end(lines, i + 1 if lines[i].rstrip().endswith("]") else i)
                out.append((i + 1, end + 1))
                i = end + 1
            else:
                i += 1
    elif suffix in (".py", ".pyi"):
        i = 0
        while i < len(lines):
            m = _PY_TEST_DEF.match(lines[i])
            if m:
                base = len(m[1] if m[1] is not None else m[2])
                j = i + 1
                while j < len(lines) and (not lines[j].strip() or _indent(lines[j]) > base):
                    j += 1
                while j > i + 1 and not lines[j - 1].strip():
                    j -= 1
                out.append((i + 1, j))
                i = j
            else:
                i += 1
    return out


def _in_regions(regions: Sequence[tuple[int, int]], line: int) -> bool:
    return any(a <= line <= b for a, b in regions)


def is_comment(line: str) -> bool:
    return line.strip().startswith(_COMMENT_START)


# --- the source tree ---------------------------------------------------------------------------

class SourceTree:
    """A read-only view of the source tree the quotes point at."""

    def __init__(self, root: Path) -> None:
        if not root.is_dir():
            raise ValueError(f"source root {root} is not a directory")
        self.root = root.resolve()
        self._lines: dict[str, list[str] | None] = {}
        self._regions: dict[str, list[tuple[int, int]]] = {}
        self._files: list[str] | None = None
        self._docs: list[str] | None = None

    def _walk(self) -> tuple[list[str], list[str]]:
        files: list[str] = []
        docs: list[str] = []
        skip = draft_names()
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = sorted(d for d in dirnames if d not in skip)
            rel_dir = Path(dirpath).relative_to(self.root)
            in_docs = any(p.lower() in ("docs", "doc") for p in rel_dir.parts)
            for name in sorted(filenames):
                rel = (rel_dir / name).as_posix()
                suffix = PurePosixPath(name).suffix
                if suffix in SOURCE_SUFFIXES:
                    files.append(rel)
                elif suffix in DOC_SUFFIXES and (
                    in_docs or (rel_dir == Path(".")
                                and name.lower().startswith(DOC_ROOT_NAMES))
                ):
                    docs.append(rel)
        return files, docs

    def source_files(self) -> list[str]:
        if self._files is None:
            self._files, self._docs = self._walk()
        return self._files

    def doc_files(self) -> list[str]:
        if self._docs is None:
            self._files, self._docs = self._walk()
        return self._docs

    def lines(self, rel: str) -> list[str] | None:
        """The file's lines, or None when the path is outside the tree, absent or too big."""
        if rel in self._lines:
            return self._lines[rel]
        result: list[str] | None = None
        posix = PurePosixPath(rel)
        if rel and not posix.is_absolute() and ".." not in posix.parts and "\\" not in rel:
            path = (self.root / rel)
            try:
                inside = path.resolve().is_relative_to(self.root)
                if inside and path.is_file() and path.stat().st_size <= MAX_FILE_BYTES:
                    result = path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                result = None
        self._lines[rel] = result
        return result

    def regions(self, rel: str) -> list[tuple[int, int]]:
        if rel not in self._regions:
            lines = self.lines(rel) or []
            self._regions[rel] = test_regions(rel, lines)
        return self._regions[rel]

    def is_test_line(self, rel: str, line: int) -> bool:
        return _in_regions(self.regions(rel), line)


# --- candidates --------------------------------------------------------------------------------

@dataclass(frozen=True)
class Quote:
    path: str
    line: int
    text: str

    @property
    def end(self) -> int:
        return self.line + max(self.text.count("\n"), 0)


@dataclass(frozen=True)
class Candidate:
    id: str
    domain: str
    title: str
    mechanism: str
    damage: str
    impact: str
    quotes: tuple[Quote, ...]
    symbols: tuple[str, ...] = ()
    source: str = ""  # which drafts file it came from

    @property
    def rank_key(self) -> tuple[int, str]:
        """Best first: higher impact class, then smaller id."""
        digits = re.sub(r"\D", "", self.impact)
        return (-(int(digits) if digits else 0), self.id)


def candidates_from(doc: Mapping[str, Any], source: str = "") -> list[Candidate]:
    out: list[Candidate] = []
    for p in doc.get("proposals", []):
        row = p.get("draft_row") or {}
        description = str(row.get("description", ""))
        title = description.split(". Harm:", 1)[0].strip()
        symbols = tuple(
            i.partition("::")[2] for i in row.get("implementation", []) or [] if "::" in str(i)
        )
        quotes = tuple(
            Quote(str(q.get("path", "")), int(q.get("line", 0)), str(q.get("text", "")))
            for q in p.get("quotes", []) or []
        )
        rating = p.get("suggested_rating") or {}
        out.append(Candidate(
            id=str(p["id"]), domain=str(p.get("domain") or ""), title=title,
            mechanism=str(p.get("mechanism", "")).strip(), damage=str(p.get("damage", "")).strip(),
            impact=str(rating.get("impact_class") or ""), quotes=quotes,
            symbols=tuple(s for s in symbols if s), source=source,
        ))
    return out


# --- snippets ----------------------------------------------------------------------------------

@dataclass
class Snippet:
    text: str
    truncated: bool = False  # a cited line was cut or dropped (not just fewer lines around it)
    missing: list[str] = field(default_factory=list)  # cited path:line that could not be read
    window: int = 0  # lines around each cited range that were actually shown
    redactions: int = 0
    cited: list[str] = field(default_factory=list)


def _format_lines(
    rel: str, lines: Sequence[str], spans: Sequence[tuple[int, int]],
    cited: Sequence[tuple[int, int]],
) -> tuple[str, bool]:
    """The merged `spans` of one file as numbered lines; cited lines marked `>`."""
    out = [f"{rel}"]
    clipped_cited = False
    for a, b in spans:
        if len(out) > 1:
            out.append("  ...")
        for n in range(a, b + 1):
            text = lines[n - 1]
            is_cited = any(x <= n <= y for x, y in cited)
            if len(text) > MAX_LINE_CHARS:
                text = text[:MAX_LINE_CHARS] + " [line cut]"
                clipped_cited = clipped_cited or is_cited
            out.append(f"{'>' if is_cited else ' '}{n:5d} | {text}")
    return "\n".join(out), clipped_cited


def _merge(spans: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for a, b in sorted(spans):
        if merged and a <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], b))
        else:
            merged.append((a, b))
    return merged


def build_snippet(
    tree: SourceTree, quotes: Sequence[Quote], *, context_lines: int, max_chars: int,
    max_quotes: int = 4,
) -> Snippet:
    """The cited lines with `context_lines` around them, scrubbed. When the whole thing does not
    fit in `max_chars`, the lines around the cited ones are shrunk first (`window` records how
    many remain); `truncated` is set only when a cited line itself is cut or a cited place is
    dropped."""
    by_file: dict[str, list[tuple[int, int]]] = defaultdict(list)
    missing: list[str] = []
    cited_labels: list[str] = []
    dropped = False
    for i, q in enumerate(quotes):
        label = f"{q.path}:{q.line}"
        lines = tree.lines(q.path)
        if lines is None or not 1 <= q.line <= len(lines):
            missing.append(label)
            continue
        if i >= max_quotes:
            dropped = True
            continue
        cited_labels.append(label)
        by_file[q.path].append((q.line, min(q.end, len(lines))))
    window = context_lines
    while True:
        blocks: list[str] = []
        clipped = False
        for rel, cited in by_file.items():
            lines = tree.lines(rel) or []
            spans = _merge((max(1, a - window), min(len(lines), b + window)) for a, b in cited)
            block, was_clipped = _format_lines(rel, lines, spans, cited)
            clipped = clipped or was_clipped
            blocks.append(block)
        text = "\n".join(blocks)
        if len(text) <= max_chars or window == 0:
            break
        window = window - 1 if window <= 2 else window // 2
    truncated = clipped or dropped
    if len(text) > max_chars:
        cut = text[:max_chars].rsplit("\n", 1)[0]
        text = cut + "\n[snippet cut by riskrated: the cited lines did not all fit]"
        truncated = True
    scrubbed, counts = scrub(text, keep_lines=True)
    return Snippet(
        scrubbed, truncated, missing, window, sum(counts.values()), cited_labels
    )


# --- no_callers and test_only ------------------------------------------------------------------

_IDENT = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")
_ENTRY_POINTS = frozenset({"main"})


@dataclass
class DefInfo:
    name: str
    path: str
    line: int
    in_test: bool
    public: bool = True  # False only when the definition line says it is private


_C_FAMILY = frozenset({".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx"})
_JS_FAMILY = frozenset({".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"})
_RUST_PUB = re.compile(r"^\s*pub\b")
_RUST_TRAIT_BLOCK = re.compile(
    r"^\s*(?:unsafe\s+)?(?:impl\b.*\bfor\b|(?:pub(?:\([^)]*\))?\s+)?trait\b)"
)
_JS_EXPORT = re.compile(r"^\s*export\b")
_JS_MODULE_EXPORTS = re.compile(r"\bmodule\.exports\b")


def is_public_definition(lines: Sequence[str], at: int, name: str, suffix: str) -> bool:
    """Whether the definition at 1-based line `at` can be used from outside its file or module,
    read from that line only (plus the lines that name an export, or the trait block a Rust
    method sits in). Anything not recognised is public: a wrong `False` would let unwired code be
    called dead, a wrong `True` only keeps a person in the loop."""
    line = lines[at - 1]
    if suffix == ".rs":
        if _RUST_PUB.match(line):
            return True
        base = _indent(line)
        if base == 0:
            return False
        for i in range(at - 2, max(0, at - 1 - DEF_SCAN_LINES) - 1, -1):
            text = lines[i]
            if text.strip() and _indent(text) < base:
                # a method of a trait or of a trait impl is reached through the trait
                return bool(_RUST_TRAIT_BLOCK.match(text))
        return False
    if suffix in (".py", ".pyi"):
        return not name.startswith("_") or (name.startswith("__") and name.endswith("__"))
    if suffix in _JS_FAMILY:
        if _JS_EXPORT.match(line):
            return True
        named = re.compile(rf"\bexport\s*\{{[^}}]*\b{re.escape(name)}\b|\bexport\s+default\s+"
                           rf"{re.escape(name)}\b|\bexports\.{re.escape(name)}\b")
        return any(_JS_MODULE_EXPORTS.search(t) or named.search(t) for t in lines)
    if suffix in _C_FAMILY:
        if _indent(line) > 0:  # a member of a class or struct, not a file-scope function
            return True
        if re.search(r"\bstatic\b", line):
            return False
        prev = lines[at - 2].rstrip() if at >= 2 else ""
        return not (re.search(r"\bstatic\b", prev) and not prev.endswith((";", "{", "}")))
    return True


@dataclass
class CallerResult:
    """`flag` is True when every cited definition was checkable and none is named elsewhere."""

    flag: bool
    defs: list[DefInfo] = field(default_factory=list)
    names_checked: dict[str, list[str]] = field(default_factory=dict)  # name -> first path:line
    counts: dict[str, int] = field(default_factory=dict)
    unresolved: list[str] = field(default_factory=list)  # why a cited place could not be checked

    @property
    def unwired_public(self) -> bool:
        """No callers, but a cited definition is public, exported or of unknown visibility."""
        return self.flag and any(d.public for d in self.defs)

    @property
    def private_no_callers(self) -> bool:
        """No callers, and every cited definition is private: the only case that may be dead."""
        return self.flag and not any(d.public for d in self.defs)


def cited_definitions(tree: SourceTree, quotes: Sequence[Quote]) -> tuple[
    list[DefInfo], list[str]
]:
    defs: list[DefInfo] = []
    unresolved: list[str] = []
    seen: set[tuple[str, str]] = set()
    for q in quotes:
        lines = tree.lines(q.path)
        if lines is None:
            unresolved.append(f"{q.path}:{q.line} is not readable in the source tree")
            continue
        found = enclosing_definition(lines, q.line, PurePosixPath(q.path).suffix)
        if found is None:
            unresolved.append(f"{q.path}:{q.line} is not inside a definition I can name")
            continue
        name, at = found
        if (q.path, name) in seen:
            continue
        seen.add((q.path, name))
        suffix = PurePosixPath(q.path).suffix
        defs.append(DefInfo(
            name, q.path, at, tree.is_test_line(q.path, q.line),
            is_public_definition(lines, at, name, suffix),
        ))
    return defs, unresolved


class CallerIndex:
    """Where each of a set of names appears in non-test source lines, from ONE pass over the tree.
    Comment-only lines and a name's own definition line do not count."""

    def __init__(self, tree: SourceTree, names: Collection[str]) -> None:
        self.names = frozenset(names)
        self.where: dict[str, list[tuple[str, int]]] = defaultdict(list)
        if not self.names:
            return
        for rel in tree.source_files():
            lines = tree.lines(rel)
            if lines is None:
                continue
            regions = tree.regions(rel)
            if regions and regions[0] == (1, max(len(lines), 1)) and is_test_path(rel):
                continue
            suffix = PurePosixPath(rel).suffix
            for n, text in enumerate(lines, 1):
                if is_comment(text) or not text.strip():
                    continue
                for m in _IDENT.finditer(text):
                    word = m[0]
                    if word in self.names:
                        if definition_name(text, suffix) == word:
                            continue
                        if _in_regions(regions, n):
                            continue
                        self.where[word].append((rel, n))

    def occurrences(self, name: str) -> list[tuple[str, int]]:
        return self.where.get(name, [])


def checkable_name(name: str) -> bool:
    return len(name) >= 3 and name not in _ENTRY_POINTS and not (
        name.startswith("__") and name.endswith("__")
    ) and not name.startswith("test_")


def callers_for(
    defs: Sequence[DefInfo], unresolved: Sequence[str], index: CallerIndex
) -> CallerResult:
    res = CallerResult(False, list(defs), unresolved=list(unresolved))
    if unresolved or not defs:
        return res
    checks: list[bool] = []
    for d in defs:
        if d.in_test:
            res.unresolved.append(f"{d.path} {d.name}: the cited definition is test code")
            return res
        if not checkable_name(d.name):
            res.unresolved.append(f"{d.name!r} is too common or an entry point to search for")
            return res
        occ = index.occurrences(d.name)
        res.counts[d.name] = len(occ)
        res.names_checked[d.name] = [f"{p}:{n}" for p, n in occ[:5]]
        checks.append(not occ)
    res.flag = all(checks)
    return res


def test_only_for(tree: SourceTree, quotes: Sequence[Quote]) -> tuple[bool, list[str]]:
    """True when every cited line is test code. Also the list of cited places that are."""
    readable = [q for q in quotes if tree.lines(q.path) is not None]
    in_test = [f"{q.path}:{q.line}" for q in readable if tree.is_test_line(q.path, q.line)]
    return bool(readable) and len(in_test) == len(readable), in_test


# --- docs intent -------------------------------------------------------------------------------

@dataclass(frozen=True)
class IntentHit:
    kind: str  # "comment" (near the cited code) or "doc" (a repo doc)
    path: str
    line: int
    phrase: str
    text: str
    anchor: str  # the name or file the hit was tied to

    def where(self) -> str:
        return f"{self.path}:{self.line}"


MAX_INTENT_HITS = 5


class DocIntentIndex:
    """Lines in the repo's docs that hold an intent phrase, found once."""

    def __init__(self, tree: SourceTree) -> None:
        # path, line, phrase, the line itself, the lines around it (where the anchor must occur)
        self.lines: list[tuple[str, int, str, str, str]] = []
        for rel in tree.doc_files():
            lines = tree.lines(rel)
            if lines is None:
                continue
            for n, text in enumerate(lines, 1):
                phrase = intent_phrase(text)
                if phrase:
                    lo, hi = max(0, n - 2), min(len(lines), n + 1)
                    self.lines.append(
                        (rel, n, phrase, text.strip()[:200], " ".join(lines[lo:hi]))
                    )


def _anchor_rx(term: str) -> re.Pattern[str]:
    return re.compile(rf"(?<![A-Za-z0-9_]){re.escape(term)}(?![A-Za-z0-9_])")


def specific(term: str) -> bool:
    """A name that picks out one thing: snake_case, CamelCase with an inner capital, or long.
    `config` or `server` would tie a doc line to half the repository."""
    return (
        ("_" in term and len(term) >= 6)
        or (bool(re.search(r"[a-z0-9][A-Z]", term)) and len(term) >= 6)
        or len(term) >= 12
    )


def anchors_for(
    quotes: Sequence[Quote], names: Sequence[str], symbols: Sequence[str]
) -> list[str]:
    """What ties a doc line to a candidate: the names of the cited definitions and of the
    drafted symbols, and the cited files' stems. Generic words are left out (see `specific`)."""
    terms: list[str] = []
    for n in [*names, *symbols]:
        n = n.split("::")[-1]
        if specific(n) and n not in terms:
            terms.append(n)
    for q in quotes:
        stem = PurePosixPath(q.path).stem
        if specific(stem) and stem not in terms:
            terms.append(stem)
    return terms


def comment_hits(
    tree: SourceTree, quotes: Sequence[Quote], defs: Sequence[DefInfo], *, radius: int = 6
) -> list[IntentHit]:
    """Intent phrases in comments around the cited lines and in the comment block just above the
    enclosing definition."""
    hits: list[IntentHit] = []
    seen: set[tuple[str, int]] = set()
    spans: list[tuple[str, int, int]] = []
    for q in quotes:
        spans.append((q.path, q.line - radius, q.end + radius))
    for d in defs:
        top = d.line
        dlines = tree.lines(d.path) or []
        while top > 1 and is_comment(dlines[top - 2]):
            top -= 1
        spans.append((d.path, top, d.line))
    for rel, a, b in spans:
        lines = tree.lines(rel)
        if lines is None:
            continue
        for n in range(max(1, a), min(len(lines), b) + 1):
            text = lines[n - 1]
            comment = text if is_comment(text) else (
                text.split("//", 1)[1] if "//" in text else
                text.split(" # ", 1)[1] if rel.endswith(".py") and " # " in text else ""
            )
            phrase = intent_phrase(comment) if comment else None
            if phrase and (rel, n) not in seen:
                seen.add((rel, n))
                hits.append(IntentHit("comment", rel, n, phrase, text.strip()[:160], "cited code"))
    return hits


def docs_hits(index: DocIntentIndex, anchors: Sequence[str]) -> list[IntentHit]:
    hits: list[IntentHit] = []
    rxs = [(a, _anchor_rx(a)) for a in anchors]
    for rel, n, phrase, line, window in index.lines:
        for anchor, rx in rxs:
            if rx.search(window):
                hits.append(IntentHit("doc", rel, n, phrase, line, anchor))
                break
    return hits


def intent_for(
    tree: SourceTree, index: DocIntentIndex, quotes: Sequence[Quote], defs: Sequence[DefInfo],
    symbols: Sequence[str],
) -> list[IntentHit]:
    anchors = anchors_for(quotes, [d.name for d in defs], symbols)
    both = comment_hits(tree, quotes, defs) + docs_hits(index, anchors)
    return both[:MAX_INTENT_HITS]


# --- duplicate clusters ------------------------------------------------------------------------

_STOP = frozenset("""
a an and are as at be been being but by can could do does for from had has have if in into is it
its may might no not of on or so such than that the their them then there these they this those
to was were when where which while who will with would also any all each every other only same
more most than via per over under without within because before after both either neither
""".split())
_WORD = re.compile(r"[A-Za-z][A-Za-z0-9]+")
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
JACCARD_STRONG = 0.45
JACCARD_WITH_RANGE = 0.2
JACCARD_NEIGHBOUR = 0.2
JACCARD_RANGE_NEIGHBOUR = 0.1
RANGE_SLACK = 2


def _stem(word: str) -> str:
    for suffix in ("ing", "ed", "es", "s"):
        if word.endswith(suffix) and len(word) - len(suffix) >= 4:
            return word[: -len(suffix)]
    return word


def tokens(text: str) -> frozenset[str]:
    """Lower-case words of three or more letters, identifiers split at `_` and camelCase, stop
    words dropped, a light suffix strip so `charges` and `charged` meet."""
    out: set[str] = set()
    for raw in _WORD.findall(text.replace("_", " ")):
        for part in _CAMEL.split(raw):
            w = part.lower()
            if len(w) >= 3 and w not in _STOP:
                out.add(_stem(w))
    return frozenset(out)


def jaccard(a: frozenset[str], b: frozenset[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def ranges_overlap(a: Candidate, b: Candidate, slack: int = RANGE_SLACK) -> list[str]:
    """Cited places of `a` and `b` that are in the same file and within `slack` lines."""
    shared: list[str] = []
    for qa in a.quotes:
        for qb in b.quotes:
            if qa.path == qb.path and qa.line <= qb.end + slack and qb.line <= qa.end + slack:
                shared.append(f"{qa.path}:{max(qa.line, qb.line)}")
    return sorted(set(shared))


@dataclass(frozen=True)
class Neighbour:
    id: str
    jaccard: float
    shared_ranges: tuple[str, ...]
    edge: bool  # strong enough to join a cluster


@dataclass
class Clusters:
    neighbours: dict[str, list[Neighbour]]  # per candidate, best first (all with jaccard >= floor)
    cluster_of: dict[str, str]  # candidate id -> representative id (itself when alone)
    members: dict[str, list[str]]  # representative -> all members, representative first

    def size(self, cid: str) -> int:
        return len(self.members.get(self.cluster_of.get(cid, cid), [cid]))


def build_clusters(cands: Sequence[Candidate]) -> Clusters:
    toks = {c.id: tokens(f"{c.title} {c.mechanism}") for c in cands}
    by_id = {c.id: c for c in cands}
    # an inverted index keeps the pairing from being all pairs on a large set
    index: dict[str, list[str]] = defaultdict(list)
    for cid, ts in toks.items():
        for t in ts:
            index[t].append(cid)
    by_file: dict[str, list[str]] = defaultdict(list)
    for c in cands:
        for q in c.quotes:
            by_file[q.path].append(c.id)
    neighbours: dict[str, list[Neighbour]] = {c.id: [] for c in cands}
    parent = {c.id: c.id for c in cands}

    def find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    pairs: set[tuple[str, str]] = set()
    for cid, ts in toks.items():
        sharing: dict[str, int] = defaultdict(int)
        for t in ts:
            if len(index[t]) <= 200:  # a word in most candidates links nothing
                for other in index[t]:
                    if other != cid:
                        sharing[other] += 1
        for other, n in sharing.items():
            if n >= 2:
                pairs.add((min(cid, other), max(cid, other)))
    for ids in by_file.values():
        uniq = sorted(set(ids))
        if len(uniq) <= 60:
            for i, x in enumerate(uniq):
                for y in uniq[i + 1:]:
                    pairs.add((x, y))
    for x, y in pairs:
        j = jaccard(toks[x], toks[y])
        shared = ranges_overlap(by_id[x], by_id[y])
        edge = j >= JACCARD_STRONG or (bool(shared) and j >= JACCARD_WITH_RANGE)
        close = shared and j >= JACCARD_RANGE_NEIGHBOUR
        if not edge and j < JACCARD_NEIGHBOUR and not close:
            continue
        neighbours[x].append(Neighbour(y, round(j, 3), tuple(shared), edge))
        neighbours[y].append(Neighbour(x, round(j, 3), tuple(shared), edge))
        if edge:
            parent[find(x)] = find(y)
    for lst in neighbours.values():
        lst.sort(key=lambda n: (not n.edge, -n.jaccard, n.id))
    groups: dict[str, list[Candidate]] = defaultdict(list)
    for c in cands:
        groups[find(c.id)].append(c)
    cluster_of: dict[str, str] = {}
    members: dict[str, list[str]] = {}
    for group in groups.values():
        group.sort(key=lambda c: c.rank_key)
        rep = group[0].id
        members[rep] = [c.id for c in group]
        for c in group:
            cluster_of[c.id] = rep
    return Clusters(neighbours, cluster_of, members)
