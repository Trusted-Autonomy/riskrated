"""The vectors tests DECLARE for authorization decisions (claims, not observations).

Three sources, all read statically (nothing is imported or run):

1. `# vv: dec:ID[@HASH][#vN]` tags on test functions (docs/vv-tags.md): `#vN` claims required
   vector N of the decision; the optional `@HASH` pins the decision version.
2. the older `pytest.mark.mcdc("ID vN")` / `# mcdc: ID vN` markers of `rr scan --scaffold`.
3. docstring tables (docs/how-it-checks-authz.md): in a test file or in the decision function's
   own docstring, a header (`rr authz: ID`, or `R1. routes.platform._allowed_return_url:` where
   the name resolves to an identified decision) followed by one vector per line:

       T,T  both hold         accept  test_return_url_ok
       F,T  host differs      refuse  test_return_url_host_suffix[host-suffix]
       T,F  no credentials    refuse  ...[userinfo]

   Leading token: `T,F,U` condition values (a full T/F assignment is normalised to the vector
   short-circuit evaluation produces), `A=T B=F` named values, optionally `-> T` for the outcome;
   a lone `T`/`F` is an outcome only and resolves only if exactly one reachable vector has it.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from riskrated.authz.identify import Identified
from riskrated.authz.settings import AuthzSettings
from riskrated.decisions.drift import scan_tags
from riskrated.decisions.scan import iter_python_files
from riskrated.vvtags.grammar import KIND_DEC, scan_file

TAG, MCDC, DOCSTRING = "vv-tag", "mcdc-tag", "docstring"


@dataclass(frozen=True)
class Declared:
    decision_id: str
    source: str  # vv-tag | mcdc-tag | docstring
    where: str  # "tests/test_x.py:12"
    text: str  # what was written (bounded)
    test: str | None  # node-id-like test reference, None when the claim names no test
    home: str | None  # test file the claim was written in (resolves bare test names)
    label: str | None = None  # "v2": claims required vector 2
    values: tuple[str, ...] | None = None  # declared T/F/U per condition (docstring form)
    outcome: bool | None = None
    pin: str | None = None
    resolved_by_source: bool = False  # test known to exist (tag attached to a real function)
    error: str | None = None  # the claim itself is malformed (reported, never counted)


@dataclass(frozen=True)
class DeclaredProblem:
    code: str
    where: str
    message: str


# ---- decision references -------------------------------------------------------------------


def resolve_target(target: str, items: list[Identified]) -> tuple[Identified | None, str]:
    """An identified decision for an id, `path::function[::N]` or dotted `module.function[#N]`."""
    by_id = {i.decision.id: i for i in items}
    if target in by_id:
        return by_id[target], ""
    ordinal: int | None = None
    name = target
    if "::" in target:
        path, _, rest = target.partition("::")
        func, _, tail = rest.partition("::")
        if tail.isdigit():
            ordinal = int(tail)
        hits = [
            i
            for i in items
            if i.decision.function == func
            and (i.decision.path == path or i.decision.path.endswith("/" + path))
        ]
    else:
        if "#" in name:
            name, _, num = name.partition("#")
            if num.isdigit():
                ordinal = int(num)
        hits = []
        for i in items:
            mod = i.decision.path.removesuffix(".py").replace("/", ".")
            full = f"{mod}.{i.decision.function}"
            if full == name or full.endswith("." + name) or name.endswith("." + full):
                hits.append(i)
    if ordinal is not None:
        hits = [i for i in hits if i.decision.ordinal == ordinal]
    if not hits:
        return None, f"`{target}` names no identified authorization decision"
    functions = {(i.decision.path, i.decision.function) for i in hits}
    if len(functions) > 1:
        return None, f"`{target}` is ambiguous ({len(functions)} functions match); use the id"
    if len(hits) > 1:
        return None, (
            f"`{target}` has {len(hits)} decisions; add the ordinal (`::N` or `#N`) or use the id"
        )
    return hits[0], ""


# ---- tags ----------------------------------------------------------------------------------


def _py_files(project: Path, entries: Iterable[str]) -> list[str]:
    seen: dict[str, None] = {}
    for entry in entries:
        for path in iter_python_files(project / entry):
            seen[path.relative_to(project).as_posix()] = None
    return sorted(seen)


def _enclosing(tree: ast.Module, line: int) -> str | None:
    """`Class::test_x` of the innermost function whose decorators or body contain `line`."""
    best: tuple[int, str] | None = None

    def walk(body: list[ast.stmt], prefix: str) -> None:
        nonlocal best
        for node in body:
            if isinstance(node, ast.ClassDef):
                walk(node.body, f"{prefix}{node.name}::")
            elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                first = min([node.lineno, *(d.lineno for d in node.decorator_list)])
                if first <= line <= (node.end_lineno or node.lineno) and (
                    best is None or first >= best[0]
                ):
                    best = (first, prefix + node.name)

    walk(tree.body, "")
    return best[1] if best else None


def tag_claims(project: Path, files: list[str], ids: set[str]) -> list[Declared]:
    out: list[Declared] = []
    for rel in files:
        text = (project / rel).read_text(encoding="utf-8", errors="replace")
        if "vv:" not in text:
            continue
        for tag in scan_file(project, rel, "python").tags:
            att = tag.attached
            test = (
                f"{rel}::{att.qualname.replace('.', '::')}"
                if att.kind in ("test", "class")
                else rel
            )
            for ref in tag.refs:
                if ref.kind != KIND_DEC or ref.name not in ids:
                    continue
                out.append(
                    Declared(
                        ref.name,
                        TAG,
                        f"{rel}:{tag.line}",
                        ref.raw,
                        test,
                        rel,
                        label=ref.vector,
                        pin=ref.pin,
                        resolved_by_source=True,
                    )
                )
    return out


def detached_tag_problems(project: Path, files: list[str], ids: set[str]) -> list[DeclaredProblem]:
    """A `vv: dec:` tag for an identified decision that is attached to no test counts nothing:
    say so instead of leaving the vector silently missing."""
    out: list[DeclaredProblem] = []
    for rel in files:
        text = (project / rel).read_text(encoding="utf-8", errors="replace")
        if "vv:" not in text:
            continue
        lines = text.splitlines()
        for problem in scan_file(project, rel, "python").problems:
            if problem.code != "detached-tag" or not 0 < problem.line <= len(lines):
                continue
            line = lines[problem.line - 1]
            if "dec:" in line and any(i in line for i in ids):
                out.append(
                    DeclaredProblem(
                        "declared-test-missing",
                        f"{rel}:{problem.line}",
                        "this tag is not attached to a test function or class, so it declares "
                        "no vector; put it directly above the test",
                    )
                )
    return out


def mcdc_claims(project: Path, entries: tuple[str, ...], ids: set[str]) -> list[Declared]:
    out: list[Declared] = []
    trees: dict[str, ast.Module | None] = {}
    for tag in scan_tags([project / e for e in entries if (project / e).exists()], project):
        if tag.decision_id not in ids:
            continue
        if tag.path not in trees:
            try:
                trees[tag.path] = ast.parse((project / tag.path).read_text(encoding="utf-8"))
            except (SyntaxError, OSError, UnicodeDecodeError):
                trees[tag.path] = None
        tree = trees[tag.path]
        chain = _enclosing(tree, tag.line) if tree is not None else None
        out.append(
            Declared(
                tag.decision_id,
                MCDC,
                f"{tag.path}:{tag.line}",
                tag.label,
                f"{tag.path}::{chain}" if chain else tag.path,
                tag.path,
                label=f"v{tag.vector}",
                resolved_by_source=True,
            )
        )
    return out


# ---- docstring tables ----------------------------------------------------------------------

_EXPLICIT = re.compile(r"^\s*rr\s+authz(?:\s+decision)?\s*:\s*(?P<target>\S+)\s*$")
_TOLERANT = re.compile(
    r"^\s*(?:[A-Za-z]{1,6}\d*[.)]\s+)?(?P<name>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*:(?!:)"
)
_VALS = r"(?P<vals>[TFU-](?:\s*,\s*[TFU-])+|[TFU-]{2,}|[TF])(?=\s|$|->|=>)"
_VEC = re.compile(rf"^\s*{_VALS}\s*(?:(?:->|=>)\s*(?P<out>[TF])(?=\s|$))?\s*(?P<rest>.*)$")
_NAMED = re.compile(
    r"^\s*(?P<named>(?:[A-Za-z]\w*\s*=\s*[TFU](?:\s*,\s*|\s+|$))+)\s*(?:(?:->|=>)\s*(?P<out>[TF])"
    r"(?=\s|$))?\s*(?P<rest>.*)$"
)
_TEST = re.compile(r"^(?:[\w./-]+\.py::)?(?:\w+::)*(?:test\w*|Test\w*::\w+)(?:\[[^\]\s]*\])?$")
_CONT = re.compile(r"^\.\.\.(\[[^\]\s]+\])$")
_BOUND = 160


def _clip(text: str) -> str:
    text = " ".join(text.split())
    return text if len(text) <= _BOUND else text[: _BOUND - 3] + "..."


@dataclass(frozen=True)
class _Row:
    line_offset: int
    vals: str | None
    named: dict[str, str] | None
    outcome: bool | None
    test: str | None
    text: str


def _parse_segment(
    segment: str, previous_base: str | None, offset: int
) -> tuple[_Row | None, str | None]:
    named: dict[str, str] | None = None
    vals: str | None = None
    m = _VEC.match(segment)
    if m is not None:
        vals = m["vals"]
    else:
        m = _NAMED.match(segment)
        if m is None:
            return None, previous_base
        named = {}
        for part in re.finditer(r"([A-Za-z]\w*)\s*=\s*([TFU])", m["named"]):
            named[part[1]] = part[2]
    out = None if m["out"] is None else m["out"] == "T"
    rest = m["rest"].strip()
    if vals is not None and len(vals) == 1 and out is None:
        out = vals == "T"  # a lone T/F is an outcome
        vals = None
    test: str | None = None
    candidates = re.findall(r"\(([^()\s]+)\)", rest)
    tokens = rest.rstrip(".;,").split()
    if tokens:
        candidates.append(tokens[-1].strip("()").rstrip(".,;"))
    for tok in reversed(candidates):
        cont = _CONT.match(tok)
        if cont is not None:
            if previous_base is not None:
                test = previous_base + cont[1]
            break
        if _TEST.match(tok):
            test = tok
            break
    new_base = test.partition("[")[0] if test else previous_base
    return _Row(offset, vals, named, out, test, _clip(segment)), new_base


def _join_run(rows: list[tuple[int, str]]) -> list[tuple[int, str]]:
    """Lines joined where a statement continues over a `/` at a line end or start."""
    joined: list[tuple[int, str]] = []
    for offset, text in rows:
        if joined and (joined[-1][1].rstrip().endswith("/") or text.lstrip().startswith("/")):
            joined[-1] = (joined[-1][0], joined[-1][1].rstrip() + " " + text.strip())
        else:
            joined.append((offset, text))
    return joined


def _is_vector_line(text: str) -> bool:
    return _VEC.match(text) is not None or _NAMED.match(text) is not None


def _header(
    line: str, items: list[Identified]
) -> tuple[Identified | None, tuple[str, str] | None] | None:
    """A table header on `line`: (decision, None) or (None, (code, message)); None if no header.

    `rr authz: TARGET` is explicit (an unresolvable target is a problem, never ignored); the
    tolerant `LABEL. dotted.name:` form counts only when the name resolves to an identified
    decision, so ordinary prose with a colon is left alone.
    """
    explicit = _EXPLICIT.match(line)
    if explicit is not None:
        found, why = resolve_target(explicit["target"], items)
        if found is None:
            return None, ("declared-table-orphaned", f"`rr authz: {explicit['target']}`: {why}")
        return found, None
    tolerant = _TOLERANT.match(line)
    if tolerant is not None and not _is_vector_line(line):
        found, _ = resolve_target(tolerant["name"], items)
        if found is not None:
            return found, None
    return None


def parse_docstring(
    doc: str, items: list[Identified], implicit: Identified | None
) -> tuple[list[tuple[Identified, _Row]], list[tuple[int, str, str]]]:
    """(decision, row) pairs and (line offset, code, message) problems of one docstring.

    A table is: a header, prose, then the first run of consecutive vector lines (the run ends at
    the first blank or non-vector line). `implicit` is the decision a function's own docstring
    describes: its first run needs no header.
    """
    lines = doc.splitlines()
    pairs: list[tuple[Identified, _Row]] = []
    problems: list[tuple[int, str, str]] = []
    i = 0
    if implicit is not None:
        i = _consume_run(lines, 0, implicit, items, pairs)
    while i < len(lines):
        header = _header(lines[i], items)
        if header is None:
            i += 1
            continue
        target, problem = header
        if problem is not None:
            problems.append((i, problem[0], problem[1]))
        i = _consume_run(lines, i + 1, target, items, pairs)
    return pairs, problems


def _consume_run(
    lines: list[str],
    start: int,
    target: Identified | None,
    items: list[Identified],
    pairs: list[tuple[Identified, _Row]],
) -> int:
    """Skip prose to the first vector line (stopping at the next header), then take the run of
    consecutive vector lines. Returns the index of the first line not consumed."""
    i = start
    while i < len(lines) and not _is_vector_line(lines[i]):
        if _header(lines[i], items) is not None:
            return i
        i += 1
    run: list[tuple[int, str]] = []
    while (
        i < len(lines)
        and lines[i].strip()
        and (
            _is_vector_line(lines[i])
            or (run and (run[-1][1].rstrip().endswith("/") or lines[i].lstrip().startswith("/")))
        )
    ):
        run.append((i, lines[i]))
        i += 1
    base: str | None = None
    for offset, text in _join_run(run):
        merged: list[str] = []
        for seg in re.split(r"\s+/\s+", text.strip()):
            if merged and not _is_vector_line(seg):
                merged[-1] += " / " + seg
            else:
                merged.append(seg)
        for seg in merged:
            row, base = _parse_segment(seg, base, offset)
            if row is not None and target is not None:
                pairs.append((target, row))
    return i


def _docstrings(tree: ast.Module) -> list[tuple[int, str, str]]:
    """(1-based line of the docstring literal, owner qualname, text) for every docstring."""
    found: list[tuple[int, str, str]] = []

    def visit(node: ast.AST, owner: str) -> None:
        body = getattr(node, "body", None)
        if isinstance(body, list) and body:
            first = body[0]
            if (
                isinstance(first, ast.Expr)
                and isinstance(first.value, ast.Constant)
                and isinstance(first.value.value, str)
            ):
                found.append((first.value.lineno, owner, first.value.value))
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
                visit(child, f"{owner}.{child.name}" if owner else child.name)
            elif isinstance(child, ast.stmt):
                visit(child, owner)

    visit(tree, "")
    return found


def _values(row: _Row, ident: Identified) -> tuple[tuple[str, ...] | None, str | None]:
    """(declared values per condition, error) of a row."""
    ids = ident.decision.condition_ids
    if row.vals is not None:
        return tuple("U" if c == "-" else c for c in re.findall(r"[TFU-]", row.vals)), None
    if row.named is not None:
        unknown = sorted(set(row.named) - set(ids))
        if unknown:
            return None, (
                f"names condition(s) {', '.join(unknown)} but the decision's are {', '.join(ids)}"
            )
        return tuple(row.named.get(cid, "U") for cid in ids), None
    return None, None


def docstring_claims(
    project: Path,
    source_root: Path,
    source_prefix: str,
    test_files: list[str],
    items: list[Identified],
) -> tuple[list[Declared], list[DeclaredProblem]]:
    claims: list[Declared] = []
    problems: list[DeclaredProblem] = []

    def collect(text: str, shown: str, home: str | None, wanted: dict[str, Identified]) -> None:
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return
        for line0, owner, doc in _docstrings(tree):
            pairs, probs = parse_docstring(doc, items, wanted.get(owner))
            for offset, code, message in probs:
                problems.append(DeclaredProblem(code, f"{shown}:{line0 + offset}", message))
            for ident, row in pairs:
                where = f"{shown}:{line0 + row.line_offset}"
                values, error = _values(row, ident)
                claims.append(
                    Declared(
                        ident.decision.id,
                        DOCSTRING,
                        where,
                        row.text,
                        row.test,
                        home,
                        values=values,
                        outcome=row.outcome,
                        error=error,
                    )
                )

    for rel in test_files:
        text = (project / rel).read_text(encoding="utf-8", errors="replace")
        if "rr authz" in text or any(i.decision.function.rsplit(".", 1)[-1] in text for i in items):
            collect(text, rel, rel, {})
    by_file: dict[str, dict[str, Identified]] = {}
    for ident in items:
        by_file.setdefault(ident.decision.path, {}).setdefault(ident.decision.function, ident)
    for path, wanted in sorted(by_file.items()):
        try:
            text = (source_root / path).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        collect(text, source_prefix + path, None, wanted)
    return claims, problems


def collect_declared(
    project: Path, settings: AuthzSettings, source_root: Path, items: list[Identified]
) -> tuple[list[Declared], list[DeclaredProblem], list[str]]:
    """Every declared vector for `items` from the three sources, plus table problems."""
    ids = {i.decision.id for i in items}
    test_files = _py_files(project, (e for e in settings.tests if (project / e).exists()))
    prefix = "" if settings.source_root in (".", "") else settings.source_root.rstrip("/") + "/"
    claims = tag_claims(project, test_files, ids)
    claims += mcdc_claims(project, settings.tests, ids)
    detached = detached_tag_problems(project, test_files, ids)
    docs, problems = docstring_claims(project, source_root, prefix, test_files, items)
    claims += docs
    return claims, [*detached, *problems], test_files
