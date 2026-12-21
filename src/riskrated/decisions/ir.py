"""Language-neutral decision IR (plan 02, T1).

A *decision* is a boolean expression with at least one binary boolean operator. Its structure is an
expression tree over *conditions* (atomic boolean subexpressions). Evaluation order is the order of
`children`, which is why the canonical form never reorders them: reordering changes which
conditions are short-circuited and therefore which test vectors exist.

Identity rules (what the drift scan relies on):

* ``Decision.id`` is ``<path>::<qualified-function>::<ordinal>``; it does not depend on layout.
* ``Decision.source_hash`` is a SHA-256 over the *normalized* expression (condition texts as
  produced by the language analyzer's normalizer, tree flattened and canonicalized). Reformatting a
  file, re-wrapping lines, adding comments or changing quote style leave it unchanged; changing any
  condition, operator or operand order changes it.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

HASH_SCHEMA_TAG = "rr-expr-v1"

COUPLING_UNCOUPLED = "uncoupled"
COUPLING_IDENTICAL = "identical-condition-repeat"
COUPLING_SHARED = "shared-variable"
COUPLING_VALUE = "value-coupled"
# Some condition's text could not be read by the language's own reader, so independence is not
# established. Ranked above every other class: it says the analysis is incomplete.
COUPLING_UNKNOWN = "unknown"
COUPLING_CLASSES = (
    COUPLING_UNCOUPLED,
    COUPLING_IDENTICAL,
    COUPLING_SHARED,
    COUPLING_VALUE,
    COUPLING_UNKNOWN,
)


@dataclass(frozen=True, slots=True)
class Cond:
    """A leaf: a reference to a condition by its id (``A``, ``B``, ...)."""

    id: str


@dataclass(frozen=True, slots=True)
class Not:
    child: Expr


@dataclass(frozen=True, slots=True)
class And:
    children: tuple[Expr, ...]


@dataclass(frozen=True, slots=True)
class Or:
    children: tuple[Expr, ...]


Expr = Cond | Not | And | Or


def condition_label(index: int) -> str:
    """0 -> A, 25 -> Z, 26 -> AA ... Spreadsheet-column style, stable by first occurrence."""
    if index < 0:
        raise ValueError("index must be non-negative")
    label = ""
    n = index
    while True:
        label = chr(ord("A") + n % 26) + label
        n = n // 26 - 1
        if n < 0:
            return label


def leaf_ids(expr: Expr) -> list[str]:
    """Distinct condition ids in first-occurrence (evaluation-order) order."""
    seen: dict[str, None] = {}

    def walk(e: Expr) -> None:
        if isinstance(e, Cond):
            seen.setdefault(e.id, None)
        elif isinstance(e, Not):
            walk(e.child)
        else:
            for child in e.children:
                walk(child)

    walk(expr)
    return list(seen)


def leaf_occurrences(expr: Expr) -> dict[str, int]:
    counts: dict[str, int] = {}

    def walk(e: Expr) -> None:
        if isinstance(e, Cond):
            counts[e.id] = counts.get(e.id, 0) + 1
        elif isinstance(e, Not):
            walk(e.child)
        else:
            for child in e.children:
                walk(child)

    walk(expr)
    return counts


def normalize(expr: Expr) -> Expr:
    """Canonical tree: nested same-operator nodes flattened, single-child nodes collapsed,
    double negation removed. Child order is preserved (it is semantic)."""
    if isinstance(expr, Cond):
        return expr
    if isinstance(expr, Not):
        inner = normalize(expr.child)
        if isinstance(inner, Not):
            return inner.child
        return Not(inner)
    flat: list[Expr] = []
    for child in expr.children:
        norm = normalize(child)
        if type(norm) is type(expr):
            assert isinstance(norm, And | Or)
            flat.extend(norm.children)
        else:
            flat.append(norm)
    if len(flat) == 1:
        return flat[0]
    return And(tuple(flat)) if isinstance(expr, And) else Or(tuple(flat))


def canonical(expr: Expr, texts: Mapping[str, str]) -> object:
    """JSON-able canonical form. Conditions are keyed by normalized text, not by id, so the
    form does not depend on id assignment."""
    if isinstance(expr, Cond):
        return ["c", texts[expr.id]]
    if isinstance(expr, Not):
        return ["not", canonical(expr.child, texts)]
    op = "and" if isinstance(expr, And) else "or"
    return [op, [canonical(child, texts) for child in expr.children]]


def expression_hash(expr: Expr, texts: Mapping[str, str], folded: Sequence[str] = ()) -> str:
    """SHA-256 over the canonical expression. Literal operands folded out of it (`folded`) are
    appended, so editing one still changes the hash; with none the payload is unchanged."""
    parts: list[object] = [HASH_SCHEMA_TAG, canonical(normalize(expr), texts)]
    if folded:
        parts.append(["folded", list(folded)])
    payload = json.dumps(parts, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


def render(expr: Expr, texts: Mapping[str, str] | None = None, *, _top: bool = True) -> str:
    """Human-readable form, e.g. ``A and (B or C)``; with `texts`, leaves show their text."""
    if isinstance(expr, Cond):
        return expr.id if texts is None else texts[expr.id]
    if isinstance(expr, Not):
        inner = render(expr.child, texts, _top=False)
        if isinstance(expr.child, And | Or):
            inner = f"({inner})" if not inner.startswith("(") else inner
        return f"not {inner}"
    op = " and " if isinstance(expr, And) else " or "
    body = op.join(render(c, texts, _top=False) for c in expr.children)
    return body if _top else f"({body})"


def expr_to_json(expr: Expr) -> object:
    """Structural JSON over condition ids (lockfile use; ids are first-occurrence labels)."""
    if isinstance(expr, Cond):
        return expr.id
    if isinstance(expr, Not):
        return {"not": expr_to_json(expr.child)}
    key = "and" if isinstance(expr, And) else "or"
    return {key: [expr_to_json(c) for c in expr.children]}


def expr_from_json(data: object) -> Expr:
    if isinstance(data, str):
        return Cond(data)
    if isinstance(data, dict) and len(data) == 1:
        ((key, value),) = data.items()
        if key == "not":
            return Not(expr_from_json(value))
        if key in ("and", "or") and isinstance(value, list) and len(value) >= 2:
            kids = tuple(expr_from_json(v) for v in value)
            return And(kids) if key == "and" else Or(kids)
    raise ValueError(f"not a valid expression encoding: {data!r}")


@dataclass(frozen=True, slots=True)
class Span:
    start_line: int
    start_col: int
    end_line: int
    end_col: int

    def to_json(self) -> dict[str, int]:
        return {
            "start_line": self.start_line,
            "start_col": self.start_col,
            "end_line": self.end_line,
            "end_col": self.end_col,
        }


@dataclass(frozen=True, slots=True)
class OperandTest:
    """A condition read from the language's own parse tree as a test of operands, for a language
    whose comparison rules differ from the Python-like model coupling applies to normalized text
    (``semantics="js"``: loose equality coerces, ``null == undefined``, ``typeof``, NaN).

    `kind` is ``const`` (term vs constant), ``typeof`` (``typeof term`` vs a string), ``truthy``
    (bare term), ``relation`` (term vs term) or ``opaque`` (not modelled: coupling then says
    nothing about the condition beyond the variables it reads). `term` is the operand's text; the
    constant is a plain Python value defined by the semantics module."""

    kind: str = "opaque"
    term: str = ""
    op: str = ""
    const: object = None
    left: str = ""
    right: str = ""
    semantics: str = "js"


@dataclass(frozen=True, slots=True)
class Condition:
    """One atomic condition. `reads` are the variable names the language's own reader found in
    it (roots of attribute chains, never callees, literals or names a closure binds itself);
    None means the analyzer supplied none and coupling reads `normalized` as Python text.
    A non-empty `unread` says why the reader could not read the condition at all (coupling is
    then `unknown`, never assumed independent). `test`, when set, is the structural reading the
    analyzer made of the condition; coupling then uses it instead of parsing `normalized`."""

    id: str
    text: str
    normalized: str
    occurrences: int = 1
    reads: tuple[str, ...] | None = None
    unread: str = ""
    test: OperandTest | None = None


@dataclass(frozen=True, slots=True)
class Decision:
    """One compound boolean decision. See plan 02 section 6 for the field contract."""

    id: str
    language: str
    path: str
    span: Span
    function: str
    ordinal: int
    form: str
    expression: Expr
    conditions: tuple[Condition, ...]
    consequence: str
    coupling_class: str
    analyzable: bool
    unanalyzable_reason: str | None
    source_hash: str
    requirement_ids: tuple[str, ...] = ()
    value_select: bool = False
    merged_from: tuple[Span, ...] = field(default=())
    semantic_notes: tuple[str, ...] = ()
    # Literal operands removed from the expression (`"<normalized text> = true"`), in source order.
    # They are part of the hash, so editing one is drift. Empty when nothing was folded.
    folded: tuple[str, ...] = ()

    @property
    def condition_ids(self) -> list[str]:
        return [c.id for c in self.conditions]

    @property
    def texts(self) -> dict[str, str]:
        return {c.id: c.normalized for c in self.conditions}


def make_decision_id(path: str, function: str, ordinal: int, kind: str = "") -> str:
    """``path::function::ordinal``. `kind` prefixes the ordinal (``sql1``) for decision forms added
    after the v1 id scheme, so adding an analyzer form never renumbers existing decisions."""
    return f"{path}::{function}::{kind}{ordinal}"


def split_decision_id(decision_id: str) -> tuple[str, str, str] | None:
    """``(path, function, ordinal-with-kind)``, or None when the id is not of that shape. The
    function part may itself contain ``::`` (Rust ``Type::method``), so split at the first and last
    separator only."""
    path, sep, rest = decision_id.partition("::")
    function, sep2, ordinal = rest.rpartition("::")
    if not sep or not sep2 or not path or not function:
        return None
    return path, function, ordinal
