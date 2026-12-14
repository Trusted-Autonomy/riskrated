"""The harness exchange format (`rr-vv-harness/1`) and `rr vv compare`.

The Rust harness's MC/DC tables (`mcdc_table!`) and riskrated's decision lock describe the same
thing from two sides. This module ingests what the harness emits and compares it, decision by
decision, with the lock. It deliberately does NOT call riskrated's solver: it reads the lock (the
solver's recorded output) and evaluates the lock's expression with its own small evaluator, so a
solver bug cannot hide itself from the comparison.

Exchange document (strict: unknown keys are errors)::

    {"format": "rr-vv-harness/1",
     "emitter": {"name": ..., "version": ..., "source": ...},          # free text, optional
     "decisions": [{
        "id": "D8",                       # the spec id tags use
        "name": "d8_self_approval",       # the `mcdc_table!` module name, optional
        "source": {"file": ..., "line": 1200},                         # optional
        "conditions": ["a", "b"],         # harness order == order of every `values` array
        "truth_table": "0001",            # 2**n chars; assignment k has condition j = (k>>j)&1
        "table_hash": "sha256:...",       # optional; verified when present
        "rows": [{"label": "s1", "tag": "D8.S1", "values": [true, true], "expected": true}],
        "criterion": "unique-cause",      # optional
        "class": "A",                     # optional criticality class from vv/modules.toml
        "riskrated": {"decision": "path::fn::1", "condition_map": {"a": "A"}}   # optional hints
     }]}

Decision identity across languages is the truth table, hashed with the harness's own canonical JSON
rules (`canonical.rs`: sorted keys, no whitespace) over ``{"n": n, "table": "<bits>"}``. riskrated's
`source_hash` is a different thing (a hash of the normalized expression tree keyed by
language-specific condition text) and cannot be computed by the harness, which never parses the
decision it compiles. docs/vv-compare.md spells out the difference.
"""

from __future__ import annotations

import dataclasses
import hashlib
import itertools
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

FORMAT = "rr-vv-harness/1"
MAX_CONDITIONS = 16
ALIGN_CAP = 5000  # candidate permutations tried before giving up on an alignment search
ALIGN_KEEP = 64  # consistent alignments kept for the best-realisation tie-break

ERROR = "error"
WARN = "warn"
INFO = "info"


class ExchangeError(ValueError):
    """The exchange document is not valid `rr-vv-harness/1`."""


# ---- expressions (own evaluator; reads the lock's `expression` encoding) ---------------------

Expr = str | tuple[str, Any]  # leaf id | ("not", e) | ("and", [e...]) | ("or", [e...])


def expr_from_lock(data: object) -> Expr:
    if isinstance(data, str):
        return data
    if isinstance(data, dict) and len(data) == 1:
        ((key, value),) = data.items()
        if key == "not":
            return ("not", expr_from_lock(value))
        if key in ("and", "or") and isinstance(value, list) and len(value) >= 2:
            return (key, [expr_from_lock(v) for v in value])
    raise ExchangeError(f"not a valid lock expression: {data!r}")


def eval_full(expr: Expr, env: Mapping[str, bool]) -> bool:
    if isinstance(expr, str):
        return env[expr]
    op, arg = expr
    if op == "not":
        return not eval_full(arg, env)
    results = [eval_full(c, env) for c in arg]
    return all(results) if op == "and" else any(results)


def eval_short(expr: Expr, env: Mapping[str, bool], seen: set[str]) -> bool:
    """Left-to-right short-circuit evaluation; `seen` collects the conditions actually evaluated."""
    if isinstance(expr, str):
        seen.add(expr)
        return env[expr]
    op, arg = expr
    if op == "not":
        return not eval_short(arg, env, seen)
    if op == "and":
        for child in arg:
            if not eval_short(child, env, seen):
                return False
        return True
    for child in arg:
        if eval_short(child, env, seen):
            return True
    return False


def table_of(expr: Expr, cond_ids: Sequence[str]) -> str:
    """Truth table: char k is '1' when the decision is true under assignment k (cond j = bit j)."""
    n = len(cond_ids)
    out = []
    for k in range(1 << n):
        env = {c: bool((k >> j) & 1) for j, c in enumerate(cond_ids)}
        out.append("1" if eval_full(expr, env) else "0")
    return "".join(out)


# ---- canonical hashing (harness rules) -------------------------------------------------------


def canonical_json(value: object) -> str:
    """The harness's canonical JSON (`canonical.rs`): sorted keys, no whitespace.

    serde_json writes non-ASCII raw and Python's default escapes it; the payloads hashed here are
    ASCII only, so the bytes agree.
    """
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def table_hash(n: int, bits: str) -> str:
    digest = hashlib.sha256(canonical_json({"n": n, "table": bits}).encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


# ---- the exchange document -------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class HarnessRow:
    label: str
    values: tuple[bool, ...]
    expected: bool
    tag: str | None = None


@dataclass(frozen=True, slots=True)
class HarnessDecision:
    id: str
    conditions: tuple[str, ...]
    truth_table: str
    rows: tuple[HarnessRow, ...]
    name: str = ""
    source: dict[str, Any] | None = None
    declared_hash: str | None = None
    criterion: str = ""
    klass: str = ""
    rr_decision: str | None = None
    condition_map: dict[str, str] = field(default_factory=dict)

    @property
    def n(self) -> int:
        return len(self.conditions)

    @property
    def table_hash(self) -> str:
        return table_hash(self.n, self.truth_table)


@dataclass(frozen=True, slots=True)
class HarnessDoc:
    emitter: dict[str, Any]
    decisions: tuple[HarnessDecision, ...]


def _expect(cond: bool, msg: str) -> None:
    if not cond:
        raise ExchangeError(msg)


def _keys(obj: object, allowed: set[str], required: set[str], where: str) -> dict[str, Any]:
    _expect(isinstance(obj, dict), f"{where}: expected an object")
    assert isinstance(obj, dict)
    unknown = set(obj) - allowed
    _expect(not unknown, f"{where}: unknown key(s) {sorted(unknown)} (fail closed)")
    missing = required - set(obj)
    _expect(not missing, f"{where}: missing key(s) {sorted(missing)}")
    return obj


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ExchangeError(f"duplicate JSON key {key!r} (the later one would silently win)")
        out[key] = value
    return out


def loads_harness(text: str) -> HarnessDoc:
    try:
        raw = json.loads(text, object_pairs_hook=_no_duplicate_keys)
    except json.JSONDecodeError as exc:
        raise ExchangeError(f"not valid JSON: {exc}") from exc
    top = _keys(raw, {"format", "emitter", "decisions"}, {"format", "decisions"}, "document")
    _expect(top["format"] == FORMAT, f"format must be {FORMAT!r}, got {top['format']!r}")
    emitter = top.get("emitter", {})
    _expect(isinstance(emitter, dict), "emitter: expected an object")
    _expect(isinstance(top["decisions"], list), "decisions: expected an array")
    decisions: list[HarnessDecision] = []
    seen: set[str] = set()
    for i, d in enumerate(top["decisions"]):
        where = f"decisions[{i}]"
        obj = _keys(
            d,
            {
                "id",
                "name",
                "source",
                "conditions",
                "truth_table",
                "table_hash",
                "rows",
                "criterion",
                "class",
                "riskrated",
            },
            {"id", "conditions", "truth_table", "rows"},
            where,
        )
        ident = obj["id"]
        _expect(isinstance(ident, str) and ident != "", f"{where}.id: expected a non-empty string")
        _expect(ident not in seen, f"{where}.id: duplicate decision id {ident!r}")
        seen.add(ident)
        conds = obj["conditions"]
        _expect(
            isinstance(conds, list) and all(isinstance(c, str) and c for c in conds),
            f"{where}.conditions: expected an array of non-empty strings",
        )
        _expect(len(set(conds)) == len(conds), f"{where}.conditions: names must be unique")
        n = len(conds)
        _expect(1 <= n <= MAX_CONDITIONS, f"{where}.conditions: 1..{MAX_CONDITIONS} conditions")
        bits = obj["truth_table"]
        _expect(
            isinstance(bits, str) and len(bits) == 1 << n and set(bits) <= {"0", "1"},
            f"{where}.truth_table: expected a string of 2**{n} '0'/'1' characters",
        )
        rows: list[HarnessRow] = []
        _expect(isinstance(obj["rows"], list), f"{where}.rows: expected an array")
        for j, r in enumerate(obj["rows"]):
            rw = f"{where}.rows[{j}]"
            ro = _keys(
                r, {"label", "tag", "values", "expected"}, {"label", "values", "expected"}, rw
            )
            vals = ro["values"]
            _expect(
                isinstance(vals, list)
                and len(vals) == n
                and all(isinstance(v, bool) for v in vals),
                f"{rw}.values: expected {n} booleans",
            )
            _expect(isinstance(ro["expected"], bool), f"{rw}.expected: expected a boolean")
            _expect(isinstance(ro["label"], str), f"{rw}.label: expected a string")
            tag = ro.get("tag")
            _expect(tag is None or isinstance(tag, str), f"{rw}.tag: expected a string")
            _expect(
                ro["label"] not in {x.label for x in rows},
                f"{rw}.label: duplicate row label {ro['label']!r}",
            )
            rows.append(HarnessRow(ro["label"], tuple(vals), ro["expected"], tag))
        hints = obj.get("riskrated", {})
        ho = _keys(hints, {"decision", "condition_map"}, set(), f"{where}.riskrated")
        cmap = ho.get("condition_map", {})
        _expect(
            isinstance(cmap, dict)
            and all(isinstance(k, str) and isinstance(v, str) for k, v in cmap.items()),
            f"{where}.riskrated.condition_map: expected {{harness name: riskrated condition id}}",
        )
        _expect(
            set(cmap) <= set(conds), f"{where}.riskrated.condition_map: names not in conditions"
        )
        hint = ho.get("decision")
        _expect(hint is None or isinstance(hint, str), f"{where}.riskrated.decision: string")
        declared = obj.get("table_hash")
        _expect(declared is None or isinstance(declared, str), f"{where}.table_hash: string")
        decisions.append(
            HarnessDecision(
                id=ident,
                conditions=tuple(conds),
                truth_table=bits,
                rows=tuple(rows),
                name=str(obj.get("name", "")),
                source=obj.get("source"),
                declared_hash=declared,
                criterion=str(obj.get("criterion", "")),
                klass=str(obj.get("class", "")),
                rr_decision=hint,
                condition_map=dict(cmap),
            )
        )
    return HarnessDoc(dict(emitter), tuple(decisions))


def dumps_harness(doc: HarnessDoc) -> str:
    out_decisions = []
    for d in doc.decisions:
        item: dict[str, Any] = {
            "id": d.id,
            "conditions": list(d.conditions),
            "truth_table": d.truth_table,
            "table_hash": d.table_hash,
            "rows": [
                {
                    "label": r.label,
                    **({"tag": r.tag} if r.tag else {}),
                    "values": list(r.values),
                    "expected": r.expected,
                }
                for r in d.rows
            ],
        }
        if d.name:
            item["name"] = d.name
        if d.source:
            item["source"] = d.source
        if d.criterion:
            item["criterion"] = d.criterion
        if d.klass:
            item["class"] = d.klass
        hints: dict[str, Any] = {}
        if d.rr_decision:
            hints["decision"] = d.rr_decision
        if d.condition_map:
            hints["condition_map"] = d.condition_map
        if hints:
            item["riskrated"] = hints
        out_decisions.append(item)
    return (
        json.dumps({"format": FORMAT, "emitter": doc.emitter, "decisions": out_decisions}, indent=2)
        + "\n"
    )


def truth_table_from_rows(n: int, rows: Sequence[HarnessRow]) -> str | None:
    """A complete table if the rows cover every assignment, else None."""
    cells: dict[int, bool] = {}
    for r in rows:
        k = sum(1 << j for j, v in enumerate(r.values) if v)
        cells[k] = r.expected
    if len(cells) != 1 << n:
        return None
    return "".join("1" if cells[k] else "0" for k in range(1 << n))


# ---- the lock side ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RrVector:
    id: str  # "v3", or "" for non-selected non-feasible vectors
    values: tuple[str, ...]  # T/F/U in lock condition order
    outcome: bool
    feasibility: str
    note: str = ""


@dataclass(frozen=True, slots=True)
class RrPair:
    condition: str
    true_vector: str
    false_vector: str
    uses_unknown: bool


@dataclass(frozen=True, slots=True)
class RrDecision:
    id: str
    path: str
    function: str
    conditions: tuple[str, ...]
    texts: tuple[str, ...]
    expr: Expr
    source_hash: str
    coupling: str
    model: str
    criterion: str
    vectors: tuple[RrVector, ...]
    excluded: tuple[RrVector, ...]
    pairs: tuple[RrPair, ...]
    uncovered: tuple[tuple[str, str], ...]

    @property
    def n(self) -> int:
        return len(self.conditions)

    @property
    def analyzable(self) -> bool:
        return bool(self.vectors)

    def vector_by_id(self, vid: str) -> RrVector | None:
        return next((v for v in self.vectors if v.id == vid), None)

    @property
    def table(self) -> str:
        return table_of(self.expr, self.conditions)


def _vec(item: Mapping[str, Any], conds: Sequence[str]) -> RrVector:
    values = item["values"]
    return RrVector(
        str(item.get("id", "")),
        tuple(values[c] for c in conds),
        bool(item["outcome"]),
        str(item.get("feasibility", "feasible")),
        str(item.get("note", "")),
    )


def rr_decision_from_entry(entry: Mapping[str, Any]) -> RrDecision:
    conds = tuple(c["id"] for c in entry["conditions"])
    return RrDecision(
        id=entry["id"],
        path=entry.get("path", ""),
        function=entry.get("function", ""),
        conditions=conds,
        texts=tuple(c.get("normalized", "") for c in entry["conditions"]),
        expr=expr_from_lock(entry["expression"]),
        source_hash=str(entry.get("source_hash", "")),
        coupling=str(entry.get("coupling_class", "")),
        model=str(entry.get("model", "")),
        criterion=str(entry.get("criterion_applied", "")),
        vectors=tuple(_vec(v, conds) for v in entry.get("vectors", [])),
        excluded=tuple(_vec(v, conds) for v in entry.get("non_feasible_vectors_not_selected", [])),
        pairs=tuple(
            RrPair(
                p["condition"],
                p["true_vector"],
                p["false_vector"],
                bool(p["uses_unknown_feasibility"]),
            )
            for p in entry.get("required_pairs", [])
        ),
        uncovered=tuple(
            (u["condition"], u["reason"]) for u in entry.get("uncovered_conditions", [])
        ),
    )


def vector_of_assignment(dec: RrDecision, bools: Sequence[bool]) -> tuple[tuple[str, ...], bool]:
    """The vector (T/F/U per lock condition, outcome) a full assignment produces under the model
    the lock was solved with."""
    env = dict(zip(dec.conditions, bools, strict=True))
    if dec.model == "full-evaluation":
        return tuple("T" if b else "F" for b in bools), eval_full(dec.expr, env)
    seen: set[str] = set()
    outcome = eval_short(dec.expr, env, seen)
    return (
        tuple(("T" if env[c] else "F") if c in seen else "U" for c in dec.conditions),
        outcome,
    )


def realises(dec: RrDecision, bools: Sequence[bool]) -> tuple[RrVector | None, RrVector | None]:
    """(selected vector, non-selected non-feasible vector) a full assignment realises."""
    values, outcome = vector_of_assignment(dec, bools)
    sel = next((v for v in dec.vectors if v.values == values and v.outcome == outcome), None)
    exc = next((v for v in dec.excluded if v.values == values and v.outcome == outcome), None)
    return sel, exc


# ---- alignment -------------------------------------------------------------------------------


def _signature(bits: str, n: int) -> list[tuple[int, int]]:
    sig = []
    for j in range(n):
        influence = sum(1 for k in range(1 << n) if bits[k] != bits[k ^ (1 << j)])
        ones = sum(1 for k in range(1 << n) if (k >> j) & 1 and bits[k] == "1")
        sig.append((influence, ones))
    return sig


def find_alignments(
    rr_bits: str, h_bits: str, n: int, allowed: Sequence[set[int]] | None = None
) -> tuple[list[tuple[int, ...]], bool]:
    """Permutations p (p[i] = harness index of riskrated condition i) under which the tables agree.

    Returns (up to ALIGN_KEEP alignments, identity first when it is one; capped?). `capped` means
    the search stopped before exhausting the candidates, so "none found" is not a proof.
    """
    rs, hs = _signature(rr_bits, n), _signature(h_bits, n)
    choices = [
        [
            j
            for j in ([i] + [x for x in range(n) if x != i])
            if hs[j] == rs[i] and (allowed is None or j in allowed[i])
        ]
        for i in range(n)
    ]
    found: list[tuple[int, ...]] = []
    tried = 0
    capped = False
    perm: list[int] = []

    def consistent(p: Sequence[int]) -> bool:
        for kr in range(1 << n):
            kh = 0
            for i in range(n):
                if (kr >> i) & 1:
                    kh |= 1 << p[i]
            if rr_bits[kr] != h_bits[kh]:
                return False
        return True

    def rec(i: int) -> bool:
        nonlocal tried, capped
        if i == n:
            tried += 1
            if tried > ALIGN_CAP:
                capped = True
                return True
            if consistent(perm):
                found.append(tuple(perm))
            return len(found) >= ALIGN_KEEP
        for j in choices[i]:
            if j in perm:
                continue
            perm.append(j)
            stop = rec(i + 1)
            perm.pop()
            if stop:
                return True
        return False

    rec(0)
    return found, capped


# ---- polarity --------------------------------------------------------------------------------
#
# The lock keeps a negated atom (`p and not f`) as the condition `f` under a `not` node of the
# decision expression (`python-ast-v3`); a Rust `mcdc_table!` names the atom `f` and writes `!f` in
# the decision. Both describe the same function of `f`, so the tables compare directly. What a
# table cannot show is whether the harness's condition *means* `f` or `not f`: with names that
# differ between the two languages that is a judgement. It is checked from names:
#
# * a harness condition named like the atom that the matching alignment maps to the lock's `f`:
#   verified by name (`polarity-verified`, info);
# * a harness condition named like the atom that no agreeing alignment maps to it (or, when the
#   tables disagree, that agrees once read as `not f`): `polarity-conflict` (error);
# * no harness condition carries the atom's name: `polarity-unverified` (warn), whichever way the
#   tables came out.

MAX_FLIPPABLE = 4


def negated_atoms(dec: RrDecision) -> list[int]:
    """Indices of conditions that occur in the decision expression only directly under a `not`."""
    negated: set[str] = set()
    positive: set[str] = set()

    def walk(e: Expr, under_not: bool) -> None:
        if isinstance(e, str):
            (negated if under_not else positive).add(e)
            return
        op, arg = e
        if op == "not":
            walk(arg, isinstance(arg, str))
        else:
            for c in arg:
                walk(c, False)

    walk(dec.expr, False)
    return [i for i, c in enumerate(dec.conditions) if c in negated and c not in positive]


def _toggle_expr(expr: Expr, names: set[str]) -> Expr:
    if isinstance(expr, str):
        return ("not", expr) if expr in names else expr
    op, arg = expr
    if op == "not":
        if isinstance(arg, str) and arg in names:
            return arg
        return ("not", _toggle_expr(arg, names))
    return (op, [_toggle_expr(c, names) for c in arg])


def _flip_vector(v: RrVector, idx: set[int]) -> RrVector:
    swap = {"T": "F", "F": "T", "U": "U"}
    values = tuple(swap[x] if i in idx else x for i, x in enumerate(v.values))
    return dataclasses.replace(v, values=values)


def flip_polarity(dec: RrDecision, idxs: Sequence[int]) -> RrDecision:
    """The lock decision with the conditions at `idxs` read as their own negation (`not f` instead
    of `f`): the expression toggles `f` / `not f`, the vector values and pairs flip T<->F."""
    idx = set(idxs)
    names = {dec.conditions[i] for i in idx}
    pairs = tuple(
        dataclasses.replace(p, true_vector=p.false_vector, false_vector=p.true_vector)
        if p.condition in names
        else p
        for p in dec.pairs
    )
    return dataclasses.replace(
        dec,
        expr=_toggle_expr(dec.expr, names),
        vectors=tuple(_flip_vector(v, idx) for v in dec.vectors),
        excluded=tuple(_flip_vector(v, idx) for v in dec.excluded),
        pairs=pairs,
    )


def _polarity_conflict(dec: RrDecision, h: HarnessDecision) -> CompareFinding | None:
    """The tables disagree; does a negated atom named in the harness explain it?"""
    atoms = [i for i in negated_atoms(dec)[:MAX_FLIPPABLE] if dec.texts[i] in h.conditions]
    for size in range(1, len(atoms) + 1):
        for flips in itertools.combinations(atoms, size):
            if find_alignments(flip_polarity(dec, flips).table, h.truth_table, h.n)[0]:
                names = ", ".join(f"`{dec.texts[i]}`" for i in flips)
                return CompareFinding(
                    "polarity-conflict",
                    ERROR,
                    f"the lock negates {names} and the harness has condition(s) of the same name, "
                    "but the tables only agree when the harness's condition is read as its "
                    "negation: one of the two has the wrong polarity",
                )
    return None


def _polarity_notes(dec: RrDecision, h: HarnessDecision) -> list[CompareFinding]:
    """Per negated atom of the lock: polarity verified by name, or not verifiable."""
    out: list[CompareFinding] = []
    for i in negated_atoms(dec):
        atom = dec.texts[i]
        if atom in h.conditions:
            continue  # judged after the alignment is known (see `_polarity_by_alignment`)
        out.append(
            CompareFinding(
                "polarity-unverified",
                WARN,
                f"the lock negates the condition `{atom}` and the harness has no condition named "
                f"`{atom}`; a truth table alone cannot show whether the harness's condition is "
                "the atom or its negation. Check it by hand",
            )
        )
    return out


def _polarity_by_alignment(
    dec: RrDecision, h: HarnessDecision, found: Sequence[tuple[int, ...]]
) -> list[CompareFinding]:
    out: list[CompareFinding] = []
    for i in negated_atoms(dec):
        atom = dec.texts[i]
        if atom not in h.conditions:
            continue
        j = h.conditions.index(atom)
        if any(p[i] == j for p in found):
            out.append(
                CompareFinding(
                    "polarity-verified",
                    INFO,
                    f"the lock negates `{atom}`; the harness's condition `{atom}` plays that "
                    "role in an agreeing alignment (verified by name)",
                )
            )
        else:
            out.append(
                CompareFinding(
                    "polarity-conflict",
                    ERROR,
                    f"the lock negates `{atom}` and the harness has a condition of that name, but "
                    "no agreeing alignment maps one to the other: the names and the tables "
                    "disagree about what that condition is",
                )
            )
    return out


def consistent_row_alignments(
    dec: RrDecision, rows: Sequence[tuple[tuple[bool, ...], bool]]
) -> list[tuple[int, ...]]:
    """Permutations under which every (values, expected) row agrees with the lock's expression.

    Identity is tried first. Only for n <= 8 (else identity alone)."""
    n = dec.n
    out: list[tuple[int, ...]] = []

    def agrees(p: Sequence[int]) -> bool:
        for values, expected in rows:
            bools = [False] * n
            for i in range(n):
                bools[i] = values[p[i]]
            if eval_full(dec.expr, dict(zip(dec.conditions, bools, strict=True))) != expected:
                return False
        return True

    perms: Any = itertools.permutations(range(n)) if n <= 8 else [tuple(range(n))]
    for p in perms:
        if all(len(v) == n for v, _e in rows) and agrees(p):
            out.append(tuple(p))
            if len(out) >= ALIGN_KEEP:
                break
    return out


# ---- comparison ------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class CompareFinding:
    code: str
    severity: str
    message: str

    def to_json(self) -> dict[str, str]:
        return {"code": self.code, "severity": self.severity, "message": self.message}


@dataclass(slots=True)
class DecisionComparison:
    harness_id: str
    rr_id: str | None
    matched_by: str  # hint | bind | table | none
    status: str  # agree | agree-with-notes | disagree | unmatched
    findings: list[CompareFinding] = field(default_factory=list)
    harness_hash: str = ""
    rr_table_hash: str = ""  # in riskrated condition order (before alignment)
    rr_source_hash: str = ""
    alignment: dict[str, str] = field(default_factory=dict)  # rr condition id -> harness name
    alignments_found: int = 0
    row_vectors: list[dict[str, Any]] = field(default_factory=list)
    pairs: list[dict[str, Any]] = field(default_factory=list)
    harness_pairs: dict[str, list[list[str]]] = field(default_factory=dict)

    def to_json(self) -> dict[str, Any]:
        return {
            "harness_decision": self.harness_id,
            "riskrated_decision": self.rr_id,
            "matched_by": self.matched_by,
            "status": self.status,
            "harness_table_hash": self.harness_hash,
            "riskrated_table_hash": self.rr_table_hash,
            "riskrated_source_hash": self.rr_source_hash,
            "alignment": self.alignment,
            "alignments_consistent": self.alignments_found,
            "rows": self.row_vectors,
            "riskrated_pairs": self.pairs,
            "harness_independence_pairs": self.harness_pairs,
            "findings": [f.to_json() for f in self.findings],
        }


def harness_pairs(dec: HarnessDecision) -> dict[str, list[tuple[str, str]]]:
    """Unique-cause pairs among the harness rows (differ in one condition and the outcome)."""
    out: dict[str, list[tuple[str, str]]] = {c: [] for c in dec.conditions}
    for a, b in itertools.combinations(dec.rows, 2):
        diff = [j for j in range(dec.n) if a.values[j] != b.values[j]]
        if len(diff) == 1 and a.expected != b.expected:
            out[dec.conditions[diff[0]]].append((a.label, b.label))
    return out


def _bits(values: Sequence[bool]) -> str:
    return "".join("1" if v else "0" for v in values)


def _match_rr(
    h: HarnessDecision,
    rr: Mapping[str, RrDecision],
    bindings: Mapping[str, str],
) -> tuple[RrDecision | None, str, list[CompareFinding]]:
    notes: list[CompareFinding] = []
    for how, key in (("hint", h.rr_decision), ("bind", bindings.get(h.id))):
        if key is None:
            continue
        if key in rr:
            return rr[key], how, notes
        notes.append(
            CompareFinding(
                "unknown-riskrated-decision",
                ERROR,
                f"{how} names riskrated decision `{key}`, which is not in the lock",
            )
        )
        return None, "none", notes
    candidates: list[RrDecision] = []
    for dec in rr.values():
        if dec.n != h.n or not dec.analyzable:
            continue
        if find_alignments(dec.table, h.truth_table, h.n)[0]:
            candidates.append(dec)
    if len(candidates) == 1:
        return candidates[0], "table", notes
    if len(candidates) > 1:
        names = ", ".join(sorted(c.id for c in candidates)[:8])
        more = "" if len(candidates) <= 8 else f" and {len(candidates) - 8} more"
        notes.append(
            CompareFinding(
                "ambiguous-match",
                WARN,
                f"{len(candidates)} lock decisions share this truth table ({names}{more}); bind "
                "it with [vv.bind] or the exchange `riskrated.decision` hint",
            )
        )
    else:
        notes.append(
            CompareFinding(
                "unmatched-harness-decision",
                WARN,
                "no lock decision has this truth table under any condition order; bind it "
                "explicitly, or the function differs",
            )
        )
    return None, "none", notes


def compare_decision(
    h: HarnessDecision, rr: Mapping[str, RrDecision], bindings: Mapping[str, str]
) -> DecisionComparison:
    cmp = DecisionComparison(h.id, None, "none", "unmatched", harness_hash=h.table_hash)
    add = cmp.findings.append
    if h.declared_hash is not None and h.declared_hash != h.table_hash:
        add(
            CompareFinding(
                "harness-table-hash-mismatch",
                ERROR,
                f"declared table_hash {h.declared_hash} != recomputed {h.table_hash}",
            )
        )
    # the harness document must agree with itself
    for r in h.rows:
        k = sum(1 << j for j, v in enumerate(r.values) if v)
        if (h.truth_table[k] == "1") != r.expected:
            add(
                CompareFinding(
                    "harness-row-vs-table",
                    ERROR,
                    f"row `{r.label}` expects {r.expected} but the harness's own truth table "
                    f"says {h.truth_table[k] == '1'}",
                )
            )
    hp = harness_pairs(h)
    cmp.harness_pairs = {c: [[a, b] for a, b in ps] for c, ps in hp.items()}
    for c, ps in hp.items():
        if not ps:
            add(
                CompareFinding(
                    "harness-condition-without-pair",
                    ERROR,
                    f"condition `{c}` has no unique-cause pair among the harness rows "
                    "(the harness's own independence rule is not met by the emitted rows)",
                )
            )
    dec, how, notes = _match_rr(h, rr, bindings)
    cmp.findings.extend(notes)
    if dec is None:
        _finalise(cmp)
        return cmp
    cmp.rr_id, cmp.matched_by = dec.id, how
    cmp.rr_source_hash = dec.source_hash
    cmp.rr_table_hash = table_hash(dec.n, dec.table) if dec.n else ""
    if not dec.analyzable:
        add(CompareFinding("riskrated-not-analyzable", WARN, "the lock decision has no vector set"))
        _finalise(cmp)
        return cmp
    if dec.n != h.n:
        add(
            CompareFinding(
                "different-function",
                ERROR,
                f"the harness decision has {h.n} condition(s), the lock decision {dec.n}",
            )
        )
        _finalise(cmp)
        return cmp

    for finding in _polarity_notes(dec, h):
        add(finding)

    allowed: list[set[int]] | None = None
    if h.condition_map:
        idx = {name: j for j, name in enumerate(h.conditions)}
        allowed = []
        for rc in dec.conditions:
            mapped = {idx[name] for name, target in h.condition_map.items() if target == rc}
            allowed.append(mapped or set(range(h.n)))
    found, capped = find_alignments(dec.table, h.truth_table, h.n, allowed)
    if not found:
        conflict = _polarity_conflict(dec, h)
        if conflict is not None:
            add(conflict)
        diff = _first_difference(dec, h)
        add(
            CompareFinding(
                "different-function",
                ERROR,
                "the harness decision and the lock decision are different boolean functions "
                + ("(search capped: not exhaustive) " if capped else "under every condition order ")
                + diff,
            )
        )
        _finalise(cmp)
        return cmp
    cmp.alignments_found = len(found)
    for finding in _polarity_by_alignment(dec, h, found):
        add(finding)
    best = _best_alignment(dec, h, found)
    cmp.alignment = {dec.conditions[i]: h.conditions[best[i]] for i in range(dec.n)}
    if len(found) > 1:
        add(
            CompareFinding(
                "alignment-ambiguous",
                INFO,
                f"{len(found)}{'+' if len(found) >= ALIGN_KEEP else ''} condition orders make the "
                "tables agree (symmetric conditions); the one realising the most required "
                "vectors is used. Pin it with riskrated.condition_map",
            )
        )
    if best != tuple(range(dec.n)):
        add(
            CompareFinding(
                "condition-order-differs",
                INFO,
                "the harness orders its conditions differently from the lock; compared after "
                "re-alignment",
            )
        )

    # rows -> lock vectors
    realised: dict[str, list[str]] = {}
    for r in h.rows:
        bools = [r.values[best[i]] for i in range(dec.n)]
        sel, exc = realises(dec, bools)
        rr_out = eval_full(dec.expr, dict(zip(dec.conditions, bools, strict=True)))
        entry: dict[str, Any] = {
            "label": r.label,
            "tag": r.tag,
            "values": _bits(r.values),
            "vector": sel.id if sel else None,
            "non_feasible_vector": exc.feasibility if exc else None,
        }
        cmp.row_vectors.append(entry)
        if rr_out != r.expected:
            add(
                CompareFinding(
                    "row-outcome-differs",
                    ERROR,
                    f"row `{r.label}`: the harness expects {r.expected}, the lock's expression "
                    f"gives {rr_out}",
                )
            )
        if sel is not None:
            realised.setdefault(sel.id, []).append(r.label)
        elif exc is not None:
            add(
                CompareFinding(
                    "harness-row-infeasible",
                    ERROR if exc.feasibility != "unknown" else WARN,
                    f"row `{r.label}` realises a vector the lock marks `{exc.feasibility}`"
                    + (f" ({exc.note})" if exc.note else "")
                    + ": the harness exercises a combination the coupling analysis says the "
                    "program cannot produce, or cannot decide",
                )
            )
    for v in dec.vectors:
        if v.id not in realised:
            add(
                CompareFinding(
                    "rr-vector-not-exercised",
                    WARN,
                    f"required vector {v.id} ({_render_vector(dec, v)}) is realised by no harness "
                    "row (independence may still be shown by a different pair)",
                )
            )
    for p in dec.pairs:
        both = p.true_vector in realised and p.false_vector in realised
        cmp.pairs.append(
            {
                "condition": p.condition,
                "true_vector": p.true_vector,
                "false_vector": p.false_vector,
                "harness_rows_true": realised.get(p.true_vector, []),
                "harness_rows_false": realised.get(p.false_vector, []),
                "both_realised": both,
            }
        )
    # independence the lock cannot establish but the harness claims
    harness_name = {rc: cmp.alignment[rc] for rc in dec.conditions}
    for cond, reason in dec.uncovered:
        if hp.get(harness_name.get(cond, ""), []):
            add(
                CompareFinding(
                    "independence-disagrees",
                    ERROR,
                    f"the lock cannot show independence of `{cond}` ({reason}); the harness "
                    f"claims it with rows {hp[harness_name[cond]][0]}",
                )
            )
    # a harness pair only counts if both its rows are feasible vectors in the lock
    labels = {e["label"]: e for e in cmp.row_vectors}
    for cond in dec.conditions:
        pairs = hp.get(harness_name[cond], [])
        if pairs and all(
            labels[a]["non_feasible_vector"] or labels[b]["non_feasible_vector"] for a, b in pairs
        ):
            add(
                CompareFinding(
                    "harness-independence-infeasible",
                    ERROR,
                    f"every harness pair for `{cond}` uses a row the lock marks non-feasible: the "
                    "harness's independence claim for this condition is not reachable in the "
                    "program (coupling the harness cannot see)",
                )
            )
    if dec.model == "short-circuit" and h.criterion in ("unique-cause", ""):
        add(
            CompareFinding(
                "model-difference",
                INFO,
                "the harness uses unique-cause independence on fully specified rows (no "
                "short-circuit: every condition has a value); the lock is solved with "
                f"{dec.criterion or '?'} / {dec.model}, where unevaluated conditions are `U`. "
                "Compared by realising each lock vector with a full assignment",
            )
        )
    if dec.coupling and dec.coupling != "none":
        add(
            CompareFinding(
                "coupling-invisible-to-harness",
                INFO,
                f"the lock classifies this decision as `{dec.coupling}`; the harness has no notion "
                "of coupling and treats the conditions as free",
            )
        )
    if len(h.rows) != len(dec.vectors):
        add(
            CompareFinding(
                "row-count-differs",
                INFO,
                f"the harness has {len(h.rows)} row(s); the lock requires {len(dec.vectors)} "
                f"vector(s) (minimum {'met' if len(h.rows) >= len(dec.vectors) else 'not met'})",
            )
        )
    _finalise(cmp)
    return cmp


def _render_vector(dec: RrDecision, v: RrVector) -> str:
    return "".join(v.values) + f"->{'T' if v.outcome else 'F'}"


def _first_difference(dec: RrDecision, h: HarnessDecision) -> str:
    rr_bits = dec.table
    for k in range(1 << dec.n):
        if rr_bits[k] != h.truth_table[k]:
            assign = ", ".join(
                f"{dec.conditions[j]}={'T' if (k >> j) & 1 else 'F'}" for j in range(dec.n)
            )
            return (
                f"(identity order, first difference at {assign}: lock {rr_bits[k]}, "
                f"harness {h.truth_table[k]})"
            )
    return ""


def _best_alignment(
    dec: RrDecision, h: HarnessDecision, found: Sequence[tuple[int, ...]]
) -> tuple[int, ...]:
    def score(p: tuple[int, ...]) -> int:
        seen: set[str] = set()
        for r in h.rows:
            sel, _exc = realises(dec, [r.values[p[i]] for i in range(dec.n)])
            if sel is not None:
                seen.add(sel.id)
        return len(seen)

    return max(found, key=lambda p: (score(p), p == tuple(range(dec.n))))


def _finalise(cmp: DecisionComparison) -> None:
    sev = {f.severity for f in cmp.findings}
    if cmp.rr_id is None:
        cmp.status = "unmatched"
    elif ERROR in sev:
        cmp.status = "disagree"
    elif WARN in sev or INFO in sev:
        cmp.status = "agree-with-notes"
    else:
        cmp.status = "agree"


@dataclass(slots=True)
class CompareReport:
    comparisons: list[DecisionComparison]
    lock_decisions: int
    emitter: dict[str, Any]

    def counts(self) -> dict[str, int]:
        out = {"agree": 0, "agree-with-notes": 0, "disagree": 0, "unmatched": 0}
        for c in self.comparisons:
            out[c.status] += 1
        return out

    def to_json(self) -> dict[str, Any]:
        return {
            "format": "rr-vv-compare/1",
            "emitter": self.emitter,
            "lock_decisions": self.lock_decisions,
            "counts": self.counts(),
            "decisions": [c.to_json() for c in self.comparisons],
        }


def compare(
    doc: HarnessDoc, entries: Sequence[Mapping[str, Any]], bindings: Mapping[str, str]
) -> CompareReport:
    rr = {e["id"]: rr_decision_from_entry(e) for e in entries}
    return CompareReport(
        [compare_decision(h, rr, bindings) for h in doc.decisions], len(rr), dict(doc.emitter)
    )
