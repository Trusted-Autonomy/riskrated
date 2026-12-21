"""JavaScript value semantics for TypeScript / JavaScript value-coupling (docs/how-it-scans.md,
section 4).

Coupling asks, for conditions that test one operand (``kind === 'a'``, ``x > 5``, ``typeof v ===
'string'``, ``a?.b == null``), whether some vector of their truth values cannot occur. The Python
model of ``coupling.py`` is wrong for JavaScript (``'1' == 1``, ``null == undefined`` but
``null >= 0``, ``typeof null``, NaN, loose equality across five types), so this module evaluates
each test with the ECMAScript rules (IsLooselyEqual, IsStrictlyEqual, IsLessThan, ``typeof``,
ToBoolean) over a finite set of *candidate values* and reports a vector infeasible only when no
candidate satisfies every test.

Why a finite set is enough: a test's truth depends only on which equivalence class its operand's
value falls in, and the candidates take one value from every class the tests can tell apart:

* each numeric constant, the number each string constant converts to, ``NaN``, ``+-Infinity``,
  ``0``, ``-0``, ``1``, ``-1``, a number just below / above each constant and the midpoints
  between consecutive ones;
* each string constant, a string for every numeric candidate (``'5'``, ``'5.0'``), ``''``,
  ``' '`` and a string that converts to nothing;
* ``undefined``, ``null``, ``true``, ``false``, a ``bigint`` for every integral numeric candidate, a
  symbol;
* an object (and, when ``typeof x === 'function'`` is tested, a function) whose primitive value is
  each of the above, because ``ToPrimitive`` makes ``[5] == 5`` and ``{valueOf: () => 5} > 4``
  behave as the primitive.

Assumptions (the conservative direction is "claim less"; these are the ones that remain, and
docs/how-it-scans.md lists them): reading the same operand twice gives the same value (a getter,
``valueOf`` or Proxy with side effects, or a change by a call between two reads, is not modelled;
the analyzer starts a new operand after every condition that calls, assigns, awaits or yields),
and ``ToPrimitive`` of an object does not depend on the operator (``Date`` and a
``Symbol.toPrimitive`` method that checks its hint are not modelled).

The model is checked against node over a grid of values in
``tests/decisions/test_typescript_value_coupling.py``.
"""

from __future__ import annotations

import math
import re
from collections.abc import Sequence
from dataclasses import dataclass

from riskrated.decisions.ir import OperandTest
from riskrated.decisions.solver import Feasibility

ORDERING = frozenset({"<", "<=", ">", ">="})
_EQUALITY = frozenset({"===", "!==", "==", "!="})


class _Undefined:
    __slots__ = ()

    def __repr__(self) -> str:
        return "undefined"


UNDEFINED = _Undefined()


@dataclass(frozen=True, slots=True)
class Big:
    """A ``bigint`` value."""

    v: int


class Sym:
    """A symbol: equal only to itself, and ``ToNumber`` throws on it."""

    __slots__ = ()


@dataclass(frozen=True, slots=True, eq=False)
class Obj:
    """An object or function whose ``ToPrimitive`` result is `prim`; equal only to itself."""

    prim: object
    fn: bool = False


class _Throw(Exception):
    """The operation would throw a TypeError; the condition then produces no vector."""


# --------------------------------------------------------------------------------------------
# Conversions and operators (ECMAScript 2024, sections 7.1 and 7.2)
# --------------------------------------------------------------------------------------------

_WS = (
    "\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a"
    "\u2028\u2029\u202f\u205f\u3000\ufeff"
)
_DECIMAL = re.compile(r"[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?", re.ASCII)
_NONDECIMAL = re.compile(r"0(?:[xX][0-9a-fA-F]+|[oO][0-7]+|[bB][01]+)", re.ASCII)
_SIGNED_INT = re.compile(r"[+-]?[0-9]+", re.ASCII)


def _nondecimal(text: str) -> int:
    return int(text[2:], {"x": 16, "o": 8, "b": 2}[text[1].lower()])


def string_to_number(s: str) -> float:
    t = s.strip(_WS)
    if not t:
        return 0.0
    if t in ("Infinity", "+Infinity"):
        return math.inf
    if t == "-Infinity":
        return -math.inf
    if _NONDECIMAL.fullmatch(t):
        try:
            return float(_nondecimal(t))
        except OverflowError:
            return math.inf
    if _DECIMAL.fullmatch(t):
        return float(t)
    return math.nan


def string_to_bigint(s: str) -> int | None:
    t = s.strip(_WS)
    if not t:
        return 0
    if _NONDECIMAL.fullmatch(t):
        return _nondecimal(t)
    if _SIGNED_INT.fullmatch(t):
        return int(t)
    return None


def _kind(v: object) -> str:
    if v is UNDEFINED:
        return "undefined"
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "boolean"
    if isinstance(v, float):
        return "number"
    if isinstance(v, str):
        return "string"
    if isinstance(v, Big):
        return "bigint"
    if isinstance(v, Sym):
        return "symbol"
    return "object"


def typeof(v: object) -> str:
    kind = _kind(v)
    if kind == "null":
        return "object"
    if kind == "object":
        assert isinstance(v, Obj)
        return "function" if v.fn else "object"
    return kind


def truthy(v: object) -> bool:
    if isinstance(v, Obj) or isinstance(v, Sym):
        return True
    if v is UNDEFINED or v is None:
        return False
    if isinstance(v, bool):
        return v
    if isinstance(v, float):
        return not (v == 0 or math.isnan(v))
    if isinstance(v, str):
        return v != ""
    assert isinstance(v, Big)
    return v.v != 0


def strict_eq(a: object, b: object) -> bool:
    if type(a) is not type(b):
        return False
    if isinstance(a, Obj | Sym):
        return a is b
    return bool(a == b)


def _big_num_eq(big: Big, num: float) -> bool:
    return math.isfinite(num) and num == math.floor(num) and int(num) == big.v


def loose_eq(a: object, b: object) -> bool:
    ka, kb = _kind(a), _kind(b)
    if ka == kb:
        return strict_eq(a, b)
    nullish = ("undefined", "null")
    if ka in nullish and kb in nullish:
        return True
    if ka in nullish or kb in nullish:
        return False
    if ka == "number" and kb == "string":
        assert isinstance(b, str)
        return bool(a == string_to_number(b))
    if ka == "string" and kb == "number":
        return loose_eq(b, a)
    if ka == "bigint" and kb == "string":
        assert isinstance(a, Big) and isinstance(b, str)
        n = string_to_bigint(b)
        return n is not None and n == a.v
    if ka == "string" and kb == "bigint":
        return loose_eq(b, a)
    if ka == "boolean":
        return loose_eq(1.0 if a else 0.0, b)
    if kb == "boolean":
        return loose_eq(a, 1.0 if b else 0.0)
    if ka == "object":
        assert isinstance(a, Obj)
        return loose_eq(a.prim, b)
    if kb == "object":
        assert isinstance(b, Obj)
        return loose_eq(a, b.prim)
    if ka == "bigint" and kb == "number":
        assert isinstance(a, Big) and isinstance(b, float)
        return _big_num_eq(a, b)
    if ka == "number" and kb == "bigint":
        return loose_eq(b, a)
    return False  # a symbol against anything but itself


def _to_primitive(v: object) -> object:
    return v.prim if isinstance(v, Obj) else v


def _numeric(p: object) -> float | Big:
    """ToNumeric of a primitive."""
    if isinstance(p, Big):
        return p
    if isinstance(p, Sym):
        raise _Throw
    if p is UNDEFINED:
        return math.nan
    if p is None:
        return 0.0
    if isinstance(p, bool):
        return 1.0 if p else 0.0
    if isinstance(p, float):
        return p
    assert isinstance(p, str)
    return string_to_number(p)


def _utf16(s: str) -> bytes:
    return s.encode("utf-16-be", "surrogatepass")


def less_than(x: object, y: object) -> bool | None:
    """IsLessThan(x, y): True, False, or None (undefined: an operand is NaN or not comparable)."""
    px, py = _to_primitive(x), _to_primitive(y)
    if isinstance(px, str) and isinstance(py, str):
        return _utf16(px) < _utf16(py)
    if isinstance(px, Big) and isinstance(py, str):
        n = string_to_bigint(py)
        return None if n is None else px.v < n
    if isinstance(px, str) and isinstance(py, Big):
        n = string_to_bigint(px)
        return None if n is None else n < py.v
    nx, ny = _numeric(px), _numeric(py)
    vx = nx.v if isinstance(nx, Big) else nx
    vy = ny.v if isinstance(ny, Big) else ny
    if (isinstance(vx, float) and math.isnan(vx)) or (isinstance(vy, float) and math.isnan(vy)):
        return None
    return bool(vx < vy)


def _order(op: str, a: object, b: object) -> bool:
    """`a op b` for an ordering operator (a spec-exact: ``<=`` is "not b < a")."""
    if op == "<":
        return less_than(a, b) is True
    if op == ">":
        return less_than(b, a) is True
    if op == "<=":
        return less_than(b, a) is False
    return less_than(a, b) is False


# --------------------------------------------------------------------------------------------
# Test evaluation
# --------------------------------------------------------------------------------------------


def holds(test: OperandTest, value: object) -> bool | None:
    """Truth of a single-operand test for `value`; None when it would throw."""
    try:
        if test.kind == "truthy":
            return truthy(value)
        if test.kind == "typeof":
            same = typeof(value) == test.const
            return same if test.op in ("===", "==") else not same
        op = test.op
        if op in ("===", "!=="):
            eq = strict_eq(value, test.const)
        elif op in ("==", "!="):
            eq = loose_eq(value, test.const)
        else:
            return _order(op, value, test.const)
        return eq if op in ("===", "==") else not eq
    except _Throw:
        return None


def _is_nan(v: object) -> bool:
    p = _to_primitive(v)
    return isinstance(p, float) and math.isnan(p)


def _is_fractional(v: object) -> bool:
    """The value converts to a finite number that is not an integer (``5.5``, ``'5.5'``)."""
    p = _to_primitive(v)
    n = string_to_number(p) if isinstance(p, str) else p
    return isinstance(n, float) and math.isfinite(n) and n != math.floor(n)


_OTHER = "\x00other"


def _pool_numbers(tests: Sequence[OperandTest]) -> list[float]:
    nums = [math.nan, math.inf, -math.inf, 0.0, -0.0, 1.0, -1.0]
    for t in tests:
        if t.kind != "const":
            continue
        c = t.const
        if isinstance(c, float):
            nums.append(c)
        elif isinstance(c, str):
            n = string_to_number(c)
            if not math.isnan(n):
                nums.append(n)
    finite = sorted({x for x in nums if math.isfinite(x)})
    extra: list[float] = []
    if finite:
        extra += [finite[0] - 1, finite[-1] + 1]
        for v in finite:
            extra += [v - 0.5, v + 0.5, math.nextafter(v, math.inf), math.nextafter(v, -math.inf)]
        extra += [(lo + hi) / 2 for lo, hi in zip(finite, finite[1:], strict=False)]
    seen: set[str] = set()
    out: list[float] = []
    for n in [*nums, *extra]:
        key = repr(n)
        if key not in seen:
            seen.add(key)
            out.append(n)
    return out


def _pool(tests: Sequence[OperandTest]) -> list[object]:
    nums = _pool_numbers(tests)
    strings = ["", " ", _OTHER, "Infinity", "-Infinity"]
    for t in tests:
        if t.kind == "const" and isinstance(t.const, str):
            strings.append(t.const)
    bigs: list[object] = []
    for n in nums:
        if math.isfinite(n):
            strings.append(repr(n))
            if n == math.floor(n) and abs(n) < 2**63:
                strings.append(str(int(n)))
                bigs.append(Big(int(n)))
    prims: list[object] = [UNDEFINED, None, True, False, *nums, *dict.fromkeys(strings), *bigs]
    prims.append(Sym())
    cands = list(prims)
    cands.extend(Obj(p) for p in prims)
    if any(t.kind == "typeof" and t.const == "function" for t in tests):
        cands.extend(Obj(p, fn=True) for p in prims)
    return cands


def _key(test: OperandTest) -> tuple[object, ...]:
    return (test.kind, test.op, type(test.const).__name__, repr(test.const))


_TABLES: dict[tuple[tuple[object, ...], ...], list[tuple[tuple[bool | None, ...], bool, bool]]] = {}


def _table(
    tests: Sequence[OperandTest],
) -> list[tuple[tuple[bool | None, ...], bool, bool]]:
    """Per candidate: (truth of each test, is NaN-valued, is fractional)."""
    key = tuple(_key(t) for t in tests)
    got = _TABLES.get(key)
    if got is None:
        got = [
            (tuple(holds(t, c) for t in tests), _is_nan(c), _is_fractional(c)) for c in _pool(tests)
        ]
        if len(_TABLES) > 4096:
            _TABLES.clear()
        _TABLES[key] = got
    return got


def term_feasible(items: Sequence[tuple[str, OperandTest, bool]]) -> tuple[Feasibility, str]:
    """`items`: (condition label, test of one operand, required truth of the test). INFEASIBLE only
    when no candidate value gives every test its required truth. UNKNOWN when only a NaN, or (every
    numeric constant being an integer and an ordering test present) only a non-integer number,
    satisfies them: the operand's type is not known."""
    if len(items) < 2:
        return Feasibility.FEASIBLE, ""
    tests = [t for _, t, _ in items]
    wants = tuple(w for _, _, w in items)
    numeric = [t.const for t in tests if t.kind == "const" and isinstance(t.const, float)]
    needs_int = (
        bool(numeric)
        and all(math.isfinite(c) and c == math.floor(c) for c in numeric)
        and any(t.kind == "const" and t.op in ORDERING for t in tests)
    )
    matched = [(nan, frac) for sig, nan, frac in _table(tests) if sig == wants]
    if any(not nan and not (needs_int and frac) for nan, frac in matched):
        return Feasibility.FEASIBLE, ""
    if matched:
        if all(nan for nan, _ in matched):
            return (
                Feasibility.UNKNOWN,
                "satisfiable only if the operand can be NaN (unordered); operand type not known",
            )
        return (
            Feasibility.UNKNOWN,
            "satisfiable only by non-integer values; operand type not known",
        )
    parts = " and ".join(f"{label}{'' if w else ' (negated)'}" for (label, _, w) in items)
    return Feasibility.INFEASIBLE, f"conditions on the same operand cannot hold together: {parts}"
