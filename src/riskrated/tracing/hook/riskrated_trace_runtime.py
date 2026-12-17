"""Probe runtime for riskrated condition tracing (hook API v1).

Standard library only and deliberately small: it records *raw observations* and interprets nothing.
All interpretation (replaying the expression, building vectors, finding independence pairs) happens
later in the gate, so a bug here can lose or garble an observation but cannot invent a pair that the
gate would accept (the gate replays every observation against the expression structure).

This file is copied verbatim into the run's hook directory and its SHA-256 is pinned
(`riskrated.tracing.hookpin`). It is installed into ``builtins`` as ``__rr_rt__`` by the pytest
plugin, and rewritten modules call ``__rr_rt__.cb / cv / ob / ov``:

* ``cb(k, pos, value)``  condition probe for decisions that are consumed only as a truth value. The
  truthiness is computed **once**, recorded, and the resulting ``bool`` is returned.
* ``cv(k, pos, value)``  condition probe for decisions whose value escapes. The original object is
  returned unchanged. Truthiness is recorded only for exact builtin types (their truth test has no
  side effects); for any other type the evaluation is marked *tainted* instead of calling a possibly
  side-effecting ``__bool__`` / ``__len__`` a second time.
* ``ob(k, value)`` / ``ov(k, value)``  decision-outcome probes (same split).
* ``ovn(k, value)``  ``ov`` for a boolean assigned in one statement and tested as ``not ok`` in the
  next (``ok = a and b`` ... ``if not ok:``). The original object is returned unchanged, so ``ok``
  keeps its value, and the recorded outcome is the NEGATION of its truthiness (exact builtin types
  only, as ``ov``; anything else is tainted). The negation is done here, never by wrapping the
  value in ``not`` in the instrumented source, which would call a custom ``__bool__`` at the
  assignment and hide that call from the taint check.

An evaluation is keyed by (frame, decision): the probes of one evaluation all run in one frame, so
recursion, threads and coroutines each get their own record. The leftmost condition
(``pos == 0``) is
always evaluated first, so seeing ``pos == 0`` starts a fresh record (this also discards a record
left behind by an evaluation that raised half-way). Probes never catch exceptions.

Call-site check. The plugin hands the runtime, per decision, the instrumented file and the line span
the decision's probes live in (``configure``). A probe is recorded only when the *calling frame* is
code of that file on a line inside that span; anything else (for example a test that calls
``__rr_rt__.cb`` by hand) is dropped and counted as the anomaly ``probe-from-unexpected-site``,
which the gate turns into a finding. This stops test code that merely *calls the runtime*. It does
not stop code that fabricates a frame carrying the instrumented file name and a line in the span
(for instance by compiling code under that file name); that is not defended.
"""

from __future__ import annotations

import os
import sys
import threading
from types import FrameType

HOOK_API = 1
OUTSIDE = "<outside-test>"

_SAFE_TYPES = frozenset(
    {
        bool,
        int,
        float,
        complex,
        str,
        bytes,
        bytearray,
        type(None),
        list,
        tuple,
        dict,
        set,
        frozenset,
        range,
    }
)

_open: dict[tuple[int, int], list[object]] = {}
_counts: dict[str, dict[int, dict[str, int]]] = {}
_anomalies: dict[str, int] = {}
_lock = threading.Lock()
_current = OUTSIDE
_sites: dict[int, tuple[str, int, int]] = {}
_real_names: dict[str, str] = {}


def configure(sites: dict[int, tuple[str, int, int]]) -> None:
    """Allowed probe sites: decision index -> (real path of the instrumented file, first line,
    last line). Until configured every probe is refused."""
    global _sites
    _sites = dict(sites)


def _site_ok(k: int, frame: FrameType) -> bool:
    site = _sites.get(k)
    if site is None:
        return False
    name = frame.f_code.co_filename
    real = _real_names.get(name)
    if real is None:
        real = os.path.realpath(name)
        _real_names[name] = real
    return real == site[0] and site[1] <= frame.f_lineno <= site[2]


def set_current(name: str) -> None:
    global _current
    _current = name


def reset_open() -> None:
    """Drop half-finished evaluations (called at every test phase boundary)."""
    _open.clear()


def snapshot() -> dict[str, dict[str, dict[str, int]]]:
    with _lock:
        return {
            name: {str(k): dict(evs) for k, evs in per_k.items()} for name, per_k in _counts.items()
        }


def anomalies() -> dict[str, int]:
    with _lock:
        return dict(_anomalies)


def _anomaly(name: str) -> None:
    with _lock:
        _anomalies[name] = _anomalies.get(name, 0) + 1


def _probe(k: int, pos: int, truth: bool | None, frame: FrameType, taint: str | None) -> None:
    if not _site_ok(k, frame):
        _anomaly("probe-from-unexpected-site")
        return
    key = (id(frame), k)
    if pos == 0:
        if key in _open:
            _anomaly("interrupted-evaluation")
        rec: list[object] = [frame, [], set()]
        _open[key] = rec
    else:
        found = _open.get(key)
        if found is None:
            _anomaly("probe-without-start")
            return
        rec = found
    events = rec[1]
    assert isinstance(events, list)
    events.append((pos, truth))
    if taint is not None:
        taints = rec[2]
        assert isinstance(taints, set)
        taints.add(taint)


def _commit(k: int, frame: FrameType, outcome: bool | None, taint: str | None) -> None:
    if not _site_ok(k, frame):
        _anomaly("probe-from-unexpected-site")
        return
    rec = _open.pop((id(frame), k), None)
    if rec is None:
        _anomaly("outcome-without-start")
        return
    events = rec[1]
    taints = rec[2]
    assert isinstance(events, list) and isinstance(taints, set)
    if taint is not None:
        taints.add(taint)
    parts = []
    for pos, truth in events:
        parts.append(f"{pos}{'?' if truth is None else ('T' if truth else 'F')}")
    text = ",".join(parts) + ">" + ("?" if outcome is None else ("T" if outcome else "F"))
    if taints:
        text += "!" + "+".join(sorted(taints))
    with _lock:
        per_k = _counts.setdefault(_current, {}).setdefault(k, {})
        per_k[text] = per_k.get(text, 0) + 1


def cb(k: int, pos: int, value: object) -> bool:
    truth = bool(value)
    _probe(k, pos, truth, sys._getframe(1), None)
    return truth


def cv(k: int, pos: int, value: object) -> object:
    frame = sys._getframe(1)
    if type(value) in _SAFE_TYPES:
        _probe(k, pos, bool(value), frame, None)
    else:
        _probe(k, pos, None, frame, f"custom-truthiness:{type(value).__qualname__}")
    return value


def ob(k: int, value: object) -> object:
    if type(value) is bool:
        _commit(k, sys._getframe(1), value, None)
    else:
        _commit(k, sys._getframe(1), None, "non-bool-outcome-in-branch-context")
    return value


def ov(k: int, value: object) -> object:
    if type(value) in _SAFE_TYPES:
        _commit(k, sys._getframe(1), bool(value), None)
    else:
        _commit(k, sys._getframe(1), None, f"custom-truthiness:{type(value).__qualname__}")
    return value


def ovn(k: int, value: object) -> object:
    if type(value) in _SAFE_TYPES:
        _commit(k, sys._getframe(1), not value, None)
    else:
        _commit(k, sys._getframe(1), None, f"custom-truthiness:{type(value).__qualname__}")
    return value
