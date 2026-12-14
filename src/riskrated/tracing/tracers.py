"""Registry of language tracers (`seam.TracerSupport`), keyed by `LanguageSupport.language`.

Tracers are discovered, not listed: every module in `riskrated.tracing.langs` (names not starting
with ``_``) must define ``TRACER`` and is registered on first use. `get` answers None for a
language with no tracer; callers turn that into "no tracer for X: ... this is not a pass".
"""

from __future__ import annotations

import importlib
import pkgutil
from collections.abc import Mapping
from typing import Any

from riskrated.tracing import langs as _langs_pkg
from riskrated.tracing.config import DEFAULT_LANGUAGE
from riskrated.tracing.evidence import EvidenceError
from riskrated.tracing.seam import TracerSupport

_TRACERS: dict[str, TracerSupport] = {}
_discovered = False


def _discover() -> None:
    global _discovered
    if _discovered:
        return
    _discovered = True
    for info in sorted(pkgutil.iter_modules(_langs_pkg.__path__), key=lambda i: i.name):
        if info.name.startswith("_"):
            continue
        module = importlib.import_module(f"{_langs_pkg.__name__}.{info.name}")
        tracer = getattr(module, "TRACER", None)
        if tracer is None:
            raise ImportError(f"{module.__name__} defines no TRACER")
        register(tracer)


def register(tracer: TracerSupport) -> None:
    """Add a tracer. One tracer per language; a clash or a malformed tracer is a programming
    error."""
    _discover()
    if not isinstance(tracer, TracerSupport):
        raise TypeError(f"{tracer!r} does not implement TracerSupport")
    if not tracer.language or not tracer.tracer_id:
        raise ValueError("a tracer needs a language and a tracer_id")
    if tracer.language in _TRACERS:
        raise ValueError(f"language {tracer.language!r} already has a tracer")
    _TRACERS[tracer.language] = tracer


def unregister(language: str) -> None:
    """Remove a tracer (used by tests that register a fake one)."""
    _discover()
    _TRACERS.pop(language, None)


def known() -> list[str]:
    _discover()
    return sorted(_TRACERS)


def get(language: str) -> TracerSupport | None:
    """The tracer for `language`, or None when that language cannot be traced."""
    _discover()
    return _TRACERS.get(language)


def record_fields(tracer: TracerSupport) -> dict[str, Any]:
    """The run-record entry that names the tracer. Absent for Python: a record without it is a
    Python record, which keeps Python run records byte-for-byte what they were before the seam."""
    if tracer.language == DEFAULT_LANGUAGE:
        return {}
    return {"tracer": {"language": tracer.language, "id": tracer.tracer_id}}


def for_record(record: Mapping[str, Any]) -> TracerSupport:
    """The tracer that wrote `record`. Fails closed when it is not installed or has a different id
    (a changed tracer may read or judge the evidence differently)."""
    named = record.get("tracer")
    language = DEFAULT_LANGUAGE if named is None else str(named.get("language", ""))
    tracer = get(language)
    if tracer is None:
        raise EvidenceError(
            f"the run was traced with a {language!r} tracer, which is not available in this "
            "installation (fail closed)"
        )
    if named is not None and named.get("id") != tracer.tracer_id:
        raise EvidenceError(
            f"the run was traced with {named.get('id')!r}, this installation has "
            f"{tracer.tracer_id!r} for {language} (fail closed)"
        )
    return tracer
