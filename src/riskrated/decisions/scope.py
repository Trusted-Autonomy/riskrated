"""Scope selection with a visible exclusion log (plan 02 task T9, minimal first wave).

Scope input is a plain list of dicts so this module does not depend on the register or gate code.
Each entry may carry:

* ``path``            glob over repo-relative posix paths (``**`` crosses directories)
* ``function``        glob over the qualified function name (``Class.method``)
* ``decision``        an exact decision id
* ``requirement_ids`` list of requirement ids that scoped decisions inherit from this entry
* ``reason``          free text shown in reports

A decision is in scope if *any* entry matches (all keys given in that entry must match). Everything
else is listed in the exclusion log with its reason; nothing is dropped silently.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from riskrated.decisions.ir import Decision


def glob_match(pattern: str, path: str) -> bool:
    regex = ""
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if pattern.startswith("**/", i):
            regex += "(?:.*/)?"
            i += 3
            continue
        if ch == "*":
            if pattern.startswith("**", i):
                regex += ".*"
                i += 2
                continue
            regex += "[^/]*"
        elif ch == "?":
            regex += "[^/]"
        else:
            regex += re.escape(ch)
        i += 1
    return re.fullmatch(regex, path) is not None


@dataclass(frozen=True, slots=True)
class Exclusion:
    decision_id: str
    path: str
    reason: str


@dataclass(frozen=True, slots=True)
class ScopeSelection:
    in_scope: tuple[Decision, ...]
    exclusions: tuple[Exclusion, ...]
    requirement_ids: dict[str, tuple[str, ...]]

    @property
    def unanalyzable_in_scope(self) -> tuple[Decision, ...]:
        """In-scope decisions the engine could not analyze: these must fail a gate (fail closed)."""
        return tuple(d for d in self.in_scope if not d.analyzable)


def _matches(entry: Mapping[str, Any], decision: Decision) -> bool:
    keys = [k for k in ("path", "function", "decision") if k in entry]
    if not keys:
        return False
    if "path" in entry and not glob_match(str(entry["path"]), decision.path):
        return False
    if "function" in entry and not glob_match(str(entry["function"]), decision.function):
        return False
    return not ("decision" in entry and entry["decision"] != decision.id)


def select_scope(
    decisions: Sequence[Decision], scope: Sequence[Mapping[str, Any]]
) -> ScopeSelection:
    in_scope: list[Decision] = []
    exclusions: list[Exclusion] = []
    reqs: dict[str, tuple[str, ...]] = {}
    for decision in decisions:
        matched = [e for e in scope if _matches(e, decision)]
        if not matched:
            exclusions.append(
                Exclusion(decision.id, decision.path, "no scope entry matches this decision")
            )
            continue
        in_scope.append(decision)
        ids: list[str] = []
        for entry in matched:
            ids.extend(str(r) for r in entry.get("requirement_ids", ()))
        reqs[decision.id] = tuple(sorted(set(ids)))
    return ScopeSelection(tuple(in_scope), tuple(exclusions), reqs)
