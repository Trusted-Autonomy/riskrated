"""Join tests, source symbols, register rows and decisions; produce the mapping document.

Everything here is a pure function of its inputs (no clock, no absolute paths, sorted output), so
two runs over the same tree give byte-identical JSON.

Vocabulary: a *discovered* test of a row is a test with a static link of strength >= `min_strength`
(default `medium`) to the row's implementation, or one that executed at least `min_lines` lines
of it in a passing dynamic run. Weak and heuristic links are listed but never count as discovered.
A *suspect citation* is a citation of a live test with no supporting evidence (see `_verdict`).
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any, TypeVar

from riskrated.bands import band_for_score
from riskrated.config import Layer
from riskrated.mapping.decisions_map import DecisionProblem, DecisionRef
from riskrated.mapping.inventory import Citation, Inventory
from riskrated.mapping.model import (
    NOTICE,
    SCHEMA,
    SCHEMA_STATUS,
    SCHEMA_VERSION,
    STRENGTH_RANK,
    Link,
    TestCase,
    strength_at_least,
)
from riskrated.mapping.pyindex import ProjectIndex
from riskrated.register import Row

TestKey = tuple[str, str]  # (layer, id)

NO_DYNAMIC = "dynamic mapping not run"
UBIQUITY_MIN_TESTS = 20  # below this many passing tests "most tests" is not a meaningful claim
UBIQUITY_SHARE = 0.5  # a row run by more than this share of passing tests cannot discriminate


@dataclass(slots=True)
class ImplRef:
    row_id: str
    raw: str
    file: str
    function: str | None
    # ok | widened-to-class | symbol-missing | file-missing | unparsable | not-python | empty
    status: str
    detail: str
    quals: tuple[str, ...] = ()
    lines: frozenset[int] = frozenset()

    @property
    def widened(self) -> bool:
        return self.status == "widened-to-class"

    @property
    def mappable(self) -> bool:
        return self.status in ("ok", "widened-to-class")


@dataclass(slots=True)
class DynamicData:
    outcomes: dict[str, dict[str, str]] = field(default_factory=dict)
    lines: dict[str, dict[str, frozenset[int]]] = field(default_factory=dict)
    coverage_version: str | None = None
    python: str | None = None
    failed_reason: str | None = None

    def passed(self, test_id: str) -> bool:
        return self.outcomes.get(test_id, {}).get("call") == "passed"


@dataclass(frozen=True, slots=True)
class Options:
    min_score: int
    min_strength: str = "medium"
    min_lines: int = 1
    suggest_max: int = 8
    list_cap: int = 50  # row/decision-side test lists; the per-test records are never capped


_T = TypeVar("_T")


def _capped(items: list[_T], cap: int) -> list[_T]:
    """Cap a list for the report; the totals are always written next to it. 0 means no cap."""
    return items if cap <= 0 else items[:cap]


# ---------------------------------------------------------------------------------------------
# Implementation references
# ---------------------------------------------------------------------------------------------


def resolve_impls(rows: tuple[Row, ...], index: ProjectIndex) -> dict[str, list[ImplRef]]:
    out: dict[str, list[ImplRef]] = {}
    for row in rows:
        refs: list[ImplRef] = []
        if not row.implementation:
            refs.append(
                ImplRef(row.id, "", "", None, "empty", "the row lists no implementation[] entries")
            )
        for raw in row.implementation:
            path, sep, fn = raw.partition("::")
            path = path.strip().removeprefix("./")
            func = fn.strip() if sep and fn.strip() else None
            if not path.endswith(".py"):
                refs.append(
                    ImplRef(
                        row.id,
                        raw,
                        path,
                        func,
                        "not-python",
                        "not a Python file; the mapper reads Python only",
                    )
                )
                continue
            if not (index.root / path).is_file():
                refs.append(
                    ImplRef(
                        row.id,
                        raw,
                        path,
                        func,
                        "file-missing",
                        "file does not exist under the project root",
                    )
                )
                continue
            info = index.add_file(path, is_source=True)
            if info is None:
                failed = next((m for p, m in index.failures if p == path), None)
                refs.append(
                    ImplRef(
                        row.id,
                        raw,
                        path,
                        func,
                        "unparsable" if failed else "file-missing",
                        failed or "file does not exist under the project root",
                    )
                )
                continue
            if func is None:
                lines = frozenset().union(
                    *(d.stmt_lines for d in info.defs.values() if d.kind == "function")
                )
                refs.append(
                    ImplRef(
                        row.id, raw, path, None, "ok", "whole file", tuple(sorted(info.defs)), lines
                    )
                )
                continue
            exact = [q for q in info.defs if q == func]
            quals = exact or [q for q in info.defs if q.endswith(f".{func}")]
            if quals:
                lines = frozenset().union(*(info.defs[q].stmt_lines for q in quals))
                refs.append(ImplRef(row.id, raw, path, func, "ok", "", tuple(sorted(quals)), lines))
                continue
            parts = func.split(".")
            widened = next(
                (
                    ".".join(parts[:i])
                    for i in range(len(parts) - 1, 0, -1)
                    if ".".join(parts[:i]) in info.defs
                ),
                None,
            )
            if widened is not None:
                lines = info.defs[widened].stmt_lines
                refs.append(
                    ImplRef(
                        row.id,
                        raw,
                        path,
                        func,
                        "widened-to-class",
                        f"`{func}` is not a function; widened to `{widened}` (class-level evidence "
                        "only, capped at weak)",
                        (widened,),
                        lines,
                    )
                )
            else:
                refs.append(
                    ImplRef(
                        row.id,
                        raw,
                        path,
                        func,
                        "symbol-missing",
                        f"no function or class `{func}` in {path}",
                    )
                )
        out[row.id] = refs
    return out


def static_precision(link: Link, impl: ImplRef) -> str | None:
    """How a static link relates to an implementation reference, or None if it does not."""
    if link.file != impl.file or not impl.mappable:
        return None
    if impl.function is None:
        return "file"
    if link.qual == "":
        return None
    for q in impl.quals:
        if link.qual == q or link.qual.startswith(q + "."):
            return "widened" if impl.widened else "function"
        if q.startswith(link.qual + "."):
            return "widened"
    return None


def effective_strength(strength: str, precision: str) -> str:
    if precision == "widened" and STRENGTH_RANK[strength] > STRENGTH_RANK["weak"]:
        return "weak"
    return strength


def decision_precision(link: Link, ref: DecisionRef) -> str | None:
    if link.file != ref.file or link.qual == "":
        return None
    if link.qual == ref.function:
        return "function"
    if ref.function.startswith(link.qual + "."):
        return "widened"
    return None


# ---------------------------------------------------------------------------------------------
# The document
# ---------------------------------------------------------------------------------------------


@dataclass(slots=True)
class Proposal:
    row_id: str
    layer: str
    test_id: str
    evidence: list[str]
    dynamic_lines: int = 0
    static_strength: str | None = None


@dataclass(slots=True)
class MapResult:
    doc: dict[str, Any]
    proposals: list[Proposal]
    failed: bool


def _short(ids: Iterable[str]) -> list[str]:
    return sorted(set(ids))


def _marker_summary(markers: list[dict[str, Any]]) -> list[str]:
    out = []
    for m in markers:
        name = str(m.get("name"))
        args = m.get("args") or []
        out.append(f"{name}({', '.join(str(a) for a in args)})" if args and name == "req" else name)
    return sorted(set(out))


def build_document(
    *,
    rows: tuple[Row, ...],
    layers: tuple[Layer, ...],
    inv: Inventory,
    citations: list[Citation],
    impls: dict[str, list[ImplRef]],
    static: dict[TestKey, list[Link]],
    heuristic: dict[TestKey, list[Link]],
    file_imports: dict[str, list[Link]],
    dynamic: DynamicData | None,
    decisions: list[DecisionRef],
    decision_problems: list[DecisionProblem],
    analysis_unavailable: set[TestKey],
    options: Options,
    meta: dict[str, Any],
    failures: dict[str, Any],
) -> MapResult:
    row_by_id = {r.id: r for r in rows}
    impls_by_file: dict[str, list[ImplRef]] = {}
    for refs in impls.values():
        for ref in refs:
            if ref.mappable:
                impls_by_file.setdefault(ref.file, []).append(ref)
    decisions_by_file: dict[str, list[DecisionRef]] = {}
    for d in decisions:
        decisions_by_file.setdefault(d.file, []).append(d)

    cases: dict[TestKey, TestCase] = {(c.layer, c.id): c for c in inv.cases.values()}
    cited_by: dict[TestKey, set[str]] = {}
    for cit in citations:
        if cit.status == "live" and cit.layer is not None:
            for tid in cit.tests:
                cited_by.setdefault((cit.layer, tid), set()).add(cit.row_id)

    # ---- per test: static links to rows/decisions, dynamic lines to rows/decisions
    t_static_rows: dict[TestKey, dict[str, dict[str, Any]]] = {}
    t_static_dec: dict[TestKey, dict[str, dict[str, Any]]] = {}
    t_dyn_rows: dict[TestKey, dict[str, dict[str, Any]]] = {}
    t_dyn_dec: dict[TestKey, list[str]] = {}
    t_dyn_state: dict[TestKey, str] = {}
    import_rows: dict[str, set[str]] = {}  # test file -> rows weakly linked by import only

    for key, case in sorted(cases.items()):
        links = list(static.get(key, [])) + list(heuristic.get(key, []))
        rows_hit: dict[str, dict[str, Any]] = {}
        dec_hit: dict[str, dict[str, Any]] = {}
        for link in links:
            for impl in impls_by_file.get(link.file, ()):
                prec = static_precision(link, impl)
                if prec is None:
                    continue
                eff = effective_strength(link.strength, prec)
                cur = rows_hit.get(impl.row_id)
                cand = {
                    "row": impl.row_id,
                    "strength": eff,
                    "kind": link.kind,
                    "precision": prec,
                    "reach": link.reach,
                    "symbol": f"{link.file}::{link.qual}" if link.qual else link.file,
                    "detail": link.detail,
                    "implementation": impl.raw,
                }
                if cur is None or STRENGTH_RANK[eff] > STRENGTH_RANK[cur["strength"]]:
                    rows_hit[impl.row_id] = cand
            for dref in decisions_by_file.get(link.file, ()):
                prec = decision_precision(link, dref)
                if prec is None:
                    continue
                eff = effective_strength(link.strength, prec)
                cur = dec_hit.get(dref.id)
                if cur is None or STRENGTH_RANK[eff] > STRENGTH_RANK[cur["strength"]]:
                    dec_hit[dref.id] = {
                        "decision": dref.id,
                        "strength": eff,
                        "kind": link.kind,
                        "precision": prec,
                        "detail": link.detail,
                    }
        t_static_rows[key] = rows_hit
        t_static_dec[key] = dec_hit
        if case.file is not None:
            for link in file_imports.get(case.file, ()):
                for impl in impls_by_file.get(link.file, ()):
                    if link.qual == "" or static_precision(link, impl) is not None:
                        import_rows.setdefault(case.file, set()).add(impl.row_id)

        # dynamic
        if dynamic is not None and case.kind == "pytest":
            outcome = dynamic.outcomes.get(case.id, {})
            lines = dynamic.lines.get(case.id, {})
            if outcome.get("call") == "passed":
                t_dyn_state[key] = "passed"
            elif outcome.get("call") in ("failed",):
                t_dyn_state[key] = "failed"
            elif outcome.get("setup") in ("failed",):
                t_dyn_state[key] = "setup-error"
            elif outcome.get("call") == "skipped" or outcome.get("setup") == "skipped":
                t_dyn_state[key] = "skipped"
            else:
                t_dyn_state[key] = "not-run"
            if lines is not None:
                drows: dict[str, dict[str, Any]] = {}
                for file, hit_lines in lines.items():
                    for impl in impls_by_file.get(file, ()):
                        inter = hit_lines & impl.lines
                        if len(inter) >= options.min_lines:
                            cur = drows.setdefault(
                                impl.row_id,
                                {
                                    "row": impl.row_id,
                                    "lines": 0,
                                    "of": 0,
                                    "exact": False,
                                    "files": set(),
                                },
                            )
                            cur["lines"] += len(inter)
                            cur["of"] += len(impl.lines)
                            cur["files"].add(file)
                            cur["exact"] = cur["exact"] or not impl.widened
                for v in drows.values():
                    v["precision"] = "function" if v.pop("exact") else "widened"
                t_dyn_rows[key] = drows
                t_dyn_dec[key] = sorted(
                    d.id
                    for file in lines
                    for d in decisions_by_file.get(file, ())
                    if d.stmt_line in lines[file]
                )
        elif dynamic is not None:
            t_dyn_state[key] = "not-applicable"

    def counts_as_discovered_static(hit: dict[str, Any]) -> bool:
        return (
            strength_at_least(hit["strength"], options.min_strength)
            and hit["kind"] != "name-heuristic"
        )

    def dyn_counts(key: TestKey, row_id: str) -> dict[str, Any] | None:
        if t_dyn_state.get(key) != "passed":
            return None
        hit = t_dyn_rows.get(key, {}).get(row_id)
        if hit is None or hit["precision"] == "widened":
            return None
        return hit

    # ---- per row
    row_docs: list[dict[str, Any]] = []
    proposals: list[Proposal] = []
    suspect_all: list[dict[str, Any]] = []
    dead_all: list[dict[str, Any]] = []
    cites_by_row: dict[str, list[Citation]] = {}
    for cit in citations:
        cites_by_row.setdefault(cit.row_id, []).append(cit)
    layer_names = [ly.name for ly in layers]
    discovered_by_test: dict[TestKey, list[str]] = {}
    n_passed = sum(1 for k, s in t_dyn_state.items() if s == "passed")

    for row in rows:
        gated = row.score >= options.min_score
        refs = impls.get(row.id, [])
        mappable = [r for r in refs if r.mappable]
        cits = cites_by_row.get(row.id, [])
        cited_keys: set[TestKey] = {
            (c.layer, t) for c in cits if c.status == "live" and c.layer for t in c.tests
        }

        static_disc: dict[TestKey, dict[str, Any]] = {}
        weak: set[TestKey] = set()
        heur: set[TestKey] = set()
        dyn_disc: dict[TestKey, dict[str, Any]] = {}
        dyn_widened: set[TestKey] = set()
        dyn_not_passing = 0
        for key in sorted(cases):
            hit = t_static_rows.get(key, {}).get(row.id)
            if hit is not None:
                if counts_as_discovered_static(hit):
                    static_disc[key] = hit
                elif hit["kind"] == "name-heuristic":
                    heur.add(key)
                else:
                    weak.add(key)
            dc = dyn_counts(key, row.id)
            if dc is not None:
                dyn_disc[key] = dc
            elif key in t_dyn_rows and row.id in t_dyn_rows[key]:
                if t_dyn_state.get(key) == "passed":
                    dyn_widened.add(key)
                else:
                    dyn_not_passing += 1
        discovered = sorted(set(static_disc) | set(dyn_disc))
        # a row that most passing tests execute (startup, auth, config) cannot tell tests apart:
        # keep the dynamic data, but do not turn it into promotion candidates or proposals
        ubiquitous = n_passed >= UBIQUITY_MIN_TESTS and len(dyn_disc) > UBIQUITY_SHARE * n_passed
        for key in discovered:
            if ubiquitous and key not in static_disc:
                continue
            discovered_by_test.setdefault(key, []).append(row.id)

        # citations
        cit_docs: list[dict[str, Any]] = []
        suspects: list[dict[str, Any]] = []
        for cit in cits:
            verdict, reason = _verdict(
                cit,
                row.id,
                mappable,
                dynamic,
                t_dyn_state,
                t_dyn_rows,
                t_static_rows,
                options,
                analysis_unavailable,
                dyn_counts,
            )
            cit_docs.append(
                {
                    "entry": cit.entry,
                    "layer": cit.layer,
                    "status": cit.status,
                    "tests": list(cit.tests),
                    "verdict": verdict,
                    "reason": reason or cit.reason,
                }
            )
            if cit.status == "dead":
                dead_all.append({"row": row.id, "entry": cit.entry, "reason": cit.reason})
            if verdict.startswith("suspect"):
                item = {
                    "row": row.id,
                    "score": row.score,
                    "citation": cit.entry,
                    "verdict": verdict,
                    "reason": reason,
                    "tests": list(cit.tests)[:20],
                }
                suspects.append(item)
                suspect_all.append(item)

        discovered_uncited = [k for k in discovered if k not in cited_keys]
        cited_not_discovered = sorted(cited_keys - set(discovered))
        confirmed = sorted(cited_keys & set(discovered))

        # layer-aware
        layer_view: dict[str, Any] = {}
        for layer in layers:
            lname = layer.name
            lcits = [c for c in cit_docs if c["layer"] == lname]
            live = [c for c in lcits if c["status"] == "live"]
            supported = [
                c for c in live if c["verdict"] in ("confirmed-dynamic", "plausible-static")
            ]
            disc = [k for k in discovered if k[0] == lname]
            disc_unc = [k for k in discovered_uncited if k[0] == lname]
            if supported:
                state = "cited-and-supported"
            elif live:
                state = "cited-unsupported"
            elif disc:
                state = "discovered-only"
            else:
                state = "none"
            layer_view[lname] = {
                "cited_live": len(live),
                "cited_supported": len(supported),
                "discovered": len(disc),
                "discovered_uncited": len(disc_unc),
                "state": state,
            }

        # proposals: discovered uncited tests with real evidence (never counted as evidence)
        for key in discovered_uncited if gated else ():
            if ubiquitous and key not in static_disc:
                continue  # executed by most tests: says nothing about this test in particular
            case = cases[key]
            ev: list[str] = []
            dyn_lines = 0
            strength: str | None = None
            if key in dyn_disc:
                dd = dyn_disc[key]
                dyn_lines = int(dd["lines"])
                ev.append(f"dynamic: {dd['lines']}/{dd['of']} implementation lines executed")
            if key in static_disc:
                h = static_disc[key]
                strength = str(h["strength"])
                ev.append(f"static {h['kind']} ({h['strength']}, {h['precision']})")
            proposals.append(Proposal(row.id, case.layer, case.id, ev, dyn_lines, strength))

        flags = []
        if not mappable:
            flags.append("no-mappable-implementation")
        if not discovered:
            flags.append("zero-discovered-tests")
        if not discovered and not weak and not heur and not dyn_widened:
            flags.append("zero-links-of-any-kind")
        if ubiquitous:
            flags.append("dynamic-ubiquitous")
        if gated and not cits:
            flags.append("gated-without-citations")
        row_docs.append(
            {
                "id": row.id,
                "score": row.score,
                "band": band_for_score(row.score),
                "domain": row.domain,
                "gated": gated,
                "status": row.status,
                "implementation": [
                    {
                        "entry": r.raw,
                        "file": r.file,
                        "function": r.function,
                        "status": r.status,
                        "detail": r.detail,
                        "statement_lines": len(r.lines),
                    }
                    for r in refs
                ],
                "citations": cit_docs,
                "cited_tests": [list(k) for k in sorted(cited_keys)],
                "discovered": {
                    "static": _capped(
                        [
                            {
                                "layer": k[0],
                                "test": k[1],
                                "strength": h["strength"],
                                "kind": h["kind"],
                                "precision": h["precision"],
                                "reach": h["reach"],
                                "symbol": h["symbol"],
                            }
                            for k, h in sorted(static_disc.items())
                        ],
                        options.list_cap,
                    ),
                    "static_total": len(static_disc),
                    "static_weak_tests": len(weak),
                    "static_heuristic_tests": len(heur),
                    "import_only_test_files": _capped(
                        sorted(f for f, rs in import_rows.items() if row.id in rs),
                        options.list_cap,
                    ),
                    "dynamic": _capped(
                        [
                            {"layer": k[0], "test": k[1], "lines": d["lines"], "of": d["of"]}
                            for k, d in sorted(dyn_disc.items())
                        ],
                        options.list_cap,
                    ),
                    "dynamic_total": len(dyn_disc),
                    "dynamic_widened_tests": len(dyn_widened),
                    "dynamic_not_passing_tests": dyn_not_passing,
                },
                "delta": {
                    "confirmed": _capped([list(k) for k in confirmed], options.list_cap),
                    "confirmed_total": len(confirmed),
                    "discovered_not_cited": _capped(
                        [list(k) for k in discovered_uncited], options.list_cap
                    ),
                    "discovered_not_cited_total": len(discovered_uncited),
                    "cited_not_discovered": [list(k) for k in cited_not_discovered],
                },
                "suspect_citations": suspects,
                "layers": layer_view,
                "flags": flags,
            }
        )

    # ---- tests
    test_docs: list[dict[str, Any]] = []
    unmapped: list[dict[str, Any]] = []
    promotion: list[dict[str, Any]] = []
    uncited_files_all: set[str] = set()
    uncited_files_touching: set[str] = set()
    gated_ids = {r.id for r in rows if r.score >= options.min_score}
    for key, case in sorted(cases.items()):
        s_rows = t_static_rows.get(key, {})
        d_rows = t_dyn_rows.get(key, {})
        real_static = any(h["kind"] != "name-heuristic" for h in s_rows.values())
        real_dynamic = t_dyn_state.get(key) == "passed" and any(
            v["precision"] != "widened" for v in d_rows.values()
        )
        any_link = real_static or real_dynamic
        flags = []
        if key in analysis_unavailable:
            flags.append("static-analysis-unavailable")
        if key not in cited_by:
            flags.append("uncited")
        if not any_link and key not in analysis_unavailable:
            flags.append("unmapped")
        test_doc = {
            "id": case.id,
            "layer": case.layer,
            "kind": case.kind,
            "file": case.file,
            "class": case.cls,
            "function": case.function,
            "params": case.params,
            "markers": _marker_summary(case.markers),
            "cited_by": sorted(cited_by.get(key, ())),
            "static_rows": sorted(
                s_rows.values(),
                key=lambda h: (-STRENGTH_RANK[h["strength"]], h["row"]),
            ),
            "static_decisions": sorted(
                (
                    h
                    for h in t_static_dec.get(key, {}).values()
                    if strength_at_least(h["strength"], options.min_strength)
                ),
                key=lambda h: (-STRENGTH_RANK[h["strength"]], h["decision"]),
            ),
            "static_decisions_below_min_strength": sum(
                1
                for h in t_static_dec.get(key, {}).values()
                if not strength_at_least(h["strength"], options.min_strength)
            ),
            "dynamic": None
            if dynamic is None
            else {
                "state": t_dyn_state.get(key, "not-applicable"),
                "rows": [
                    {"row": r, "lines": v["lines"], "of": v["of"], "precision": v["precision"]}
                    for r, v in sorted(d_rows.items())
                ],
                "decisions": t_dyn_dec.get(key, []),
            },
            "flags": flags,
        }
        test_docs.append(test_doc)
        if "unmapped" in flags:
            unmapped.append({"layer": case.layer, "id": case.id, "file": case.file})
        if key not in cited_by and case.file is not None:
            uncited_files_all.add(case.file)
        touching = [r for r in discovered_by_test.get(key, []) if r in gated_ids]
        if key not in cited_by and touching:
            if case.file is not None:
                uncited_files_touching.add(case.file)
            best = max(row_by_id[r].score for r in touching)
            promotion.append(
                {
                    "layer": case.layer,
                    "test": case.id,
                    "file": case.file,
                    "max_score": best,
                    "rows": sorted(touching),
                    "evidence": sorted(
                        (
                            {
                                "row": r,
                                "static": t_static_rows.get(key, {}).get(r, {}).get("kind"),
                                "static_strength": t_static_rows.get(key, {})
                                .get(r, {})
                                .get("strength"),
                                "dynamic_lines": (t_dyn_rows.get(key, {}).get(r) or {}).get(
                                    "lines"
                                ),
                            }
                            for r in touching
                        ),
                        key=lambda e: str(e["row"]),
                    ),
                }
            )
    promotion.sort(key=lambda p: (-p["max_score"], -len(p["rows"]), p["layer"], p["test"]))

    # ---- decisions
    dec_docs: list[dict[str, Any]] = []
    for dec in decisions:
        s_tests = []
        d_tests = []
        for key in sorted(cases):
            dh = t_static_dec.get(key, {}).get(dec.id)
            if dh is not None and strength_at_least(dh["strength"], options.min_strength):
                s_tests.append(
                    {
                        "layer": key[0],
                        "test": key[1],
                        "strength": dh["strength"],
                        "kind": dh["kind"],
                    }
                )
            if t_dyn_state.get(key) == "passed" and dec.id in t_dyn_dec.get(key, []):
                d_tests.append({"layer": key[0], "test": key[1]})
        dec_docs.append(
            {
                "id": dec.id,
                "file": dec.file,
                "function": dec.function,
                "form": dec.form,
                "requirement_ids": list(dec.requirement_ids),
                "rows": sorted(
                    r.row_id
                    for refs_ in impls.values()
                    for r in refs_
                    if r.mappable
                    and r.file == dec.file
                    and (
                        r.function is None
                        or dec.function in r.quals
                        or any(dec.function.startswith(q + ".") for q in r.quals)
                    )
                ),
                "static_tests": _capped(s_tests, options.list_cap),
                "static_tests_total": len(s_tests),
                "dynamic_tests": _capped(d_tests, options.list_cap),
                "dynamic_reached_by_passing_tests": len(d_tests),
            }
        )

    # ---- summary
    all_keys = sorted(cases)
    pytest_keys = [k for k in all_keys if cases[k].kind == "pytest"]
    scen_keys = [k for k in all_keys if cases[k].kind == "scenario"]

    def n_static(keys: list[TestKey], floor: str | None, *, allow_heuristic: bool = False) -> int:
        n = 0
        for k in keys:
            hits = t_static_rows.get(k, {}).values()
            if any(
                (floor is None or strength_at_least(h["strength"], floor))
                and (allow_heuristic or h["kind"] != "name-heuristic")
                for h in hits
            ):
                n += 1
        return n

    verdict_counts: dict[str, int] = {}
    for rd in row_docs:
        for c in rd["citations"]:
            verdict_counts[c["verdict"]] = verdict_counts.get(c["verdict"], 0) + 1
    gated_rows = [r for r in row_docs if r["gated"]]
    cited_keys_all = set(cited_by)
    cited_files = {cases[k].file for k in cited_keys_all if cases[k].file}
    all_files = {c.file for c in cases.values() if c.file and c.kind == "pytest"}
    summary: dict[str, Any] = {
        "tests_total": len(pytest_keys),
        "scenarios_total": len(scen_keys),
        "tests_cited_by_a_row": len([k for k in pytest_keys if k in cited_by]),
        "test_files_total": len(all_files),
        "test_files_cited_by_a_row": len(all_files & cited_files),
        "test_files_uncited": len(all_files - cited_files),
        "tests_static_link_ge_min": n_static(pytest_keys, options.min_strength),
        "tests_static_link_ge_weak": n_static(pytest_keys, "weak"),
        "tests_static_link_any_incl_heuristic": n_static(pytest_keys, None, allow_heuristic=True),
        "scenarios_static_link_ge_min": n_static(scen_keys, options.min_strength),
        "scenarios_static_link_ge_weak": n_static(scen_keys, "weak"),
        "tests_dynamic_link": len(
            [
                k
                for k in pytest_keys
                if t_dyn_state.get(k) == "passed"
                and any(v["precision"] != "widened" for v in t_dyn_rows.get(k, {}).values())
            ]
        ),
        "tests_dynamic_state": _count_values(t_dyn_state, pytest_keys),
        "tests_discovered_any": len([k for k in all_keys if k in discovered_by_test]),
        "tests_discovered_uncited": len(
            [k for k in all_keys if k in discovered_by_test and k not in cited_by]
        ),
        "tests_unmapped": len(unmapped),
        "static_analysis_unavailable": len(analysis_unavailable),
        "rows_total": len(rows),
        "rows_gated": len(gated_rows),
        "rows_zero_discovered": len([r for r in row_docs if "zero-discovered-tests" in r["flags"]]),
        "rows_zero_discovered_gated": len(
            [r for r in gated_rows if "zero-discovered-tests" in r["flags"]]
        ),
        "rows_zero_links_any_kind": len(
            [r for r in row_docs if "zero-links-of-any-kind" in r["flags"]]
        ),
        "rows_no_mappable_implementation": len(
            [r for r in row_docs if "no-mappable-implementation" in r["flags"]]
        ),
        "citations_total": len(citations),
        "citations_dead": len(dead_all),
        "citation_verdicts": dict(sorted(verdict_counts.items())),
        "citations_suspect_dynamic": verdict_counts.get("suspect-dynamic", 0),
        "citations_suspect_static": verdict_counts.get("suspect-static", 0),
        "promotion_candidate_tests": len(promotion),
        "promotion_candidate_files": len(uncited_files_touching),
        "uncited_files_total": len(uncited_files_all),
        "decisions_total": len(decisions),
        "decisions_stale_or_unmappable": len(decision_problems),
        "decisions_reached_static": len([d for d in dec_docs if d["static_tests"]]),
        "decisions_reached_dynamic": len([d for d in dec_docs if d["dynamic_tests"]]),
        "proposals": len(proposals),
    }
    layer_rows = [{"row": r["id"], "score": r["score"], "layers": r["layers"]} for r in gated_rows]
    document: dict[str, Any] = {
        "schema": SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "schema_status": SCHEMA_STATUS,
        "notice": NOTICE,
        "inputs": meta,
        "options": {
            "min_score": options.min_score,
            "min_strength": options.min_strength,
            "min_lines": options.min_lines,
            "list_cap": options.list_cap,
        },
        "summary": summary,
        "rows": row_docs,
        "tests": test_docs,
        "decisions": dec_docs,
        "unmapped_tests": unmapped,
        "promotion_candidates": promotion,
        "suspect_citations": suspect_all,
        "dead_citations": dead_all,
        "layer_view": {"layers": layer_names, "rows": layer_rows},
        "decision_problems": [{"id": p.id, "reason": p.reason} for p in decision_problems],
        "failures": failures,
    }
    failed = bool(
        failures.get("parse")
        or failures.get("collection")
        or failures.get("dynamic")
        or failures.get("scenarios")
        or decision_problems
    )
    return MapResult(document, proposals, failed)


def _count_values(state: dict[TestKey, str], keys: list[TestKey]) -> dict[str, int]:
    out: dict[str, int] = {}
    for k in keys:
        if k in state:
            out[state[k]] = out.get(state[k], 0) + 1
    return dict(sorted(out.items()))


def _verdict(
    cit: Citation,
    row_id: str,
    mappable: list[ImplRef],
    dynamic: DynamicData | None,
    dyn_state: dict[TestKey, str],
    dyn_rows: dict[TestKey, dict[str, dict[str, Any]]],
    static_rows: dict[TestKey, dict[str, dict[str, Any]]],
    options: Options,
    unavailable: set[TestKey],
    dyn_counts: Any,
) -> tuple[str, str]:
    if cit.status == "dead":
        return "dead", cit.reason
    if not mappable:
        return "cannot-assess", "the row has no mappable Python implementation[] entry"
    keys = [(cit.layer or "", t) for t in cit.tests]
    if any(dyn_counts(k, row_id) is not None for k in keys):
        return "confirmed-dynamic", "a cited test executed lines of the row's implementation"
    ran = [k for k in keys if dyn_state.get(k) == "passed"]
    best = [static_rows.get(k, {}).get(row_id) for k in keys]
    best_hits = [h for h in best if h is not None and h["kind"] != "name-heuristic"]
    static_ok = [h for h in best_hits if strength_at_least(h["strength"], options.min_strength)]
    if dynamic is not None and ran:
        if static_ok:
            return (
                "suspect-dynamic",
                "static analysis links a cited test to the row, but no cited test executed "
                "any of the row's implementation lines in a passing run (mocked, patched "
                "out, or a branch that did not run)",
            )
        return (
            "suspect-dynamic",
            "no cited test executed any of the row's implementation lines in a passing run",
        )
    if static_ok:
        note = "" if dynamic is None else " (cited tests did not pass or run in the mapping run)"
        return "plausible-static", f"static link of strength >= {options.min_strength}{note}"
    if best_hits:
        return "weak-static", "only a weak static link (import, reference, patched or transitive)"
    if any(k in unavailable for k in keys):
        return "unanalysed", "a cited test could not be analysed statically"
    return (
        "suspect-static",
        "no static link from any cited test to the row's implementation (not verified "
        "dynamically; dynamic dispatch can hide a real link)",
    )
