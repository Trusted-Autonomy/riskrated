"""Deterministic evidence collectors: each reads project facts and returns what it found.

A collector never runs tests, never writes, and never says a practice is carried out: it reports
the state of one riskrated check (ok / gap / unavailable), how strongly that check bears on the
clause (strong / partial / none), a short summary, facts, links to rows/tests/decisions, and the
actions that would close its gap. Output is a pure function of the project facts, so two runs over
the same inputs are byte-identical.
"""

from __future__ import annotations

import fnmatch
import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from riskrated.assurance import baseline as baseline_mod
from riskrated.assurance.reqlinks import check_requirement_links
from riskrated.patterns.apply import is_unwired, parse_header
from riskrated.runrecord import check_record
from riskrated.skipdirs import FolderPolicy
from riskrated.standards import monitors
from riskrated.standards.collector_specs import COLLECTOR_SPECS
from riskrated.standards.monitorkit.files import FileStore
from riskrated.standards.monitorkit.run import (
    EVIDENCE,
    FINDING,
    FINDINGS_CAP,
    NOT_READ_CAP,
    Outcome,
    scan_rule,
)
from riskrated.standards.monitorkit.run import UNAVAILABLE as UNAVAILABLE_RESULT

from .facts import Guard, ProjectFacts
from .scanview import ScanJudged, scan_view

OK = "ok"
GAP = "gap"
UNAVAILABLE = "unavailable"
STRONG = "strong"
PARTIAL = "partial"
NONE = "none"
LINK_CAP = 8

# action kinds a suggestion may carry (the plan schema accepts these plus `custom` for user rows)
K_SCAFFOLD_DECISION = "scaffold_decision_tests"
K_SCAFFOLD_ROW = "scaffold_row_tests"
K_PROMOTE = "promote_tests"
K_FIX_CITATIONS = "fix_citations"
K_PROPOSE_ROWS = "propose_rows"
K_PROPOSE_REQ_LINKS = "propose_requirement_links"
K_PROVIDE_INPUT = "provide_input"
K_JUDGMENT = "judgment_question"
K_SCAFFOLD_PATTERN = "scaffold_pattern"
K_CUSTOM = "custom"
ACTION_KINDS = (
    K_SCAFFOLD_DECISION, K_SCAFFOLD_ROW, K_PROMOTE, K_FIX_CITATIONS, K_PROPOSE_ROWS,
    K_PROPOSE_REQ_LINKS, K_PROVIDE_INPUT, K_JUDGMENT, K_SCAFFOLD_PATTERN, K_CUSTOM,
)  # fmt: skip


@dataclass(frozen=True)
class Link:
    kind: str
    id: str
    note: str = ""


@dataclass(frozen=True)
class Item:
    """One target of a suggested action. `row` (may be "") decides the item's priority."""

    row: str
    target: str


@dataclass(frozen=True)
class Suggestion:
    kind: str
    title: str
    rationale: str
    items: tuple[Item, ...] = ()  # empty: a project-level action with no target list


@dataclass(frozen=True)
class CollectorResult:
    collector: str
    label: str
    status: str
    strength: str
    summary: str
    facts: dict[str, Any] = field(default_factory=dict)
    links: tuple[Link, ...] = ()
    links_total: int = 0
    suggestions: tuple[Suggestion, ...] = ()


Collector = Callable[[ProjectFacts, Mapping[str, Any]], CollectorResult]


def _links(kind: str, ids: list[str], note: str = "") -> tuple[tuple[Link, ...], int]:
    return tuple(Link(kind, i, note) for i in ids[:LINK_CAP]), len(ids)


def _unavailable(name: str, reason: str, *suggestions: Suggestion) -> CollectorResult:
    return CollectorResult(
        name, COLLECTOR_SPECS[name][0], UNAVAILABLE, NONE, reason, {}, (), 0, tuple(suggestions)
    )


def _need_input(title: str, rationale: str) -> Suggestion:
    return Suggestion(K_PROVIDE_INPUT, title, rationale)


def _need_map(facts: ProjectFacts, name: str) -> CollectorResult | None:
    if facts.map is None:
        return _unavailable(
            name,
            facts.map_problem or "no rr map result",
            _need_input(
                "Run `rr map` and pass its JSON with --map",
                "Test-to-row and test-to-decision links come from `rr map`; without it riskrated "
                "cannot say which tests reach which risks.",
            ),
        )
    if not facts.map.usable:
        return _unavailable(
            name,
            "; ".join(facts.map.problems),
            _need_input(
                "Re-run `rr map` against the current register",
                "The supplied map does not describe the current project, so it is not used.",
            ),
        )
    return None


def _need_scan(facts: ProjectFacts, name: str) -> CollectorResult | None:
    if facts.scan_problem is not None:
        return _unavailable(
            name,
            facts.scan_problem,
            _need_input(
                "Give the decisions root (--decisions-root)",
                "The decision scan needs the directory of source to analyse.",
            ),
        )
    return None


def _map_rows(facts: ProjectFacts) -> dict[str, dict[str, Any]]:
    assert facts.map is not None
    return {r["id"]: r for r in facts.map.doc.get("rows", []) if "id" in r}


def candidates(facts: ProjectFacts) -> dict[str, list[str]]:
    """Per row, the discovered-but-uncited tests as register entries, best first."""
    assert facts.map is not None
    out: dict[str, list[str]] = {}
    for p in facts.map.doc.get("proposals", []):
        out.setdefault(p["row"], []).append(p["entry"])
    if out:
        return out
    layers = {ly.name: ly for ly in facts.config.layers}
    for row_id, row in sorted(_map_rows(facts).items()):
        for layer_name, test in (row.get("delta") or {}).get("discovered_not_cited", []):
            layer = layers.get(layer_name)
            if layer is None:
                continue
            root = layer.root.rstrip("/")
            ident = test if root in ("", ".") or layer.kind != "pytest" else f"{root}/{test}"
            out.setdefault(row_id, []).append(layer.prefix + ident)
    return out


def _row_gap_suggestions(facts: ProjectFacts, row_ids: list[str], why: str) -> list[Suggestion]:
    """Rows lacking evidence: promote discovered tests where the map found some, else scaffold."""
    if not row_ids:
        return []
    cands = candidates(facts) if facts.map is not None and facts.map.usable else {}
    promote = [r for r in row_ids if cands.get(r)]
    scaffold = [r for r in row_ids if not cands.get(r)]
    out: list[Suggestion] = []
    if promote:
        out.append(
            Suggestion(
                K_PROMOTE,
                "Review and promote discovered tests into these rows' audit suite",
                f"{why} `rr map` found existing tests that execute the row's code but are not "
                f"cited. Each is a PROPOSED covering_tests entry for a human to review.",
                tuple(Item(r, r) for r in promote),
            )
        )
    if scaffold:
        out.append(
            Suggestion(
                K_SCAFFOLD_ROW,
                "Write tests for rows with no discoverable test",
                f"{why} No existing test was found for them, so riskrated can only emit a "
                f"failing stub (never evidence) for a person to fill.",
                tuple(Item(r, r) for r in scaffold),
            )
        )
    return out


# --------------------------------------------------------------------------- collectors


def register_rows(facts: ProjectFacts, params: Mapping[str, Any]) -> CollectorResult:
    rows = facts.register.rows
    counts: dict[str, int] = {}
    for row in rows:
        counts[facts.tier(row.id)] = counts.get(facts.tier(row.id), 0) + 1
    model = facts.config.assurance.scoring.model
    data: dict[str, Any] = {
        "rows": len(rows),
        "tiers": {k: counts[k] for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW") if k in counts},
        "scoring_model": model,
    }
    if not rows:
        return CollectorResult(
            "register_rows", COLLECTOR_SPECS["register_rows"][0], GAP, NONE,
            "the risk register has no rows", data, (), 0,
            (_need_input("Add risk rows to the register", "An empty register evidences nothing."),),
        )  # fmt: skip
    return CollectorResult(
        "register_rows", COLLECTOR_SPECS["register_rows"][0], OK, PARTIAL,
        f"{len(rows)} rated risk row(s), scoring model {model}", data,
    )  # fmt: skip


def gate_configured(facts: ProjectFacts, params: Mapping[str, Any]) -> CollectorResult:
    cfg = facts.config
    gated = sorted(r.id for r in facts.register.rows if r.score >= cfg.min_score)
    layers = [ly.name for ly in cfg.layers]
    data = {
        "min_score": cfg.min_score,
        "gated_rows": len(gated),
        "layers": layers,
        "scoring_model": cfg.assurance.scoring.model,
        "stage": cfg.assurance.stage,
    }
    name = "gate_configured"
    label = COLLECTOR_SPECS[name][0]
    if not gated:
        return CollectorResult(
            name, label, GAP, NONE,
            f"threshold {cfg.min_score} gates no register row", data, (), 0,
            (_need_input(
                "Check the gate threshold against the register's scores",
                "A gate that covers no row requires no evidence from anything.",
            ),),
        )  # fmt: skip
    strength = STRONG if len(layers) >= 2 else PARTIAL
    return CollectorResult(
        name, label, OK, strength,
        f"threshold {cfg.min_score} gates {len(gated)} row(s) across {len(layers)} layer(s)",
        data, *_links("row", gated),
    )  # fmt: skip


def coverage_gate(facts: ProjectFacts, params: Mapping[str, Any]) -> CollectorResult:
    name = "coverage_gate"
    label = COLLECTOR_SPECS[name][0]
    bad = sorted({p.split(" ", 1)[0] for p in facts.coverage.problems})
    gated = sum(1 for r in facts.register.rows if r.score >= facts.config.min_score)
    data = {"gated_rows": gated, "rows_missing_evidence": len(bad)}
    if not bad:
        return CollectorResult(
            name, label, OK, STRONG if gated else NONE,
            f"all {gated} gated row(s) cite evidence in every layer", data,
        )  # fmt: skip
    links, total = _links("row", bad, "missing evidence in a layer")
    return CollectorResult(
        name, label, GAP, PARTIAL if len(bad) < gated else NONE,
        f"{len(bad)} of {gated} gated row(s) lack evidence in a layer", data, links, total,
        tuple(
            _row_gap_suggestions(facts, bad, "These gated rows cite nothing in a required layer.")
        ),
    )  # fmt: skip


def citations_resolve(facts: ProjectFacts, params: Mapping[str, Any]) -> CollectorResult:
    name = "citations_resolve"
    if (blocked := _need_map(facts, name)) is not None:
        return blocked
    assert facts.map is not None
    doc = facts.map.doc
    dead = doc.get("dead_citations", [])
    suspect: list[tuple[str, str]] = []
    total_citations = 0
    for row in doc.get("rows", []):
        for cit in row.get("citations", []):
            total_citations += 1
            if str(cit.get("verdict", "")).startswith("suspect"):
                suspect.append((row["id"], cit.get("entry", "")))
    data = {"citations": total_citations, "dead": len(dead), "suspect": len(suspect)}
    label = COLLECTOR_SPECS[name][0]
    if not dead and not suspect:
        return CollectorResult(
            name, label, OK, STRONG if total_citations else NONE,
            f"{total_citations} citation(s), none dead or suspect", data,
        )  # fmt: skip
    dead_items = tuple(Item(d["row"], f"{d['row']} <- {d['entry']}") for d in dead)
    suspect_items = tuple(Item(r, f"{r} <- {e}") for r, e in suspect)
    sugg: list[Suggestion] = []
    if dead_items:
        sugg.append(
            Suggestion(
                K_FIX_CITATIONS,
                "Fix or remove citations that point at tests that do not exist",
                "A dead citation claims evidence that is not there.",
                dead_items,
            )
        )
    if suspect_items:
        sugg.append(
            Suggestion(
                K_FIX_CITATIONS,
                "Review citations whose test never reaches the row's code",
                "A suspect citation names a test that exists but was not seen executing (or "
                "referring to) the row's implementation.",
                suspect_items,
            )
        )
    ids = sorted({d["row"] for d in dead} | {r for r, _ in suspect})
    links, links_total = _links("row", ids, "dead or suspect citation")
    return CollectorResult(
        name, label, GAP, NONE if dead else PARTIAL,
        f"{len(dead)} dead and {len(suspect)} suspect citation(s) of {total_citations}",
        data, links, links_total, tuple(sugg),
    )  # fmt: skip


def rows_have_tests(facts: ProjectFacts, params: Mapping[str, Any]) -> CollectorResult:
    name = "rows_have_tests"
    if (blocked := _need_map(facts, name)) is not None:
        return blocked
    gated = facts.gated_ids
    flagged = sorted(
        rid
        for rid, row in _map_rows(facts).items()
        if rid in gated and "zero-discovered-tests" in row.get("flags", [])
    )
    data = {"gated_rows": len(gated), "gated_rows_with_no_discovered_test": len(flagged)}
    label = COLLECTOR_SPECS[name][0]
    if not flagged:
        return CollectorResult(
            name, label, OK, STRONG if gated else NONE,
            f"every gated row has at least one discovered test ({len(gated)} row(s))", data,
        )  # fmt: skip
    links, total = _links("row", flagged, "no discovered test")
    return CollectorResult(
        name, label, GAP, NONE if len(flagged) == len(gated) else PARTIAL,
        f"{len(flagged)} of {len(gated)} gated row(s) have no discovered test", data, links,
        total,
        tuple(_row_gap_suggestions(facts, flagged, "These gated rows have no discovered tests.")),
    )  # fmt: skip


def _guard_priority_row(facts: ProjectFacts, guard: Guard) -> str:
    rows = sorted(
        guard.rows, key=lambda r: ("CRITICAL", "HIGH", "MEDIUM", "LOW").index(facts.tier(r))
    )
    return rows[0] if rows else ""


def guards_tested(facts: ProjectFacts, params: Mapping[str, Any]) -> CollectorResult:
    name = "guards_tested"
    label = COLLECTOR_SPECS[name][0]
    if (blocked := _need_scan(facts, name)) is not None:
        return blocked
    if (blocked := _need_map(facts, name)) is not None:
        return blocked
    guards = facts.guards
    tested = [g for g in guards if g.test_count]
    untested = [g for g in guards if g.test_count == 0]
    unknown = [g for g in guards if g.test_count is None]
    data = {
        "guards": len(guards), "with_a_test": len(tested), "without_a_test": len(untested),
        "not_in_map": len(unknown),
    }  # fmt: skip
    if not guards:
        return CollectorResult(name, label, OK, NONE, "no guard-shaped decisions found", data)
    if not untested:
        extra = f"; {len(unknown)} not in the map's decision set" if unknown else ""
        return CollectorResult(
            name, label, OK, PARTIAL if unknown else STRONG,
            f"all {len(tested)} mapped guard(s) are reached by a test{extra}", data,
            *_links("decision", [g.id for g in tested]),
        )  # fmt: skip
    links, total = _links("decision", [g.id for g in untested], "no test reaches it")
    order = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    ranked = sorted(
        untested,
        key=lambda g: (order.index(facts.tier(_guard_priority_row(facts, g)))
                       if _guard_priority_row(facts, g) else 1, g.id),
    )  # fmt: skip
    items = tuple(Item(_guard_priority_row(facts, g), g.id) for g in ranked)
    return CollectorResult(
        name, label, GAP, PARTIAL if tested else NONE,
        f"{len(untested)} of {len(guards)} guard-shaped decision(s) have no test reaching them",
        data, links, total,
        (Suggestion(
            K_SCAFFOLD_DECISION,
            "Write requirement-based tests for guard decisions no test reaches",
            "Each target is a deny/assert decision with no static or dynamic test link. "
            "riskrated emits a failing MC/DC stub per decision; a person writes the test.",
            items,
        ),),
    )  # fmt: skip


def decision_scan(facts: ProjectFacts, params: Mapping[str, Any]) -> CollectorResult:
    name = "decision_scan"
    label = COLLECTOR_SPECS[name][0]
    if (blocked := _need_scan(facts, name)) is not None:
        return blocked
    unanalyzable = sum(1 for d in facts.decisions if not d.analyzable)
    data = {
        "files": facts.scan_files,
        "decisions": len(facts.decisions),
        "unanalyzable": unanalyzable,
        "parse_failures": len(facts.scan_failures),
        "root": facts.decisions_root_rel or "",
    }
    if facts.scan_failures:
        links, total = _links("file", [f for f, _ in facts.scan_failures], "parse failure")
        return CollectorResult(
            name, label, GAP, PARTIAL,
            f"{len(facts.scan_failures)} file(s) could not be parsed", data, links, total,
            (_need_input(
                "Fix files the decision scan cannot parse",
                "An unparsed file is unanalysed code.",
            ),),
        )  # fmt: skip
    if not facts.decisions:
        return CollectorResult(
            name, label, GAP, NONE, "no decisions found under the decisions root", data
        )
    return CollectorResult(
        name, label, OK, STRONG,
        f"{len(facts.decisions)} decision(s) in {facts.scan_files} file(s), none unparsed", data,
    )  # fmt: skip


def guards_in_register_scope(facts: ProjectFacts, params: Mapping[str, Any]) -> CollectorResult:
    name = "guards_in_register_scope"
    label = COLLECTOR_SPECS[name][0]
    if (blocked := _need_scan(facts, name)) is not None:
        return blocked
    guards = facts.guards
    outside = [g for g in guards if not g.rows]
    data = {"guards": len(guards), "outside_every_row": len(outside)}
    if not guards:
        return CollectorResult(name, label, OK, NONE, "no guard-shaped decisions found", data)
    if not outside:
        return CollectorResult(
            name, label, OK, STRONG, f"all {len(guards)} guard(s) sit inside a register row", data
        )
    links, total = _links("decision", [g.id for g in outside], "outside every row")
    # group by file so one proposal covers one source file's guards
    items = tuple(Item("", g.id) for g in sorted(outside, key=lambda g: (g.file, g.id)))
    return CollectorResult(
        name, label, GAP, PARTIAL if len(outside) < len(guards) else NONE,
        f"{len(outside)} of {len(guards)} guard-shaped decision(s) sit outside every row",
        data, links, total,
        (Suggestion(
            K_PROPOSE_ROWS,
            "Review guards no register row covers and add or extend rows",
            "A guard outside the register has not been rated. riskrated proposes a draft row per "
            "source function (status `proposed`, never written to the register).",
            items,
        ),),
    )  # fmt: skip


def decision_lock_current(facts: ProjectFacts, params: Mapping[str, Any]) -> CollectorResult:
    name = "decision_lock_current"
    label = COLLECTOR_SPECS[name][0]
    if (blocked := _need_scan(facts, name)) is not None:
        return blocked
    lock = facts.inputs.lock
    if lock is None:
        return CollectorResult(
            name, label, GAP, NONE, "no decisions lockfile exists", {}, (), 0,
            (_need_input(
                "Create the decisions lock (`rr scan <root> --update`)",
                "Without a lock nothing records which decisions were analysed, so a later change "
                "cannot be seen.",
            ),),
        )  # fmt: skip
    live = {d.id: d.source_hash for d in facts.decisions}
    missing = sorted(e["id"] for e in lock.decisions if e["id"] not in live)
    changed = sorted(
        e["id"] for e in lock.decisions if e["id"] in live and live[e["id"]] != e.get("source_hash")
    )
    data = {"locked": len(lock.decisions), "missing_from_source": len(missing),
            "changed_since_lock": len(changed)}  # fmt: skip
    if missing or changed:
        links, total = _links("decision", [*missing, *changed], "stale lock entry")
        return CollectorResult(
            name, label, GAP, PARTIAL,
            f"{len(missing)} locked decision(s) missing and {len(changed)} changed since the lock",
            data, links, total,
            (_need_input(
                "Refresh the decisions lock after reviewing the changes",
                "The lock no longer matches the source.",
            ),),
        )  # fmt: skip
    return CollectorResult(
        name, label, OK, STRONG, f"{len(lock.decisions)} locked decision(s) match the source", data
    )


def requirements_file(facts: ProjectFacts, params: Mapping[str, Any]) -> CollectorResult:
    name = "requirements_file"
    label = COLLECTOR_SPECS[name][0]
    reqs = facts.inputs.requirements
    if reqs is None:
        return CollectorResult(
            name, label, GAP, NONE, "no requirements file is configured", {}, (), 0,
            (_need_input(
                "Add a requirements file and set [requirements].path",
                "Requirement ids are what decisions and tests are linked to.",
            ),),
        )  # fmt: skip
    unlinked = sorted(r.id for r in reqs if not (r.rows or r.tests or r.decisions))
    data = {"requirements": len(reqs), "with_no_row_test_or_decision": len(unlinked)}
    if unlinked:
        links, total = _links("requirement", unlinked, "linked to nothing")
        return CollectorResult(
            name, label, GAP, PARTIAL,
            f"{len(unlinked)} of {len(reqs)} requirement(s) link to no row, test or decision",
            data, links, total,
            (_need_input(
                "Link each requirement to a row, test or decision",
                "A requirement nothing traces to is untested by construction.",
            ),),
        )  # fmt: skip
    return CollectorResult(
        name, label, OK, STRONG, f"{len(reqs)} requirement(s) loaded and each is linked", data
    )


def requirement_links(facts: ProjectFacts, params: Mapping[str, Any]) -> CollectorResult:
    name = "requirement_links"
    label = COLLECTOR_SPECS[name][0]
    lock = facts.inputs.lock
    if lock is None:
        return _unavailable(
            name, "no decisions lockfile, so no decision has a requirement link to check"
        )
    known = (
        {r.id for r in facts.inputs.requirements} if facts.inputs.requirements is not None else None
    )
    result = check_requirement_links(lock, known)
    data = {"locked_decisions": len(lock.decisions), "problems": len(result.problems)}
    if not result.problems:
        return CollectorResult(
            name, label, OK, STRONG,
            f"all {len(lock.decisions)} locked decision(s) cite a defined requirement", data,
        )  # fmt: skip
    bad = sorted({p.split(":", 1)[0] for p in result.problems})
    links, total = _links("decision", bad, "no valid requirement link")
    return CollectorResult(
        name, label, GAP, PARTIAL if len(bad) < len(lock.decisions) else NONE,
        f"{len(bad)} of {len(lock.decisions)} locked decision(s) lack a valid requirement link",
        data, links, total,
        (Suggestion(
            K_PROPOSE_REQ_LINKS,
            "Assign requirements to locked decisions that cite none or an unknown one",
            "riskrated cannot invent a requirement id: each proposal leaves the id for a person.",
            tuple(Item("", d) for d in bad),
        ),),
    )  # fmt: skip


def baseline_current(facts: ProjectFacts, params: Mapping[str, Any]) -> CollectorResult:
    name = "baseline_current"
    label = COLLECTOR_SPECS[name][0]
    cfg = facts.config
    path = cfg.resolve(cfg.assurance.baseline_path)
    if not path.is_file():
        return CollectorResult(
            name, label, GAP, NONE, "no control baseline file exists", {}, (), 0,
            (_need_input(
                "Record a control baseline (`rr baseline update`)",
                "The baseline records the gate settings so a later loosening is visible.",
            ),),
        )  # fmt: skip
    try:
        recorded = baseline_mod.read_baseline(path)
        live = baseline_mod.live_components(facts.inputs)
    except Exception as exc:  # unreadable baseline is a gap with the reason, not a crash
        return CollectorResult(
            name, label, GAP, NONE, f"the baseline cannot be read: {exc}", {}, (), 0,
            (_need_input("Repair or regenerate the control baseline", str(exc)),),
        )  # fmt: skip
    stale = sorted(
        n for n in baseline_mod.COMPONENTS if recorded.components[n]["sha256"] != live[n]["sha256"]
    )
    data = {"components": len(baseline_mod.COMPONENTS), "stale": stale}
    if stale:
        return CollectorResult(
            name, label, GAP, PARTIAL,
            f"baseline differs from the live settings in: {', '.join(stale)}", data, (), 0,
            (_need_input(
                "Review the baseline differences and update the baseline",
                "The recorded baseline no longer describes the live gate settings.",
            ),),
        )  # fmt: skip
    return CollectorResult(
        name, label, OK, STRONG, "the control baseline matches the live settings", data
    )


def run_record(facts: ProjectFacts, params: Mapping[str, Any]) -> CollectorResult:
    name = "run_record"
    label = COLLECTOR_SPECS[name][0]
    cfg = facts.config
    check = check_record(
        cfg.resolve(cfg.record_path), cfg, facts.register.sha256, "", allow_missing=False
    )
    if check.missing:
        return CollectorResult(
            name, label, GAP, NONE, "no run record exists", {}, (), 0,
            (_need_input(
                "Run the layers and write a run record (`rr run`)",
                "The run record is the retained evidence that the checks ran.",
            ),),
        )  # fmt: skip
    if check.problems:
        return CollectorResult(
            name, label, GAP, PARTIAL, f"the run record has {len(check.problems)} problem(s)",
            {"problems": list(check.problems[:LINK_CAP])}, (), 0,
            (_need_input("Re-run the layers (`rr run`)", "; ".join(check.problems[:3])),),
        )  # fmt: skip
    return CollectorResult(
        name, label, OK, STRONG, "a current run record names this config and register", {}
    )


def _repo_files(facts: ProjectFacts) -> list[str]:
    if facts.repo_files is not None:
        return facts.repo_files
    policy = FolderPolicy.for_settings(facts.root, facts.config.scan)
    found = [p.relative_to(policy.root).as_posix() for p in policy.walk()]
    facts.repo_files = found
    return found


def files_present(facts: ProjectFacts, params: Mapping[str, Any]) -> CollectorResult:
    name = "files_present"
    label = str(params["label"])
    patterns = [str(p) for p in params["any_of"]]
    hits = sorted(f for f in _repo_files(facts) if any(fnmatch.fnmatchcase(f, p) for p in patterns))
    data = {"label": label, "matched": len(hits)}
    if not hits:
        return CollectorResult(
            name, f"{label}: none found", GAP, NONE,
            f"no file matching {', '.join(patterns[:4])}{'...' if len(patterns) > 4 else ''}", data,
        )  # fmt: skip
    links, total = _links("file", hits, "present (a fact, not an assessment)")
    return CollectorResult(
        name, f"{label}: present", OK, PARTIAL, f"{total} file(s) found", data, links, total
    )


PATTERN_FILE_GLOB = "test_rr_pattern_*.py"
MAX_PATTERN_FILE_BYTES = 2_000_000


def pattern_applied(facts: ProjectFacts, params: Mapping[str, Any]) -> CollectorResult:
    """Is a file generated by `rr pattern apply <pack>` present, untouched, with its stub wired?

    Reads headers only; it never runs the tests, so even a fully wired file earns PARTIAL.
    """
    name = "pattern_applied"
    pack = str(params["pack"])
    label = str(params.get("label", f"pattern pack {pack}"))
    found: list[str] = []
    problems: list[str] = []
    for rel in _repo_files(facts):
        if not fnmatch.fnmatchcase(os.path.basename(rel), PATTERN_FILE_GLOB):
            continue
        path = facts.root / rel
        try:
            if path.stat().st_size > MAX_PATTERN_FILE_BYTES:
                continue
            header = parse_header(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError):
            continue
        if header is None or header.pattern != pack:
            continue
        found.append(rel)
        if not header.intact:
            problems.append(f"{rel}: edited by hand after it was generated")
        stub = path.with_name("conftest.py")
        if stub.is_file():
            try:
                unwired = is_unwired(stub.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError):
                unwired = False
            if unwired:
                problems.append(f"{stub.relative_to(facts.root).as_posix()}: fixtures still stubs")
    data: dict[str, Any] = {"label": label, "pack": pack, "generated_files": len(found)}
    if not found:
        return CollectorResult(
            name, f"{label}: not applied", GAP, NONE,
            f"no file generated by `rr pattern apply {pack}` ({PATTERN_FILE_GLOB})", data, (), 0,
            (Suggestion(
                K_SCAFFOLD_PATTERN,
                f"Generate the {pack} test pattern (`rr pattern apply {pack}`)",
                "A pattern pack writes parametrized tests for one recurring weakness plus a "
                "fixture stub you must wire. It is a starting aid: unwired it is not evidence.",
                (Item("", pack),),
            ),),
        )  # fmt: skip
    links, total = _links(
        "file", found, "generated by rr pattern apply (a fact, not an assessment)"
    )
    data["problems"] = problems[:LINK_CAP]
    if problems:
        return CollectorResult(
            name, f"{label}: applied, not ready", GAP, PARTIAL,
            f"{len(problems)} problem(s): " + "; ".join(problems[:2]), data, links, total,
            (_need_input(
                "Wire the pattern's fixture stub and keep the generated file untouched",
                "; ".join(problems[:3]),
            ),),
        )  # fmt: skip
    return CollectorResult(
        name, f"{label}: applied", OK, PARTIAL,
        f"{total} generated file(s), untouched, fixtures wired (the tests were not run here)",
        data, links, total,
    )  # fmt: skip


def _judged_text(j: ScanJudged) -> str:
    rec = j.record
    tool = f"{rec.tool_name} {rec.tool_version}" if rec.tool_version else rec.tool_name
    return (
        f"{rec.name} ({tool}, ran {rec.ran_on}, expires {j.assessment.expires}, "
        f"{len(rec.findings)} finding(s))"
    )


def _scan_hint(kind: str) -> str:
    return (
        f"`rr scans record --name <name> --kind {kind} --tool <tool> --report <file>` after "
        f"running the scanner"
    )


def scan_evidence(facts: ProjectFacts, params: Mapping[str, Any]) -> CollectorResult:
    """Does the project hold a current, clean scan record for each named kind?

    Reads what `rr scans record` wrote and judges it with the code `rr check scans` uses. A kind
    is satisfied when it has at least one record and every record of that kind counts (current,
    versioned, complete, nothing above the baseline); `match: any` needs one satisfied kind. It
    says a scan was recorded, not that the scanner was good or the code is secure.
    """
    name = "scan_evidence"
    kinds = [str(k) for k in params["kinds"]]
    match_any = params.get("match", "all") == "any"
    label = str(params.get("label") or "recorded " + " and ".join(kinds) + " scan")
    view = scan_view(facts)
    data: dict[str, Any] = {"label": label, "kinds": kinds, "match": "any" if match_any else "all"}
    if view.problem is not None:
        data["problem"] = view.problem
        if view.unreadable:
            suggestion = _need_input("Repair the scan records", view.problem)
            return CollectorResult(
                name, f"{label}: records unreadable", UNAVAILABLE, NONE, view.problem, data, (), 0,
                (suggestion,),
            )
        suggestion = _need_input(
            "Add a [scans] table and record the scan",
            f"{view.problem}. Use {_scan_hint(kinds[0])}.",
        )
        return CollectorResult(
            name, f"{label}: no record", GAP, NONE, view.problem, data, (), 0, (suggestion,)
        )
    satisfied: list[str] = []
    missing: list[str] = []
    failing: list[tuple[str, list[ScanJudged]]] = []
    shown: list[dict[str, Any]] = []
    for kind in kinds:
        records = view.of_kind(kind)
        bad = [j for j in records if not j.counts]
        if not records:
            missing.append(kind)
        elif bad:
            failing.append((kind, bad))
        else:
            satisfied.append(kind)
        for j in records:
            shown.append({
                "name": j.record.name, "kind": j.kind, "tool": j.record.tool_name,
                "tool_version": j.record.tool_version, "ran": str(j.record.ran_on),
                "expires": str(j.assessment.expires), "findings": len(j.record.findings),
                "counts": j.counts, "reasons": list(j.reasons),
            })
    data["records"] = shown
    data["directory"] = view.directory
    met = bool(satisfied) if match_any else len(satisfied) == len(kinds)
    links = tuple(
        Link("scan", j.record.name, f"{j.kind}: {'counts' if j.counts else ', '.join(j.reasons)}")
        for kind in kinds for j in view.of_kind(kind)
    )[:LINK_CAP]
    total = sum(len(view.of_kind(k)) for k in kinds)
    caveat = "(a scan was recorded; this is not a verdict on the code)"
    if met:
        counted = [j for k in satisfied for j in view.of_kind(k)]
        listed = "; ".join(_judged_text(j) for j in counted[:LINK_CAP])
        return CollectorResult(
            name, f"{label}: recorded", OK, PARTIAL,
            f"current, versioned, complete scan record(s) with nothing above the baseline: "
            f"{listed} {caveat}", data, links, total,
        )  # fmt: skip
    parts: list[str] = []
    for kind, bad in failing:
        parts.append(
            f"{kind}: " + "; ".join(f"{j.record.name} {', '.join(j.reasons)}" for j in bad)
        )
    for kind in missing:
        parts.append(f"{kind}: no record in {view.directory}")
    suggestions: list[Suggestion] = []
    for kind, bad in failing:
        suggestions.append(_need_input(
            f"Fix or re-record the {kind} scan: " + ", ".join(j.record.name for j in bad),
            " ".join(t for j in bad for t in j.detail)[:600],
        ))
    for kind in missing:
        suggestions.append(_need_input(
            f"Run a {kind} scan and record it", f"No scan record of kind {kind} exists. "
            f"Use {_scan_hint(kind)}. A record says a scan ran, not that the code is secure.",
        ))
    summary = "no current, clean scan record: " + "; ".join(parts)
    strength = PARTIAL if failing else NONE
    return CollectorResult(
        name, f"{label}: not recorded" if not failing else f"{label}: recorded, not current",
        GAP, strength, summary, data, links, total, tuple(suggestions),
    )  # fmt: skip


def _rule_result(name: str, outcome: Outcome, args: Mapping[str, Any]) -> CollectorResult:
    rule = outcome.rule
    files = len(outcome.files_read)
    data: dict[str, Any] = {
        "rule": rule.id,
        "kind": rule.kind,
        "result": outcome.result,
        "languages_read": dict(outcome.read),
        "languages_present_but_not_read": dict(outcome.present_unread),
        "files_read": files,
        "files_sample": list(outcome.files_read[:NOT_READ_CAP]),
        "files_not_read": [
            {"file": f, "reason": r} for f, r in outcome.not_read[:NOT_READ_CAP]
        ],
        "files_not_read_total": len(outcome.not_read),
        "blind_spots": rule.blind_spots,
    }  # fmt: skip
    if args:
        data["args"] = dict(args)
    if outcome.notes:
        data["notes"] = list(outcome.notes[:FINDINGS_CAP])
    read = ", ".join(f"{lang} {n}" for lang, n in outcome.read) or "none"
    tail = f"; read: {read}"
    if outcome.present_unread:
        tail += "; present but not readable by this rule: " + ", ".join(
            f"{lang} {n}" for lang, n in outcome.present_unread
        )
    if outcome.not_read:
        tail += f"; {len(outcome.not_read)} file(s) could not be read"
    if outcome.notes:
        tail += "; " + "; ".join(outcome.notes[:3])
    tail += f"; blind spots: {rule.blind_spots}"
    if outcome.result == UNAVAILABLE_RESULT:
        return CollectorResult(name, rule.title, UNAVAILABLE, NONE, outcome.reason + tail, data)
    findings = [f.text() for f in outcome.findings]
    data["findings"] = findings[:FINDINGS_CAP]
    data["findings_total"] = len(findings)
    if outcome.result == EVIDENCE:
        links, total = _links("file", list(outcome.files_read), "read by the rule (a fact)")
        return CollectorResult(
            name, rule.title, OK, PARTIAL,
            f"no violating construct or missing artefact found in {files} file(s)" + tail,
            data, links, total,
        )  # fmt: skip
    assert outcome.result == FINDING
    located = [f for f in outcome.findings if f.file]
    links = tuple(
        Link("file", f"{f.file}:{f.line}" if f.line > 0 else f.file, f.message[:160])
        for f in located[:LINK_CAP]
    )
    suggestions: tuple[Suggestion, ...] = ()
    if rule.remedy:
        suggestions = (_need_input(rule.remedy, "; ".join(findings[:3])),)
    return CollectorResult(
        name, rule.title, GAP, PARTIAL,
        f"{len(findings)} finding(s): {findings[0]}" + tail, data, links, len(located), suggestions,
    )  # fmt: skip


def _run_rule(name: str, facts: ProjectFacts, params: Mapping[str, Any]) -> CollectorResult:
    rule = monitors.get(str(params["rule"]))
    if rule is None:  # the pack validator rejects this; a hand-built mapping can still reach here
        return _unavailable(name, f"no monitor rule named {params['rule']!r}")
    try:
        paths = _repo_files(facts)
    except OSError as exc:
        return _unavailable(name, f"the repository file list could not be read: {exc.strerror}")
    if facts.monitor_files is None:
        facts.monitor_files = FileStore(facts.root)
    args = params.get("args") or {}
    return _rule_result(name, scan_rule(rule, args, facts.root, paths, facts.monitor_files), args)


def source_rule(facts: ProjectFacts, params: Mapping[str, Any]) -> CollectorResult:
    return _run_rule("source_rule", facts, params)


def config_rule(facts: ProjectFacts, params: Mapping[str, Any]) -> CollectorResult:
    return _run_rule("config_rule", facts, params)


def test_rule(facts: ProjectFacts, params: Mapping[str, Any]) -> CollectorResult:
    return _run_rule("test_rule", facts, params)


test_rule.__test__ = False  # type: ignore[attr-defined]  # not a pytest test, whatever imports it


COLLECTORS: dict[str, Collector] = {
    "register_rows": register_rows,
    "gate_configured": gate_configured,
    "coverage_gate": coverage_gate,
    "citations_resolve": citations_resolve,
    "rows_have_tests": rows_have_tests,
    "guards_tested": guards_tested,
    "decision_scan": decision_scan,
    "guards_in_register_scope": guards_in_register_scope,
    "decision_lock_current": decision_lock_current,
    "requirements_file": requirements_file,
    "requirement_links": requirement_links,
    "baseline_current": baseline_current,
    "run_record": run_record,
    "files_present": files_present,
    "pattern_applied": pattern_applied,
    "scan_evidence": scan_evidence,
    "source_rule": source_rule,
    "config_rule": config_rule,
    "test_rule": test_rule,
}


def run_collector(name: str, facts: ProjectFacts, params: Mapping[str, Any]) -> CollectorResult:
    return COLLECTORS[name](facts, params)
