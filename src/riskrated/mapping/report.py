"""Render the mapping document as JSON (canonical) and markdown (for people)."""

from __future__ import annotations

import json
from typing import Any

LIST_LIMIT = 60


def dumps(doc: dict[str, Any]) -> str:
    return json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _t(rows: list[list[str]], head: list[str]) -> list[str]:
    out = ["| " + " | ".join(head) + " |", "|" + "|".join("---" for _ in head) + "|"]
    for r in rows:
        out.append("| " + " | ".join(c.replace("|", "\\|").replace("\n", " ") for c in r) + " |")
    return out


def _cap(items: list[Any], limit: int = LIST_LIMIT) -> tuple[list[Any], str]:
    if len(items) <= limit:
        return items, ""
    return items[:limit], f"\n_{len(items) - limit} more in the JSON._\n"


def summary_lines(doc: dict[str, Any]) -> list[str]:
    s = doc["summary"]
    lines = [
        f"tests: {s['tests_total']} pytest, {s['scenarios_total']} scenarios; "
        f"{s['tests_cited_by_a_row']} cited by a row; {s['test_files_uncited']} of "
        f"{s['test_files_total']} test files cited by no row",
        f"static links to a register row: {s['tests_static_link_ge_min']} tests at "
        f">= {doc['options']['min_strength']}, {s['tests_static_link_ge_weak']} at >= weak",
    ]
    if doc["inputs"]["dynamic"]:
        lines.append(
            f"dynamic (line-level, passing tests): {s['tests_dynamic_link']} tests "
            f"executed lines of a row's implementation; run states "
            f"{s['tests_dynamic_state']}"
        )
    lines += [
        f"rows: {s['rows_total']} ({s['rows_gated']} gated); zero discovered tests: "
        f"{s['rows_zero_discovered']} ({s['rows_zero_discovered_gated']} gated); no mappable "
        f"implementation: {s['rows_no_mappable_implementation']}",
        f"citations: {s['citations_total']}; dead {s['citations_dead']}; suspect "
        f"(dynamic {s['citations_suspect_dynamic']}, static {s['citations_suspect_static']})",
        f"uncited tests that reach gated rows (promotion candidates): "
        f"{s['promotion_candidate_tests']} tests in {s['promotion_candidate_files']} files",
        f"unmapped tests: {s['tests_unmapped']}",
    ]
    if s["decisions_total"] or s["decisions_stale_or_unmappable"]:
        lines.append(
            f"decisions: {s['decisions_total']} mapped ({s['decisions_reached_static']} reached "
            f"statically, {s['decisions_reached_dynamic']} dynamically); "
            f"{s['decisions_stale_or_unmappable']} stale or unmappable"
        )
    fails = doc["failures"]
    for k in sorted(fails):
        if fails[k]:
            lines.append(f"FAIL-CLOSED: {len(fails[k])} {k} failure(s); see the report")
    if doc["decision_problems"]:
        lines.append(f"FAIL-CLOSED: {len(doc['decision_problems'])} decision problem(s)")
    return lines


def render_markdown(doc: dict[str, Any]) -> str:
    s = doc["summary"]
    opts = doc["options"]
    out: list[str] = ["# Test mapping (rr map)", ""]
    out += [
        f"> {doc['notice']}",
        "",
        f"Schema `{doc['schema']}` v{doc['schema_version']} ({doc['schema_status']}). "
        f"Discovered = static link >= `{opts['min_strength']}` or, when dynamic mapping ran, "
        "a passing test that executed lines of the row's implementation. Weak and heuristic "
        "links are counted separately and never as discovered.",
        "",
    ]
    inputs = doc["inputs"]
    out += ["## Inputs", ""]
    out += [
        f"- register `{inputs['register']['path']}` sha256 `{inputs['register']['sha256']}`, "
        f"{inputs['register']['rows']} rows, gate score >= {opts['min_score']}"
    ]
    out += [
        f"- source roots: {', '.join(f'`{r}`' for r in inputs['source_roots']) or 'none'}; "
        f"{inputs['routes_indexed']} routes indexed"
    ]
    if inputs["decision_lock"]:
        out += [f"- decisions lock sha256 `{inputs['decision_lock']['sha256']}`"]
    out += [
        f"- dynamic mapping: {'yes' if inputs['dynamic'] else 'no'}"
        + ("; line-level execution only, not MC/DC" if inputs["dynamic"] else "")
    ]
    for w in inputs["warnings"]:
        out += [f"- warning: {w}"]
    out += ["", "## Summary", ""]
    out += _t(
        [[k, json.dumps(v) if isinstance(v, dict) else str(v)] for k, v in s.items()],
        ["measure", "value"],
    )
    out += [""]

    fails = doc["failures"]
    if any(fails.values()) or doc["decision_problems"]:
        out += ["## Fail-closed findings", ""]
        for k in sorted(fails):
            for item in fails[k]:
                text = json.dumps(item, sort_keys=True) if isinstance(item, dict) else item
                out += [f"- **{k}**: {text}"]
        for p in doc["decision_problems"]:
            out += [f"- **decision** `{p['id']}`: {p['reason']}"]
        out += [""]

    rows = doc["rows"]
    zero = [r for r in rows if "zero-discovered-tests" in r["flags"]]
    zero.sort(key=lambda r: (-r["score"], r["id"]))
    out += [
        "## Rows with zero discovered tests",
        "",
        "These rows have no test that reaches their implementation by any trusted evidence. "
        "`cannot-assess` means the row lists no mappable Python implementation, which is a "
        "different problem from having no tests.",
        "",
    ]
    shown, more = _cap(zero, 200)
    out += _t(
        [
            [
                r["id"],
                str(r["score"]),
                "gated" if r["gated"] else "",
                "cannot-assess"
                if "no-mappable-implementation" in r["flags"]
                else (
                    "only weak/heuristic links"
                    if "zero-links-of-any-kind" not in r["flags"]
                    else "no links"
                ),
                str(len(r["citations"])),
                "; ".join(
                    sorted({i["status"] for i in r["implementation"] if i["status"] != "ok"})
                ),
            ]
            for r in shown
        ],
        ["row", "score", "gated", "state", "citations", "implementation problems"],
    )
    out += [more]

    out += ["## Dead citations", ""]
    dead = doc["dead_citations"]
    out += (
        _t([[d["row"], d["entry"], d["reason"]] for d in dead], ["row", "citation", "reason"])
        if dead
        else ["None."]
    )
    out += [""]

    out += [
        "## Suspect citations",
        "",
        "A live citation whose test shows no evidence of reaching the row's implementation. "
        "`suspect-dynamic`: the test passed in the mapping run and executed none of the row's "
        "lines. `suspect-static`: no static link, not verified dynamically. These are "
        "questions for a human, not findings of fault.",
        "",
    ]
    sus = doc["suspect_citations"]
    shown, more = _cap(sus, 200)
    out += (
        _t(
            [[x["row"], str(x["score"]), x["citation"], x["verdict"]] for x in shown],
            ["row", "score", "citation", "verdict"],
        )
        if sus
        else ["None."]
    )
    out += [more]

    out += ["## Cited vs discovered (gated rows)", ""]
    gated = sorted((r for r in rows if r["gated"]), key=lambda r: (-r["score"], r["id"]))
    out += _t(
        [
            [
                r["id"],
                str(r["score"]),
                str(len(r["cited_tests"])),
                str(r["discovered"]["static_total"]),
                str(r["discovered"]["dynamic_total"]),
                str(r["delta"]["confirmed_total"]),
                str(r["delta"]["discovered_not_cited_total"]),
                str(len(r["delta"]["cited_not_discovered"])),
            ]
            for r in gated
        ],
        [
            "row",
            "score",
            "cited tests",
            "static",
            "dynamic",
            "cited and discovered",
            "discovered, not cited",
            "cited, not discovered",
        ],
    )
    out += [""]

    lv = doc["layer_view"]
    out += [
        "## Layer-aware view (gated rows)",
        "",
        "State per required layer: `cited-and-supported` (a cited test is confirmed), "
        "`cited-unsupported` (cited, but no evidence), `discovered-only` (evidence exists "
        "but no citation), `none`. Validation scenarios are mapped statically only.",
        "",
    ]
    head = ["row", "score"] + [str(n) for n in lv["layers"]]
    out += _t(
        [
            [r["row"], str(r["score"])]
            + [
                f"{r['layers'][n]['state']} (cited {r['layers'][n]['cited_live']}, "
                f"discovered {r['layers'][n]['discovered']})"
                for n in lv["layers"]
            ]
            for r in sorted(lv["rows"], key=lambda r: (-r["score"], r["row"]))
        ],
        head,
    )
    out += [""]

    out += [
        "## Tests that reach gated rows but are cited by no row",
        "",
        "Candidates to promote into the audit suite. `rr map --suggest` turns them into a "
        "reviewable patch; nothing is applied automatically.",
        "",
    ]
    promo = doc["promotion_candidates"]
    shown, more = _cap(promo, LIST_LIMIT)
    out += (
        _t(
            [
                [
                    p["test"],
                    str(p["max_score"]),
                    ", ".join(p["rows"][:6])
                    + (f" (+{len(p['rows']) - 6})" if len(p["rows"]) > 6 else ""),
                ]
                for p in shown
            ],
            ["test", "max score", "rows"],
        )
        if promo
        else ["None."]
    )
    out += [more]

    out += [
        "## Unmapped tests",
        "",
        f"{len(doc['unmapped_tests'])} tests have no link of any trusted kind to any row.",
        "",
    ]
    shown, more = _cap(doc["unmapped_tests"], LIST_LIMIT)
    out += [f"- `{u['id']}`" for u in shown] + [more]

    if doc["decisions"]:
        out += ["", "## Decisions", ""]
        dd = sorted(
            doc["decisions"],
            key=lambda d: (
                d["static_tests_total"] + d["dynamic_reached_by_passing_tests"],
                d["id"],
            ),
        )
        shown, more = _cap(dd, 80)
        out += _t(
            [
                [
                    d["id"],
                    str(d["static_tests_total"]),
                    str(d["dynamic_reached_by_passing_tests"]),
                    ", ".join(d["rows"][:4]),
                ]
                for d in shown
            ],
            ["decision", "static tests", "dynamic tests", "rows"],
        )
        out += [
            more,
            "",
            "A dynamic decision link means the statement holding the decision ran; it says "
            "nothing about which condition values occurred. Use `rr trace` for that.",
        ]
    return "\n".join(out).rstrip() + "\n"
