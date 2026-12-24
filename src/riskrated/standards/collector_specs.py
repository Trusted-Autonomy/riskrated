"""The names of the evidence collectors a pack mapping may reference, and their parameters.

Data only, no imports from the rest of riskrated, so the pack validator can check a mapping
without loading the collectors. `riskrated.plan.collectors` implements exactly these names; a test
asserts the two sets are equal.

`source_rule`, `config_rule` and `test_rule` are one collector each for a whole family of monitors:
`params.rule` names a rule registered in `riskrated.standards.monitors` (checked by the pack
validator against that package's light index, not against this file) and `params.args` are that
rule's own arguments.
"""

from __future__ import annotations

# the scan kinds a `scan_evidence` mapping may name (a test asserts this equals
# `riskrated.scans.settings.KINDS`) and how several kinds combine
SCAN_KINDS: tuple[str, ...] = ("sast", "dependency-audit", "secret-scan", "api-fuzz")
SCAN_MATCH: tuple[str, ...] = ("all", "any")

# collector id -> (summary, allowed params, required params)
COLLECTOR_SPECS: dict[str, tuple[str, frozenset[str], frozenset[str]]] = {
    "register_rows": (
        "a risk register is loaded and its rows are rated with a tier",
        frozenset(),
        frozenset(),
    ),
    "gate_configured": (
        "the coverage gate threshold, evidence layers and scoring model are configured",
        frozenset(),
        frozenset(),
    ),
    "coverage_gate": (
        "every register row at or above the gate threshold cites evidence in every layer",
        frozenset(),
        frozenset(),
    ),
    "citations_resolve": (
        "cited tests exist and execute the row's code (needs an `rr map` result)",
        frozenset(),
        frozenset(),
    ),
    "rows_have_tests": (
        "gated rows have discovered tests, not only cited ones (needs an `rr map` result)",
        frozenset(),
        frozenset(),
    ),
    "guards_tested": (
        "guard-shaped decisions are reached by at least one test (needs `rr map` with a lock)",
        frozenset(),
        frozenset(),
    ),
    "decision_scan": (
        "the decision scan ran over the source with no parse failure",
        frozenset(),
        frozenset(),
    ),
    "guards_in_register_scope": (
        "guard-shaped decisions sit inside a register row's implementation",
        frozenset(),
        frozenset(),
    ),
    "decision_lock_current": (
        "a decisions lock exists and matches the scanned decisions",
        frozenset(),
        frozenset(),
    ),
    "requirements_file": (
        "a requirements file is configured and loads",
        frozenset(),
        frozenset(),
    ),
    "requirement_links": (
        "locked decisions cite a requirement the requirements file defines",
        frozenset(),
        frozenset(),
    ),
    "baseline_current": (
        "a control baseline file exists and matches the live gate settings",
        frozenset(),
        frozenset(),
    ),
    "run_record": (
        "a run record exists, is well formed and names the current register and config",
        frozenset(),
        frozenset(),
    ),
    "files_present": (
        "a repository file matching one of the given globs exists (a fact, not an assessment)",
        frozenset({"label", "any_of"}),
        frozenset({"label", "any_of"}),
    ),
    "pattern_applied": (
        "a generated pattern-pack test file (rr pattern apply) is present, untouched since it "
        "was generated, and its fixture stub is wired (a fact about files, not an assessment)",
        frozenset({"pack", "label"}),
        frozenset({"pack"}),
    ),
    "scan_evidence": (
        "a recorded scan (`rr scans record`) of each named kind exists, is current, versioned and "
        "complete, with no findings above the baseline (a scan was recorded; not a verdict on "
        "the code)",
        frozenset({"kinds", "match", "label"}),
        frozenset({"kinds"}),
    ),
    "source_rule": (
        "a named monitor rule scanned over source files (a fact about files, not an assessment)",
        frozenset({"rule", "args"}),
        frozenset({"rule"}),
    ),
    "config_rule": (
        "a named monitor rule scanned over configuration, CI and manifest files (a fact about "
        "files, not an assessment)",
        frozenset({"rule", "args"}),
        frozenset({"rule"}),
    ),
    "test_rule": (
        "a named monitor rule scanned over test files (syntax only: the tests were not run)",
        frozenset({"rule", "args"}),
        frozenset({"rule"}),
    ),
}

# collector id -> the rule kind it runs (see riskrated.standards.monitorkit.model.KINDS)
RULE_COLLECTORS: dict[str, str] = {
    "source_rule": "source",
    "config_rule": "config",
    "test_rule": "test",
}
