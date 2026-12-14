"""Report generators: the compliance report and the traceability matrix.

Ports of generate_compliance_report.py and generate_traceability_matrix.py. The prose is
template data (see template.py); the numbers, tables and evidence blocks come from the
register and from re-running the layers' commands at generation time.

New over the old generators: every report records the git SHA, the riskrated version, the
SHA-256 of riskrated.toml and the SHA-256 of the register, and says whether its evidence was
re-run (`--skip-tests` reports are labelled NON-EVIDENTIAL).

The run-evidence parts (timestamp, pytest output, durations) legitimately differ between
runs; everything else is a deterministic function of the register, config and checkout.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import __version__
from .bands import BAND_RANGE_LABELS, BANDS, band_for_score, gated_band_label
from .ci import GitInfo
from .config import Config, Layer
from .gates import (
    check_coverage,
    check_trace,
    coverage_failures,
    render_coverage,
    render_trace,
    render_trace_summary,
)
from .provisional import trial_banner
from .register import Register, Row
from .resolvers import EvidenceResolver, RunResult
from .scans.report import scan_report_block
from .template import load_template, render_template

SKIPPED = "(skipped -- --skip-tests passed)"
NON_EVIDENTIAL = (
    "**NON-EVIDENTIAL -- generated with --skip-tests: the suites and gates were NOT re-run**"
)
EVIDENTIAL = "Suites and gates re-run at generation time"

_PROVENANCE = frozenset({
    "tool_version", "git_sha", "config_sha256", "register_sha256", "evidence_status",
})
REPORT_REQUIRED = _PROVENANCE | frozenset({
    "findings", "pytest_evidence", "coverage_evidence", "traceability_evidence",
    "functional_evidence",
})
MATRIX_REQUIRED = _PROVENANCE | frozenset({"matrix_sections", "traceability_block"})

_STATUS_LABELS = {
    "covered": "CLOSED",
    "partial": "OPEN (partial mitigation)",
    "unmitigated": "OPEN (unmitigated)",
    "time-bomb": "OPEN (dormant -- see detail)",
}
# A `covered` row whose cited layer was not executed is not "closed": a test is named, nothing ran.
COVERED_NOT_EXECUTED = "covered (cited, not executed)"
DEFAULT_TITLE = "Risk-register coverage report"
LEGACY_TITLE = "V&V Compliance Audit Report"


def _mark_trial(text: str, register: Register) -> str:
    """A document made under `rr --provisional` starts with the PROVISIONAL RUN line."""
    banner = trial_banner(register.trial)
    return text if banner is None else f"> **{banner}**\n\n{text}"


def status_label(status: str | None, executed: bool = True) -> str:
    key = status or ""
    if key == "covered" and not executed:
        return COVERED_NOT_EXECUTED
    return _STATUS_LABELS.get(key, key.upper())


def _is_executed(row: Row, layers: tuple[Layer, ...], layer_status: Mapping[str, str]) -> bool:
    """False when the row cites a layer whose suite was not executed (run status `not-run` or no
    run record): the citation is listed, nothing ran it."""
    return not any(
        layer_status.get(layer.name, "not-run") == "not-run" and _entries(row, layer)
        for layer in layers
    )


def _entries(row: Row, layer: Layer) -> list[str]:
    entries = [e[len(layer.prefix):] for e in row.covering_tests if e.startswith(layer.prefix)]
    # citations the layer also accepts (`[scans] satisfies_layer`) are shown whole, so a reader
    # sees `scan:bandit` and not a bare `bandit`
    entries += [
        e for e in row.covering_tests
        if any(e.startswith(extra) for extra in layer.also_accepts)
    ]
    return entries


def _tree_state(git: GitInfo) -> str:
    if not git.known:
        return "Unknown -- not a git checkout"
    return "**DIRTY -- uncommitted changes present**" if git.dirty else "Clean"


def _cell(entries: Sequence[str]) -> str:
    return "<br>".join(f"`{e}`" for e in entries) if entries else "*none*"


@dataclass(frozen=True)
class Evidence:
    """What was run at generation time. All fields are None-ish when --skip-tests."""

    results: list[RunResult]
    coverage_exit: int | None
    coverage_text: str
    trace_exit: int | None
    trace_text: str
    trace_summary: str
    layer_status: Mapping[str, str]
    not_executed: tuple[str, ...]


@dataclass(frozen=True)
class Generated:
    text: str
    results: list[RunResult]


def collect_evidence(
    config: Config, register: Register, resolvers: dict[str, EvidenceResolver]
) -> Evidence:
    """Re-run every layer's suite and both gates (the old report did the same via subprocess)."""
    results = [resolvers[layer.name].run([]) for layer in config.layers]
    layer_status = {r.layer: r.status for r in results}
    coverage = check_coverage(
        register.rows, config.layers, config.min_score, layer_status,
        require_executed=config.require_executed,
    )
    trace = check_trace(register.rows, config.layers, resolvers)
    return Evidence(
        results=results,
        coverage_exit=0 if coverage.passed else 1,
        coverage_text=render_coverage(coverage, config),
        trace_exit=0 if trace.passed else 1,
        trace_text=render_trace(trace),
        trace_summary=render_trace_summary(trace),
        layer_status=layer_status,
        not_executed=coverage.not_executed,
    )


# --------------------------------------------------------------------------------------
# compliance report


def _documented_exception_reason(row: Row, markers: tuple[str, ...]) -> str | None:
    """Text of the latest mitigation note that explains a gate failure on purpose, if any."""
    for mitigation in reversed(row.mitigations):
        if any(marker in mitigation for marker in markers):
            return mitigation.strip()
    return None


def _finding_row(row: Row, layers: tuple[Layer, ...], layer_status: Mapping[str, str]) -> str:
    mitigation_cell = "<br><br>".join(m.strip() for m in row.mitigations) if row.mitigations \
        else "*none*"
    lines = [
        f"### {row.id} -- {row.domain}",
        "",
        f"**Description:** {row.description.strip()}",
        "",
        "| Likelihood | Impact | Score | Band | Status |",
        "|---|---|---|---|---|",
        f"| {row.likelihood} | {row.impact} | {row.score} | "
        f"{band_for_score(row.score)} | "
        f"{status_label(row.status, _is_executed(row, layers, layer_status))} |",
        "",
    ]
    for layer in layers:
        lines += [
            f"**{layer.name.capitalize()} (V) -- {layer.description}:**",
            "",
            _cell(_entries(row, layer)),
            "",
        ]
    lines += ["**Mitigation history:**", "", mitigation_cell, ""]
    return "\n".join(lines)


def _both(layers: tuple[Layer, ...]) -> str:
    names = " and ".join(layer.name for layer in layers)
    if len(layers) == 1:
        return names
    return f"both {names}" if len(layers) == 2 else f"every one of {names}"


def _coverage_block(
    config: Config, register: Register, domains: list[str] | None, evidence: Evidence | None
) -> str:
    if evidence is None:
        return SKIPPED
    all_rows = register.rows
    failures, _ = coverage_failures(all_rows, config.layers, config.min_score)
    scoped = [(row, p) for row, p in failures if not domains or row.domain in domains]
    exception_lines: list[str] = []
    unexplained: list[str] = []
    for row, problem in scoped:
        risk_id = row.id
        reason = _documented_exception_reason(row, config.exception_markers)
        if reason:
            exception_lines.append(f"- **{risk_id}** (documented exception): {reason}")
        else:
            unexplained.append(risk_id)
            exception_lines.append(
                f"- **{risk_id}**: {problem} -- **no documented exception found; ACTION REQUIRED**"
            )
    layers_both = _both(config.layers)
    lines = [
        f"Run at report-generation time (this run). Exit code: `{evidence.coverage_exit}` "
        "(0 = every gated risk covered in "
        f"{'both layers' if len(config.layers) == 2 else 'all layers'}).",
        "",
        f"```\n{evidence.coverage_text}\n```",
        "",
    ]
    if domains:
        lines.append(
            f"Full-register gate result shown above. Filtered to this report's scope "
            f"({', '.join(domains)}): {len(scoped)} gated risk(s) in scope "
            f"currently fail the check."
        )
        lines.append("")
    if not scoped:
        label = "/".join(reversed(gated_band_label(config.min_score).split("/")))
        lines.append(f"Every {label} risk in scope has {layers_both} coverage.")
        if evidence.not_executed:
            lines.append(
                f"Coverage means a test is cited in each layer. Layers listed, not executed by "
                f"`rr run`: {', '.join(evidence.not_executed)}. Rows that cite them are labelled "
                f"`{COVERED_NOT_EXECUTED}`, not closed."
            )
    else:
        lines.append(
            f"{len(scoped)} gated risk(s) in scope currently fail this check. Each "
            f"is reviewed below against the register's own documented mitigation notes -- a "
            f"failure here is only an accepted exception if the register explicitly records why; "
            f"anything else is flagged as requiring action, not silently waved through."
        )
        lines.append("")
        lines.extend(exception_lines)
        if unexplained:
            lines.append("")
            lines.append(
                f"**{len(unexplained)} gap(s) have no documented exception and require "
                f"follow-up:** {', '.join(unexplained)}."
            )
    return "\n".join(lines)


def _scan_section(config: Config, register: Register, now: datetime) -> str:
    """Scan-evidence gaps (stale and expired scans included); empty unless `[scans]` is set."""
    if config.scans is None:
        return ""
    return "\n\n" + scan_report_block(config, register, now)


def _pytest_block(evidence: Evidence | None, config: Config) -> str:
    if evidence is None:
        return SKIPPED
    for layer, result in zip(config.layers, evidence.results, strict=True):
        if layer.kind == "pytest":
            return "\n".join([
                f"Run at report-generation time (this run). Exit code: `{result.exit_code}`.",
                "",
                f"```\n{result.summary}\n```",
                "",
                f"Wall-clock duration: {result.elapsed_s:.1f}s.",
            ])
    return "No pytest layer is configured."


def _trace_block(evidence: Evidence | None) -> str:
    if evidence is None:
        return SKIPPED
    return (
        f"Run at report-generation time (this run). Exit code: `{evidence.trace_exit}` "
        f"(0 = no dead references; unscoped-file reporting never fails this check).\n\n"
        f"```\n{evidence.trace_text}\n```"
    )


def scenario_results_block(config: Config) -> str:
    """Latest out-of-band scenario results (JSON list of {passed, expected_fail_task})."""
    layer = next((lay for lay in config.layers if lay.results_dir), None)
    if layer is None or layer.results_dir is None:
        return "No scenario results directory is configured (`results_dir` on a layer)."
    directory = config.layer_cwd(layer) / layer.results_dir
    reports = sorted(directory.glob("*.json"), key=lambda p: p.stat().st_mtime) \
        if directory.is_dir() else []
    if not reports:
        return f"No scenario results JSON found in `{layer.results_dir}/`."
    latest = reports[-1]
    try:
        results: list[dict[str, Any]] = json.loads(latest.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return f"Latest scenario results `{latest.name}` is unreadable: {exc}"
    total = len(results)
    passed = sum(1 for r in results if r.get("passed"))
    expected_fail = sum(1 for r in results if r.get("expected_fail_task"))
    unexpected_fail = total - passed - expected_fail
    mtime = datetime.fromtimestamp(latest.stat().st_mtime, tz=UTC)
    return "\n".join([
        f"Most recent scenario results: **{mtime.strftime('%Y-%m-%d %H:%M:%S UTC')}** "
        f"(`{latest.name}`)",
        "",
        f"{total} scenarios: {passed} passed, {expected_fail} expected-fail (tracked, "
        f"not counted as a failure), {unexpected_fail} unexpected failure(s).",
    ])


def _report_kind(domains: list[str] | None, legacy: bool) -> str:
    kind = "audit" if legacy else "report"
    if domains:
        return f"{kind} (domain: {', '.join(domains)})"
    return "compliance audit" if legacy else "report"


def generate_report(
    config: Config,
    register: Register,
    resolvers: dict[str, EvidenceResolver],
    git: GitInfo,
    *,
    report_version: str,
    skip_tests: bool,
    domains: list[str] | None = None,
    title: str | None = None,
    scope_note: str | None = None,
    now: datetime | None = None,
    layer_status: Mapping[str, str] | None = None,
    legacy_title: bool = False,
) -> Generated:
    """`layer_status` (layer name -> run status from the run record) says what ran when the suites
    are not re-run here (`--skip-tests`); with evidence the statuses are those of this run."""
    all_rows = register.rows
    rows = tuple(r for r in all_rows if r.domain in domains) if domains else all_rows
    evidence = None if skip_tests else collect_evidence(config, register, resolvers)
    generated_at = now or datetime.now(UTC)
    status = dict(evidence.layer_status) if evidence else dict(layer_status or {})

    counts_by_band = {name: 0 for name, _, _ in BANDS}
    counts_by_label: dict[str, int] = {}
    for row in rows:
        counts_by_band[band_for_score(row.score)] += 1
        label = status_label(row.status, _is_executed(row, config.layers, status))
        counts_by_label[label] = counts_by_label.get(label, 0) + 1
    gated_rows = [r for r in rows if r.score >= config.min_score]
    gated_closed = sum(1 for r in gated_rows if all(_entries(r, lay) for lay in config.layers))

    findings: list[str] = []
    for band_name, low, high in BANDS:
        band_rows = sorted(
            (r for r in rows if low <= r.score <= high), key=lambda r: r.score, reverse=True
        )
        if not band_rows:
            continue
        findings.append(f"## {band_name} ({BAND_RANGE_LABELS[band_name]})")
        findings.append("")
        findings.extend(_finding_row(row, config.layers, status) for row in band_rows)

    values = {
        "project_name": config.project_name,
        "doc_title": title or (LEGACY_TITLE if legacy_title else DEFAULT_TITLE),
        "report_version": report_version,
        "report_kind": _report_kind(domains, legacy_title),
        "run_timestamp": generated_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "assessed_commit": git.short_sha or "unknown",
        "branch": git.branch or "unknown",
        "tree_state": _tree_state(git),
        "register_path": config.register_path,
        "generator": "`rr report`",
        "tool_version": __version__,
        "git_sha": git.sha or "unknown",
        "config_sha256": config.sha256,
        "register_sha256": register.sha256,
        "evidence_status": EVIDENTIAL if evidence else NON_EVIDENTIAL,
        "row_count": str(len(rows)),
        "closed_count": str(sum(1 for r in rows if r.status == "covered")),
        "gated_closed": str(gated_closed),
        "gated_count": str(len(gated_rows)),
        "band_rows": "\n".join(f"| {name} | {counts_by_band[name]} |" for name, _, _ in BANDS),
        "status_rows": "\n".join(
            f"| {label} | {count} |" for label, count in sorted(counts_by_label.items())
        ),
        "scope_note_block": f"\n\n{scope_note}" if scope_note else "",
        "pytest_evidence": _pytest_block(evidence, config),
        "coverage_evidence": _coverage_block(config, register, domains, evidence)
        + _scan_section(config, register, generated_at),
        "traceability_evidence": SKIPPED if evidence is None else _trace_block(evidence),
        "functional_evidence": scenario_results_block(config),
        "findings": "\n".join(findings),
    }
    text, origin = load_template(
        config.config_relative(config.report_template) if config.report_template else None,
        "report-default.md",
    )
    rendered = _mark_trial(
        render_template(text, values, required=REPORT_REQUIRED, origin=origin), register
    )
    return Generated(rendered, evidence.results if evidence else [])


# --------------------------------------------------------------------------------------
# traceability matrix


def _requirement_statement(row: Row) -> str:
    return f"The system SHALL prevent: {row.description.strip()}"


def _matrix_sections(
    config: Config, rows: tuple[Row, ...], layer_status: Mapping[str, str]
) -> str:
    by_domain: dict[str, list[Row]] = {}
    for row in rows:
        by_domain.setdefault(row.domain or "?", []).append(row)
    order = [d for d in config.domains if d in by_domain]
    order += [d for d in by_domain if d not in config.domains]
    columns = [f"{layer.name.capitalize()} (V)" for layer in config.layers]
    header = "| Requirement | Architecture | Implementation | " + " | ".join(columns) \
        + " | Band | Status |"
    sep = "|" + "|".join(["---"] * (5 + len(config.layers))) + "|"
    lines: list[str] = []
    for domain in order:
        domain_rows = sorted(by_domain[domain], key=lambda r: r.score, reverse=True)
        label = config.domains.get(domain, domain)
        lines += [f"### {domain} -- {label}", "", header, sep]
        for row in domain_rows:
            impl = "<br>".join(f"`{i}`" for i in row.implementation) if row.implementation \
                else "*(not recorded)*"
            statement = _requirement_statement(row).replace("|", "\\|")
            arch = (row.architecture or "*(not recorded)*").replace("|", "\\|")
            cells = " | ".join(_cell(_entries(row, layer)) for layer in config.layers)
            lines.append(
                f"| **{row.id}**: {statement} | {arch} | {impl} | {cells} | "
                f"{band_for_score(row.score)} | "
                f"{status_label(row.status, _is_executed(row, config.layers, layer_status))} |"
            )
        lines.append("")
    return "\n".join(lines)


def generate_matrix(
    config: Config,
    register: Register,
    resolvers: dict[str, EvidenceResolver],
    git: GitInfo,
    *,
    report_version: str,
    skip_tests: bool,
    now: datetime | None = None,
    layer_status: Mapping[str, str] | None = None,
) -> str:
    """`layer_status` is layer name -> run status from the run record ({} when there is none)."""
    rows = register.rows
    status = layer_status or {}
    generated_at = now or datetime.now(UTC)
    summary = SKIPPED
    trace_exit: int | None = None
    if not skip_tests:
        trace = check_trace(rows, config.layers, resolvers)
        trace_exit = 0 if trace.passed else 1
        summary = render_trace_summary(trace)
    missing_arch = [r.id for r in rows if not r.architecture]
    missing_impl = [r.id for r in rows if not r.implementation]
    if missing_arch or missing_impl:
        note = (
            f"**{len(missing_arch)} missing an architecture label, {len(missing_impl)} missing "
            f"an implementation reference** -- these render as `(not recorded)` below rather "
            f"than being silently dropped from the matrix."
        )
    else:
        note = (
            "Every requirement has both an architecture label and an implementation "
            "reference recorded."
        )
    unexecuted = [
        layer.name for layer in config.layers
        if status.get(layer.name, "not-run") == "not-run"
        and any(_entries(r, layer) for r in rows)
    ]
    unexecuted_note = (
        f"\n**Layers listed, not executed by `rr run` (per the run record): "
        f"{', '.join(unexecuted)}.** Rows that cite them show `{COVERED_NOT_EXECUTED}` "
        f"instead of a closed status."
        if unexecuted else ""
    )
    traceability_block = (
        SKIPPED
        if skip_tests
        else (
            f"Run at report-generation time (this run). Exit code: `{trace_exit}` "
            f"(0 = no dead references).\n\n```\n{summary}\n```"
        )
    )
    values = {
        "project_name": config.project_name,
        "report_version": report_version,
        "run_timestamp": generated_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "assessed_commit": git.short_sha or "unknown",
        "branch": git.branch or "unknown",
        "tree_state": _tree_state(git),
        "register_path": config.register_path,
        "generator": "`rr matrix`",
        "tool_version": __version__,
        "git_sha": git.sha or "unknown",
        "config_sha256": config.sha256,
        "register_sha256": register.sha256,
        "evidence_status": NON_EVIDENTIAL if skip_tests else EVIDENTIAL,
        "matrix_self_coverage": f"{len(rows)} requirements. \n{note}{unexecuted_note}",
        "traceability_block": traceability_block,
        "matrix_sections": _matrix_sections(config, rows, status),
    }
    text, origin = load_template(
        config.config_relative(config.matrix_template) if config.matrix_template else None,
        "matrix-default.md",
    )
    return _mark_trial(
        render_template(text, values, required=MATRIX_REQUIRED, origin=origin), register
    )


def output_path(config: Config, slug: str, now: datetime | None = None) -> Path:
    day = (now or datetime.now(UTC)).strftime("%Y-%m-%d")
    return config.resolve(config.out_dir) / f"{slug}-{day}.md"
