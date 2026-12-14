"""Coverage gate and traceability gate (ports of the first adopter's old in-repo scripts).

Behavior is identical to the old scripts on well-formed input: same rows gated, same problem
strings in the same order, same exit codes, same printed text. Intentional differences are
limited to input the old code mishandled (see docs/how-it-checks-coverage.md).

What the gates prove and do not prove:

- Coverage gate: PRESENCE. Every row scoring >= `min_score` cites at least one entry per layer
  prefix. It does not say the cited test is any good, or that it passed. When the run record
  shows a cited layer was not executed (a manifest layer), the PASS line says so, and
  `require_executed` makes that a failure.
- Traceability gate: every citation resolves to a test or scenario that exists right now.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

from .bands import gated_band_label
from .config import Config, Layer
from .register import Row
from .resolvers import SCAN_RESOLVER_KEY, Dead, EvidenceResolver


@dataclass(frozen=True)
class CoverageResult:
    problems: tuple[str, ...]
    gated_rows: int
    # Layers a gated row cites whose suite was not executed by `rr run` (run status `not-run`,
    # for example a `kind = "manifest"` layer) or that have no run record. The gate checks that
    # a citation exists; for these layers nothing checked that the cited test passed.
    not_executed: tuple[str, ...] = ()

    @property
    def passed(self) -> bool:
        return not self.problems


def coverage_failures(
    rows: tuple[Row, ...], layers: tuple[Layer, ...], min_score: int
) -> tuple[list[tuple[Row, str]], int]:
    """(failing row, problem line) pairs in register order, and the number of gated rows.

    Callers that need the row behind a problem take it from here rather than parsing the
    problem text (a row id may contain a space)."""
    failures: list[tuple[Row, str]] = []
    gated = 0
    for row in rows:
        if row.score < min_score:
            continue
        gated += 1
        missing = [
            f"{layer.name} ({layer.prefix})"
            for layer in layers
            if not any(layer.cites(entry) for entry in row.covering_tests)
        ]
        if missing:
            failures.append((
                row, f"{row.id} (score {row.score}): missing {', '.join(missing)} coverage"
            ))
    return failures, gated


def unexecuted_layers(
    rows: tuple[Row, ...],
    layers: tuple[Layer, ...],
    min_score: int,
    layer_status: Mapping[str, str],
) -> tuple[str, ...]:
    """Names of the layers some gated row cites that were not executed: the run record says
    `not-run` for them, or has no entry (no run record). Layer order."""
    gated = [row for row in rows if row.score >= min_score]
    return tuple(
        layer.name
        for layer in layers
        if layer_status.get(layer.name, "not-run") == "not-run"
        and any(layer.cites(e) for row in gated for e in row.covering_tests)
    )


def check_coverage(
    rows: tuple[Row, ...],
    layers: tuple[Layer, ...],
    min_score: int,
    layer_status: Mapping[str, str] | None = None,
    *,
    require_executed: bool = False,
) -> CoverageResult:
    """`layer_status` is layer name -> run status from the run record ({} when there is none);
    None means the caller has no run information and nothing is said about execution.
    `require_executed` turns every cited-but-not-executed layer into a problem."""
    failures, gated = coverage_failures(rows, layers, min_score)
    problems = [problem for _, problem in failures]
    not_executed: tuple[str, ...] = ()
    if layer_status is not None:
        not_executed = unexecuted_layers(rows, layers, min_score, layer_status)
        if require_executed:
            problems += [
                f"{name}: cited by gated rows but not executed (run status "
                f"{layer_status.get(name, 'missing: no run record')}); `require_executed` "
                f"needs a run that executed it"
                for name in not_executed
            ]
    return CoverageResult(tuple(problems), gated, not_executed)


def render_coverage(result: CoverageResult, config: Config) -> str:
    """The text the old coverage script printed (without the final newline)."""
    if result.passed and result.not_executed:
        return (
            f"V&V coverage gate: PASS (listed, not executed: {', '.join(result.not_executed)}) "
            f"-- every {gated_band_label(config.min_score)} risk cites a test in each required "
            f"layer."
        )
    if result.passed:
        names = " and ".join(layer.name for layer in config.layers)
        return (
            f"V&V coverage gate: PASS -- every {gated_band_label(config.min_score)} risk has "
            f"{names} coverage."
        )
    return "\n".join(
        ["V&V coverage gate: FAIL", *(f"  - {line}" for line in result.problems)]
    )


@dataclass(frozen=True)
class TraceResult:
    row_count: int
    counts: tuple[str, ...]
    dead: tuple[str, ...]
    unscoped: tuple[str, ...]
    warnings: tuple[str, ...] = field(default=())

    @property
    def passed(self) -> bool:
        return not self.dead


def _count_phrase(resolver: EvidenceResolver) -> str:
    layer = resolver.layer
    n = resolver.known_count()
    if resolver.layer_kind == "pytest":
        return f"{n} collected {layer.word} tests"
    return f"{n} {layer.word} scenarios"


def _scan_phrase(resolver: EvidenceResolver) -> str:
    return f"{resolver.known_count()} scan records"


def check_trace(
    rows: tuple[Row, ...], layers: tuple[Layer, ...], resolvers: Mapping[str, EvidenceResolver]
) -> TraceResult:
    for resolver in resolvers.values():
        resolver.prepare()

    scan_resolver = resolvers.get(SCAN_RESOLVER_KEY)
    prefixes = [repr(layer.prefix) for layer in layers]
    if scan_resolver is not None:
        prefixes.append(repr(scan_resolver.layer.prefix))
    prefixes_text = " or ".join(prefixes)
    dead: list[str] = []
    cited: dict[str, list[str]] = {layer.name: [] for layer in layers}
    for row in rows:
        for entry in row.covering_tests:
            if scan_resolver is not None and entry.startswith(scan_resolver.layer.prefix):
                outcome = scan_resolver.resolve(entry)
                if isinstance(outcome, Dead):
                    dead.append(f"{row.id}: {outcome.reason}")
                continue
            layer = next((lay for lay in layers if entry.startswith(lay.prefix)), None)
            if layer is None:
                dead.append(
                    f"{row.id}: covering_tests entry {entry!r} doesn't start with "
                    f"{prefixes_text} -- can't validate it"
                )
                continue
            cited[layer.name].append(entry)
            outcome = resolvers[layer.name].resolve(entry)
            if isinstance(outcome, Dead):
                dead.append(f"{row.id}: {outcome.reason}")

    unscoped: set[str] = set()
    for layer in layers:
        unscoped.update(resolvers[layer.name].unscoped(cited[layer.name]))

    return TraceResult(
        row_count=len(rows),
        counts=(
            *(_count_phrase(resolvers[layer.name]) for layer in layers),
            *((_scan_phrase(scan_resolver),) if scan_resolver is not None else ()),
        ),
        dead=tuple(dead),
        unscoped=tuple(sorted(unscoped)),
        warnings=tuple(w for r in resolvers.values() for w in r.warnings),
    )


def render_trace(result: TraceResult) -> str:
    """The text the old `python -m vv.check_traceability` printed (without the final newline)."""
    lines = [
        f"V&V traceability check: {result.row_count} risk-register rows, "
        f"{', '.join(result.counts)}",
        "",
    ]
    if result.dead:
        lines.append(
            f"DEAD REFERENCES ({len(result.dead)}) -- "
            "the register cites evidence that doesn't exist:"
        )
        lines.extend(f"  - {problem}" for problem in result.dead)
    else:
        lines.append(
            "No dead references -- every covering_tests citation resolves to a real, "
            "currently-collectible test or registered scenario."
        )
    lines.append("")
    lines.append(
        f"Unscoped test files ({len(result.unscoped)}) -- exist, collect real tests, "
        f"cited by no risk-register row (informational, not a failure):"
    )
    lines.extend(f"  - {name}" for name in result.unscoped)
    return "\n".join(lines)


def render_trace_summary(result: TraceResult) -> str:
    """The shorter block the old matrix generator embedded (no header, no commentary)."""
    lines = [f"{result.row_count} risk-register rows, {', '.join(result.counts)}", ""]
    if result.dead:
        lines.append(f"DEAD REFERENCES ({len(result.dead)}):")
        lines.extend(f"  - {problem}" for problem in result.dead)
    else:
        lines.append("No dead references.")
    lines.append("")
    lines.append(f"Unscoped test files ({len(result.unscoped)}, informational):")
    lines.extend(f"  - {name}" for name in result.unscoped)
    return "\n".join(lines)
