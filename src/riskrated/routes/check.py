"""The route-to-risk gate (`rr check routes`) and the `rr routes map` text.

For every route file in scope (all of them, or those added since `--base-ref`):

- `route-no-security-row`  no security row covers it and it is not in the accepted list
- `route-row-below-gate`   security rows cover it, but all score below `[gate] min_score`, and
                           no recorded reason says that is intended
And for the whole project:

- `route-reference-dead`   a row cites a route file that no longer exists

The gate checks that a human wrote a security row (and a score) for each new route file. It does
not read the route code, so it cannot tell whether the row describes the route's real risk, or
whether the file defines any route at all. It works per file: one security row covers every route
a file defines, today and later, so a file that passes can hold a route nothing tests. The only
per-route signal here is a report-only note (never a gap, never an exit code) for a passing file
whose security rows cite no test at all.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..config import Config
from ..register import Register
from .mapping import RouteMap, build_map, subject_files
from .model import RoutesBaseline, RoutesError, load_baseline
from .settings import RoutesSettings

MAX_LISTED = 6


@dataclass(frozen=True)
class RouteGap:
    code: str
    path: str
    message: str

    def render(self) -> str:
        return f"{self.code}: {self.path}: {self.message}"


@dataclass(frozen=True)
class RoutesCheck:
    scope: str
    route_map: RouteMap
    baseline: RoutesBaseline
    subject: tuple[str, ...]
    gaps: tuple[RouteGap, ...]
    notes: tuple[str, ...]

    @property
    def passed(self) -> bool:
        return not self.gaps


def load_baseline_for(config: Config, settings: RoutesSettings) -> RoutesBaseline:
    path = config.resolve(settings.baseline)
    if settings.baseline_explicit and not path.is_file():
        raise RoutesError(
            f"[routes].baseline {settings.baseline} does not exist; create it with "
            f"`rr routes baseline --reason TEXT` (or remove the key to run without one)"
        )
    return load_baseline(path)


def _ids(rows: list[str]) -> str:
    shown = ", ".join(rows[:MAX_LISTED])
    return shown + (f" and {len(rows) - MAX_LISTED} more" if len(rows) > MAX_LISTED else "")


def evaluate(
    config: Config, settings: RoutesSettings, register: Register, base_ref: str | None = None
) -> RoutesCheck:
    baseline = load_baseline_for(config, settings)
    route_map = build_map(config, settings, register)
    subject, scope = subject_files(config, route_map.files, base_ref)
    accepted = baseline.accepted_paths()
    reasons = baseline.reason_paths()
    gate = config.min_score
    gaps: list[RouteGap] = []
    for path in subject:
        security = route_map.security_rows(path)
        if not security:
            if path in accepted:
                continue
            others = [c.row_id for c in route_map.covers.get(path, [])]
            seen = f" (only non-security rows cover it: {_ids(others)})" if others else ""
            gaps.append(RouteGap(
                "route-no-security-row", path,
                f"no security row covers this route file{seen}. Add a risk row ("
                f"{_how_security(settings)}) whose `implementation:` (or `routes:`) lists it, or, "
                f"if it carries no security risk, "
                f"`rr routes accept {path} --reason TEXT --by NAME`",
            ))
            continue
        if max(c.score for c in security) < gate and path not in reasons:
            rows = ", ".join(f"{c.row_id} (score {c.score})" for c in security[:MAX_LISTED])
            gaps.append(RouteGap(
                "route-row-below-gate", path,
                f"its security row(s) {rows} score below the gate ([gate] min_score = {gate}) "
                f"and no reason is recorded. Raise the score, or record why it is low: "
                f"`rr routes accept {path} --low-score --reason TEXT --by NAME`",
            ))
    for path, citing in sorted(route_map.dead.items()):
        gaps.append(RouteGap(
            "route-reference-dead", path,
            f"cited by {_ids(sorted(citing))} but the file no longer exists; update the row's "
            f"`implementation:` / `routes:` (a deleted route needs its risk re-assessed, not "
            f"just its path removed)",
        ))
    notes = [
        f"baseline entry for {e.path} refers to a file that no longer exists "
        f"(`rr routes accept` it again or edit {settings.baseline})"
        for e in (*baseline.accepted, *baseline.low_score_reasons)
        if not (config.root / e.path).exists()
    ]
    notes.extend(_untested_notes(subject, route_map, register, gate, set(reasons)))
    return RoutesCheck(scope, route_map, baseline, tuple(subject), tuple(gaps), tuple(notes))


def _untested_notes(
    subject: list[str], route_map: RouteMap, register: Register, gate: int, reasons: set[str]
) -> list[str]:
    """A note for mapped route files none of whose security rows cites a test.

    The gate passes such a file, because a row exists; the routes in it are checked by nothing
    the register records. A note only: it cannot say which routes, or whether any are tested by
    a test the rows do not cite. A file the gate already fails (every row scores below `gate`
    and no reason is recorded) is never listed: it is a gap, not a pass."""
    cited = {row.id: bool(row.covering_tests) for row in register.rows}
    bare = [
        path
        for path in subject
        if (security := route_map.security_rows(path))
        and not any(cited.get(c.row_id) for c in security)
        and (max(c.score for c in security) >= gate or path in reasons)
    ]
    if not bare:
        return []
    return [
        f"{len(bare)} route file(s) pass on a security row that cites no test, so the routes in "
        f"{'them' if len(bare) > 1 else 'it'} are not checked by anything the register records "
        f"({_ids(bare)}); the gate works per file, not per route. `rr check coverage` and "
        f"`rr gaps` show rows without tests"
    ]


def _how_security(settings: RoutesSettings) -> str:
    parts: list[str] = []
    if settings.security_domains:
        parts.append("domain " + "/".join(settings.security_domains))
    if settings.security_row_pattern:
        parts.append(f"id matching {settings.security_row_pattern!r}")
    if settings.security_tags:
        parts.append("tag " + "/".join(settings.security_tags))
    return ", ".join(parts)


def render_check(result: RoutesCheck) -> str:
    n = len(result.subject)
    head = f"Route-to-risk check: {n} route file(s) in scope ({result.scope})"
    if result.passed:
        lines = [f"{head}: PASS -- each has a security row at or above the gate (or a recorded "
                 f"acceptance), and no row cites a missing route file."]
    else:
        lines = [f"{head}: FAIL -- {len(result.gaps)} gap(s)"]
    lines.extend(f"  - {gap.render()}" for gap in result.gaps)
    lines.extend(f"  - note: {note}" for note in result.notes)
    lines.append(
        "  (this checks that a security row exists and is scored; it does not read the route "
        "code, so it cannot show the row describes the route's real risk)"
    )
    return "\n".join(lines)


def render_map(result: RoutesCheck, config: Config) -> str:
    route_map = result.route_map
    in_scope = set(result.subject)
    accepted = result.baseline.accepted_paths()
    reasons = result.baseline.reason_paths()
    gate = config.min_score
    table: list[tuple[str, str, str]] = [("route file", "security rows", "status")]
    for path in route_map.files:
        sec = route_map.security_rows(path)
        rows = ", ".join(f"{c.row_id}({c.score})" for c in sec) or "-"
        if not sec:
            status = "UNMAPPED"
            if path in accepted:
                status += f" (accepted: {accepted[path].reason})"
        elif max(c.score for c in sec) < gate:
            status = "BELOW GATE"
            if path in reasons:
                status += f" (reason: {reasons[path].reason})"
        else:
            status = "mapped"
        if path not in in_scope:
            status += " [out of scope]"
        table.append((path, rows, status))
    widths = [max(len(r[i]) for r in table) for i in range(3)]
    lines = [
        f"Route-to-risk map: {len(route_map.files)} route file(s); scope: {result.scope}",
        "",
    ]
    for r in table:
        lines.append("  ".join(c.ljust(w) for c, w in zip(r, widths, strict=True)).rstrip())
    if not route_map.files:
        lines.append("(no file matches [routes].globs)")
    if route_map.dead:
        lines += ["", "Cited route files that no longer exist:"]
        for path, citing in sorted(route_map.dead.items()):
            lines.append(f"  {path}  (cited by {_ids(sorted(citing))})")
    return "\n".join(lines)
