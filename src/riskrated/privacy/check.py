"""Personal-data checks over the data map's `privacy:` section, the same for every regime.

The code iterates the *concepts* a regime profile enables and their parameters; it never names a
law. A concept the profile lacks is not applicable and its checks are skipped. With several
regimes the rules run once per regime and the problems are the union: an identical problem is
printed once with the regimes it applies to.

Rules (all over declared facts; none can know whether a declaration is true):

regime-neutral
* every data-map system has a privacy label once a `privacy:` section exists;
* `personal_data: unknown` is a gap, so it fails;
* `personal_data: no` with special categories or purposes set contradicts itself;
* `personal_data: no` while the candidate finder lists names that look personal inside that
  system's `paths` (only when a source root is given; the finder reads names, never values, so a
  clean result is not a pass);

per regime, for each system that says `yes`
* purposes and region are recorded; `legal_basis_ref` when the regime has `legal_basis`;
  `retention_days` when it has `retention_limit`;
* each special category is in the regime's list; `assessment_ref` when special categories are set
  and `impact_assessment.required_for` names `special_categories`;
* the system's region is inside `allowed_regions`, or `transfer_ref` records why not;
* for every right in the regime's list the system names a register row, or says
  `{not_applicable: ref}`; a named row must exist, name the system in `data_systems` and have at
  least one covering test;
* every personal-data system records where the data goes: `locations` (a table, a log stream, a
  cache, a backup). Per location: its `paths` exist (when a source root is given); a log, cache,
  queue, backup, search index or analytics store declares its own `retention_days`, never longer
  than the system's; a location's own `region` follows the same region rule; when the system's
  erasure right names a row, every location names an erasure row (which names the system and
  `<system>/<location id>` in `data_systems` and `data_locations`, and has a covering test) or
  `{not_applicable: ref}`; every register row `data_locations` entry names a declared location;
  `personal_data: no` with locations contradicts itself;

per regime, for each flow from a `yes` system to a vendor
* the vendor has `processor_agreement_ref` (regime has `processor_agreement`);
* the flow purpose is one of the system's declared purposes (`purpose_limitation`);
* the vendor's `terms.region` is inside `allowed_regions`, or the system has `transfer_ref`
  (`cross_border_transfer`); no `allowed_regions` list at all is itself a problem.

Notes (never fail): the clause refs each failing rule relates to, and the concepts with no
machine check (judgment).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from ..datamap.model import DataMap
from ..register import Row
from .concepts import KNOWN_RIGHTS, OWN_RETENTION_KINDS
from .finder import FinderError, find_candidates
from .model import Privacy, PrivacySystem, RightDecl
from .regimes import Regime

# concepts with a machine check in this module; the others are listed as judgment notes
_CHECKED = {
    "legal_basis", "purpose_limitation", "retention_limit", "processor_agreement",
    "cross_border_transfer", "impact_assessment", "special_categories", "rights",
    "records_of_processing",
}


@dataclass(frozen=True)
class PrivacyResult:
    problems: tuple[str, ...]
    notes: tuple[str, ...]
    summary: str


@dataclass(frozen=True)
class _Finding:
    concept: str | None  # the concept whose rule failed; None for regime-neutral rules
    message: str


def _finder_findings(
    data_map: DataMap, labels: dict[str, PrivacySystem], root: Path
) -> list[_Finding]:
    out: list[_Finding] = []
    for declared in data_map.systems:
        label = labels.get(declared.id)
        if label is None or label.personal_data != "no":
            continue
        try:
            report = find_candidates(
                root, include=declared.paths, exclude=data_map.exclude_paths
            )
        except FinderError as error:
            out.append(_Finding(
                None, f"system {declared.id}: the candidate finder could not run: {error}"
            ))
            continue
        if report.candidates:
            first = report.candidates[0]
            out.append(_Finding(
                None,
                f"system {declared.id}: personal_data is no but the candidate finder lists "
                f"{len(report.candidates)} name(s) that look personal in its paths (first: "
                f"{first.path}:{first.line} {first.name}, {first.category}); classify them with "
                "`rr privacy candidates --by-system`, or change the label",
            ))
    return out


def check_privacy(
    data_map: DataMap, privacy: Privacy, regimes: Sequence[Regime], rows: tuple[Row, ...],
    root: Path | None = None,
) -> PrivacyResult:
    labels = {s.system: s for s in privacy.systems}
    vendor_refs = {v.vendor: v.processor_agreement_ref for v in privacy.vendors}
    rows_by_id = {row.id: row for row in rows}
    neutral: list[_Finding] = []
    if root is not None:
        neutral.extend(_finder_findings(data_map, labels, root))

    for declared in data_map.systems:
        label = labels.get(declared.id)
        if label is None:
            neutral.append(_Finding(None, f"system {declared.id}: no privacy label (add it to "
                                    "`privacy.systems` with personal_data yes, no or unknown)"))
            continue
        if label.personal_data == "unknown":
            neutral.append(_Finding(None, f"system {declared.id}: personal_data is unknown; "
                                    "decide yes or no (an unknown is a gap, not a pass)"))
        if label.personal_data == "no":
            for what, values in (("special_categories", label.special_categories),
                                 ("purposes", label.purposes)):
                if values:
                    neutral.append(_Finding(
                        None, f"system {declared.id}: personal_data is no but {what} are set; "
                        "the declaration contradicts itself"
                    ))

    neutral.extend(_location_neutral_findings(privacy, rows_by_id, root))

    merged: dict[tuple[str | None, str], list[str]] = {}
    for finding in neutral:
        merged.setdefault((finding.concept, finding.message), [])
    for regime in regimes:
        for finding in _check_regime(data_map, privacy, regime, labels, vendor_refs, rows_by_id):
            merged.setdefault((finding.concept, finding.message), []).append(regime.id)

    problems = sorted(
        message if not ids else f"{message} [regime: {', '.join(sorted(set(ids)))}]"
        for (_, message), ids in merged.items()
    )
    return PrivacyResult(
        problems=tuple(problems),
        notes=tuple(_notes(regimes, {c for c, _ in merged if c}, privacy, labels)),
        summary=_summary(privacy, regimes, labels, len(problems)),
    )


def _check_regime(
    data_map: DataMap, privacy: Privacy, regime: Regime, labels: dict[str, PrivacySystem],
    vendor_refs: dict[str, str | None], rows_by_id: dict[str, Row],
) -> list[_Finding]:
    out: list[_Finding] = []

    def add(concept: str, message: str) -> None:
        out.append(_Finding(concept, message))

    legal = regime.concept("legal_basis")
    retention = regime.concept("retention_limit")
    special = regime.concept("special_categories")
    impact = regime.concept("impact_assessment")
    rights = regime.concept("rights")
    transfer = regime.concept("cross_border_transfer")
    allowed = privacy.allowed_regions

    for label in privacy.systems:
        if label.personal_data != "yes":
            continue
        name = f"system {label.system}"
        if not label.purposes:
            add("purpose_limitation", f"{name}: personal data but no purposes declared")
        if label.region is None:
            add("cross_border_transfer", f"{name}: personal data but no region declared")
        if legal and label.legal_basis_ref is None:
            add("legal_basis", f"{name}: personal data but no legal_basis_ref")
        if retention and label.retention_days is None:
            add("retention_limit", f"{name}: personal data but no retention_days")
        if label.special_categories:
            if special:
                for category in label.special_categories:
                    if category not in special.categories:
                        add("special_categories", f"{name}: special category {category!r} is not "
                            f"in the regime's list ({', '.join(special.categories)})")
            if impact and "special_categories" in impact.required_for and (
                label.assessment_ref is None
            ):
                add("impact_assessment",
                    f"{name}: special categories set but no assessment_ref")
        if transfer and allowed is not None and label.region is not None and (
            label.region not in allowed and label.transfer_ref is None
        ):
            add("cross_border_transfer",
                f"{name}: region {label.region!r} is not in allowed_regions "
                f"({', '.join(allowed) or 'empty'}) and no transfer_ref is recorded")
        if rights:
            for right in rights.rights:
                out.extend(_right_findings(label, right, rows_by_id))
        out.extend(_location_regime_findings(label, regime, allowed, rows_by_id))

    vendors = {v.id: v for v in data_map.vendors}
    for flow in data_map.flows:
        flow_label = labels.get(flow.system)
        vendor = vendors.get(flow.vendor)
        if flow_label is None or vendor is None or flow_label.personal_data != "yes":
            continue
        label = flow_label
        where = f"flow {flow.system} -> {flow.vendor}"
        if regime.concept("processor_agreement") and vendor_refs.get(vendor.id) is None:
            add("processor_agreement", f"{where}: carries personal data but vendor "
                f"{vendor.id} has no processor_agreement_ref")
        if regime.concept("purpose_limitation") and label.purposes and (
            flow.purpose not in label.purposes
        ):
            add("purpose_limitation", f"{where}: purpose {flow.purpose!r} is not one of the "
                f"purposes declared for {flow.system} ({'; '.join(label.purposes)})")
        if transfer:
            if allowed is None:
                add("cross_border_transfer", f"{where}: carries personal data but "
                    "privacy.allowed_regions is not declared, so the region cannot be checked")
            elif vendor.terms.region not in allowed and label.transfer_ref is None:
                add("cross_border_transfer", f"{where}: vendor region {vendor.terms.region!r} "
                    f"is not in allowed_regions ({', '.join(allowed) or 'empty'}) and "
                    f"{flow.system} has no transfer_ref")
    return out


def _right_findings(
    label: PrivacySystem, right: str, rows_by_id: dict[str, Row]
) -> list[_Finding]:
    where = f"system {label.system}: right {right}"
    decl = label.right(right)
    if decl is None:
        return [_Finding("rights", f"{where}: not declared (a register row id, or "
                         "{not_applicable: <ref>})")]
    if decl.row_id is None:
        return []
    row = rows_by_id.get(decl.row_id)
    if row is None:
        return [_Finding("rights", f"{where}: row {decl.row_id} is not in the register")]
    out: list[_Finding] = []
    if label.system not in row.data_systems:
        out.append(_Finding(
            "rights", f"{where}: row {row.id} does not name {label.system} in data_systems"
        ))
    if not row.covering_tests:
        out.append(_Finding("rights", f"{where}: row {row.id} has no covering test"))
    return out


def _path_exists(root: Path, path: str) -> bool:
    if any(ch in path for ch in "*?["):
        return next(root.glob(path), None) is not None
    return (root / path).exists()


def _location_neutral_findings(
    privacy: Privacy, rows_by_id: dict[str, Row], root: Path | None
) -> list[_Finding]:
    out: list[_Finding] = []
    known = {f"{s.system}/{loc.id}" for s in privacy.systems for loc in s.locations}
    for label in privacy.systems:
        if label.personal_data == "no" and label.locations:
            out.append(_Finding(
                None, f"system {label.system}: personal_data is no but locations are set; "
                "the declaration contradicts itself"
            ))
        if root is None:
            continue
        for loc in label.locations:
            for path in loc.paths:
                if not _path_exists(root, path):
                    out.append(_Finding(
                        None, f"system {label.system} location {loc.id}: path {path!r} does "
                        "not exist"
                    ))
    for row in rows_by_id.values():
        for ref in row.data_locations:
            if ref not in known:
                out.append(_Finding(
                    None, f"row {row.id} (line {row.line}): data_locations entry {ref!r} is "
                    "not a declared location (expected <system>/<location id>)"
                ))
    return out


def _location_regime_findings(
    label: PrivacySystem, regime: Regime, allowed: tuple[str, ...] | None,
    rows_by_id: dict[str, Row],
) -> list[_Finding]:
    out: list[_Finding] = []
    name = f"system {label.system}"
    if regime.concept("records_of_processing") and not label.locations:
        out.append(_Finding(
            "records_of_processing",
            f"{name}: personal data but no locations recorded (where it is stored or "
            "written: a table, a log, a cache, a backup; add `locations`)",
        ))
    retention = regime.concept("retention_limit")
    transfer = regime.concept("cross_border_transfer")
    rights = regime.concept("rights")
    erasure = label.right("erasure")
    erasure_needed = (
        rights is not None and "erasure" in rights.rights
        and erasure is not None and erasure.row_id is not None
    )
    for loc in label.locations:
        where = f"{name} location {loc.id}"
        if retention:
            if loc.retention_days is None and loc.kind in OWN_RETENTION_KINDS:
                out.append(_Finding(
                    "retention_limit",
                    f"{where}: a {loc.kind} keeps data on its own schedule but declares no "
                    "retention_days",
                ))
            elif (
                loc.retention_days is not None and label.retention_days is not None
                and loc.retention_days > label.retention_days
            ):
                out.append(_Finding(
                    "retention_limit",
                    f"{where}: retention_days {loc.retention_days} is longer than the "
                    f"system's {label.retention_days}",
                ))
        if (
            transfer and allowed is not None and loc.region is not None
            and loc.region not in allowed and label.transfer_ref is None
        ):
            out.append(_Finding(
                "cross_border_transfer",
                f"{where}: region {loc.region!r} is not in allowed_regions "
                f"({', '.join(allowed) or 'empty'}) and the system has no transfer_ref",
            ))
        if erasure_needed:
            out.extend(_location_erasure_findings(label, loc.id, loc.erasure, where, rows_by_id))
    return out


def _location_erasure_findings(
    label: PrivacySystem, loc_id: str, decl: RightDecl | None, where: str,
    rows_by_id: dict[str, Row],
) -> list[_Finding]:
    if decl is None:
        return [_Finding("rights", f"{where}: erasure not declared (a register row id, or "
                         "{not_applicable: <ref>}); the system's erasure right must reach "
                         "every place the data lands")]
    if decl.row_id is None:
        return []
    row = rows_by_id.get(decl.row_id)
    if row is None:
        return [_Finding("rights", f"{where}: erasure row {decl.row_id} is not in the register")]
    out: list[_Finding] = []
    if label.system not in row.data_systems:
        out.append(_Finding(
            "rights", f"{where}: row {row.id} does not name {label.system} in data_systems"
        ))
    if f"{label.system}/{loc_id}" not in row.data_locations:
        out.append(_Finding(
            "rights", f"{where}: row {row.id} does not name {label.system}/{loc_id} in "
            "data_locations"
        ))
    if not row.covering_tests:
        out.append(_Finding("rights", f"{where}: row {row.id} has no covering test"))
    return out


def _notes(
    regimes: Sequence[Regime], failed: set[str], privacy: Privacy,
    labels: dict[str, PrivacySystem],
) -> list[str]:
    notes: list[str] = []
    for concept in sorted(failed):
        refs = [
            f"{r.id}: {', '.join(c.refs)}" for r in regimes if (c := r.concept(concept))
        ]
        notes.append(f"failing rule {concept} relates to clause(s) {'; '.join(refs)}")
    for regime in regimes:
        notes.append(
            f"regime {regime.id} ({regime.status}, {regime.source}): a reviewer must check the "
            "mapping; see `rr privacy regimes show " + regime.id + "`"
        )
        for item in regime.concepts:
            if item.id in _CHECKED:
                continue
            extra = f" ({item.hours} hours)" if item.hours is not None else ""
            notes.append(
                f"judgment, not machine-checked: {regime.id} {item.id}{extra} "
                f"(clause(s) {', '.join(item.refs)})"
            )
        rights = regime.concept("rights")
        if rights:
            for right in rights.rights:
                if right not in KNOWN_RIGHTS:
                    notes.append(
                        f"regime {regime.id}: right {right} has no test pattern in riskrated; "
                        "its register row and tests are written by hand"
                    )
    in_regime = {r for regime in regimes if (c := regime.concept("rights")) for r in c.rights}
    for label in privacy.systems:
        for decl in label.rights:
            if decl.right not in in_regime:
                notes.append(
                    f"system {label.system}: right {decl.right} is declared but no chosen "
                    "regime lists it; not checked"
                )
    return notes


def _summary(
    privacy: Privacy, regimes: Sequence[Regime], labels: dict[str, PrivacySystem], problems: int
) -> str:
    counts = {v: sum(1 for s in labels.values() if s.personal_data == v)
              for v in ("yes", "no", "unknown")}
    names = ", ".join(f"{r.id} ({r.status})" for r in regimes)
    return (
        f"privacy: regime(s) {names}; {counts['yes']} system(s) hold personal data, "
        f"{counts['no']} do not, {counts['unknown']} unknown; {problems} problem(s). "
        "Evidence against declared rules, not a compliance determination."
    )
