"""Consistency checks over a data map and the register rows that name its systems.

Everything here is a rule over *declared* facts: it cannot know whether the declaration is true.
Each problem is one line naming the object and the rule, so a reviewer can act on it.

Rules (each fails closed):

* a flow names a system and a vendor that exist;
* data of class C may flow only to a vendor whose `max_class` is at least C;
* an MNPI system flows only to a vendor with `mnpi_allowed: true`, and an MNPI system is
  classed at the top class (an overlay cannot sit below the strictest class);
* above the lowest class, a flow needs the system's `external_processing.permitted: true`
  (with the reference it rests on) and a vendor whose terms say `training_use: false` and
  `subprocessors_reviewed: true`;
* a vendor with any flow has an approval, dated neither in the future nor older than
  `[data].vendor_review_max_days` as of the check date;
* a register row naming `data_systems` scores at least the floor of the highest class among
  them (default: the top class needs `[gate].min_score`, so a row about restricted data cannot
  sit below the coverage gate's threshold and escape it);
* when the data map has a `privacy:` section, the regime-neutral personal-data rules in
  `riskrated.privacy.check` (docs/privacy.md). Without the section nothing changes.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from pathlib import Path

from ..errors import ConfigError
from ..privacy.check import check_privacy
from ..privacy.regimes import resolve_regimes
from ..register import Row
from .model import DataMap
from .settings import DataSettings


@dataclass(frozen=True)
class MapResult:
    problems: tuple[str, ...]
    notes: tuple[str, ...]
    privacy_summary: str | None = None  # set only when the data map has a `privacy:` section

    @property
    def passed(self) -> bool:
        return not self.problems


def effective_floors(data_map: DataMap, settings: DataSettings, min_score: int) -> dict[str, int]:
    """Class -> minimum row score. Unknown class names are a config error, not a silent no-op."""
    for name in settings.floors:
        if name not in data_map.classes:
            raise ConfigError(
                f"[data.floors] names class {name!r}, which the data map does not define "
                f"({list(data_map.classes)})"
            )
    return {data_map.top_class: min_score, **settings.floors}


def check_data_map(
    data_map: DataMap,
    rows: tuple[Row, ...],
    settings: DataSettings,
    min_score: int,
    as_of: date,
    root: Path | None = None,
) -> MapResult:
    problems: list[str] = []
    notes: list[str] = []
    floors = effective_floors(data_map, settings, min_score)
    systems = {s.id: s for s in data_map.systems}
    vendors = {v.id: v for v in data_map.vendors}
    lowest = data_map.classes[0]

    for declared in data_map.systems:
        if declared.mnpi and declared.klass != data_map.top_class:
            problems.append(
                f"system {declared.id}: marked mnpi but classed {declared.klass!r}; an MNPI "
                f"system must be classed {data_map.top_class!r}"
            )

    flowing_vendors: set[str] = set()
    flowing_systems: set[str] = set()
    for flow in data_map.flows:
        label = f"flow {flow.system} -> {flow.vendor}"
        system = systems.get(flow.system)
        vendor = vendors.get(flow.vendor)
        if system is None:
            problems.append(f"{label}: system {flow.system!r} is not in the data map")
        if vendor is None:
            problems.append(f"{label}: vendor {flow.vendor!r} is not in the vendor register")
        if system is None or vendor is None:
            continue
        flowing_vendors.add(vendor.id)
        flowing_systems.add(system.id)
        if system.rank > vendor.max_rank:
            problems.append(
                f"{label}: system class {system.klass!r} is above the vendor's approved "
                f"ceiling {vendor.max_class!r}"
            )
        if system.mnpi and not vendor.mnpi_allowed:
            problems.append(f"{label}: system holds MNPI and the vendor is not approved for MNPI")
        if system.klass != lowest:
            if not system.external_permitted:
                problems.append(
                    f"{label}: system {system.id} has no recorded determination that outside "
                    f"processing is permitted (external_processing.permitted)"
                )
            if vendor.terms.training_use:
                problems.append(
                    f"{label}: vendor terms allow training on inputs; not acceptable for "
                    f"class {system.klass!r}"
                )
            if not vendor.terms.subprocessors_reviewed:
                problems.append(
                    f"{label}: vendor sub-processors have not been reviewed; not acceptable "
                    f"for class {system.klass!r}"
                )

    for vendor in data_map.vendors:
        if vendor.id not in flowing_vendors:
            notes.append(f"vendor {vendor.id}: registered, no declared flow")
            continue
        label = f"vendor {vendor.id}"
        if vendor.approval is None:
            problems.append(f"{label}: has declared flows but no approval record")
            continue
        age = (as_of - vendor.approval.date).days
        if age < 0:
            problems.append(
                f"{label}: approval {vendor.approval.ref} is dated {vendor.approval.date}, "
                f"after the check date {as_of}"
            )
        elif age > settings.vendor_review_max_days:
            problems.append(
                f"{label}: approval {vendor.approval.ref} is {age} days old as of {as_of} "
                f"(limit {settings.vendor_review_max_days}); re-review is due"
            )
    for system in data_map.systems:
        if system.id not in flowing_systems:
            notes.append(f"system {system.id}: no declared flow to an outside processor")

    for row in rows:
        if not row.data_systems:
            continue
        named = []
        for sid in row.data_systems:
            if sid in systems:
                named.append(systems[sid])
            else:
                problems.append(
                    f"row {row.id} (line {row.line}): names unknown data system {sid!r}"
                )
        if not named:
            continue
        top = max(named, key=lambda s: s.rank)
        floor = max(
            (floors[c] for c in data_map.classes[: top.rank + 1] if c in floors), default=0
        )
        if row.score < floor:
            problems.append(
                f"row {row.id} (line {row.line}): names {top.id} (class {top.klass!r}) but "
                f"scores {row.score}, below the floor {floor} for that class"
            )
    privacy_summary = None
    if data_map.privacy is not None:
        base = root if root is not None else data_map.path.parent
        regimes = resolve_regimes(data_map.privacy.regimes, data_map.privacy.regime_files, base)
        privacy = check_privacy(data_map, data_map.privacy, regimes, rows, base)
        problems.extend(privacy.problems)
        notes.extend(privacy.notes)
        privacy_summary = privacy.summary
    return MapResult(tuple(problems), tuple(notes), privacy_summary)
