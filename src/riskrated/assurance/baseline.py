"""The control baseline (plan 01, 5.6, task 1b-T8; requirement R15). Schema provisional v1.

`riskrated.baseline.json` records, per *component* of the policy that decides what the gates
require, the normalized value and its SHA-256. `rr check baseline` compares the PR head's LIVE
policy against a copy of the baseline from the protected base branch and classifies every
difference:

  tightening   more is required (normal review)
  loosening    less is required: needs a CHANGE RECORD (approver, reason, date) in the head's
               baseline file, tied to the exact new value by hash
  neutral      recorded for the reader, no direction (a non-policy config edit, a decision whose
               source changed and needs re-review)

Rules that make this a control and not a formality:

* Policy is read from the BASE copy, never from the head. The head contributes only the thing
  being judged, and its own baseline file must equal its live policy (a stale or hand-edited
  head file fails).
* An unclassifiable change (a path moved, a layer command changed, a model switch) is a
  loosening, never a pass: when the direction cannot be proven the safe answer is "ask".
* A change record covers one component at one exact value (`to_sha256`). Editing the value
  again makes the record stale.

Honest limits: until phase 3 the approval is a protected-branch human review and every report
labels it UNSIGNED, so an agent holding the author's token can write a record. Plugin hashes,
recall floors, signer allowlist and trust-root pin do not exist yet and are not components.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

from .. import __version__
from ..bands import BANDS
from ..decisions.lockfile import lock_scan_lists
from ..errors import ConfigError
from .context import Inputs
from .model import IMPACT_CLASSES, IMPACT_LED_V2, TIERS, tier_rank

SCHEMA_VERSION = 1
SCHEMA_STATUS = "provisional"
APPROVAL = "unsigned"

COMPONENTS = (
    "bands", "config", "decision_lock", "gate", "layers", "mode", "profile", "ratchet",
    "register_source", "requirements", "rows", "run", "scoring",
)
# A change record may also name the `ci` component: the pull-request policy of `rr ci pr`
# (`pipeline/cipolicy.py`). It is not stored in the baseline file; a record for it approves the
# loosening of that policy whose value hashes to the record's `to_sha256`.
CI_COMPONENT = "ci"
RECORD_COMPONENTS = (*COMPONENTS, CI_COMPONENT)
_FILE_KEYS = {
    "schema_version", "schema_status", "approval", "tool_version", "components", "change_records",
}
_RECORD_KEYS = {"id", "component", "to_sha256", "approver", "reason", "date"}

TIGHTENING = "tightening"
LOOSENING = "loosening"
NEUTRAL = "neutral"

# status -> how much closure it claims; moving up is a loosening (plan 01 5.6). A status outside
# this vocabulary (any typo, "resolved", "closed") is never ranked: a change involving one is a
# loosening. "open" is the legacy-v0 register's spelling (in use at the first adopter's
# backend service).
STATUS_CLOSURE: dict[str | None, int] = {
    None: 0, "unmitigated": 0, "open": 0, "time-bomb": 0, "proposed": 0, "partial": 1,
    "accepted-risk": 2, "covered": 3,
}
LEVEL_RANK = {"NA": 0, "R": 1, "HR": 2}
TARGET_RANK = {
    "structural_coverage": ("none", "statement", "decision", "mcdc"),
    "review_independence": ("self", "peer", "independent"),
}
CRITERION_RANK = ("masking", "unique-cause")


def canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_of(value: object) -> str:
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------------------
# live components


def _bands_value() -> dict[str, list[float | None]]:
    def edge(v: float) -> float | None:
        return None if v in (float("inf"), float("-inf")) else v

    return {name: [edge(low), edge(high)] for name, low, high in BANDS}


def live_components(inputs: Inputs) -> dict[str, Any]:
    config = inputs.config
    a = config.assurance
    scoring: dict[str, Any] = {"model": a.scoring.model, "matrix": None, "detectability": None}
    if a.scoring.model == IMPACT_LED_V2:
        scoring["matrix"] = {k: list(v) for k, v in a.scoring.effective_matrix.items()}
        scoring["detectability"] = {
            f"D{k}": v for k, v in a.scoring.effective_detectability.items()
        }
    rows: dict[str, Any] = {}
    for row in inputs.register.rows:
        rating = inputs.ratings[row.id]
        rows[row.id] = {
            "score": row.score,
            "tier": inputs.tiers[row.id],
            "status": row.status,
            "impact_class": rating.impact_class,
        }
    requirements: dict[str, Any] = {
        "path": a.requirements_path,
        "items": None,
    }
    if inputs.requirements is not None:
        requirements["items"] = {
            r.id: {
                "rows": sorted(r.rows),
                "tests": sorted(r.tests),
                "decisions": sorted(r.decisions),
            }
            for r in inputs.requirements
        }
    lock_value: dict[str, Any] | None = None
    if inputs.lock is not None:
        lock_value = {
            "criterion": inputs.lock.config.get("criterion"),
            "decisions": {
                d["id"]: {
                    "path": d["path"],
                    "source_hash": d["source_hash"],
                    "requirement_ids": sorted(d.get("requirement_ids") or []),
                }
                for d in inputs.lock.decisions
            },
        }
        # Recorded only when set, so a baseline taken without [scan] include/exclude stays valid.
        include, exclude = lock_scan_lists(inputs.lock.config)
        if include or exclude:
            lock_value["scan"] = {"include": list(include), "exclude": list(exclude)}
    return {
        "bands": _component(_bands_value()),
        "config": _component({"sha256": config.sha256}),
        "decision_lock": _component(lock_value),
        # `require_executed` is recorded only when on, so existing baselines stay valid.
        "gate": _component({
            "min_score": config.min_score,
            **({"require_executed": True} if config.require_executed else {}),
        }),
        "layers": _component(
            {
                layer.name: {
                    "prefix": layer.prefix,
                    "kind": layer.kind,
                    "root": layer.root,
                    "command": list(layer.command),
                }
                for layer in config.layers
            }
        ),
        "mode": _component({"stage": a.stage, "mutation": a.mutation}),
        "profile": _component(a.profile.value()),
        "ratchet": _component(
            {"accepted": sorted(inputs.ratchet.accepted) if inputs.ratchet else []}
        ),
        "register_source": _component(
            {"path": config.register_path, "format": config.register_format}
        ),
        "requirements": _component(requirements),
        "rows": _component(rows),
        "run": _component({"record": config.record_path}),
        "scoring": _component(scoring),
    }


def _component(value: object) -> dict[str, Any]:
    return {"sha256": sha256_of(value), "value": value}


# --------------------------------------------------------------------------------------
# the file


@dataclass(frozen=True)
class ChangeRecord:
    id: str
    component: str
    to_sha256: str
    approver: str
    reason: str
    date: str


@dataclass(frozen=True)
class BaselineFile:
    path: Path
    components: dict[str, Any]
    records: tuple[dict[str, Any], ...]
    sha256: str


def dumps(components: Mapping[str, Any], records: Sequence[Mapping[str, Any]]) -> str:
    payload = {
        "schema_version": SCHEMA_VERSION,
        "schema_status": SCHEMA_STATUS,
        "approval": APPROVAL,
        "tool_version": __version__,
        "components": dict(components),
        "change_records": [dict(r) for r in records],
    }
    return json.dumps(payload, sort_keys=True, indent=2, ensure_ascii=True) + "\n"


def parse_baseline(path: Path, raw: bytes) -> BaselineFile:
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConfigError(f"{path}: baseline is not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or set(data) != _FILE_KEYS:
        raise ConfigError(f"{path}: baseline must have exactly the keys {sorted(_FILE_KEYS)}")
    if data["schema_version"] != SCHEMA_VERSION or isinstance(data["schema_version"], bool):
        raise ConfigError(
            f"{path}: unsupported baseline schema_version {data['schema_version']!r}; "
            f"this reader supports {SCHEMA_VERSION} only (fail closed)"
        )
    components = data["components"]
    if not isinstance(components, dict) or set(components) != set(COMPONENTS):
        raise ConfigError(
            f"{path}: baseline components must be exactly {', '.join(COMPONENTS)}"
        )
    for name, comp in components.items():
        if not isinstance(comp, dict) or set(comp) != {"sha256", "value"}:
            raise ConfigError(f"{path}: component {name!r} must hold exactly sha256 and value")
    records = data["change_records"]
    if not isinstance(records, list) or not all(isinstance(r, dict) for r in records):
        raise ConfigError(f"{path}: change_records must be a list of objects")
    return BaselineFile(path, components, tuple(records), hashlib.sha256(raw).hexdigest())


def read_baseline(path: Path) -> BaselineFile:
    if not path.is_file():
        raise ConfigError(f"baseline file not found: {path}")
    return parse_baseline(path, path.read_bytes())


def self_consistency_problems(label: str, components: Mapping[str, Any]) -> list[str]:
    return [
        f"{label}: component {name} records sha256 {comp['sha256'][:12]} but its value hashes "
        f"to {sha256_of(comp['value'])[:12]} (hand-edited baseline)"
        for name, comp in components.items()
        if sha256_of(comp["value"]) != comp["sha256"]
    ]


def validate_records(records: Sequence[Mapping[str, Any]]) -> tuple[list[ChangeRecord], list[str]]:
    good: list[ChangeRecord] = []
    problems: list[str] = []
    for index, raw in enumerate(records, start=1):
        label = f"change record #{index}"
        if set(raw) != _RECORD_KEYS:
            problems.append(f"{label} must have exactly the keys {sorted(_RECORD_KEYS)}")
            continue
        text_ok = all(isinstance(raw[k], str) and raw[k].strip() for k in _RECORD_KEYS)
        if not text_ok:
            problems.append(f"{label}: every field must be a non-empty string")
            continue
        try:
            date.fromisoformat(raw["date"])
        except ValueError:
            problems.append(f"{label}: date {raw['date']!r} is not an ISO date (YYYY-MM-DD)")
            continue
        if raw["component"] not in RECORD_COMPONENTS:
            problems.append(f"{label}: unknown component {raw['component']!r}")
            continue
        good.append(ChangeRecord(**{k: raw[k] for k in _RECORD_KEYS}))
    return good, problems


# --------------------------------------------------------------------------------------
# classification


@dataclass(frozen=True)
class Change:
    component: str
    direction: str
    kind: str
    detail: str

    def line(self) -> str:
        return f"[{self.direction}] {self.component}: {self.kind}: {self.detail}"


def _tier_at(bands: Mapping[str, Sequence[float | None]], score: int) -> str:
    for name in reversed(TIERS):
        low, high = bands[name]
        if (low is None or score >= low) and (high is None or score <= high):
            return name
    return "LOW"


def _cmp(old: int, new: int) -> str | None:
    return TIGHTENING if new > old else LOOSENING if new < old else None


def _diff_gate(base: Any, head: Any) -> list[Change]:
    out: list[Change] = []
    # lower min_score gates MORE rows (tightening); a higher one gates fewer (loosening)
    d = _cmp(-base["min_score"], -head["min_score"])
    if d is not None:
        out.append(Change("gate", d, "min_score", f"{base['min_score']} -> {head['min_score']}"))
    old_req, new_req = bool(base.get("require_executed")), bool(head.get("require_executed"))
    if old_req != new_req:
        out.append(Change("gate", TIGHTENING if new_req else LOOSENING, "require_executed",
                          f"{old_req} -> {new_req}"))
    return out


def _diff_bands(base: Any, head: Any) -> list[Change]:
    out: list[Change] = []
    for score in range(0, 31):
        old, new = _tier_at(base, score), _tier_at(head, score)
        direction = _cmp(tier_rank(old), tier_rank(new))
        if direction:
            out.append(
                Change("bands", direction, "band threshold",
                       f"score {score} was tier {old}, now {new}")
            )
    return out


def _diff_scoring(base: Any, head: Any) -> list[Change]:
    if base["model"] != head["model"]:
        return [Change("scoring", LOOSENING, "model changed",
                       f"{base['model']} -> {head['model']} (direction cannot be proven; "
                       f"document the per-row deltas in the change record)")]
    out: list[Change] = []
    if base["matrix"] and head["matrix"]:
        for klass in IMPACT_CLASSES:
            for i, (old, new) in enumerate(zip(base["matrix"][klass], head["matrix"][klass],
                                               strict=True), start=1):
                direction = _cmp(tier_rank(old), tier_rank(new))
                if direction:
                    out.append(Change("scoring", direction, "matrix cell",
                                      f"{klass} x L{i}: {old} -> {new}"))
    if base["detectability"] and head["detectability"]:
        for key, old in base["detectability"].items():
            direction = _cmp(old, head["detectability"][key])
            if direction:
                out.append(Change("scoring", direction, "detectability raise",
                                  f"{key}: {old} -> {head['detectability'][key]}"))
    return out


def _cell_level(cells: Mapping[str, Any], tier: str, method: str) -> tuple[int, Any]:
    cell = cells.get(tier, {}).get(method)
    if cell is None:
        return 0, None
    return LEVEL_RANK[cell["level"]], cell


def _diff_profile(base: Any, head: Any) -> list[Change]:
    out: list[Change] = []
    if base["selector"] != head["selector"]:
        out.append(Change("profile", LOOSENING, "selector changed",
                          f"{base['selector']} -> {head['selector']}"))
    if base["layer_map"] != head["layer_map"]:
        out.append(Change("profile", LOOSENING, "layer_map changed",
                          f"{base['layer_map']} -> {head['layer_map']}"))
    tiers = sorted(set(base["cells"]) | set(head["cells"]))
    for tier in tiers:
        methods = sorted(set(base["cells"].get(tier, {})) | set(head["cells"].get(tier, {})))
        for method in methods:
            old_rank, old = _cell_level(base["cells"], tier, method)
            new_rank, new = _cell_level(head["cells"], tier, method)
            direction = _cmp(old_rank, new_rank)
            if direction:
                ol = old["level"] if old else "absent"
                nl = new["level"] if new else "absent"
                out.append(Change("profile", direction, "cell level",
                                  f"{tier}.{method}: {ol} -> {nl}"))
            order = TARGET_RANK.get(method)
            if order and old and new and old.get("target") != new.get("target"):
                o_t, n_t = old.get("target"), new.get("target")
                if o_t in order and n_t in order:
                    direction = _cmp(order.index(o_t), order.index(n_t)) or NEUTRAL
                else:
                    direction = LOOSENING
                out.append(Change("profile", direction, "cell target",
                                  f"{tier}.{method}: {o_t} -> {n_t}"))
            if old and new and old.get("reserved") != new.get("reserved"):
                out.append(Change("profile", NEUTRAL, "cell reserved attributes",
                                  f"{tier}.{method}: {old.get('reserved')} -> "
                                  f"{new.get('reserved')} (not enforced yet)"))
    return out


def _diff_mode(base: Any, head: Any) -> list[Change]:
    out: list[Change] = []
    if base["stage"] != head["stage"]:
        direction = LOOSENING if head["stage"] == "report-only" else TIGHTENING
        out.append(Change("mode", direction, "stage", f"{base['stage']} -> {head['stage']}"))
    if base["mutation"] != head["mutation"]:
        direction = LOOSENING if head["mutation"] == "off" else TIGHTENING
        out.append(Change("mode", direction, "mutation", f"{base['mutation']} -> "
                                                         f"{head['mutation']}"))
    return out


def _diff_rows(base: Any, head: Any) -> list[Change]:
    out: list[Change] = []
    for rid in sorted(set(base) | set(head)):
        if rid not in head:
            out.append(Change("rows", LOOSENING, "row removed", rid))
            continue
        if rid not in base:
            out.append(Change("rows", TIGHTENING, "row added", rid))
            continue
        old, new = base[rid], head[rid]
        for key, label in (("score", "score lowered"), ("tier", "tier lowered")):
            o = old[key] if key == "score" else tier_rank(old[key])
            n = new[key] if key == "score" else tier_rank(new[key])
            direction = _cmp(o, n)
            if direction:
                out.append(Change("rows", direction, label if direction == LOOSENING
                                  else label.replace("lowered", "raised"),
                                  f"{rid}: {old[key]} -> {new[key]}"))
        oi, ni = old.get("impact_class"), new.get("impact_class")
        if oi != ni:
            if oi in IMPACT_CLASSES and ni in IMPACT_CLASSES:
                direction = _cmp(IMPACT_CLASSES.index(oi), IMPACT_CLASSES.index(ni)) or NEUTRAL
            else:
                direction = LOOSENING if ni is None else NEUTRAL
            out.append(Change("rows", direction, "impact class", f"{rid}: {oi} -> {ni}"))
        old_status, new_status = old["status"], new["status"]
        if old_status == new_status:
            continue
        if old_status not in STATUS_CLOSURE or new_status not in STATUS_CLOSURE:
            out.append(Change(
                "rows", LOOSENING, "status outside the documented vocabulary",
                f"{rid}: {old_status} -> {new_status} (direction cannot be proven; documented: "
                f"{', '.join(s for s in STATUS_CLOSURE if s)})"))
            continue
        direction = _cmp(-STATUS_CLOSURE[old_status], -STATUS_CLOSURE[new_status])
        if direction:
            kind = ("status moved toward closed" if direction == LOOSENING
                    else "status moved toward open")
            out.append(Change("rows", direction, kind, f"{rid}: {old_status} -> {new_status}"))
        else:
            out.append(Change("rows", NEUTRAL, "status", f"{rid}: {old_status} -> {new_status}"))
    return out


def _diff_layers(base: Any, head: Any) -> list[Change]:
    out: list[Change] = []
    for name in sorted(set(base) | set(head)):
        if name not in head:
            out.append(Change("layers", LOOSENING, "layer removed", name))
        elif name not in base:
            out.append(Change("layers", TIGHTENING, "layer added", name))
        elif base[name] != head[name]:
            fields = [k for k in base[name] if base[name][k] != head[name][k]]
            out.append(Change("layers", LOOSENING, "layer definition changed",
                              f"{name}: {', '.join(fields)} (evidence definition or command)"))
    return out


def _diff_requirements(base: Any, head: Any) -> list[Change]:
    out: list[Change] = []
    if base["path"] != head["path"]:
        out.append(Change("requirements", LOOSENING if base["path"] else TIGHTENING,
                          "requirements file", f"{base['path']} -> {head['path']}"))
    old_items, new_items = base["items"], head["items"]
    if old_items is not None and new_items is None:
        out.append(Change("requirements", LOOSENING, "requirements removed", "all"))
        return out
    if old_items is None and new_items is not None:
        out.append(Change("requirements", TIGHTENING, "requirements added",
                          f"{len(new_items)} requirement(s)"))
        return out
    if old_items is None or new_items is None:
        return out
    for rid in sorted(set(old_items) | set(new_items)):
        if rid not in new_items:
            out.append(Change("requirements", LOOSENING, "requirement removed", rid))
        elif rid not in old_items:
            out.append(Change("requirements", TIGHTENING, "requirement added", rid))
        else:
            for key in ("rows", "tests", "decisions"):
                gone = sorted(set(old_items[rid][key]) - set(new_items[rid][key]))
                added = sorted(set(new_items[rid][key]) - set(old_items[rid][key]))
                if gone:
                    out.append(Change("requirements", LOOSENING, f"{key} link removed",
                                      f"{rid}: {', '.join(gone)}"))
                if added:
                    out.append(Change("requirements", TIGHTENING, f"{key} link added",
                                      f"{rid}: {', '.join(added)}"))
    return out


def _diff_scan_lists(base: Any, head: Any) -> list[Change]:
    """`[scan] include` / `exclude` as the lock records them. Reading fewer files is a loosening:
    an added `exclude` entry, a removed `include` entry, or an `include` list where there was none
    (no list means everything is read). The reverse moves are tightenings."""
    old = base or {"include": [], "exclude": []}
    new = head or {"include": [], "exclude": []}
    out: list[Change] = []
    old_inc, new_inc = set(old["include"]), set(new["include"])
    old_exc, new_exc = set(old["exclude"]), set(new["exclude"])
    if not old_inc and new_inc:
        out.append(Change("decision_lock", LOOSENING, "[scan] include list introduced",
                          f"only {', '.join(sorted(new_inc))} is read"))
    elif old_inc and not new_inc:
        out.append(Change("decision_lock", TIGHTENING, "[scan] include list removed",
                          "everything is read"))
    else:
        for entry in sorted(old_inc - new_inc):
            out.append(Change("decision_lock", LOOSENING, "[scan] include entry removed", entry))
        for entry in sorted(new_inc - old_inc):
            out.append(Change("decision_lock", TIGHTENING, "[scan] include entry added", entry))
    for entry in sorted(new_exc - old_exc):
        out.append(Change("decision_lock", LOOSENING, "[scan] exclude entry added", entry))
    for entry in sorted(old_exc - new_exc):
        out.append(Change("decision_lock", TIGHTENING, "[scan] exclude entry removed", entry))
    return out


def _diff_lock(base: Any, head: Any) -> list[Change]:
    if base is None and head is None:
        return []
    if base is not None and head is None:
        return [Change("decision_lock", LOOSENING, "lock removed",
                       "the decisions lockfile no longer exists")]
    if base is None:
        return [Change("decision_lock", TIGHTENING, "lock added", f"{len(head['decisions'])} "
                                                                  f"decision(s) scoped")]
    out: list[Change] = []
    old_c, new_c = base["criterion"], head["criterion"]
    if old_c != new_c:
        if old_c in CRITERION_RANK and new_c in CRITERION_RANK:
            direction = _cmp(CRITERION_RANK.index(old_c), CRITERION_RANK.index(new_c))
        else:
            direction = LOOSENING
        out.append(Change("decision_lock", direction or NEUTRAL, "criterion",
                          f"{old_c} -> {new_c}"))
    out.extend(_diff_scan_lists(base.get("scan"), head.get("scan")))
    for did in sorted(set(base["decisions"]) | set(head["decisions"])):
        if did not in head["decisions"]:
            out.append(Change("decision_lock", LOOSENING, "decision left the scope", did))
        elif did not in base["decisions"]:
            out.append(Change("decision_lock", TIGHTENING, "decision entered the scope", did))
        else:
            o, n = base["decisions"][did], head["decisions"][did]
            gone = sorted(set(o["requirement_ids"]) - set(n["requirement_ids"]))
            if gone:
                out.append(Change("decision_lock", LOOSENING, "requirement link removed",
                                  f"{did}: {', '.join(gone)}"))
            if o["source_hash"] != n["source_hash"]:
                out.append(Change("decision_lock", NEUTRAL, "decision source changed",
                                  f"{did} (re-review its vectors)"))
    return out


def _diff_ratchet(base: Any, head: Any) -> list[Change]:
    old, new = set(base["accepted"]), set(head["accepted"])
    return [
        *(Change("ratchet", LOOSENING, "accepted finding added", k) for k in sorted(new - old)),
        *(Change("ratchet", TIGHTENING, "accepted finding resolved", k)
          for k in sorted(old - new)),
    ]


def _diff_any_loosening(name: str, what: str) -> Any:
    def diff(base: Any, head: Any) -> list[Change]:
        return [Change(name, LOOSENING, what, f"{canonical(base)} -> {canonical(head)}")]

    return diff


_CLASSIFIERS = {
    "gate": _diff_gate,
    "bands": _diff_bands,
    "scoring": _diff_scoring,
    "profile": _diff_profile,
    "mode": _diff_mode,
    "rows": _diff_rows,
    "layers": _diff_layers,
    "requirements": _diff_requirements,
    "decision_lock": _diff_lock,
    "ratchet": _diff_ratchet,
    "register_source": _diff_any_loosening("register_source", "register source changed"),
    "run": _diff_any_loosening("run", "run record location changed"),
}


def diff_components(base: Mapping[str, Any], head: Mapping[str, Any]) -> list[Change]:
    """Classified differences, base -> head. A changed component whose classifier finds no
    direction is reported as an unclassified LOOSENING (fail closed)."""
    out: list[Change] = []
    for name in COMPONENTS:
        old, new = base[name], head[name]
        if old["sha256"] == new["sha256"]:
            continue
        if name == "config":
            out.append(Change("config", NEUTRAL, "config file changed",
                              f"{old['value']['sha256'][:12]} -> {new['value']['sha256'][:12]} "
                              f"(non-policy edits; policy components are compared separately)"))
            continue
        found = _CLASSIFIERS[name](old["value"], new["value"])
        if not found:
            found = [Change(name, LOOSENING, "unclassified change",
                            "value differs but no direction could be proven")]
        out.extend(found)
    return out


# --------------------------------------------------------------------------------------
# the check


def _canon_record(record: Mapping[str, Any]) -> str:
    return json.dumps(dict(record), sort_keys=True, separators=(",", ":"), default=str)


@dataclass(frozen=True)
class BaselineVerdict:
    problems: tuple[str, ...]
    changes: tuple[Change, ...]
    covered: tuple[str, ...]  # components whose loosening a valid change record covers
    base_stage: str

    @property
    def passed(self) -> bool:
        return not self.problems


def new_records(
    base_records: Sequence[Mapping[str, Any]], records: Sequence[ChangeRecord]
) -> list[ChangeRecord]:
    """Only records the base baseline does not already carry can approve a change. An old record
    naming the same value (a past loosening that was later reverted) must not re-approve a
    loosening that is new in this diff."""
    base_seen = {_canon_record(r) for r in base_records}
    return [
        r for r in records
        if _canon_record(
            {"id": r.id, "component": r.component, "to_sha256": r.to_sha256,
             "approver": r.approver, "reason": r.reason, "date": r.date}
        ) not in base_seen
    ]


def check_baseline(
    base: BaselineFile,
    head_file: BaselineFile | None,
    live: Mapping[str, Any],
    head_file_label: str,
) -> BaselineVerdict:
    problems: list[str] = []
    problems += self_consistency_problems("base baseline", base.components)
    base_stage = base.components["mode"]["value"]["stage"]
    changes = diff_components(base.components, live)

    records: list[ChangeRecord] = []
    old_records, _ = validate_records(base.records)
    if head_file is None:
        problems.append(
            f"no baseline file at the head ({head_file_label}); run `rr baseline update`"
        )
    else:
        problems += self_consistency_problems("head baseline", head_file.components)
        for name in COMPONENTS:
            if head_file.components[name]["sha256"] != live[name]["sha256"]:
                problems.append(
                    f"head baseline is stale: component {name} in {head_file_label} differs "
                    f"from the live policy; run `rr baseline update`"
                )
        records, record_problems = validate_records(head_file.records)
        problems += record_problems
        records = new_records(base.records, records)

    covered: list[str] = []
    loosened = sorted({c.component for c in changes if c.direction == LOOSENING})
    for name in loosened:
        live_sha = live[name]["sha256"]
        matching = [r for r in records if r.component == name and r.to_sha256 == live_sha]
        if matching:
            covered.append(name)
            continue
        stale = [r for r in records if r.component == name]
        for change in (c for c in changes if c.component == name and c.direction == LOOSENING):
            problems.append(f"loosening without a change record: {change.line()}")
        for record in stale:
            problems.append(
                f"change record {record.id!r} for {name} is stale: it approved value "
                f"{record.to_sha256[:12]} but the head value is {live_sha[:12]}"
            )
        if any(r.component == name and r.to_sha256 == live_sha for r in old_records):
            problems.append(
                f"{name}: the only matching change record is already in the base baseline; "
                f"a loosening needs a NEW change record in this change"
            )
    return BaselineVerdict(tuple(problems), tuple(changes), tuple(covered), base_stage)


def render_changes(changes: Sequence[Change], covered: Sequence[str] = ()) -> str:
    if not changes:
        return "no differences from the base baseline"
    lines = []
    for c in changes:
        mark = " (change record present)" if c.direction == LOOSENING and c.component in covered \
            else ""
        lines.append(f"  {c.line()}{mark}")
    return "\n".join(lines)


def build_records_for(
    changes: Sequence[Change],
    live: Mapping[str, Any],
    existing: Sequence[Mapping[str, Any]],
    approver: str,
    reason: str,
    on: str,
    base_records: Sequence[Mapping[str, Any]] = (),
) -> list[dict[str, Any]]:
    """Existing records plus one *new* record per loosened component.

    A record already present in the base baseline never covers this change (plan: only new
    records count), so one is added even if an old record names the same value; its id is made
    unique so it is visibly a new entry in the diff."""
    records = [dict(r) for r in existing]
    old = {_canon_record(r) for r in base_records}
    used_ids = {str(r.get("id")) for r in records}
    fresh = {
        (r.get("component"), r.get("to_sha256"))
        for r in records if _canon_record(r) not in old
    }
    for name in sorted({c.component for c in changes if c.direction == LOOSENING}):
        sha = live[name]["sha256"]
        if (name, sha) in fresh:
            continue
        base_id = f"{name}-{sha[:8]}"
        rid, n = base_id, 1
        while rid in used_ids:
            n += 1
            rid = f"{base_id}-{n}"
        used_ids.add(rid)
        records.append({
            "id": rid,
            "component": name,
            "to_sha256": sha,
            "approver": approver,
            "reason": reason,
            "date": on,
        })
    return records
