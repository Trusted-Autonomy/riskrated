"""Load a standard pack directory and validate it against the pack schema and clause ledger.

`parse_pack` collects every problem instead of stopping at the first, so one `rr check standard`
run lists all undisposed clauses, bad mappings and inventory drift together. `load_pack` is the
fail-closed entry for code that builds on a pack: any problem raises `StandardError`.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from .collector_specs import COLLECTOR_SPECS, RULE_COLLECTORS, SCAN_KINDS, SCAN_MATCH
from .model import (
    COMPILED,
    CONSTITUTION_SCHEMA,
    DISPOSITIONS,
    GROUP_RE,
    ID_STATUSES,
    ID_UNVERIFIED,
    JUDGMENT,
    MAP_STATUSES,
    MAX_PARAPHRASE_CHARS,
    NATURE_CODE_CHECKABLE,
    NATURE_NOTE_MAX_WORDS,
    NATURE_NOTE_MIN_WORDS,
    NATURES,
    OUT_OF_SCOPE,
    PACK_ID_RE,
    PACK_SCHEMA,
    PACK_STATUSES,
    PENDING_APPROVER,
    ROLE_REQUIRED,
    ROLES,
    SCHEMA_VERSION,
    SHA256_RE,
    STATUS_DRAFT,
    Clause,
    MappingSpec,
    Pack,
    Practice,
    Rubric,
    StandardError,
)
from .yamlio import canonical_json, load_strict_yaml

PACK_FILE = "pack.yaml"
CONSTITUTION_FILE = "constitution.yaml"

_PACK_KEYS = {
    "schema", "schema_version", "schema_status", "id", "version", "title", "short_title", "status",
    "owner", "authority", "edition", "source", "clause_id_pattern", "id_verification", "review",
    "source_inventory", "groups", "practices", "non_claims", "default_scoring",
}  # fmt: skip
_CONSTITUTION_KEYS = {"schema", "schema_version", "pack", "clauses"}
_CLAUSE_COMMON = {
    "id", "practice", "title", "paraphrase", "source_sha256", "id_status", "disposition",
}  # fmt: skip
_NATURE_KEYS = {"nature", "nature_note", "candidate_monitor"}
_CLAUSE_KEYS = {
    COMPILED: _CLAUSE_COMMON | {"mappings", "automated_scope", "human_review"},
    JUDGMENT: _CLAUSE_COMMON | _NATURE_KEYS | {"rubric", "context"},
    OUT_OF_SCOPE: _CLAUSE_COMMON | _NATURE_KEYS | {"reason", "approver", "approved_on"},
}
_MAPPING_KEYS = {
    "id", "collector", "role", "suggest", "verification", "rationale", "params", "any_of_group",
}  # fmt: skip
_RUBRIC_KEYS = {"question", "look_for", "gap_signs", "reviewer_role"}
_ID_VERIFICATION_KEYS = {"status", "method", "verified_by", "verified_on"}
_SOURCE_KEYS = {"url", "document_sha256", "retrieved_on", "licence_note"}


def pack_sha256(pack_raw: Any, constitution_raw: Any) -> str:
    """Hash of the pack's parsed data (not its bytes): comments and layout do not change it."""
    payload = canonical_json({"pack": pack_raw, "constitution": constitution_raw})
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class _Problems:
    def __init__(self) -> None:
        self.items: list[str] = []

    def add(self, message: str) -> None:
        self.items.append(message)

    def text(self, where: str, data: Any, key: str, *, required: bool = True) -> str:
        value = data.get(key) if isinstance(data, dict) else None
        if isinstance(value, str) and value.strip():
            return value
        if value is not None and not isinstance(value, str):
            self.add(f"{where}: {key!r} must be a string (quote dates and versions)")
        elif required:
            self.add(f"{where}: {key!r} is required and must not be blank")
        return ""

    def text_list(self, where: str, data: Any, key: str, *, minimum: int = 1) -> tuple[str, ...]:
        value = data.get(key) if isinstance(data, dict) else None
        if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
            self.add(f"{where}: {key!r} must be a list of non-blank strings")
            return ()
        if len(value) < minimum:
            self.add(
                f"{where}: {key!r} needs at least {minimum} entr{'y' if minimum == 1 else 'ies'}"
            )
        return tuple(value)

    def unknown_keys(self, where: str, data: dict[str, Any], allowed: set[str]) -> None:
        for key in sorted(set(data) - allowed):
            self.add(f"{where}: unknown key {key!r}")


def _rule_problems(problems: _Problems, label: str, collector: str, params: dict[str, Any]) -> None:
    """A `source_rule`, `config_rule` or `test_rule` mapping must name a registered rule of the
    right kind and give it only the arguments it declares."""
    from .monitorkit.model import arg_problems
    from .monitors import index

    rule_id = params.get("rule")
    if not isinstance(rule_id, str):
        problems.add(f"{label}: param 'rule' must be a rule id (text)")
        return
    rules = index()
    rule = rules.get(rule_id)
    if rule is None:
        problems.add(f"{label}: unknown monitor rule {rule_id!r}; known: {', '.join(rules)}")
        return
    wanted = RULE_COLLECTORS[collector]
    if rule.kind != wanted:
        problems.add(
            f"{label}: rule {rule_id} is a {rule.kind} rule, but collector {collector} runs "
            f"{wanted} rules"
        )
    args = params.get("args", {})
    if not isinstance(args, dict):
        problems.add(f"{label}: param 'args' must be a mapping")
        return
    for message in arg_problems(rule, args):
        problems.add(f"{label}: {message}")


def _scan_problems(problems: _Problems, label: str, params: dict[str, Any]) -> None:
    """A `scan_evidence` mapping names scan kinds and says how they combine."""
    kinds = params.get("kinds")
    if (
        not isinstance(kinds, list)
        or not kinds
        or len(set(map(str, kinds))) != len(kinds)
        or any(k not in SCAN_KINDS for k in kinds)
    ):
        problems.add(
            f"{label}: param 'kinds' must be a list of distinct scan kinds from "
            f"{', '.join(SCAN_KINDS)}"
        )
    if params.get("match", "all") not in SCAN_MATCH:
        problems.add(f"{label}: param 'match' must be one of {', '.join(SCAN_MATCH)}")
    if "label" in params and (not isinstance(params["label"], str) or not params["label"].strip()):
        problems.add(f"{label}: param 'label' must be non-empty text")


def _mapping_specs(
    problems: _Problems, where: str, raw: Any, *, context: bool
) -> tuple[MappingSpec, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        problems.add(f"{where}: must be a list")
        return ()
    out: list[MappingSpec] = []
    for i, item in enumerate(raw):
        label = f"{where}[{i}]"
        if not isinstance(item, dict):
            problems.add(f"{label}: must be a mapping")
            continue
        mid = problems.text(label, item, "id")
        label = f"{where} {mid}" if mid else label
        problems.unknown_keys(label, item, _MAPPING_KEYS)
        collector = problems.text(label, item, "collector")
        role = item.get("role", "supporting" if context else "")
        if role not in ROLES or (context and role == ROLE_REQUIRED):
            problems.add(
                f"{label}: role must be "
                f"{'supporting' if context else 'required or supporting'}, got {role!r}"
            )
        verification = item.get("verification")
        if verification not in MAP_STATUSES:
            problems.add(f"{label}: verification must be one of {', '.join(MAP_STATUSES)}")
        suggest = item.get("suggest", False if context else True)
        if not isinstance(suggest, bool):
            problems.add(f"{label}: suggest must be true or false")
            suggest = False
        params = item.get("params") or {}
        if not isinstance(params, dict):
            problems.add(f"{label}: params must be a mapping")
            params = {}
        group = item.get("any_of_group", "")
        if group != "" and (
            not isinstance(group, str) or not GROUP_RE.match(group) or role != ROLE_REQUIRED
        ):
            problems.add(
                f"{label}: any_of_group must be a lower-case name (letters, digits, '-') and "
                f"only on a required mapping"
            )
            group = ""
        spec = COLLECTOR_SPECS.get(collector)
        if collector and spec is None:
            problems.add(
                f"{label}: unknown collector {collector!r}; "
                f"known: {', '.join(sorted(COLLECTOR_SPECS))}"
            )
        elif spec is not None:
            _summary, allowed, needed = spec
            for key in sorted(set(params) - allowed):
                problems.add(f"{label}: collector {collector} takes no param {key!r}")
            for key in sorted(needed - set(params)):
                problems.add(f"{label}: collector {collector} needs param {key!r}")
            if collector in RULE_COLLECTORS:
                _rule_problems(problems, label, collector, params)
            if collector == "scan_evidence":
                _scan_problems(problems, label, params)
        out.append(
            MappingSpec(
                id=mid,
                collector=collector,
                role=str(role),
                suggest=suggest,
                verification=str(verification),
                rationale=problems.text(label, item, "rationale"),
                params=dict(params),
                group=str(group),
            )
        )
    for name in sorted({m.group for m in out if m.group}):
        if sum(1 for m in out if m.group == name) < 2:
            problems.add(
                f"{where}: any_of_group {name!r} has one mapping; a group is two or more "
                f"alternative routes to the same obligation"
            )
    return tuple(out)


def _rubric(problems: _Problems, where: str, raw: Any) -> Rubric | None:
    if not isinstance(raw, dict):
        problems.add(f"{where}: a judgment clause needs a rubric mapping")
        return None
    problems.unknown_keys(f"{where} rubric", raw, _RUBRIC_KEYS)
    return Rubric(
        question=problems.text(f"{where} rubric", raw, "question"),
        look_for=problems.text_list(f"{where} rubric", raw, "look_for"),
        gap_signs=problems.text_list(f"{where} rubric", raw, "gap_signs"),
        reviewer_role=problems.text(f"{where} rubric", raw, "reviewer_role"),
    )


def _nature(problems: _Problems, where: str, raw: dict[str, Any]) -> tuple[str, str, str]:
    """`nature`, `nature_note` and `candidate_monitor` of a judgment or out_of_scope clause."""
    nature = raw.get("nature")
    if nature is None or nature == "":
        problems.add(
            f"{where}: has NO nature; every {JUDGMENT} or {OUT_OF_SCOPE} clause needs one of "
            f"{', '.join(NATURES)}"
        )
        nature = ""
    elif nature not in NATURES:
        problems.add(f"{where}: nature {nature!r} is not one of {', '.join(NATURES)}")
        nature = ""
    note = problems.text(where, raw, "nature_note")
    if note:
        count = len(note.split())
        if not NATURE_NOTE_MIN_WORDS <= count <= NATURE_NOTE_MAX_WORDS:
            problems.add(
                f"{where}: nature_note is {count} words; it must be one sentence of "
                f"{NATURE_NOTE_MIN_WORDS} to {NATURE_NOTE_MAX_WORDS} words"
            )
    candidate = ""
    if "candidate_monitor" in raw:
        candidate = problems.text(where, raw, "candidate_monitor")
        if nature != NATURE_CODE_CHECKABLE and raw["candidate_monitor"] is not None:
            problems.add(f"{where}: candidate_monitor is only for a {NATURE_CODE_CHECKABLE} clause")
            candidate = ""
    return str(nature), note, candidate


def _clause(
    problems: _Problems, raw: Any, index: int, id_re: re.Pattern[str] | None, draft: bool
) -> Clause | None:
    if not isinstance(raw, dict):
        problems.add(f"clause #{index + 1}: must be a mapping")
        return None
    cid = problems.text(f"clause #{index + 1}", raw, "id")
    where = f"clause {cid}" if cid else f"clause #{index + 1}"
    if cid and id_re is not None and not id_re.match(cid):
        problems.add(f"{where}: id does not match the pack's clause_id_pattern")
    disposition = raw.get("disposition")
    if disposition is None or disposition == "":
        problems.add(
            f"{where}: has NO disposition; every clause must be exactly one of "
            f"{', '.join(DISPOSITIONS)}"
        )
        disposition = None
    elif disposition not in DISPOSITIONS:
        problems.add(
            f"{where}: disposition {disposition!r} is not one of {', '.join(DISPOSITIONS)}"
        )
        disposition = None
    allowed = _CLAUSE_KEYS.get(disposition or "", _CLAUSE_COMMON)
    if disposition is None:
        allowed = set().union(*_CLAUSE_KEYS.values())
    if disposition == COMPILED:
        # reported once, with the reason, instead of as unknown keys
        for key in sorted(_NATURE_KEYS & set(raw)):
            problems.add(
                f"{where}: a compiled clause must not carry {key!r}; it is encoded, so it is "
                f"code-verifiable by definition"
            )
        allowed = allowed | _NATURE_KEYS
    problems.unknown_keys(where, raw, allowed)
    paraphrase = problems.text(where, raw, "paraphrase")
    if len(paraphrase) > MAX_PARAPHRASE_CHARS:
        problems.add(
            f"{where}: paraphrase is {len(paraphrase)} characters (cap {MAX_PARAPHRASE_CHARS}); "
            f"a pack paraphrases, it does not reproduce the standard"
        )
    source_sha = problems.text(where, raw, "source_sha256")
    if source_sha and not SHA256_RE.match(source_sha):
        problems.add(f"{where}: source_sha256 must be 64 lowercase hex characters")
    id_status = raw.get("id_status")
    if id_status not in ID_STATUSES:
        problems.add(f"{where}: id_status must be one of {', '.join(ID_STATUSES)}")
        id_status = ID_UNVERIFIED

    mappings: tuple[MappingSpec, ...] = ()
    context: tuple[MappingSpec, ...] = ()
    rubric: Rubric | None = None
    automated = human = reason = approver = approved_on = ""
    nature = nature_note = candidate = ""
    if disposition in (JUDGMENT, OUT_OF_SCOPE):
        nature, nature_note, candidate = _nature(problems, where, raw)
    if disposition == COMPILED:
        mappings = _mapping_specs(problems, f"{where} mappings", raw.get("mappings"), context=False)
        if not any(m.role == ROLE_REQUIRED for m in mappings):
            problems.add(
                f"{where}: a compiled clause needs at least one required mapping to a collector"
            )
        automated = problems.text(where, raw, "automated_scope")
        human = problems.text(where, raw, "human_review")
    elif disposition == JUDGMENT:
        rubric = _rubric(problems, where, raw.get("rubric"))
        context = _mapping_specs(problems, f"{where} context", raw.get("context"), context=True)
    elif disposition == OUT_OF_SCOPE:
        reason = problems.text(where, raw, "reason")
        approver = problems.text(where, raw, "approver")
        approved_on = problems.text(where, raw, "approved_on", required=False)
        if approver == PENDING_APPROVER and not draft:
            problems.add(
                f"{where}: approver is PENDING but the pack status is not {STATUS_DRAFT}; "
                f"an out_of_scope clause in a reviewed pack needs a named approver"
            )
    return Clause(
        id=cid,
        practice=problems.text(where, raw, "practice"),
        title=problems.text(where, raw, "title"),
        paraphrase=paraphrase,
        source_sha256=source_sha,
        id_status=str(id_status),
        disposition=disposition,
        mappings=mappings,
        context=context,
        automated_scope=automated,
        human_review=human,
        rubric=rubric,
        reason=reason,
        approver=approver,
        approved_on=approved_on,
        nature=nature,
        nature_note=nature_note,
        candidate_monitor=candidate,
    )


def parse_pack(path: Path, pack_raw: Any, cons_raw: Any) -> tuple[Pack, list[str]]:
    problems = _Problems()
    if not isinstance(pack_raw, dict):
        raise StandardError(f"{path / PACK_FILE}: must be a mapping")
    if not isinstance(cons_raw, dict):
        raise StandardError(f"{path / CONSTITUTION_FILE}: must be a mapping")
    problems.unknown_keys(PACK_FILE, pack_raw, _PACK_KEYS)
    problems.unknown_keys(CONSTITUTION_FILE, cons_raw, _CONSTITUTION_KEYS)
    if pack_raw.get("schema") != PACK_SCHEMA:
        problems.add(f"{PACK_FILE}: schema must be {PACK_SCHEMA!r}")
    if cons_raw.get("schema") != CONSTITUTION_SCHEMA:
        problems.add(f"{CONSTITUTION_FILE}: schema must be {CONSTITUTION_SCHEMA!r}")
    for name, data in ((PACK_FILE, pack_raw), (CONSTITUTION_FILE, cons_raw)):
        version = data.get("schema_version")
        if version != SCHEMA_VERSION or isinstance(version, bool):
            problems.add(
                f"{name}: unsupported schema_version {version!r}; this reader supports "
                f"{SCHEMA_VERSION} only (fail closed)"
            )
    pid = problems.text(PACK_FILE, pack_raw, "id")
    if pid and not PACK_ID_RE.match(pid):
        problems.add(
            f"{PACK_FILE}: id {pid!r} must be a slug (lowercase letters, digits, '.', '_', '-'; "
            f"starting with a letter or digit); it names output directories"
        )
    if cons_raw.get("pack") != pid:
        problems.add(f"{CONSTITUTION_FILE}: pack must equal the pack id {pid!r}")
    status = pack_raw.get("status")
    if status not in PACK_STATUSES:
        problems.add(f"{PACK_FILE}: status must be one of {', '.join(PACK_STATUSES)}")
        status = STATUS_DRAFT
    draft = status == STATUS_DRAFT

    id_pattern = problems.text(PACK_FILE, pack_raw, "clause_id_pattern")
    id_re: re.Pattern[str] | None = None
    if id_pattern:
        try:
            id_re = re.compile(id_pattern)
        except re.error as exc:
            problems.add(f"{PACK_FILE}: clause_id_pattern is not a regular expression: {exc}")

    source = pack_raw.get("source")
    if not isinstance(source, dict):
        problems.add(f"{PACK_FILE}: source must be a mapping")
        source = {}
    problems.unknown_keys(f"{PACK_FILE} source", source, _SOURCE_KEYS)
    source_url = problems.text(f"{PACK_FILE} source", source, "url")
    idv = pack_raw.get("id_verification")
    if not isinstance(idv, dict):
        problems.add(f"{PACK_FILE}: id_verification must be a mapping")
        idv = {}
    problems.unknown_keys(f"{PACK_FILE} id_verification", idv, _ID_VERIFICATION_KEYS)
    idv_status = idv.get("status")
    if idv_status not in ID_STATUSES:
        problems.add(f"{PACK_FILE}: id_verification.status must be one of {', '.join(ID_STATUSES)}")
        idv_status = ID_UNVERIFIED
    problems.text(f"{PACK_FILE} id_verification", idv, "method")
    problems.text(f"{PACK_FILE} id_verification", idv, "verified_by")

    inventory = pack_raw.get("source_inventory")
    inv_ids: tuple[str, ...] = ()
    inv_count = 0
    if not isinstance(inventory, dict):
        problems.add(f"{PACK_FILE}: source_inventory must be a mapping with count and ids")
    else:
        inv_ids = problems.text_list(f"{PACK_FILE} source_inventory", inventory, "ids")
        count = inventory.get("count")
        if not isinstance(count, int) or isinstance(count, bool):
            problems.add(f"{PACK_FILE}: source_inventory.count must be an integer")
        else:
            inv_count = count
            if count != len(inv_ids):
                problems.add(
                    f"{PACK_FILE}: source_inventory.count {count} != {len(inv_ids)} listed ids"
                )
        if len(set(inv_ids)) != len(inv_ids):
            problems.add(f"{PACK_FILE}: source_inventory.ids has duplicates")

    groups_raw = pack_raw.get("groups")
    groups: list[tuple[str, str]] = []
    if not isinstance(groups_raw, list) or not groups_raw:
        problems.add(f"{PACK_FILE}: groups must be a non-empty list")
    else:
        for g in groups_raw:
            groups.append((problems.text("group", g, "id"), problems.text("group", g, "title")))
    practices_raw = pack_raw.get("practices")
    practices: list[Practice] = []
    if not isinstance(practices_raw, list) or not practices_raw:
        problems.add(f"{PACK_FILE}: practices must be a non-empty list")
    else:
        for p in practices_raw:
            practices.append(
                Practice(
                    problems.text("practice", p, "id"),
                    problems.text("practice", p, "group"),
                    problems.text("practice", p, "title"),
                )
            )
    group_ids = {g for g, _ in groups}
    practice_ids = {p.id for p in practices}
    for p in practices:
        if p.group not in group_ids:
            problems.add(f"practice {p.id}: group {p.group!r} is not declared in groups")

    clauses_raw = cons_raw.get("clauses")
    clauses: list[Clause] = []
    if not isinstance(clauses_raw, list) or not clauses_raw:
        problems.add(f"{CONSTITUTION_FILE}: clauses must be a non-empty list")
    else:
        for i, raw in enumerate(clauses_raw):
            clause = _clause(problems, raw, i, id_re, draft)
            if clause is not None:
                clauses.append(clause)
    seen: set[str] = set()
    for clause in clauses:
        if clause.id in seen:
            problems.add(
                f"clause {clause.id}: listed more than once (a clause has one disposition)"
            )
        seen.add(clause.id)
        if clause.practice and clause.practice not in practice_ids:
            problems.add(f"clause {clause.id}: practice {clause.practice!r} is not declared")
    # No silently dropped clause: the source inventory and the ledger must agree exactly.
    for missing in sorted(set(inv_ids) - seen):
        problems.add(f"clause {missing}: in source_inventory but missing from the ledger (dropped)")
    for extra in sorted(seen - set(inv_ids)):
        problems.add(f"clause {extra}: in the ledger but not in source_inventory (invented id)")

    non_claims = problems.text_list(PACK_FILE, pack_raw, "non_claims")
    review = pack_raw.get("review")
    if not isinstance(review, dict):
        problems.add(f"{PACK_FILE}: review must be a mapping")
    pack = Pack(
        path=path,
        id=pid,
        version=problems.text(PACK_FILE, pack_raw, "version"),
        title=problems.text(PACK_FILE, pack_raw, "title"),
        short_title=problems.text(PACK_FILE, pack_raw, "short_title"),
        status=str(status),
        owner=problems.text(PACK_FILE, pack_raw, "owner"),
        authority=problems.text(PACK_FILE, pack_raw, "authority"),
        edition=problems.text(PACK_FILE, pack_raw, "edition"),
        source_url=source_url,
        id_pattern=id_pattern,
        inventory_ids=inv_ids,
        inventory_count=inv_count,
        practices=tuple(practices),
        groups=tuple(groups),
        non_claims=non_claims,
        default_scoring=problems.text(PACK_FILE, pack_raw, "default_scoring"),
        id_verification_status=str(idv_status),
        id_verified_by=str(idv.get("verified_by") or ""),
        clauses=tuple(clauses),
        sha256=pack_sha256(pack_raw, cons_raw),
    )
    return pack, problems.items


def parse_pack_dir(directory: Path) -> tuple[Pack, list[str]]:
    pack_raw = load_strict_yaml(directory / PACK_FILE)
    cons_raw = load_strict_yaml(directory / CONSTITUTION_FILE)
    return parse_pack(directory, pack_raw, cons_raw)


def load_pack(directory: Path) -> Pack:
    """Load a pack for use; any schema or ledger problem is an error (fail closed)."""
    pack, problems = parse_pack_dir(directory)
    if problems:
        shown = "\n  ".join(problems[:20])
        more = f"\n  ... and {len(problems) - 20} more" if len(problems) > 20 else ""
        raise StandardError(
            f"standard pack {directory} is invalid ({len(problems)} problem(s)); "
            f"run `rr check standard {directory}`:\n  {shown}{more}"
        )
    return pack


def passage_fingerprint(text: str) -> str:
    """sha256 of the passage reduced to lowercase ASCII letters.

    Reducing to letters makes the hash survive PDF extraction artefacts (hyphenation, footnote
    digits, curly quotes, line breaks). It identifies a passage; it is not a text-integrity proof.
    """
    import unicodedata

    folded = unicodedata.normalize("NFKC", text).lower()
    return hashlib.sha256(re.sub(r"[^a-z]", "", folded).encode("ascii")).hexdigest()


def letters_only(text: str) -> str:
    import unicodedata

    return re.sub(r"[^a-z]", "", unicodedata.normalize("NFKC", text).lower())
