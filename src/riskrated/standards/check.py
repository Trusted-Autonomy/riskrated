"""`rr check standard`: the clause-ledger gate over a pack (plan 09 section 4.2).

Fail conditions (exit 1): any schema/ledger problem (undisposed clause, unknown collector, missing
rubric, out_of_scope without reason and approver, judgment or out_of_scope without a valid nature,
nature on a compiled clause, dropped or invented clause id), a passage hash
mismatch when `--passages` is given, and under `--require-approved` anything still UNVERIFIED.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .loader import letters_only, parse_pack_dir, passage_fingerprint
from .model import PENDING_APPROVER, STATUS_DRAFT, Pack, StandardError


@dataclass(frozen=True)
class StandardVerdict:
    pack: Pack
    problems: tuple[str, ...]
    warnings: tuple[str, ...]

    @property
    def passed(self) -> bool:
        return not self.problems


def load_passages(path: Path) -> dict[str, str]:
    try:
        data: Any = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise StandardError(f"{path}: passages file unreadable: {exc}") from exc
    if not isinstance(data, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in data.items()
    ):
        raise StandardError(f"{path}: passages must be a JSON object of clause id -> text")
    return dict(data)


def _passage_problems(pack: Pack, passages: dict[str, str]) -> list[str]:
    out: list[str] = []
    for clause in pack.clauses:
        text = passages.get(clause.id)
        if text is None:
            out.append(f"clause {clause.id}: no passage supplied to verify source_sha256")
            continue
        if passage_fingerprint(text) != clause.source_sha256:
            out.append(
                f"clause {clause.id}: source_sha256 does not match the supplied passage "
                f"(the standard text or the clause id changed)"
            )
        passage = letters_only(text)
        para = letters_only(clause.paraphrase)
        if passage and (passage in para or (len(para) > 40 and para in passage)):
            out.append(f"clause {clause.id}: paraphrase reproduces the passage verbatim")
    known = {c.id for c in pack.clauses}
    for extra in sorted(set(passages) - known):
        out.append(f"passages file has clause {extra}, which is not in the ledger")
    return out


def check_standard(
    directory: Path, *, passages: dict[str, str] | None = None, require_approved: bool = False
) -> StandardVerdict:
    pack, problems = parse_pack_dir(directory)
    if passages is not None:
        problems += _passage_problems(pack, passages)
    warnings: list[str] = []
    pending = [c.id for c in pack.clauses if c.approver == PENDING_APPROVER]
    unverified_maps = pack.unverified_mappings()
    unverified_ids = pack.unverified_ids()
    if pack.status == STATUS_DRAFT:
        warnings.append(
            f"pack status is {STATUS_DRAFT}: no practitioner has reviewed the mappings or rubrics"
        )
    if pending:
        warnings.append(f"{len(pending)} out_of_scope clause(s) await an approver: {_ids(pending)}")
    if unverified_maps:
        warnings.append(f"{len(unverified_maps)} mapping(s) are UNVERIFIED")
    if unverified_ids:
        warnings.append(
            f"{len(unverified_ids)} clause id(s) are UNVERIFIED: {_ids(unverified_ids)}"
        )
    if require_approved:
        if pack.status == STATUS_DRAFT:
            problems.append(f"--require-approved: pack status is {STATUS_DRAFT}")
        if pending:
            problems.append(f"--require-approved: PENDING approver on {_ids(pending)}")
        if unverified_maps:
            problems.append(
                f"--require-approved: {len(unverified_maps)} mapping(s) not practitioner-reviewed"
            )
        if unverified_ids:
            problems.append(f"--require-approved: unverified clause ids {_ids(unverified_ids)}")
    return StandardVerdict(pack, tuple(problems), tuple(warnings))


def _ids(ids: list[str], cap: int = 8) -> str:
    if len(ids) <= cap:
        return ", ".join(ids)
    return ", ".join(ids[:cap]) + f", ... (+{len(ids) - cap})"


def coverage_statement(pack: Pack) -> list[str]:
    """The plan 09 section 4.4 statement: how every clause of the standard is dispositioned."""
    counts = pack.counts()
    lines = [
        f"{pack.title}",
        f"  pack {pack.id} {pack.version}  sha256 {pack.sha256}",
        f"  status: {pack.status}",
        f"  clauses: {len(pack.clauses)} "
        f"(compiled {counts['compiled']}, judgment {counts['judgment']}, "
        f"out_of_scope {counts['out_of_scope']}, undisposed {counts['undisposed']})",
        f"  {pack.coverage_line()}",
        f"  clause ids verified against the source: "
        f"{len(pack.clauses) - len(pack.unverified_ids())} of {len(pack.clauses)}"
        f" (verified by: {pack.id_verified_by or 'unstated'})",
        f"  mappings: {len(pack.unverified_mappings())} UNVERIFIED "
        f"of {sum(len(c.mappings) + len(c.context) for c in pack.clauses)}",
    ]
    return lines
