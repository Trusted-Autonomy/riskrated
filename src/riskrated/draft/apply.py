"""`rr draft apply`: write drafted risks into the project's register as provisional rows.

A provisional row (`status: provisional`) is model drafted. `load_register` keeps it out of
`Register.rows`, so no gate can count it. A person promotes a row by setting `score` and removing
`status: provisional`. The model's suggested rating is never copied into the row; it appears only
in the explained file, labelled as a suggestion.

New rows are appended to the register as text, so every existing byte stays. The result is parsed
again with `load_register` before it replaces the file. No model call, no network.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from riskrated.register import PROVISIONAL, Register, load_register

from . import signals
from .model import DraftError

RECOMMENDED_REGISTER = "risk-register.yaml"
REGISTER_FORMAT = "legacy-v0"
NEXT_STEP = (
    "Review the rows, then promote each one by setting `score` and removing "
    "`status: provisional` (or setting `status: open`)."
)
REGISTER_HEADER = """\
# Risk register (legacy-v0). Written by `rr draft apply`.
# Rows with `status: provisional` were drafted by a model. They are not evidence and are
# excluded from every gate. To promote a row: read its section in the explained file beside
# this one, set `score`, and remove `status: provisional` (or set `status: open`).
"""
EXPLAINED_HEADER = """\
# Provisional risks, explained

Model written. Not evidence. Provisional until a person promotes the row.

Each section explains one row that `rr draft apply` added to the register. The tool checked
that every quote below appears verbatim in the file and line named. It did not check that the
risk is real, that the domain is right, or that the rating suggestion is sensible. Promote a row
only after a person has read the code.

A section that says "Drafted by `rr scans propose`" was written from scan findings by fixed rules,
not by a model. It has no quotes: nothing about the code was checked.
"""


def explained_path(register: Path) -> Path:
    return register.with_name(f"{register.stem}.explained.md")


@dataclass(frozen=True)
class NewRow:
    row_id: str
    proposal_id: str
    source: str
    unresolved_domain: bool
    yaml_row: dict[str, Any]
    section: str


@dataclass
class ApplyPlan:
    register: Path
    explained: Path
    register_exists: bool
    run_id: str
    add: list[NewRow] = field(default_factory=list)
    already: list[str] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)
    renumbered: list[tuple[str, str]] = field(default_factory=list)  # (suggested id, id used)
    explained_sections: list[str] = field(default_factory=list)  # row ids that get a section

    @property
    def unresolved(self) -> int:
        return sum(1 for r in self.add if r.unresolved_domain)


# --- paths -------------------------------------------------------------------------------------


def contained(root: Path, rel: str, what: str) -> Path:
    """`rel` as a path inside `root`: relative, no `..`, no symlink that leaves the root."""
    candidate = Path(rel)
    if not rel.strip() or candidate.is_absolute() or ".." in candidate.parts:
        raise DraftError(
            f"{what} {rel!r} must be a path inside the project (no `..`, not absolute)"
        )
    return check_inside(root, root / candidate, what)


def check_inside(root: Path, target: Path, what: str) -> Path:
    if target.is_symlink():
        raise DraftError(
            f"{what} {target} is a symbolic link (to {os.readlink(target)}). `rr draft apply` "
            "replaces the file in one step, which would swap the link for a regular file and "
            "leave the file it points to unchanged. Nothing was changed. Point the config or "
            "--register-path at the real file, or replace the link with the file, then run "
            "apply again."
        )
    real_root = root.resolve()
    real = target.resolve()
    if real != real_root and real_root not in real.parents:
        raise DraftError(f"{what} {target} resolves outside the project root {real_root}")
    return real


# --- markdown escaping -------------------------------------------------------------------------

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_MD_SPECIAL = re.compile(r"([\\`*_\[\]<>#|~&!])")


def inline(text: object) -> str:
    """Model text as one line of markdown that cannot open a heading, list, fence or link."""
    one_line = _CONTROL.sub("", " ".join(str(text).split()))
    return _MD_SPECIAL.sub(r"\\\1", one_line)


def code_span(text: object) -> str:
    one_line = _CONTROL.sub("", " ".join(str(text).split()))
    longest = max((len(m) for m in re.findall(r"`+", one_line)), default=0)
    tick = "`" * (longest + 1)
    pad = " " if one_line.startswith("`") or one_line.endswith("`") else ""
    return f"{tick}{pad}{one_line}{pad}{tick}"


def fenced(text: object) -> list[str]:
    """A fenced block whose fence is longer than any backtick run in the text."""
    body = [_CONTROL.sub("", ln.replace("\t", "    ")) for ln in str(text).splitlines()] or [""]
    longest = max((len(m) for ln in body for m in re.findall(r"`+", ln)), default=0)
    fence = "`" * max(3, longest + 1)
    return [fence, *body, fence]


def title_of(proposal: Mapping[str, Any]) -> str:
    return str(proposal["draft_row"]["description"]).split(". Harm:", 1)[0].strip()


# --- the explained section ---------------------------------------------------------------------


def _bullets(label: str, items: Sequence[object]) -> list[str]:
    if not items:
        return [f"**{label}:** none", ""]
    return [f"**{label}:**", "", *(f"- {inline(i)}" for i in items), ""]


SCAN_ORIGIN = "scan-findings"


def _scan_section(proposal: Mapping[str, Any], row_id: str, run_id: str) -> str:
    """The explained section of a row `rr scans propose` drafted: no model, no quotes."""
    primary, secondary = signals.effective_domains(proposal)
    test = proposal.get("recommended_test") or {}
    lines = [
        f"## {row_id}: {inline(title_of(proposal))}", "",
        "Provisional. Drafted by `rr scans propose` from scan findings. Not evidence.",
        "Source: " + code_span(run_id + "/" + str(proposal["id"])), "",
        f"**What the risk is:** {inline(title_of(proposal))}", "",
        f"**Class:** {inline(proposal.get('outcome'))}", "",
        f"**Domain:** {inline(primary or 'none')}. {inline(proposal.get('domain_reason'))}", "",
    ]
    if secondary:
        lines += [f"**Secondary domain:** {inline(secondary)}. "
                  f"{inline(proposal.get('secondary_reason'))}", ""]
    lines += [
        f"**What the scan reported:** {inline(proposal.get('mechanism'))}", "",
        f"**Damage:** {inline(proposal.get('damage'))}", "",
        "**Recommended test (a suggestion; none exists yet):** "
        f"{code_span(test.get('name'))}: {inline(test.get('asserts'))}", "",
        "**Rating:** none. Impact and likelihood are left for a person; the row has no score.",
        "",
        "The row cites the scan(s) that reported the findings. A scan citation is evidence only "
        "while its record is current, versioned and free of new findings; it does not show the "
        "risk is controlled.", "",
    ]
    lines += _bullets("Assumptions", proposal.get("assumptions") or [])
    lines += _bullets("Open questions", proposal.get("open_questions") or [])
    lines += _bullets("Warnings", proposal.get("warnings") or [])
    return "\n".join(lines).rstrip("\n") + "\n"


def section(proposal: Mapping[str, Any], row_id: str, run_id: str) -> str:
    if proposal.get("origin") == SCAN_ORIGIN:
        return _scan_section(proposal, row_id, run_id)
    primary, secondary = signals.effective_domains(proposal)
    status = proposal.get("domain_status")
    sig = proposal.get("domain_signals") or {}
    res = proposal.get("domain_resolution")
    lines = [f"## {row_id}: {inline(title_of(proposal))}", ""]
    if status == signals.NEEDS_HUMAN:
        lines += ["**domain: needs a person.** Settle it with `rr draft resolve`, then set the "
                  "`domain` of the row.", ""]
    lines += [
        "Provisional. Model written. Not evidence.",
        "Source: " + code_span(run_id + "/" + str(proposal["id"])),
        "",
        f"**What the risk is:** {inline(title_of(proposal))}",
        "",
        f"**Outcome:** {inline(proposal.get('outcome') or 'none stated')}",
        "",
    ]
    domain_line = f"**Domain:** {inline(primary or 'none')}"
    if proposal.get("domain_reason") and not res:
        domain_line += f". {inline(proposal['domain_reason'])}"
    lines += [domain_line, ""]
    if secondary:
        why = proposal.get("secondary_reason")
        extra = f". {inline(why)}" if why else ""
        lines += [f"**Secondary domain:** {inline(secondary)}{extra}", ""]
    no_hint = signals.no_hint_note(proposal.get("outcome"))
    if no_hint:
        lines += [inline(no_hint), ""]
    if res:
        lines += [
            f"**Domain resolution:** settled by {inline(res.get('resolved_by'))} on "
            f"{inline(res.get('at'))}"
            + (f". Note: {inline(res['note'])}" if res.get("note") else ""),
            "",
            f"The model said: {inline(proposal.get('domain'))}. "
            f"{inline(proposal.get('domain_reason'))}",
            "",
        ]
    if status:
        reason = sig.get("reason")
        extra = f". {inline(reason)}" if reason else ""
        lines += [f"**Domain status:** {inline(status)}{extra}", ""]
    lines += [
        f"**How it happens:** {inline(proposal.get('mechanism'))}",
        "",
        f"**Damage:** {inline(proposal.get('damage'))}",
        "",
        "**Where:** each quote was checked to appear verbatim at that line.",
        "",
    ]
    for q in proposal.get("quotes") or []:
        lines += [code_span(f"{q['path']}:{q['line']}"), "", *fenced(q["text"]), ""]
    lines += _bullets("Assumptions", proposal.get("assumptions") or [])
    lines += _bullets("Open questions", proposal.get("open_questions") or [])
    lines += [
        f"**Model confidence:** {inline(proposal.get('confidence'))} "
        "(the model's own word; it is not calibrated)",
        "",
    ]
    s = proposal.get("suggested_rating") or {}
    lines += [
        "**Suggested rating (a suggestion, not a score; the row has no score):** "
        f"impact {inline(s.get('impact_class'))}, likelihood {inline(s.get('likelihood'))}. "
        f"Rationale: {inline(s.get('rationale'))}",
        "",
    ]
    lines += _bullets("Warnings", proposal.get("warnings") or [])
    return "\n".join(lines).rstrip("\n") + "\n"


# --- planning ----------------------------------------------------------------------------------


def _select(doc: Mapping[str, Any], only: Sequence[str]) -> list[Mapping[str, Any]]:
    # only `add_row` items are rows to add; a citation suggestion (`add_covering_test`) changes an
    # existing row, which apply never edits
    listed = list(doc.get("proposals") or [])
    proposals = [p for p in listed if p.get("kind", "add_row") == "add_row"]
    if not proposals:
        raise DraftError("the drafts file has no proposals" if not listed
                         else "the drafts file has no row proposals to apply (the rest change "
                              "existing rows; make them by hand)")
    if not only:
        return proposals
    chosen: list[Mapping[str, Any]] = []
    for token in dict.fromkeys(only):
        hit = [p for p in proposals if token in (p.get("id"), p.get("suggested_id"))]
        if not hit:
            raise DraftError(f"--only {token!r} matches no proposal id or suggested id")
        chosen += [p for p in hit if p not in chosen]
    return chosen


def _row_doc(proposal: Mapping[str, Any], source: str, row_id: str) -> dict[str, Any]:
    draft_row = proposal["draft_row"]
    domain, _ = signals.effective_domains(proposal)
    row: dict[str, Any] = {"id": row_id, "status": PROVISIONAL}
    if domain:
        row["domain"] = domain
    row["description"] = str(draft_row["description"])
    row["implementation"] = [str(x) for x in draft_row.get("implementation") or []]
    # a model never cites tests as evidence; rows drafted from scan findings cite the scan that
    # found them (`scan:<name>`), which the scan gate then holds to account
    cited = draft_row.get("covering_tests") or []
    row["covering_tests"] = (
        [str(c) for c in cited if str(c).startswith("scan:")]
        if proposal.get("origin") == SCAN_ORIGIN else []
    )
    row["provisional_source"] = source
    return row


def existing_register(path: Path) -> Register | None:
    return load_register(path, REGISTER_FORMAT) if path.is_file() else None


def check_appendable(path: Path) -> None:
    """Refuse a register written as one flow-style list (`[{...}, {...}]`, which is also how
    JSON is written). New rows are added as text after the last row, and such a list ends in a
    closing bracket: there is no place after the last row for them that leaves the existing bytes
    alone. Apply does not rewrite a register, so it stops and says how to convert it."""
    try:
        node = yaml.compose(path.read_text(encoding="utf-8"), Loader=yaml.SafeLoader)
    except (yaml.YAMLError, UnicodeDecodeError):
        return  # load_register has already accepted the file, so this cannot happen
    if isinstance(node, yaml.SequenceNode) and node.flow_style:
        block = f"{path}.block"
        raise DraftError(
            f"the register {path} is written as a flow-style list ([{{...}}, {{...}}], the way "
            "JSON is written). `rr draft apply` adds rows by appending text after the last row "
            "and leaves every existing byte alone; a list that ends with a closing `]` has no "
            "place after the last row, and apply does not rewrite your file. Nothing was "
            "changed. Convert the register to a block list once (one `- id:` per row), then run "
            "apply again:\n"
            f"  python3 -c \"import sys, yaml; sys.stdout.write(yaml.safe_dump("
            f"yaml.safe_load(open(sys.argv[1])), sort_keys=False, allow_unicode=True))\" "
            f"{path} > {block}\n"
            f"  read {block}, then move it over {path}\n"
            "Or add the new rows by hand inside the list, before the closing `]`."
        )


def explained_ids(text: str) -> set[str]:
    return set(re.findall(r"(?m)^## (\S+): ", text))


_ID_NUMBER = re.compile(r"^(.*?)(\d+)$")


def _next_free_id(taken: set[str], wanted: str) -> str | None:
    """The first unused id after the highest number already used under `wanted`'s prefix.
    None when `wanted` does not end in a number."""
    m = _ID_NUMBER.match(wanted)
    if m is None:
        return None
    prefix, digits = m.group(1), m.group(2)
    top = 0
    for other in taken:
        om = _ID_NUMBER.match(other)
        if om is not None and om.group(1) == prefix:
            top = max(top, int(om.group(2)))
    return f"{prefix}{top + 1:0{len(digits)}d}"


def plan_apply(
    doc: Mapping[str, Any], register_path: Path, *, only: Sequence[str] = (),
    renumber: bool = False,
) -> ApplyPlan:
    run_id = str(doc["run"]["id"])
    register = existing_register(register_path)
    plan = ApplyPlan(register_path, explained_path(register_path), register is not None, run_id)
    known: set[str] = set()
    sources: dict[str, str] = {}
    if register is not None:
        for row in (*register.rows, *register.provisional):
            known.add(row.id)
            if row.provisional_source:
                sources[row.provisional_source] = row.id
    have_sections = (
        explained_ids(plan.explained.read_text(encoding="utf-8")) if plan.explained.is_file()
        else set()
    )
    taken = set(known)
    chosen = _select(doc, only)
    reserved = {str(p["suggested_id"]) for p in chosen if p.get("suggested_id")}
    for p in chosen:
        pid = str(p["id"])
        source = f"{run_id}/{pid}"
        rid = p.get("suggested_id")
        if source in sources:
            plan.already.append(sources[source])
            if sources[source] not in have_sections:
                plan.explained_sections.append(sources[source])
            continue
        if not rid:
            plan.skipped.append((pid, "no register id was suggested (the register's ids do not "
                                      "follow <domain>-<number>); name one and add it by hand"))
            continue
        if rid in taken:
            fresh = _next_free_id(taken | reserved, str(rid)) if renumber else None
            if fresh is None:
                where = "the register" if rid in known else "another proposal in this apply"
                plan.skipped.append((rid, f"id already in {where}"))
                continue
            plan.renumbered.append((str(rid), fresh))
            rid = fresh
        taken.add(rid)
        plan.add.append(NewRow(
            row_id=rid, proposal_id=pid, source=source,
            unresolved_domain=p.get("domain_status") == signals.NEEDS_HUMAN,
            yaml_row=_row_doc(p, source, rid), section=section(p, rid, run_id),
        ))
    if register is not None and plan.add:
        check_appendable(register_path)
    return plan


# --- writing -----------------------------------------------------------------------------------


def _rows_text(rows: Sequence[Mapping[str, Any]], indent: str) -> str:
    text = yaml.safe_dump(
        [dict(r) for r in rows], sort_keys=False, default_flow_style=False,
        allow_unicode=True, width=1_000_000,
    )
    return "".join(f"{indent}{line}" if line.strip() else line for line in text.splitlines(True))


def new_register_bytes(existing: bytes | None, plan: ApplyPlan) -> bytes:
    """The register after the append: the old bytes untouched, then the new rows."""
    if not plan.add:
        if existing is None:
            raise DraftError("nothing to write")
        return existing
    rows = [r.yaml_row for r in plan.add]
    note = (f"# Drafted by `rr draft apply` from run {plan.run_id}. Provisional: model written, or "
            f"drafted by `rr scans propose` from scan findings.\n")
    if existing is None:
        return (REGISTER_HEADER + "\n" + note + _rows_text(rows, "")).encode("utf-8")
    text = existing.decode("utf-8")
    indent_match = re.search(r"(?m)^( *)- ", text)
    indent = indent_match.group(1) if indent_match else ""
    tail = "" if not text or text.endswith("\n") else "\n"
    gap = "" if text.endswith("\n\n") or not text else "\n"
    return existing + (tail + gap + indent + note.lstrip() + _rows_text(rows, indent)).encode()


def new_explained_text(existing: str | None, plan: ApplyPlan, sections: Mapping[str, str]) -> str:
    have = explained_ids(existing) if existing is not None else set()
    out = existing if existing is not None else EXPLAINED_HEADER
    for row_id in [r.row_id for r in plan.add] + plan.explained_sections:
        if row_id in have or row_id not in sections:
            continue
        have.add(row_id)
        out = out.rstrip("\n") + "\n\n" + sections[row_id]
    return out


def atomic_write(path: Path, data: bytes) -> None:
    tmp = path.with_name(path.name + ".tmp")
    try:
        with tmp.open("wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def verify_register(path: Path, data: bytes, plan: ApplyPlan) -> None:
    """Parse the new content as a register before it replaces the file."""
    probe = path.with_name(path.name + ".check")
    try:
        probe.write_bytes(data)
        loaded = load_register(probe, REGISTER_FORMAT)
    except Exception as exc:
        raise DraftError(
            f"the register with the new rows does not parse ({exc}); {path} is unchanged. "
            "The register may use a layout the append cannot follow; add the rows by hand."
        ) from exc
    finally:
        probe.unlink(missing_ok=True)
    got = {r.id for r in loaded.provisional}
    missing = [r.row_id for r in plan.add if r.row_id not in got]
    if missing:
        raise DraftError(f"the new rows {', '.join(missing)} did not load as provisional; "
                         f"{path} is unchanged")


def write_apply(doc: Mapping[str, Any], plan: ApplyPlan, only: Sequence[str] = ()) -> None:
    """Write the register and the explained file. Re-parses the register first."""
    by_id = {p["suggested_id"]: p for p in _select(doc, only) if p.get("suggested_id")}
    sections = {rid: section(p, rid, plan.run_id) for rid, p in by_id.items()}
    sections.update({r.row_id: r.section for r in plan.add})  # renumbered rows have a new id
    existing = plan.register.read_bytes() if plan.register_exists else None
    data = new_register_bytes(existing, plan) if plan.add else None
    if data is not None:
        verify_register(plan.register, data, plan)
    old_md = plan.explained.read_text(encoding="utf-8") if plan.explained.is_file() else None
    md = new_explained_text(old_md, plan, sections)
    plan.register.parent.mkdir(parents=True, exist_ok=True)
    if data is not None:
        atomic_write(plan.register, data)
    if (plan.add or plan.explained_sections) and md != old_md:
        atomic_write(plan.explained, md.encode("utf-8"))
