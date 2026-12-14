"""The register domains a draft may use, their definitions, and the next free register id.

A register row carries a domain (`SEC`) and an id whose prefix is that domain (`SEC-38`). The
closed set of domains, and the definition the model is shown for each, come from these sources.
The first that applies wins (`docs/domains.md` has the table):

1. the run's context brief: `domains:` in `riskrated.context.yaml` (replaces everything below);
2. `riskrated.toml`: `[domains.CODE] definition` (replaces that code's text and adds the code
   when it is new), and `[draft].domains` (the only codes allowed);
3. the existing register: the domains its rows already use, verbatim, described by the config's
   plain label and the shipped text for a known code;
4. the eight shipped defaults (`model.DEFAULT_DOMAINS`).

A model only ever picks a domain from that set. It never writes an id: the tool suggests the next
free number per domain (the register's highest plus one, counting up for each proposal in the same
run) and only when the register's ids follow the `<domain>-<number>` convention.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

from riskrated.domain_settings import (
    BRIEF_DOMAIN_RE,
    MAX_DOMAINS,
    REGISTER_DOMAIN_RE,
    DraftSettings,
)

from .model import (
    DEFAULT_DOMAINS,
    Domain,
    DomainVocabulary,
    DraftError,
    ExistingRow,
)

ID_RE = re.compile(r"^(?P<prefix>.+?)-(?P<num>\d+)$")
NO_DEFINITION = "(no definition given; see the register rows in this domain)"
_MAX_LISTED = 5


def _register_definition(code: str, labels: Mapping[str, str]) -> str:
    """A register domain's text when nothing in the brief or riskrated.toml defines it: the
    config's plain label, then the shipped definition when the code is one of the eight."""
    parts: list[str] = []
    label = labels.get(code, "").strip()
    if label:
        parts.append(label if label.endswith(".") else f"{label}.")
    default = dict(DEFAULT_DOMAINS).get(code)
    if default:
        parts.append(default)
    return " ".join(parts) or NO_DEFINITION


def _numbers(rows: Sequence[ExistingRow], prefix: str) -> list[str]:
    out = []
    for row in rows:
        m = ID_RE.match(row.id)
        if m is not None and m["prefix"] == prefix:
            out.append(m["num"])
    return out


def _id_scheme(rows: Sequence[ExistingRow]) -> tuple[str, list[str]]:
    """`prefix-is-domain` unless the register shows otherwise; with the ids that show otherwise."""
    with_domain = [r for r in rows if r.domain]
    if with_domain:
        bad = [
            r.id for r in with_domain
            if (m := ID_RE.match(r.id)) is None or m["prefix"] != r.domain
        ]
    elif rows:
        bad = [] if any(ID_RE.match(r.id) for r in rows) else [r.id for r in rows]
    else:
        bad = []
    return ("unknown" if bad else "prefix-is-domain"), bad


def _check_config_code(code: str) -> None:
    if not BRIEF_DOMAIN_RE.match(code):
        raise DraftError(
            f"riskrated.toml adds the domain {code!r}, which is not an id prefix a person may add "
            "(capital letters and digits, 2 to 10 characters, starting with a letter)"
        )


def resolve_vocabulary(
    rows: Sequence[ExistingRow],
    brief_domains: Sequence[Domain] = (),
    labels: Mapping[str, str] | None = None,
    draft: DraftSettings | None = None,
) -> tuple[DomainVocabulary, list[str]]:
    """The domain vocabulary for a run, and notes about how it was decided.

    `rows` are the existing register's rows (empty when there is none); `labels` is the config
    `[domains]` table of plain labels; `draft` carries the config's definitions and `[draft]`
    restriction. See the module docstring for the precedence."""
    labels = labels or {}
    defs: Mapping[str, str] = draft.definitions if draft else {}
    only: tuple[str, ...] = draft.only if draft else ()
    notes: list[str] = []
    in_register = list(dict.fromkeys(r.domain for r in rows if r.domain))
    shipped = dict(DEFAULT_DOMAINS)

    base: list[tuple[str, str, str]]  # (code, definition, source)
    if brief_domains:
        source = "brief"
        base = [(d.id, d.definition, "brief") for d in brief_domains]
        missing = [d for d in in_register if d not in {b[0] for b in base}]
        if missing:
            notes.append(
                "The context brief sets the domains and leaves out ones the register uses: "
                f"{', '.join(missing)}. Drafts cannot be put in those; add them to the brief's "
                "`domains` if they should be allowed."
            )
        if defs or only:
            notes.append(
                "The context brief lists domains, so the domain definitions and [draft].domains "
                "in riskrated.toml are not used for this run (the brief wins)."
            )
    else:
        usable: list[str] = []
        skipped: list[str] = []
        for code in in_register:
            (usable if REGISTER_DOMAIN_RE.match(code) else skipped).append(code)
        if skipped:
            notes.append(
                f"Register domain(s) {', '.join(repr(s) for s in skipped[:_MAX_LISTED])} cannot "
                "be used as an id prefix (letters, digits and underscore, starting with a "
                "letter) and are left out of the domain list."
            )
        if only:
            source = "config"
            base = []
            for code in only:
                if code in defs:
                    if code not in usable and code not in shipped:
                        _check_config_code(code)
                    base.append((code, defs[code], "config"))
                elif code in usable:
                    base.append((code, _register_definition(code, labels), "register"))
                elif code in shipped:
                    base.append((code, shipped[code], "default"))
                else:
                    raise DraftError(
                        f"[draft].domains lists {code!r}, which has no definition: add "
                        f"`[domains.{code}] definition = \"...\"` to riskrated.toml"
                    )
            left_out = [c for c in usable if c not in only]
            if left_out:
                notes.append(
                    f"[draft].domains leaves out register domain(s) {', '.join(left_out)}: "
                    "drafts cannot be put in them."
                )
            notes.append(f"Domains come from [draft].domains: {', '.join(only)}.")
        else:
            if usable:
                source = "register"
                base = [
                    (c, defs[c], "config") if c in defs
                    else (c, _register_definition(c, labels), "register")
                    for c in usable
                ]
                notes.append(
                    f"Domains come from the existing register: {', '.join(usable)}. "
                    "Drafts can only use these (plus any domain riskrated.toml defines); list "
                    "`domains` in the context brief to change that."
                )
            else:
                source = "default"
                base = [
                    (c, defs[c], "config") if c in defs else (c, text, "default")
                    for c, text in DEFAULT_DOMAINS
                ]
                if in_register:
                    notes.append("No usable domain in the register; the default domains are used.")
            present = {b[0] for b in base}
            added = [c for c in defs if c not in present]
            for code in added:
                _check_config_code(code)
                base.append((code, defs[code], "config"))
            if added:
                notes.append(f"riskrated.toml adds the domain(s) {', '.join(added)}.")
    if len(base) > MAX_DOMAINS:
        raise DraftError(f"{len(base)} domains; at most {MAX_DOMAINS} are allowed")

    scheme, odd = _id_scheme(rows)
    if scheme == "unknown":
        shown = ", ".join(odd[:_MAX_LISTED]) + (" and more" if len(odd) > _MAX_LISTED else "")
        notes.append(
            "The register's ids do not follow `<domain>-<number>` with the prefix equal to the "
            f"domain (for example {shown}), so no register id is suggested; a person names them."
        )

    domains = []
    padded: list[int] = []
    matched = False
    for code, definition, origin in base:
        nums = _numbers(rows, code)
        matched = matched or bool(nums)
        padded += [len(n) for n in nums if n.startswith("0") and len(n) > 1]
        domains.append(
            Domain(code, definition, max((int(n) for n in nums), default=0), source=origin)
        )
    width = min(padded) if padded else (1 if matched else 2)
    return DomainVocabulary(tuple(domains), source, scheme, width), notes


def suggest_ids(vocab: DomainVocabulary, drafted: Sequence[str]) -> list[str | None]:
    """A suggested register id per drafted domain, in order: the register's highest plus one for
    that domain, counting up per proposal so no two proposals in a run share an id. None when the
    register's ids do not follow the convention (or the domain is not in the vocabulary)."""
    counters = {d.id: d.highest for d in vocab.domains}
    out: list[str | None] = []
    for code in drafted:
        if vocab.id_scheme != "prefix-is-domain" or code not in counters:
            out.append(None)
            continue
        counters[code] += 1
        out.append(f"{code}-{counters[code]:0{vocab.id_width}d}")
    return out
