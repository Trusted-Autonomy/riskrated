"""The typed contract of register drafting (plan 11, stage A).

This module is the one place that says what a model may be asked and what it may answer. It has
no I/O and no model calls. Everything a model returns is a `RiskDraft`: a PROPOSAL that a person
reviews. Nothing here is evidence (`evidence_status` is always `not-evidence`).

The API is shaped around the job, cataloguing risks, and not around a chat transport:

    identify_risks(IdentifyRequest) -> DraftBatch      draft rows for one component
    enrich_unrated(EnrichRequest)   -> DraftBatch      fill in an `UNRATED` row `rr plan apply` made

`riskrated.draft.drafter.RiskDrafter` implements both on top of a transport
(`riskrated.llm.provider.Provider`). The transport is an implementation detail.

Schemas are provisional v1.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from functools import cached_property
from typing import Any

from riskrated.errors import RiskratedError

from .segments import Slice

FACTS_SCHEMA = "rr-draft-facts"
RESPONSE_SCHEMA = "rr-draft-response"
PROPOSALS_SCHEMA = "rr-draft-proposals"
SCHEMA_VERSION = 1

IMPACT_CLASSES = ("I1", "I2", "I3", "I4")
LIKELIHOODS = (1, 2, 3, 4, 5)
CONFIDENCES = ("low", "medium", "high")

# Bounds on every model-supplied string: a validator rejects, never truncates.
MAX_TITLE = 160
MAX_TEXT = 1200
MAX_QUOTE = 600
MAX_LIST = 12
MAX_DRAFTS_PER_BATCH = 20
MAX_DOMAIN_REASON = 300  # one line: a validator rejects a longer or multi-line reason

# The register domains riskrated offers when a project gives none (a register, a brief or a
# `riskrated.toml` definition). Each is 2 to 4 sentences on one line: what belongs, what does not
# (with the neighbouring domain), and one boundary rule. The code is also the id prefix (`FIN`
# gives ids like `FIN-17`). `docs/domains.md` lists them; keep the two in step.
DEFAULT_DOMAINS: tuple[tuple[str, str], ...] = (
    ("FIN", "Money and what stands in for it: charges, refunds, credits, balances, prices, plans, "
     "trials, and the paid entitlements a payment is meant to grant. It belongs here when the "
     "harm is a wrong amount, or paid value that is given away, lost or not delivered. It does "
     "not belong here when the harm is who may act (SEC) or a missing record of what happened "
     "(AUD). Boundary rule: if you can state the harm as an amount that is too high, too low, or "
     "paid for and not received, file it under FIN."),
    ("SEC", "Who may do what: sign-in, sessions and tokens, roles and ownership checks, "
     "separation between tenants, secrets and keys, and deliberate abuse by someone acting "
     "outside their rights. It does not belong here when money is wrong with no one acting "
     "wrongly (FIN), when an action cannot be traced afterwards (AUD), or when the system is "
     "merely slow or down (AVAIL). Boundary rule: if the cause is a person or program being able "
     "to do, read or impersonate what they should not, file it under SEC."),
    ("AUD", "The record of what happened: audit logs, history, attribution of an action to a "
     "person or system, tamper evidence, and retention of those records. It belongs here when an "
     "action is allowed but cannot later be traced or proven. It does not belong here when the "
     "action itself should have been blocked (SEC) or when logs matter only for debugging and "
     "alerts (OPS). Boundary rule: if the harm is that we cannot show who did what and when, "
     "file it under AUD."),
    ("OPS", "Running the system day to day: monitoring, alerts, health and status checks, "
     "operator-facing logs, startup configuration checks, background and batch jobs, deploys, "
     "rollback and incident handling. It belongs here when the people running the system fail to "
     "learn of a problem, cannot diagnose it, or cannot recover in time. It does not belong here "
     "when the harm is the outage or slowness itself (AVAIL) or the way the code is developed and "
     "released (PROC). Boundary rule: if the harm is that operators are blind, late or unable to "
     "fix it, file it under OPS."),
    ("PROC", "How the software is developed and changed: code review, release and migration "
     "steps, dependencies and the build supply chain, test gaps, documentation, and who may "
     "merge or deploy. It belongs here when the harm comes from the way a change is made, not "
     "from how the running system behaves. It does not belong here when the risk lives in the "
     "running system (use the domain of its harm) or in a dev or CI setup (ENV). Boundary rule: "
     "if a better process step would remove the risk and the code itself is fine, file it under "
     "PROC."),
    ("AVAIL", "Whether the service answers: timeouts, retries, rate limits, load, queues, locks "
     "held during slow calls, dependency outages, capacity and single points of failure. It "
     "belongs here when users cannot get a timely answer, or one slow part stalls others. It does "
     "not belong here when the harm is that operators are not told (OPS) or that an attacker "
     "gains access (SEC). Boundary rule: if requests are slow, refused or lost because the system "
     "is overloaded or waiting, file it under AVAIL."),
    ("COMP", "Legal and regulatory duties: consent, privacy, retention and deletion of personal "
     "data, terms and notices users must accept, contract terms, and industry or government "
     "rules. It belongs here when the harm is a breach of a duty to a person or an authority, "
     "whatever the technical cause. It does not belong here when the issue is only protecting "
     "data from attackers (SEC). Boundary rule: if the harm is a fine, a complaint or a breach of "
     "a rule or contract you could name, file it under COMP."),
    ("ENV", "Development, test and CI environments: local setup, build images, test fixtures and "
     "seed data, differences between test and production, and tooling that behaves differently "
     "in CI. It belongs here when the risk exists only because of how those environments are "
     "built or configured. It does not belong here when production configuration is wrong (OPS) "
     "or when the way people work causes it (PROC). Boundary rule: if the risk disappears once "
     "the dev or CI environment is fixed, file it under ENV."),
)
# Where a domain's definition (and its place in the set) came from, highest precedence first.
DOMAIN_SOURCES = ("brief", "config", "register", "default")
ID_SCHEMES = ("prefix-is-domain", "unknown")

# How well riskrated reads a language. `decisions` means the decision (MC/DC) engine can read it;
# `outline` means the model reads the source text and nothing deterministic is derived from it.
SUPPORT_DECISIONS = "decisions"
SUPPORT_OUTLINE = "outline"


class DraftError(RiskratedError):
    """A drafting input or output is malformed, or an operation is refused."""


# ---------------------------------------------------------------------------------------------
# Facts: everything deterministic that a model is shown. No model text in here.
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class FileFact:
    path: str  # relative to the project root, posix
    language: str
    sha256: str
    lines: int
    size: int
    is_test: bool = False
    decisions: int = 0  # compound decisions the decision engine found in this file
    decision_lines: tuple[int, ...] = ()  # 1-based first line of each of those decisions


@dataclass(frozen=True)
class SkippedFile:
    """A source file discovery left out, and why: `too-large`, `binary` or `not-utf8`."""

    path: str
    reason: str
    lines: int = 0  # known only for `too-large`


@dataclass(frozen=True)
class LanguageFact:
    name: str
    files: int
    lines: int
    support: str  # SUPPORT_DECISIONS | SUPPORT_OUTLINE
    notes: str = ""


@dataclass(frozen=True)
class Component:
    name: str
    files: tuple[str, ...]  # paths of FileFact entries


@dataclass(frozen=True)
class GuardFact:
    id: str
    file: str
    function: str
    kind: str  # "deny-raise" | "assert"


@dataclass(frozen=True)
class ExistingRow:
    id: str
    description: str
    implementation: tuple[str, ...] = ()
    score: int | None = None
    domain: str | None = None


@dataclass(frozen=True)
class ClauseFact:
    standard: str
    id: str
    title: str
    summary: str  # a paraphrase from the pack, never standard text


@dataclass(frozen=True)
class OutcomeClass:
    """A kind of harm the target cares about. The catalogue is data, per target profile."""

    id: str
    label: str
    description: str
    typical_impact_class: str | None = None  # an estimate; see the profile's `status`


@dataclass(frozen=True)
class Domain:
    """A register domain: a closed-set tag on a risk, and the prefix of its register ids.

    `source` says where the domain and its definition came from, highest precedence first:
    `brief` (the context brief), `config` (a definition in riskrated.toml), `register` (a domain
    the existing register uses; described by its config label and the shipped text, if any) or
    `default` (shipped with riskrated)."""

    id: str
    definition: str
    highest: int = 0  # the highest number among the register's ids with this prefix; 0 = none
    source: str = "default"


@dataclass(frozen=True)
class DomainVocabulary:
    """The closed set of domains a draft may use, and how register ids are built from them.

    `source` says where the SET came from: `brief` (a person's override of everything), `config`
    (`[draft].domains` in riskrated.toml), `register` (the domains an existing register already
    uses, verbatim) or `default` (the shipped eight). Each domain also carries its own `source`;
    config definitions may add to or re-describe a `register` or `default` set. `id_scheme` is
    `prefix-is-domain` (ids look like `SEC-38`) or `unknown`, when the register's ids do not follow
    that rule, in which case no id is suggested."""

    domains: tuple[Domain, ...]
    source: str = "default"
    id_scheme: str = "prefix-is-domain"
    id_width: int = 2  # digits of the number part, zero padded (`FIN-07`)

    def ids(self) -> tuple[str, ...]:
        return tuple(d.id for d in self.domains)


def default_vocabulary() -> DomainVocabulary:
    return DomainVocabulary(tuple(Domain(i, d, source="default") for i, d in DEFAULT_DOMAINS))


@dataclass(frozen=True)
class ContextBrief:
    """What the system does and what a bad day looks like, confirmed by a person (A3b)."""

    purpose: str = ""
    users: str = ""
    assets: str = ""
    regulated: str = ""
    bad_day: str = ""
    extra_outcomes: tuple[OutcomeClass, ...] = ()
    domains: tuple[Domain, ...] = ()  # a person's override of the domain vocabulary
    confirmed_by: str | None = None  # a person; None means unconfirmed and drafts say so

    @property
    def empty(self) -> bool:
        return not (self.purpose or self.users or self.assets or self.regulated or self.bad_day)


@dataclass(frozen=True)
class Facts:
    root: str  # the absolute project root at build time (informational; never read back as a path)
    tool_version: str
    languages: tuple[LanguageFact, ...]
    files: tuple[FileFact, ...]
    components: tuple[Component, ...]
    guards: tuple[GuardFact, ...] = ()
    tests: tuple[str, ...] = ()
    existing_rows: tuple[ExistingRow, ...] = ()
    clauses: tuple[ClauseFact, ...] = ()
    outcomes: tuple[OutcomeClass, ...] = ()  # profile catalogue plus the brief's extras
    profile_id: str = ""
    profile_status: str = ""  # e.g. "unaudited-estimate"
    brief: ContextBrief = field(default_factory=ContextBrief)
    notes: tuple[str, ...] = ()
    domains: DomainVocabulary = field(default_factory=default_vocabulary)
    skipped_files: tuple[SkippedFile, ...] = ()  # source files that were never readable

    @cached_property
    def _file_index(self) -> dict[str, FileFact]:
        return {item.path: item for item in self.files}

    @cached_property
    def _component_index(self) -> dict[str, Component]:
        return {item.name: item for item in self.components}

    def file(self, path: str) -> FileFact | None:
        return self._file_index.get(path)

    def component(self, name: str) -> Component | None:
        return self._component_index.get(name)

    def outcome_ids(self) -> frozenset[str]:
        return frozenset(o.id for o in self.outcomes)

    def domain_ids(self) -> frozenset[str]:
        return frozenset(self.domains.ids())

    def clause_keys(self) -> frozenset[str]:
        return frozenset(f"{c.standard}:{c.id}" for c in self.clauses)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": FACTS_SCHEMA,
            "schema_version": SCHEMA_VERSION,
            "root": self.root,
            "tool_version": self.tool_version,
            "profile": {"id": self.profile_id, "status": self.profile_status},
            "languages": [_plain(x) for x in self.languages],
            "files": [_plain(x) for x in self.files],
            "components": [_plain(x) for x in self.components],
            "guards": [_plain(x) for x in self.guards],
            "tests": list(self.tests),
            "existing_rows": [_plain(x) for x in self.existing_rows],
            "clauses": [_plain(x) for x in self.clauses],
            "outcomes": [_plain(x) for x in self.outcomes],
            "brief": _plain(self.brief),
            "notes": list(self.notes),
            "domains": _plain(self.domains),
            "skipped_files": [_plain(x) for x in self.skipped_files],
        }

    @property
    def sha256(self) -> str:
        return sha256_json(self.to_dict())

    @staticmethod
    def from_dict(doc: Mapping[str, Any]) -> Facts:
        if doc.get("schema") != FACTS_SCHEMA or doc.get("schema_version") != SCHEMA_VERSION:
            raise DraftError(f"not an {FACTS_SCHEMA} v{SCHEMA_VERSION} document")
        if "domains" not in doc:  # a pack from before domains existed is rebuilt, never guessed
            raise DraftError(
                "the fact pack has no `domains` (it was written by an older riskrated); "
                "rebuild it with `rr draft facts`"
            )
        try:
            profile = doc.get("profile") or {}
            brief = doc.get("brief") or {}
            return Facts(
                root=str(doc["root"]),
                tool_version=str(doc["tool_version"]),
                languages=tuple(LanguageFact(**x) for x in doc["languages"]),
                files=tuple(
                    FileFact(**{**x, "decision_lines": tuple(x.get("decision_lines", ()))})
                    for x in doc["files"]
                ),
                components=tuple(
                    Component(name=x["name"], files=tuple(x["files"])) for x in doc["components"]
                ),
                guards=tuple(GuardFact(**x) for x in doc.get("guards", [])),
                tests=tuple(doc.get("tests", [])),
                existing_rows=tuple(
                    ExistingRow(
                        id=x["id"], description=x.get("description", ""),
                        implementation=tuple(x.get("implementation", [])), score=x.get("score"),
                        domain=x.get("domain"),
                    )
                    for x in doc.get("existing_rows", [])
                ),
                clauses=tuple(ClauseFact(**x) for x in doc.get("clauses", [])),
                outcomes=tuple(OutcomeClass(**x) for x in doc.get("outcomes", [])),
                profile_id=str(profile.get("id", "")),
                profile_status=str(profile.get("status", "")),
                brief=ContextBrief(
                    purpose=brief.get("purpose", ""), users=brief.get("users", ""),
                    assets=brief.get("assets", ""), regulated=brief.get("regulated", ""),
                    bad_day=brief.get("bad_day", ""),
                    extra_outcomes=tuple(
                        OutcomeClass(**x) for x in brief.get("extra_outcomes", [])),
                    domains=tuple(Domain(**x) for x in brief.get("domains", [])),
                    confirmed_by=brief.get("confirmed_by"),
                ),
                notes=tuple(doc.get("notes", [])),
                domains=_vocabulary_from_dict(doc["domains"]),
                skipped_files=tuple(SkippedFile(**x) for x in doc.get("skipped_files", [])),
            )
        except (KeyError, TypeError) as exc:
            raise DraftError(f"malformed {FACTS_SCHEMA} document: {exc!r}") from exc


def _vocabulary_from_dict(raw: Mapping[str, Any]) -> DomainVocabulary:
    return DomainVocabulary(
        domains=tuple(Domain(**x) for x in raw["domains"]),
        source=raw["source"], id_scheme=raw["id_scheme"], id_width=raw["id_width"],
    )


# ---------------------------------------------------------------------------------------------
# Requests: what one model call is asked to do.
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class IdentifyRequest:
    """Draft risk rows for one component, from an outcome back to the code that can cause it.
    `slices` are the pieces of the component's source this request shows (`segments.Slice`)."""

    component: str
    clause_keys: tuple[str, ...] = ()  # "standard:clause-id" to consider; may be empty
    slices: tuple[Slice, ...] = ()
    # Later requests for a component are told which risks the earlier ones proposed.
    already: tuple[str, ...] = ()
    chunk: int = 1


@dataclass(frozen=True)
class EnrichRequest:
    """Say what risk a guard-shaped decision protects. `proposal_id` is the `rr plan apply` id."""

    proposal_id: str
    implementation: tuple[str, ...]  # "path::function" as `rr plan apply` wrote them
    note: str = ""


# ---------------------------------------------------------------------------------------------
# Drafts: what a model may answer. Each is a proposal, never a register row.
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class CodeRef:
    path: str  # relative to the project root, posix
    symbol: str | None = None  # a function, class or method name in that file, if any


@dataclass(frozen=True)
class SourceQuote:
    """A verbatim line or lines from `path`. The tool finds the line number itself."""

    path: str
    text: str


@dataclass(frozen=True)
class SuggestedRating:
    """The model's suggestion. The reviewer rates first; this is shown after (anchoring rule)."""

    impact_class: str  # I1..I4
    likelihood: int  # 1..5
    rationale: str


@dataclass(frozen=True)
class RiskDraft:
    title: str
    outcome: str  # an OutcomeClass id from the catalogue
    domain: str  # the PRIMARY domain: an id from the vocabulary (closed set; the tool makes ids)
    domain_reason: str  # one line: why this domain
    mechanism: str  # how the code can lead to that outcome
    damage: str  # who or what is harmed, in plain words
    implementation: tuple[CodeRef, ...]
    quotes: tuple[SourceQuote, ...]  # the evidence in the code that this risk exists
    suggested: SuggestedRating
    clause_keys: tuple[str, ...] = ()  # "standard:clause-id"
    covering_tests: tuple[str, ...] = ()  # existing tests the model claims cover it
    assumptions: tuple[str, ...] = ()
    open_questions: tuple[str, ...] = ()
    confidence: str = "low"
    # A second domain whose boundary rule also clearly applies; None when only the primary does.
    secondary_domain: str | None = None
    secondary_reason: str | None = None  # one line; required when `secondary_domain` is set


@dataclass(frozen=True)
class DraftBatch:
    drafts: tuple[RiskDraft, ...]
    open_questions: tuple[str, ...] = ()  # things the model could not decide; for the person
    notes: str = ""


def sha256_json(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _plain(obj: Any) -> Any:
    """A frozen dataclass to plain JSON types (tuples become lists)."""
    if hasattr(obj, "__dataclass_fields__"):
        return {k: _plain(getattr(obj, k)) for k in obj.__dataclass_fields__}
    if isinstance(obj, (tuple, list)):
        return [_plain(x) for x in obj]
    return obj


def plain(obj: Any) -> Any:
    return _plain(obj)


def response_json_schema(
    outcome_ids: Sequence[str], domain_ids: Sequence[str] = ()
) -> dict[str, Any]:
    """The JSON Schema a provider is asked to enforce. The validator re-checks everything; a
    provider that cannot enforce a schema still gets the same checks."""
    str_list = {"type": "array", "items": {"type": "string"}, "maxItems": MAX_LIST}
    code_ref = {
        "type": "object", "additionalProperties": False, "required": ["path"],
        "properties": {"path": {"type": "string"}, "symbol": {"type": ["string", "null"]}},
    }
    quote = {
        "type": "object", "additionalProperties": False, "required": ["path", "text"],
        "properties": {"path": {"type": "string"}, "text": {"type": "string"}},
    }
    suggested = {
        "type": "object", "additionalProperties": False,
        "required": ["impact_class", "likelihood", "rationale"],
        "properties": {
            "impact_class": {"enum": list(IMPACT_CLASSES)},
            "likelihood": {"enum": list(LIKELIHOODS)},
            "rationale": {"type": "string"},
        },
    }
    draft = {
        "type": "object", "additionalProperties": False,
        "required": ["title", "outcome", "domain", "domain_reason", "mechanism", "damage",
                     "implementation", "quotes", "suggested", "confidence"],
        "properties": {
            "title": {"type": "string"},
            "outcome": {"enum": list(outcome_ids)} if outcome_ids else {"type": "string"},
            "domain": {"enum": list(domain_ids)} if domain_ids else {"type": "string"},
            "domain_reason": {"type": "string"},
            "secondary_domain": {"enum": [*domain_ids, None]} if domain_ids
            else {"type": ["string", "null"]},
            "secondary_reason": {"type": ["string", "null"]},
            "mechanism": {"type": "string"},
            "damage": {"type": "string"},
            "implementation": {"type": "array", "items": code_ref, "minItems": 1,
                               "maxItems": MAX_LIST},
            "quotes": {"type": "array", "items": quote, "minItems": 1, "maxItems": MAX_LIST},
            "suggested": suggested,
            "clause_keys": str_list,
            "covering_tests": str_list,
            "assumptions": str_list,
            "open_questions": str_list,
            "confidence": {"enum": list(CONFIDENCES)},
        },
    }
    return {
        "type": "object", "additionalProperties": False, "required": ["drafts"],
        "properties": {
            "drafts": {"type": "array", "items": draft, "maxItems": MAX_DRAFTS_PER_BATCH},
            "open_questions": str_list,
            "notes": {"type": "string"},
        },
    }


def parse_batch(doc: Any) -> DraftBatch:
    """A model's JSON to a `DraftBatch`. Structure only: wrong types or missing keys raise
    `DraftError`. Whether a draft is TRUE about the code is the validator's job."""
    if not isinstance(doc, Mapping):
        raise DraftError("response is not a JSON object")
    unknown = set(doc) - {"drafts", "open_questions", "notes", "schema", "schema_version"}
    if unknown:
        raise DraftError(f"unknown key(s) in response: {', '.join(sorted(unknown))}")
    raw_drafts = doc.get("drafts")
    if not isinstance(raw_drafts, list):
        raise DraftError("response has no `drafts` list")
    drafts = tuple(_parse_draft(x, i) for i, x in enumerate(raw_drafts))
    return DraftBatch(
        drafts=drafts,
        open_questions=_strs(doc.get("open_questions", []), "open_questions"),
        notes=_str(doc.get("notes", ""), "notes"),
    )


def _str(value: Any, where: str) -> str:
    if not isinstance(value, str):
        raise DraftError(f"{where} must be a string")
    return value


def _opt_str(value: Any, where: str) -> str | None:
    if value is not None and not isinstance(value, str):
        raise DraftError(f"{where} must be a string or null")
    return value


def _strs(value: Any, where: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        raise DraftError(f"{where} must be a list of strings")
    return tuple(value)


def _parse_draft(raw: Any, index: int) -> RiskDraft:
    where = f"drafts[{index}]"
    if not isinstance(raw, Mapping):
        raise DraftError(f"{where} must be an object")
    allowed = {
        "title", "outcome", "domain", "domain_reason", "mechanism", "damage", "implementation",
        "quotes", "suggested", "clause_keys", "covering_tests", "assumptions", "open_questions",
        "confidence", "secondary_domain", "secondary_reason",
    }
    unknown = set(raw) - allowed
    if unknown:
        raise DraftError(f"{where}: unknown key(s): {', '.join(sorted(unknown))}")
    for key in ("title", "outcome", "domain", "domain_reason", "mechanism", "damage",
                "implementation", "quotes", "suggested"):
        if key not in raw:
            raise DraftError(f"{where}: missing `{key}`")
    refs: list[CodeRef] = []
    for j, x in enumerate(_list(raw["implementation"], f"{where}.implementation")):
        if not isinstance(x, Mapping) or not isinstance(x.get("path"), str):
            raise DraftError(f"{where}.implementation[{j}] needs a string `path`")
        symbol = x.get("symbol")
        if symbol is not None and not isinstance(symbol, str):
            raise DraftError(f"{where}.implementation[{j}].symbol must be a string or null")
        refs.append(CodeRef(path=x["path"], symbol=symbol))
    quotes: list[SourceQuote] = []
    for j, x in enumerate(_list(raw["quotes"], f"{where}.quotes")):
        if not isinstance(x, Mapping) or not isinstance(x.get("path"), str) \
                or not isinstance(x.get("text"), str):
            raise DraftError(f"{where}.quotes[{j}] needs string `path` and `text`")
        quotes.append(SourceQuote(path=x["path"], text=x["text"]))
    s = raw["suggested"]
    if not isinstance(s, Mapping):
        raise DraftError(f"{where}.suggested must be an object")
    likelihood = s.get("likelihood")
    if isinstance(likelihood, bool) or not isinstance(likelihood, int):
        raise DraftError(f"{where}.suggested.likelihood must be an integer")
    suggested = SuggestedRating(
        impact_class=_str(s.get("impact_class"), f"{where}.suggested.impact_class"),
        likelihood=likelihood,
        rationale=_str(s.get("rationale"), f"{where}.suggested.rationale"),
    )
    return RiskDraft(
        title=_str(raw["title"], f"{where}.title"),
        outcome=_str(raw["outcome"], f"{where}.outcome"),
        domain=_str(raw["domain"], f"{where}.domain"),
        domain_reason=_str(raw["domain_reason"], f"{where}.domain_reason"),
        mechanism=_str(raw["mechanism"], f"{where}.mechanism"),
        damage=_str(raw["damage"], f"{where}.damage"),
        implementation=tuple(refs),
        quotes=tuple(quotes),
        suggested=suggested,
        clause_keys=_strs(raw.get("clause_keys", []), f"{where}.clause_keys"),
        covering_tests=_strs(raw.get("covering_tests", []), f"{where}.covering_tests"),
        assumptions=_strs(raw.get("assumptions", []), f"{where}.assumptions"),
        open_questions=_strs(raw.get("open_questions", []), f"{where}.open_questions"),
        confidence=_str(raw.get("confidence", "low"), f"{where}.confidence"),
        secondary_domain=_opt_str(raw.get("secondary_domain"), f"{where}.secondary_domain"),
        secondary_reason=_opt_str(raw.get("secondary_reason"), f"{where}.secondary_reason"),
    )


def _list(value: Any, where: str) -> list[Any]:
    if not isinstance(value, list):
        raise DraftError(f"{where} must be a list")
    return value
