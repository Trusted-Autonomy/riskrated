"""`rr scans propose` (it lives under draft/ because it writes the drafts file `rr draft` reads, and
gates never import draft/): turn unbaselined scan findings into register-gap proposals.

Reads what is already on disk: the scan records (`[scans].dir`), the baseline and the register.
It runs no scanner, calls no network service and no model, so the same inputs and `--as-of` give
the same file byte for byte. It never edits the register.

Findings are grouped by class (a CWE id when the finding carries one, else the scan kind or the
rule) and by component (the folder of the file, at most three levels deep). A cluster is covered
when a register row

- names the same weakness in its own text (the CWE number, the class name or the rule id, as
  whole words), or
- cites `scan:<name>` for a scan that reported part of the cluster AND names a file of the
  cluster in its `implementation` (the file itself or a folder above it).

Sharing a file with the cluster is not coverage, and neither is citing the scan alone. Findings
in paths matching `[scans].exclude` are not proposed for (they are counted and listed); the
gate still counts them.

An uncovered cluster becomes a proposed `add_row` item; a cluster covered by a row's own text,
where the row does not cite the scan, becomes one `add_covering_test` suggestion per row and
scan. The file has the shape `rr draft` reads
(`rr-draft-proposals`), so `rr draft show`, `rr draft resolve` and `rr draft apply` take it: apply
adds each chosen row to the register as `status: provisional`, which no gate counts.

Two lists run the other way: register rows that claim a security mitigation but cite no test and
no scan, and finding classes that no register row names.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

from riskrated import __version__
from riskrated.config import Config
from riskrated.pathglob import matches_any
from riskrated.register import Row
from riskrated.scans.baseline import Baseline
from riskrated.scans.check import above_threshold, effective_expiry
from riskrated.scans.model import SEVERITY_RANK, UNKNOWN, Finding, ScanRecord
from riskrated.scans.settings import SCAN_PREFIX, ScansSettings
from riskrated.standards.yamlio import dump_yaml

from .domains import suggest_ids
from .facts import load_project_brief, project_domains
from .model import PROPOSALS_SCHEMA, SCHEMA_VERSION, DomainVocabulary, plain
from .proposals import PROPOSALS_NAME
from .signals import NEEDS_HUMAN

ORIGIN = "scan-findings"
PROVIDER = "rr-scans-propose"
MAX_FILES = 10
MAX_LISTED = 8
NOTICE = (
    "These are PROPOSED register rows drafted by `rr scans propose` from recorded scan findings "
    "with fixed rules (no model, no network). They are not evidence and not ratings; riskrated "
    "did not check that any finding is real. A person reviews each one. `rr draft apply` adds "
    "chosen rows to the register as provisional rows that no gate counts."
)

# (label, other names a row may use, what goes wrong in plain words, default domain, the test)
_CLASSES: dict[str, tuple[str, tuple[str, ...], str, str, str]] = {
    "CWE-22": ("Path traversal", ("directory traversal",),
               "a request can make the code read or write files outside the folder it should "
               "stay in", "SEC",
               "pass `../` and an absolute path as the file name and assert the code refuses "
               "both and touches nothing outside its folder"),
    "CWE-78": ("OS command injection", ("shell injection", "command injection"),
               "untrusted input can run commands on the server", "SEC",
               "pass a shell separator (`;`, `&&`, a backtick) as input and assert no extra "
               "command runs"),
    "CWE-79": ("Cross-site scripting", ("xss",),
               "a script planted in stored or sent text runs in another user's browser", "SEC",
               "render text holding `<script>` and assert the output is escaped"),
    "CWE-89": ("SQL injection", ("sqli",),
               "untrusted input can change a database query, so data is read or changed that "
               "the caller may not touch", "SEC",
               "pass a quote and a SQL comment marker as input and assert the query returns "
               "only the rows it should and no database error text"),
    "CWE-94": ("Code injection", ("eval injection",),
               "untrusted input can be run as code", "SEC",
               "pass an expression that would have a visible effect and assert it is never run"),
    "CWE-95": ("Eval injection", ("eval",),
               "untrusted input can be run as code through an eval call", "SEC",
               "pass an expression that would have a visible effect and assert it is never run"),
    "CWE-125": ("Out-of-bounds read", ("buffer over-read",),
                "the code reads memory past the end of a buffer, which can leak data or crash",
                "SEC", "feed an input one element longer than the limit and assert a clean error"),
    "CWE-190": ("Integer overflow", ("integer wraparound",),
                "a number that grows past its limit wraps around, which can give wrong sizes or "
                "amounts", "SEC",
                "use the largest value the type holds and assert the result is refused or "
                "correct"),
    "CWE-200": ("Sensitive information exposure", ("information leak", "data exposure"),
                "private data reaches someone who should not see it", "SEC",
                "ask as the wrong user and assert the private fields are absent"),
    "CWE-326": ("Inadequate encryption strength", ("weak key size", "short key"),
                "the key is too short, so an attacker can break the encryption with modest "
                "effort", "SEC",
                "assert the code refuses a key shorter than the approved size"),
    "CWE-259": ("Hard-coded password", ("hardcoded password",),
                "a password in the code is known to everyone who can read the code", "SEC",
                "assert the code takes the value from configuration and fails when it is unset"),
    "CWE-285": ("Improper authorization", ("missing authorization", "broken access control"),
                "a user can do something their role should not allow", "SEC",
                "call it as a user without the role and assert it is refused"),
    "CWE-287": ("Improper authentication", ("broken authentication",),
                "someone can act as a user without proving who they are", "SEC",
                "call it with no credential and with a wrong one and assert both are refused"),
    "CWE-295": ("Improper certificate validation", ("tls verification disabled",),
                "the code talks to a server without checking who it is, so a middleman can "
                "read or change the traffic", "SEC",
                "point it at a host with a bad certificate and assert the call fails"),
    "CWE-306": ("Missing authentication", ("unauthenticated endpoint",),
                "an action that needs a signed-in user can be reached without one", "SEC",
                "call it with no session and assert it is refused"),
    "CWE-311": ("Missing encryption", ("cleartext transmission",),
                "private data travels or rests unencrypted", "SEC",
                "assert the stored or sent form is not the plain value"),
    "CWE-327": ("Weak cryptography", ("broken hash", "weak cipher"),
                "a weak algorithm protects data, so an attacker can break it", "SEC",
                "assert the code uses the approved algorithm and rejects the weak one"),
    "CWE-330": ("Weak randomness", ("insecure random",),
                "values meant to be unguessable (tokens, ids) can be predicted", "SEC",
                "assert tokens come from the secure generator and are not repeated"),
    "CWE-352": ("Cross-site request forgery", ("csrf",),
                "another site can make a signed-in user's browser perform an action", "SEC",
                "send the action without the anti-forgery token and assert it is refused"),
    "CWE-400": ("Uncontrolled resource use", ("denial of service", "resource exhaustion"),
                "one request can use so much time or memory that others are refused", "AVAIL",
                "send the largest input the limit allows plus one and assert a fast refusal"),
    "CWE-434": ("Unrestricted file upload", ("file upload",),
                "an uploaded file of any type or size is accepted and stored", "SEC",
                "upload a disallowed type and an oversized file and assert both are refused"),
    "CWE-502": ("Unsafe deserialization", ("insecure deserialization", "pickle"),
                "untrusted data is turned back into objects, which can run code", "SEC",
                "load a crafted payload and assert it is refused, not executed"),
    "CWE-605": ("Multiple binds to the same port", ("port binding conflict",),
                "another program can take over the port, so traffic meant for this service goes "
                "elsewhere", "SEC",
                "start the service twice on one port and assert the second start fails cleanly"),
    "CWE-601": ("Open redirect", ("unvalidated redirect",),
                "a link on this site can send users to a site chosen by an attacker", "SEC",
                "pass an outside address as the redirect target and assert it is refused"),
    "CWE-611": ("XML external entity", ("xxe",),
                "an XML file can make the server read local files or call other servers", "SEC",
                "parse a document that declares an external entity and assert it is not "
                "resolved"),
    "CWE-703": ("Improper handling of exceptional conditions", ("unhandled exception",
                                                                 "silent failure"),
                "an error is ignored or unhandled, so the code carries on in a wrong state or "
                "fails without anyone seeing it", "SEC",
                "force the failing call to raise and assert the code stops safely and reports "
                "it"),
    "CWE-798": ("Hard-coded credentials", ("hardcoded credentials", "hard-coded secret"),
                "a key or password in the code is known to everyone who can read the code", "SEC",
                "assert the code reads the credential from configuration and fails when it is "
                "unset"),
    "CWE-915": ("Unsafe object attribute update", ("mass assignment",),
                "a request can set fields it should not, such as a role or a price", "SEC",
                "send an extra field such as `is_admin` and assert it is ignored or refused"),
    "CWE-918": ("Server-side request forgery", ("ssrf",),
                "a user can make the server call internal addresses", "SEC",
                "pass an internal address as the target and assert it is refused"),
    "CWE-939": ("Missing check on a custom URL handler", ("unverified url scheme",
                                                           "deep link"),
                "a link from another app or site can start an action in this app without a "
                "check on who sent it", "SEC",
                "open the handler with a link from an untrusted source and assert it is "
                "refused or asks the user"),
    "CWE-1333": ("Regular-expression denial of service", ("redos",),
                 "a crafted string makes a pattern match run for a very long time", "AVAIL",
                 "match the pattern against a long repeating string and assert it finishes "
                 "quickly"),
}
_SECRET = ("Committed secret", ("hard-coded secret", "leaked secret", "api key"),
           "a key or password in the repository can be used by anyone who can read it", "SEC",
           "assert the file no longer holds the value and that the key was rotated")
_DEPENDENCY = ("Known-vulnerable dependency", ("vulnerable dependency", "vulnerable library"),
               "the project ships a library version with a published vulnerability", "PROC",
               "upgrade or pin the library and assert the audit is clean; add a test of the "
               "behaviour the advisory describes when the project calls the affected code")
_OTHER_HARM = "read the finding to see what it lets someone do"
_PATH_HINTS: dict[str, tuple[str, ...]] = {
    "FIN": ("billing", "payment", "invoice", "charge", "refund", "price", "ledger", "checkout"),
    "AUD": ("audit",),
    "COMP": ("privacy", "consent", "gdpr"),
    "OPS": ("deploy", "monitor", "alert", "cron"),
    "SEC": ("auth", "login", "session", "token", "crypto", "secret", "permission"),
}
_SECURITY_WORDS = re.compile(
    r"(?i)\b(inject\w*|auth\w*|csrf|xss|secret\w*|credential\w*|encrypt\w*|crypt\w*|token\w*|"
    r"password\w*|sanitiz\w*|escap\w*|tls|permission\w*|access control|vulnerab\w*|cwe-\d+)\b"
)
_CWE_ID = re.compile(r"^CWE-(\d+)$")


@dataclass(frozen=True)
class ClassInfo:
    key: str
    label: str
    aliases: tuple[str, ...]
    harm: str
    domain: str | None
    test: str
    domain_reason: str


@dataclass
class Cluster:
    cls: ClassInfo
    component: str
    findings: list[tuple[str, Finding]] = field(default_factory=list)  # (scan name, finding)

    @property
    def scans(self) -> list[str]:
        return sorted({s for s, _ in self.findings})

    @property
    def files(self) -> list[str]:
        return sorted({f.path for _, f in self.findings if f.path})

    @property
    def rules(self) -> list[str]:
        return sorted({f.rule for _, f in self.findings if f.rule})

    @property
    def cwes(self) -> list[str]:
        found = {t for _, f in self.findings for t in f.tags}
        if _CWE_ID.match(self.cls.key):
            found.add(self.cls.key)
        return sorted(found)

    @property
    def top_severity(self) -> str:
        sevs = [f.severity for _, f in self.findings]
        if UNKNOWN in sevs:
            return UNKNOWN
        return max(sevs, key=lambda s: SEVERITY_RANK[s])

    @property
    def cid(self) -> str:
        digest = hashlib.sha256(f"{self.cls.key}|{self.component}".encode()).hexdigest()
        return f"SP-{digest[:8].upper()}"


@dataclass(frozen=True)
class Covering:
    row_id: str
    reasons: tuple[str, ...]  # "names-class", "names-file", "cites-scan"
    cites: bool  # the row already cites a scan of the cluster

    @property
    def by_class(self) -> bool:
        """The row's own text names the weakness (CWE number or class name), not only a file."""
        return "names-class" in self.reasons


@dataclass
class Proposals:
    as_of: date
    min_severity: str | None
    records_read: tuple[str, ...]
    findings_total: int
    clusters: list[Cluster]
    covered: list[tuple[Cluster, list[Covering]]]
    new: list[Cluster]
    citations: list[tuple[str, str, list[str]]]  # (row id, scan name, cluster ids)
    unevidenced_rows: list[tuple[str, str]]  # (row id, first mitigation or description)
    classes_without_row: list[tuple[str, int, list[str]]]  # (label, findings, scans)
    notes: list[str]
    document: dict[str, Any]
    excluded: list[tuple[str, int]]  # (scan, findings skipped by [scans].exclude)
    suggested_ids: dict[str, str | None]


def _class_of(finding: Finding, kind: str) -> ClassInfo:
    for tag in finding.tags:
        if tag in _CLASSES:
            label, aliases, harm, domain, test = _CLASSES[tag]
            return ClassInfo(tag, f"{label} ({tag})", aliases, harm, domain, test,
                             f"the weakness class {tag} belongs to {domain} in rr's fixed table")
    if finding.tags:
        tag = finding.tags[0]
        return ClassInfo(tag, tag, (), _OTHER_HARM, None, "write a test that exercises the "
                         "flagged code with hostile input and assert the scanner's concern "
                         "does not happen", "this CWE id is not in rr's table")
    if kind == "secret-scan":
        label, aliases, harm, domain, test = _SECRET
        return ClassInfo("secret", label, aliases, harm, domain, test,
                         "a committed secret is an access-control problem")
    if kind == "dependency-audit":
        label, aliases, harm, domain, test = _DEPENDENCY
        return ClassInfo("dependency", label, aliases, harm, domain, test,
                         "dependencies belong to the build supply chain")
    rule = finding.rule or finding.id.split(":", 1)[0]
    return ClassInfo(f"rule:{rule}", f"Rule {rule}", (rule.lower(),), _OTHER_HARM, None,
                     "write a test that exercises the flagged code with hostile input and "
                     "assert the scanner's concern does not happen",
                     "the rule has no CWE tag, so the domain comes from the path")


def _component(path: str | None, kind: str) -> str:
    if kind == "dependency-audit":
        return "dependencies"
    if not path:
        return "(no path recorded)"
    parent = path.rsplit("/", 1)[0] if "/" in path else ""
    return "/".join(parent.split("/")[:3]) if parent else "(project root)"


def _domain_for(cls: ClassInfo, component: str, kind: str, allowed: Collection[str]
                ) -> tuple[str | None, str, str | None, str | None]:
    """(domain, reason, secondary domain, secondary reason). A domain the project's vocabulary
    does not have is dropped, so a person picks one (`rr draft resolve`)."""
    hinted = next((d for d, words in _PATH_HINTS.items()
                   if any(w in component.lower() for w in words)), None)
    domain, reason = cls.domain, cls.domain_reason
    if domain is None:
        if hinted and hinted in allowed:
            domain, reason = hinted, f"the folder name {component!r} points to {hinted}"
        else:
            domain = "PROC" if kind == "dependency-audit" else "SEC"
            reason = f"no class or folder hint; {domain} is the default for {kind} findings"
    secondary = secondary_reason = None
    if hinted and hinted != domain:
        secondary = hinted
        secondary_reason = f"the folder name {component!r} points to {hinted}"
    if domain not in allowed:
        return None, f"{domain} is not one of this project's domains; choose one", None, None
    if secondary and secondary not in allowed:
        secondary = secondary_reason = None
    return domain, reason, secondary, secondary_reason


def _impl_path(entry: str) -> str:
    return entry.split("::", 1)[0].strip().removeprefix("./")


def _covers_file(impl: str, file: str) -> bool:
    return bool(impl) and (file == impl or file.startswith(impl.rstrip("/") + "/"))


def _row_text(row: Row) -> str:
    return " ".join([row.description, *row.mitigations]).lower()


def _names_class(text: str, cluster: Cluster) -> bool:
    """Does the row text name the weakness: the CWE number, the class name or one of its aliases,
    or a rule id of the cluster, as whole words?"""
    for cwe in cluster.cwes:
        match = _CWE_ID.match(cwe)
        if match and re.search(rf"\bcwe[-_ ]?0*{match.group(1)}\b", text):
            return True
    names = [cluster.cls.label.split(" (")[0].lower(), *cluster.cls.aliases, *cluster.rules]
    return any(
        re.search(rf"(?<!\w){re.escape(n.lower())}(?!\w)", text) for n in names if len(n) > 2
    )


def _covering(cluster: Cluster, rows: Sequence[Row]) -> list[Covering]:
    """Rows that cover the cluster. A row covers it when its text names the weakness, or when it
    cites a scan of the cluster and its `implementation` names a file in it. Sharing a file with
    the cluster is not coverage, and neither is citing the scan alone."""
    found: list[Covering] = []
    scans = {SCAN_PREFIX + s for s in cluster.scans}
    for row in rows:
        impls = [_impl_path(e) for e in row.implementation]
        names_file = any(_covers_file(i, f) for i in impls for f in cluster.files)
        names_class = _names_class(_row_text(row), cluster)
        cites = any(e in scans for e in row.covering_tests)
        if not (names_class or (cites and names_file)):
            continue
        reasons = [r for r, on in (("names-class", names_class), ("names-file", names_file),
                                   ("cites-scan", cites)) if on]
        found.append(Covering(row.id, tuple(reasons), cites))
    return found


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")[:40] or "finding"


def _first_line(text: str, limit: int = 100) -> str:
    line = " ".join(text.split())
    return line if len(line) <= limit else line[: limit - 3] + "..."


def _unevidenced(rows: Iterable[Row]) -> list[tuple[str, str]]:
    """Rows that claim a security mitigation, cite no test and cite no scan."""
    out: list[tuple[str, str]] = []
    for row in rows:
        security = (row.domain or "").upper() == "SEC" or bool(
            _SECURITY_WORDS.search(" ".join([row.description, *row.mitigations]))
        )
        if row.mitigations and security and not row.covering_tests:
            out.append((row.id, _first_line(row.mitigations[0])))
    return sorted(out)


def _proposal_item(
    cluster: Cluster, suggested_id: str | None, vocab_sources: dict[str, str],
    allowed: Collection[str], kind: str,
) -> dict[str, Any]:
    cls = cluster.cls
    n = len(cluster.findings)
    scans = cluster.scans
    domain, reason, secondary, secondary_reason = _domain_for(cls, cluster.component, kind, allowed)
    files = cluster.files
    description = (
        f"{cls.label} flagged by scan {', '.join(scans)} in {cluster.component} "
        f"({n} finding(s), highest {cluster.top_severity}). Harm: {cls.harm}"
    )
    warnings = []
    if len(files) > MAX_FILES:
        warnings.append(f"{len(files) - MAX_FILES} more file(s) are in this cluster; "
                        f"`rr scans show --name {scans[0]}` lists them")
    item: dict[str, Any] = {
        "id": cluster.cid,
        "kind": "add_row",
        "status": "proposed",
        "evidence_status": "not-evidence",
        "origin": ORIGIN,
        "request": "scan:" + "+".join(scans),
        "clause_ids": [],
        "draft_row": {
            "id": suggested_id,
            "domain": domain,
            "description": description,
            "implementation": files[:MAX_FILES],
            "impact_class": None,
            "likelihood": None,
            "covering_tests": [SCAN_PREFIX + s for s in scans],
        },
        "outcome": cls.label,
        "domain": domain,
        "domain_source": vocab_sources.get(domain) if domain else None,
        "domain_reason": reason,
        "secondary_domain": secondary,
        "secondary_reason": secondary_reason,
        "suggested_id": suggested_id,
        "mechanism": (
            f"Scan {', '.join(scans)} reported {n} finding(s) not in the baseline: rule(s) "
            f"{', '.join(cluster.rules) or 'not recorded'}; file(s) "
            f"{', '.join(files[:MAX_LISTED]) or 'not recorded'}."
        ),
        "damage": cls.harm,
        "quotes": [],
        "assumptions": ["The scanner's finding is taken as reported; riskrated did not check "
                        "that it is real."],
        "open_questions": [
            "Is the finding real? If not, accept it with `rr scans baseline` and a reason.",
            "Which test shows it closed? See recommended_test.",
        ],
        "confidence": None,
        "warnings": warnings,
        "suggested_rating": None,
        "recommended_test": {
            "name": f"test_{_slug(cls.label)}_{_slug(cluster.component)}_is_closed",
            "asserts": cls.test,
            "cite_as": "a covering test, plus " + ", ".join(SCAN_PREFIX + s for s in scans)
                       + " so the register also requires the scan to stay current and clean",
        },
        "finding_ids": sorted(f.id for _, f in cluster.findings),
    }
    if domain is None:
        item["domain_status"] = NEEDS_HUMAN
    return item


def build(
    config: Config, rows: Sequence[Row], provisional: Sequence[Row],
    records: dict[str, ScanRecord], baseline: Baseline, *, as_of: date,
    names: Sequence[str] = (), min_severity: str | None = None,
) -> Proposals:
    settings = config.scans
    assert settings is not None
    selected = {n: r for n, r in sorted(records.items()) if not names or n in names}
    notes: list[str] = []
    for name in names:
        if name not in records:
            notes.append(f"no scan record named {name!r} in {settings.dir}")
    clusters: dict[tuple[str, str], Cluster] = {}
    kinds: dict[str, str] = {}
    total = 0
    excluded: dict[str, int] = {}
    for name, record in selected.items():
        if effective_expiry(record, settings) < as_of:
            notes.append(f"scan {name!r} expired {effective_expiry(record, settings)}: its "
                         f"findings may be out of date (re-record it)")
        accepted = baseline.active_ids(name, as_of)
        threshold = min_severity or settings.threshold_for(name)
        for finding in record.findings:
            if finding.id in accepted or not above_threshold(finding.severity, threshold):
                continue
            if finding.path and matches_any(finding.path, settings.exclude):
                excluded[name] = excluded.get(name, 0) + 1
                continue
            total += 1
            cls = _class_of(finding, record.kind)
            comp = _component(finding.path, record.kind)
            kinds[f"{cls.key}|{comp}"] = record.kind
            cluster = clusters.setdefault((cls.key, comp), Cluster(cls, comp))
            cluster.findings.append((name, finding))
    ordered = [clusters[k] for k in sorted(clusters)]
    every_row = [*rows, *provisional]
    covered: list[tuple[Cluster, list[Covering]]] = []
    new: list[Cluster] = []
    cite: dict[tuple[str, str], list[str]] = {}
    for cluster in ordered:
        cover = _covering(cluster, every_row)
        if cover:
            covered.append((cluster, cover))
            for c in cover:
                if c.by_class and not c.cites:
                    for scan in cluster.scans:
                        cite.setdefault((c.row_id, scan), []).append(cluster.cid)
        else:
            new.append(cluster)
    citations = [(r, s, ids) for (r, s), ids in sorted(cite.items())]

    class_rows: dict[str, list[Cluster]] = {}
    for cluster in ordered:
        class_rows.setdefault(cluster.cls.key, []).append(cluster)
    without: list[tuple[str, int, list[str]]] = []
    for _key, group in sorted(class_rows.items()):
        probe = group[0]
        merged = Cluster(probe.cls, "", [pair for g in group for pair in g.findings])
        if not any(_names_class(_row_text(r), merged) for r in every_row):
            without.append((probe.cls.label, len(merged.findings), merged.scans))

    _, vocab, vnotes = project_domains(
        config.root, config, None, load_project_brief(config.root, None)
    )
    notes.extend(vnotes)
    ids = _suggested(vocab, new, kinds)
    vocab_sources = {d.id: d.source for d in vocab.domains}
    items: list[dict[str, Any]] = [
        _proposal_item(c, ids[c.cid], vocab_sources, vocab.ids(),
                       kinds[f"{c.cls.key}|{c.component}"])
        for c in new
    ]
    for row_id, scan, cids in citations:
        items.append({
            "id": f"SC-{hashlib.sha256(f'{row_id}|{scan}'.encode()).hexdigest()[:8].upper()}",
            "kind": "add_covering_test",
            "status": "proposed",
            "evidence_status": "not-evidence",
            "origin": ORIGIN,
            "row": row_id,
            "entry": SCAN_PREFIX + scan,
            "note": f"the row's own text names the weakness of cluster(s) "
                    f"{', '.join(cids)}; citing the scan makes `rr check scans` require it. "
                    f"Add it to covering_tests by hand (rr draft apply only adds new rows).",
        })
    unevidenced = _unevidenced(rows)
    skipped = sorted(excluded.items())
    document = _document(config, settings, selected, baseline, as_of, min_severity, vocab, items,
                         covered, unevidenced, without, notes, dict(skipped))
    return Proposals(
        as_of=as_of, min_severity=min_severity, records_read=tuple(selected), findings_total=total,
        clusters=ordered, covered=covered, new=new, citations=citations,
        unevidenced_rows=unevidenced, classes_without_row=without, notes=notes,
        document=document, excluded=skipped, suggested_ids=ids,
    )


def _suggested(vocab: DomainVocabulary, new: Sequence[Cluster], kinds: dict[str, str]
               ) -> dict[str, str | None]:
    allowed = vocab.ids()
    domains = [
        _domain_for(c.cls, c.component, kinds[f"{c.cls.key}|{c.component}"], allowed)[0]
        for c in new
    ]
    known = [d for d in domains if d]
    given = iter(suggest_ids(vocab, known))
    return {c.cid: (next(given) if d else None) for c, d in zip(new, domains, strict=True)}


def _document(
    config: Config, settings: ScansSettings, selected: dict[str, ScanRecord], baseline: Baseline,
    as_of: date, min_severity: str | None, vocab: DomainVocabulary, items: list[dict[str, Any]],
    covered: Sequence[tuple[Cluster, Sequence[Covering]]], unevidenced: Sequence[tuple[str, str]],
    without: Sequence[tuple[str, int, list[str]]], notes: Sequence[str],
    excluded: dict[str, int],
) -> dict[str, Any]:
    inputs: dict[str, Any] = {
        "as_of": as_of.isoformat(),
        "min_severity": min_severity or "each scan's fail_on_severity",
        "scans": {n: {"report_sha256": r.report_sha256, "findings": len(r.findings),
                      "ran_at": r.ran_at} for n, r in selected.items()},
        "baseline_entries": len(baseline.accepted),
    }
    if excluded:  # findings under [scans].exclude: not proposed for, still gated
        inputs["excluded_by_scans_exclude"] = excluded
    facts = hashlib.sha256(dump_yaml([inputs, [i["id"] for i in items]]).encode()).hexdigest()
    run_id = f"{as_of:%Y%m%d}T000000Z-{facts[:4]}"
    return {
        "schema": PROPOSALS_SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "notice": NOTICE,
        "evidence_status": "not-evidence",
        "run": {
            "id": run_id,
            "created": f"{as_of.isoformat()}T00:00:00Z",
            "tool_version": __version__,
            "provider": PROVIDER,
            "origin": ORIGIN,
            "model_ids": [],
            "model_claimed_by_host": False,
            "facts_sha256": facts,
        },
        "inputs": inputs,
        "domains": plain(vocab),
        "proposals": items,
        "covered": [
            {"cluster": c.cid, "class": c.cls.label, "component": c.component,
             "findings": len(c.findings),
             "rows": [{"id": r.row_id, "because": list(r.reasons)} for r in rows]}
            for c, rows in covered
        ],
        "reverse_gaps": {
            "mitigation_without_test_or_scan": [
                {"row": r, "mitigation": m} for r, m in unevidenced],
            "finding_class_without_row": [
                {"class": label, "findings": n, "scans": scans} for label, n, scans in without],
        },
        "rejected": [],
        "failures": [],
        "coverage": {},
        "open_questions": list(notes),
    }


def write(out_dir: Path, document: dict[str, Any]) -> tuple[Path, bool]:
    """Write the file under `<out_dir>/<run id>/`. (path, False) when the same file is already
    there (same inputs); a different file under the same run id is refused."""
    target = out_dir / document["run"]["id"] / PROPOSALS_NAME
    text = dump_yaml(document)
    if target.exists():
        if target.read_text(encoding="utf-8") == text:
            return target, False
        raise FileExistsError(f"{target} exists with other content; remove it first")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    return target, True


def render(result: Proposals, shown_path: str | None, *, unchanged: bool = False) -> str:
    p = result
    lines = [
        f"Scan gap proposals (as of {p.as_of}): {len(p.records_read)} scan record(s) read, "
        f"{p.findings_total} unbaselined finding(s) at or above the threshold in "
        f"{len(p.clusters)} cluster(s).",
        f"  proposed new rows: {len(p.new)}; clusters a register row already covers: "
        f"{len(p.covered)}; proposed scan citations for existing rows: {len(p.citations)}",
    ]
    lines += [f"  note: {n}" for n in p.notes]
    if p.excluded:
        count = sum(n for _, n in p.excluded)
        per = ", ".join(f"{s} {n}" for s, n in p.excluded)
        lines.append(
            f"  excluded from proposals by [scans].exclude: {count} finding(s) ({per}); "
            f"`rr check scans` still counts them"
        )
    if p.new:
        lines += ["", "New rows proposed (the register is not changed):"]
        for c in p.new:
            sid = p.suggested_ids.get(c.cid)
            lines.append(
                f"  {c.cid}  {c.cls.label} in {c.component}: {len(c.findings)} finding(s), "
                f"highest {c.top_severity} [{', '.join(c.scans)}] -> "
                f"{sid or 'no register id suggested; domain needs a person'}"
            )
    if p.covered:
        lines += ["", "Clusters a register row already covers (no row proposed):"]
        for c, cover in p.covered:
            who = "; ".join(f"{r.row_id} ({', '.join(r.reasons)})" for r in cover[:MAX_LISTED])
            lines.append(f"  {c.cls.label} in {c.component}: {who}")
    if p.citations:
        lines += ["", "Existing rows that could cite the scan (add to covering_tests by hand):"]
        lines += [f"  {row}: add `{SCAN_PREFIX}{scan}`" for row, scan, _ in p.citations]
    lines += ["", "Register rows that claim a security mitigation and cite no test and no scan:"]
    lines += [f"  {r}: {m}" for r, m in p.unevidenced_rows] or ["  none"]
    lines += ["", "Scan finding classes no register row names:"]
    lines += [f"  {label}: {n} finding(s) [{', '.join(scans)}]"
              for label, n, scans in p.classes_without_row] or ["  none"]
    if shown_path:
        lines += ["", f"{'Already written (same inputs): ' if unchanged else 'Wrote '}{shown_path}"]
        lines += [
            "Next: read it with `rr draft show`, edit it, rate the rows yourself, then preview "
            "with `rr draft apply --dry-run`.",
        ]
    lines += ["riskrated reports evidence against checks you state; it is not a compliance or "
              "certification tool."]
    return "\n".join(lines)
