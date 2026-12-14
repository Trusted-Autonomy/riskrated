"""Report v2: the assurance case (plan 01, 5.7, task 1b-T10 area). Schema provisional v1.

Layout, in the order a reader needs it: baseline deltas FIRST (what got easier since the
protected base), the top claim and its verdict, per-row claims with argument and evidence, gate
results, assumptions, what is out of scope, residual risk, waivers/accepted findings, KRIs.

Determinism rule. The body is a pure function of (register, config, requirements, lockfile,
baseline, ratchet, the gate verdicts and the per-layer pass/fail status). It contains no
timestamp, no CI run id, no runner name and no test output. Those live in a delimited
RUN-EVIDENCE block AFTER the attestation block and are not hashed. The attestation holds the
SHA-256 of the body and is labelled UNSIGNED (signing and write-once storage are phase 3).
`rr check report FILE` recomputes the digest, re-reads the live hashes, and refuses a report that
is non-evidential, whose digest does not match, whose register/config hashes are stale, or
whose verdict is not SUPPORTED.

A `--skip-tests` report is generated for drafting only: it carries a NON-EVIDENTIAL banner and
is refused in CI (by the CLI) and by `rr check report`.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from .. import __version__
from ..bands import BANDS
from ..config import Config
from ..register import Row
from ..resolvers.base import RunResult
from ..template import load_template, render_template
from .baseline import (
    LOOSENING,
    BaselineVerdict,
    Change,
)
from .context import Inputs
from .profilegate import MET, UNCHECKED, UNMET, evaluate_row
from .profiles import SELECT_SCORE
from .ratchet import RatchetVerdict
from .scoring import GateResult

ATTEST_BEGIN = "<!-- rr:attestation:begin -->"
ATTEST_END = "<!-- rr:attestation:end -->"
EVIDENCE_BEGIN = "<!-- rr:run-evidence:begin -->"
EVIDENCE_END = "<!-- rr:run-evidence:end -->"
EVIDENTIAL = "EVIDENTIAL (suites and gates were re-run at generation time)"
NON_EVIDENTIAL = "NON-EVIDENTIAL (generated with --skip-tests; nothing was re-run)"
SUPPORTED = "SUPPORTED"
NOT_SUPPORTED = "NOT SUPPORTED"

REQUIRED = frozenset({
    "baseline_deltas", "top_claim", "claims", "gate_results", "assumptions", "out_of_scope",
    "residual_risk", "waivers", "kris", "register_sha256", "config_sha256", "verdict",
    "evidence_status", "baseline_sha256", "baseline_evaluation", "source_commit", "tree_sha256",
})

OUT_OF_SCOPE = (
    "- Regulatory submission, compliance, certification, or tool qualification.",
    "- Whether the risk ratings are right: they are recorded by the named rater(s); a second "
    "independent rater is the check (`rr score compare`).",
    "- Whether the cited tests are good tests: presence, resolution and a passing layer are "
    "checked, adequacy is not.",
    "- Per-test pass results: the run record holds one status per layer (phase 4 adds traces).",
    "- Structural coverage measurement, mutation testing, review independence and fault "
    "injection: profile cells for them are listed, not verified.",
    "- Anything outside the target's own repository and anything the register does not list.",
)


@dataclass(frozen=True)
class ReportInputs:
    inputs: Inputs
    results: Sequence[GateResult]
    ratchet: RatchetVerdict | None
    baseline: BaselineVerdict | None
    base_label: str | None
    baseline_sha256: str
    layer_status: Mapping[str, str]  # empty when skip-tests
    run_results: Sequence[RunResult]
    skip_tests: bool
    version: str
    title: str | None
    source_commit: str = ""
    tree_sha256: str = ""


def _ol(text: object) -> str:
    """One line: every run of whitespace, including CR, LF, VT, FF, NEL and U+2028/2029,
    becomes one space. All register-, config- and test-derived text goes through this before it
    is placed in a report, so it can never start a new markdown line."""
    return " ".join(str(text).split())


def _cell(text: object) -> str:
    return _ol(text).replace("|", "\\|")


def _short(text: str, n: int = 110) -> str:
    first = _ol(text.strip().split("\n")[0])
    return first if len(first) <= n else first[: n - 1] + "…"


def _evidence_by_layer(config: Config, row: Row) -> list[str]:
    out = []
    for layer in config.layers:
        entries = [e[len(layer.prefix):] for e in row.covering_tests if e.startswith(layer.prefix)]
        out.append(
            f"  - {_ol(layer.name)} ({_ol(layer.prefix)}): "
            + (", ".join(f"`{_ol(e)}`" for e in entries) if entries else "*none cited*")
        )
    return out


def _is_gated(inputs: Inputs, row: Row) -> bool:
    config = inputs.config
    profile = config.assurance.profile
    if profile.selector == SELECT_SCORE:
        return row.score >= config.min_score
    cells = profile.cells.get(inputs.tiers[row.id], {})
    return any(c.level == "HR" for c in cells.values())


def _row_claim(inputs: Inputs, row: Row) -> tuple[str, bool]:
    """(markdown block, met)."""
    config = inputs.config
    profile = config.assurance.profile
    rating = inputs.ratings[row.id]
    tier = inputs.tiers[row.id]
    lines = [
        f"### {_ol(row.id)} -- tier {tier}, score {row.score}",
        "",
        f"- Risk: {_short(row.description)}",
        f"- Register status: `{_ol(row.status or 'unset')}`; rated by "
        f"{_ol(rating.rater or 'unrecorded')} on {_ol(rating.rated_on or 'unrecorded')}",
    ]
    if profile.selector == SELECT_SCORE:
        met = all(
            any(layer.cites(e) for e in row.covering_tests) for layer in config.layers
        )
        lines.append(
            "- Claim: the row cites evidence in every configured layer "
            f"({', '.join(lay.name for lay in config.layers)})."
        )
        lines.append("- Argument: profile `legacy` (score threshold) -- the 1a coverage rule.")
        lines.append("- Evidence:")
        lines.extend(_evidence_by_layer(config, row))
        lines.append(f"- Result: {'met' if met else '**UNMET**'}")
        return "\n".join(lines), met
    results = evaluate_row(
        config, profile, row, tier,
        inputs.requirements or (), inputs.tags,
    )
    met = all(r.status != UNMET or r.level != "HR" for r in results)
    lines.append(
        f"- Claim: every required (HR) method for tier {tier} in profile `{profile.name}` "
        f"is met."
    )
    lines.append("- Argument and evidence:")
    for r in results:
        mark = {MET: "met", UNMET: "**UNMET**", UNCHECKED: "not verified"}[r.status]
        why = f" -- {r.rationale}" if r.rationale else ""
        lines.append(f"  - {r.method} ({r.level}): {mark}; {r.detail}{why}")
    lines.append("- Cited evidence:")
    lines.extend(_evidence_by_layer(config, row))
    lines.append(f"- Result: {'met' if met else '**UNMET**'}")
    return "\n".join(lines), met


def _baseline_deltas(r: ReportInputs) -> str:
    if r.baseline is None:
        return (
            "**No base baseline was supplied, so no baseline deltas were evaluated.** "
            "Nothing in this report shows whether any control was loosened since the protected "
            "base. Pass `--base FILE` or `--base-ref REF`."
        )
    lines = [
        f"Compared against base `{_ol(r.base_label or '')}` (policy is read from the base, not "
        f"the head)."
    ]
    lines.append("")
    if not r.baseline.changes:
        lines.append("No differences from the base baseline.")
    else:
        ordered = sorted(r.baseline.changes, key=lambda c: (c.direction != LOOSENING, c.component))
        for c in ordered:
            note = ""
            if c.direction == LOOSENING:
                note = " -- change record present" if c.component in r.baseline.covered \
                    else " -- **NO VALID CHANGE RECORD**"
            lines.append(f"- {_line(c)}{note}")
    if r.baseline.problems:
        lines += ["", "Baseline check problems:", *(f"- {_ol(p)}" for p in r.baseline.problems)]
    return "\n".join(lines)


def _line(c: Change) -> str:
    return f"**{c.direction}** {_ol(c.component)}: {_ol(c.kind)}: {_ol(c.detail)}"


def _gate_results(results: Sequence[GateResult]) -> str:
    lines = []
    for res in results:
        lines.append(f"- `{_ol(res.name)}`: **{'PASS' if res.passed else 'FAIL'}**")
        lines.extend(f"  - finding: {_ol(p)}" for p in res.problems)
        lines.extend(f"  - note: {_ol(n)}" for n in res.notes)
    return "\n".join(lines)


def _kris(inputs: Inputs, claims: Sequence[bool], ratchet: RatchetVerdict | None) -> str:
    tier_counts = {name: 0 for name, _, _ in BANDS}
    for tier in inputs.tiers.values():
        tier_counts[tier] += 1
    unrated = sum(1 for r in inputs.ratings.values() if not (r.rater or "").strip())
    lines = [
        f"- Rows: {len(inputs.register.rows)} "
        f"({', '.join(f'{n} {tier_counts[n]}' for n, _, _ in BANDS)})",
        f"- Rows with a required-evidence claim: {len(claims)}; met: {sum(claims)}; "
        f"unmet: {len(claims) - sum(claims)}",
        f"- Rows with no recorded rater: {unrated}",
        f"- Accepted findings in the ratchet: "
        f"{len(ratchet.still_accepted) if ratchet else 0}",
    ]
    return "\n".join(lines)


def assess(r: ReportInputs) -> tuple[str, str]:
    """(verdict, evidence status)."""
    if r.ratchet is not None:
        findings_ok = not r.ratchet.problems
    else:
        findings_ok = all(g.passed for g in r.results)
    baseline_ok = r.baseline is None or r.baseline.passed
    layers_ok = r.skip_tests or all(s != "failed" for s in r.layer_status.values())
    verdict = SUPPORTED if findings_ok and baseline_ok and layers_ok else NOT_SUPPORTED
    return verdict, NON_EVIDENTIAL if r.skip_tests else EVIDENTIAL


def build_body(r: ReportInputs) -> str:
    inputs = r.inputs
    config = inputs.config
    settings = config.assurance
    verdict, evidence_status = assess(r)

    blocks: list[str] = []
    claims_met: list[bool] = []
    for row in inputs.register.rows:
        if _is_gated(inputs, row):
            text, met = _row_claim(inputs, row)
            blocks.append(text)
            claims_met.append(met)
    claims = "\n\n".join(blocks) if blocks else "*No row is gated by the active profile.*"

    gated_count = len(blocks)
    status_text = (
        "all configured layers' recorded runs passed" if r.layer_status and all(
            s == "passed" for s in r.layer_status.values()
        ) else "layer run status: " + (
            ", ".join(f"{_ol(k)}={_ol(v)}" for k, v in sorted(r.layer_status.items()))
            or "not evaluated (--skip-tests)"
        )
    )
    top_claim = (
        f"Claim: for the register `{_ol(config.register_path)}` (SHA-256 above), every row "
        f"required to carry evidence by profile `{_ol(settings.profile.name)}` under scoring "
        f"model `{_ol(settings.scoring.model)}` carries it ({gated_count} row(s), "
        f"{sum(claims_met)} met), and the gates in section 4 found no unaccepted finding.\n\n"
        f"Verdict: **{verdict}**. The verdict is SUPPORTED only if every gate passed (after the "
        f"ratchet, if any), the baseline check passed (when a base was supplied) and no layer "
        f"run failed. Layer status: {status_text}."
    )

    assumptions = [
        "- The risk ratings and tiers are as recorded by the named raters; this tool derives "
        "tiers from them but cannot judge them.",
        "- The requirements file, the decisions lockfile and the register are complete for the "
        "target's scope; a risk nobody wrote down is not detected.",
        "- Layer status comes from running each layer once, at one commit; a flaky suite can "
        "change it.",
        "- The baseline approval is a human review of the change record on a protected branch; "
        "it is unsigned.",
    ]
    if r.baseline is None:
        assumptions.append("- No base baseline was supplied; control loosening was NOT checked.")
    if settings.stage == "report-only":
        assumptions.append(
            "- Adoption stage is report-only: findings are reported and the build does not fail."
        )

    residual: list[str] = []
    for row in inputs.register.rows:
        if _is_gated(inputs, row) and row.status != "covered":
            residual.append(f"- {_ol(row.id)} (tier {inputs.tiers[row.id]}): register status "
                            f"`{_ol(row.status or 'unset')}`")
    below = len(inputs.register.rows) - gated_count
    residual.append(f"- {below} row(s) are below the gating threshold and carry no required "
                    f"evidence claim in this report.")
    residual.extend(
        f"- layer `{_ol(layer.name)}` is a manifest layer: its scenarios are listed and checked "
        f"for existence, never executed, so a green result says nothing about them having run"
        for layer in config.layers if layer.kind == "manifest"
    )
    for g in r.results:
        residual.extend(f"- open finding ({_ol(g.name)}): {_ol(p)}" for p in g.problems)
    for g in r.results:
        residual.extend(f"- {_ol(g.name)}: {_ol(n)}" for n in g.notes if "not verified" in n
                        or "no checker" in n)

    waivers = ["Time-bounded waivers and risk acceptances are phase 3 and are not implemented; "
               "no waiver is in effect."]
    if r.ratchet is not None:
        waivers.append("")
        waivers.append("Accepted findings (ratchet, no new finding allowed):")
        waivers.extend(f"- {_ol(k)}" for k in r.ratchet.still_accepted)
        if not r.ratchet.still_accepted:
            waivers.append("- none still present")

    values = {
        "doc_title": r.title or "Assurance Case",
        "status_banner": f"**{NON_EVIDENTIAL.upper()}**" if r.skip_tests else "",
        "project_name": config.project_name,
        "report_version": r.version,
        "tool_version": __version__,
        "register_path": config.register_path,
        "register_sha256": inputs.register.sha256,
        "config_sha256": config.sha256,
        "baseline_sha256": r.baseline_sha256,
        "baseline_evaluation": (
            f"{EVALUATED} against base `{r.base_label}`"
            if r.baseline is not None else "NOT EVALUATED (no base baseline supplied)"
        ),
        "source_commit": r.source_commit or "unknown",
        "tree_sha256": r.tree_sha256 or "unknown",
        "scoring_model": settings.scoring.model,
        "profile_name": settings.profile.name,
        "stage": settings.stage,
        "evidence_status": evidence_status,
        "verdict": verdict,
    }
    # Single-line values: newlines collapsed (a value that kept its newline could start a new
    # table row or heading) and `|` escaped so a value cannot add a table column.
    values = {k: _cell(v) for k, v in values.items()}
    values.update({
        "baseline_deltas": _baseline_deltas(r),
        "top_claim": top_claim,
        "claims": claims,
        "gate_results": _gate_results(r.results),
        "assumptions": "\n".join(assumptions),
        "out_of_scope": "\n".join(OUT_OF_SCOPE),
        "residual_risk": "\n".join(residual),
        "waivers": "\n".join(waivers),
        "kris": _kris(inputs, claims_met, r.ratchet),
    })
    text, origin = load_template(None, "assurance-default.md")
    return render_template(text, values, required=REQUIRED, origin=origin).rstrip() + "\n"


def attestation(body: str) -> str:
    digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
    return (
        f"\n{ATTEST_BEGIN}\n## Attestation (UNSIGNED)\n\n"
        "The digest covers every byte of this document before the attestation marker. "
        "There is no signature: signing and write-once storage are not implemented.\n\n"
        f"```\ndigest_sha256: {digest}\nsignature: none\n```\n{ATTEST_END}\n"
    )


def run_evidence_block(
    run_results: Sequence[RunResult], generated_at: str, git_sha: str, ci: bool, skip: bool
) -> str:
    lines = [
        "",
        EVIDENCE_BEGIN,
        "## Run evidence (not part of the digest)",
        "",
        f"- Generated at: {generated_at}",
        f"- Git commit: {git_sha or 'unknown'}",
        f"- CI detected: {'yes' if ci else 'no'}",
    ]
    if skip:
        lines.append("- Layers: NOT RUN (--skip-tests)")
    for res in run_results:
        lines.append(f"- {res.layer}: {res.status} -- {res.summary}")
    lines += [EVIDENCE_END, ""]
    return "\n".join(lines)


def build_report(
    r: ReportInputs, *, generated_at: str, git_sha: str, ci: bool
) -> str:
    body = build_body(r)
    return (
        body
        + attestation(body)
        + run_evidence_block(r.run_results, generated_at, git_sha, ci, r.skip_tests)
    )


# --------------------------------------------------------------------------------------
# `rr check report`

CONTROL_HEADING = "## Document control"
_TABLE_ROW = re.compile(r"^\| (?P<k>[^|]+?) \| (?P<v>.*) \|$")
# every key of the Document control table; none may appear as a table row anywhere else
CONTROL_KEYS = (
    "Project", "Report version", "Generator", "Register", "Register SHA-256", "Config SHA-256",
    "Control baseline SHA-256", "Baseline check", "Source commit", "Working-tree fingerprint",
    "Scoring model", "Method-table profile", "Adoption stage", "Evidence status", "Verdict",
)
EVALUATED = "EVALUATED"


def control_fields(body: str) -> tuple[dict[str, str], list[str]]:
    """The Document control table, and any structural problem with it.

    Only that one table is read. A control key repeated in it, a second Document control
    heading, or a control-looking row anywhere else in the body is a problem, so text that
    got into the report from the register cannot overrule the real verdict."""
    lines = body.split("\n")
    heads = [i for i, line in enumerate(lines) if line == CONTROL_HEADING]
    if len(heads) != 1:
        return {}, [f"report has {len(heads)} '{CONTROL_HEADING[3:]}' sections, expected one"]
    problems: list[str] = []
    fields: dict[str, str] = {}
    i = heads[0] + 1
    while i < len(lines) and not lines[i].startswith("|"):
        if lines[i].startswith("#"):
            break
        i += 1
    start = i
    while i < len(lines) and lines[i].startswith("|"):
        match = _TABLE_ROW.match(lines[i])
        if match and match["k"] not in ("Field", "---"):
            if match["k"] in fields:
                problems.append(f"Document control repeats the field {match['k']!r}")
            fields[match["k"]] = match["v"]
        i += 1
    for j, line in enumerate(lines):
        if start <= j < i:
            continue
        match = _TABLE_ROW.match(line)
        if match and match["k"] in CONTROL_KEYS:
            problems.append(
                f"control field {match['k']!r} appears outside the Document control table "
                f"(line {j + 1}): possible text injection"
            )
    return fields, problems


def check_report(
    text: str,
    *,
    register_sha256: str,
    config_sha256: str,
    baseline_sha256: str | None = None,
    source_commit: str = "",
    tree_sha256: str = "",
) -> GateResult:
    problems: list[str] = []
    index = text.find(ATTEST_BEGIN)
    if index < 0:
        return GateResult("report", ("no attestation block: not a v2 assurance report",))
    # the attestation block begins with "\n" that is part of the attestation, not the body
    body = text[: index - 1] if text[index - 1 : index] == "\n" else text[:index]
    block = text[index : text.find(ATTEST_END, index) if ATTEST_END in text[index:] else None]
    digest = re.search(r"^digest_sha256: ([0-9a-f]{64})$", block, re.MULTILINE)
    if digest is None:
        problems.append("attestation block carries no digest_sha256")
    elif hashlib.sha256(body.encode("utf-8")).hexdigest() != digest.group(1):
        problems.append("report body does not match its recorded digest (edited after generation)")
    fields, structure = control_fields(body)
    problems += structure
    status = fields.get("Evidence status", "")
    if not status.startswith("EVIDENTIAL"):
        problems.append(f"report is not evidential (evidence status: {status or 'missing'})")
    verdict = fields.get("Verdict", "")
    if verdict != SUPPORTED:
        problems.append(f"report verdict is {verdict or 'missing'}, not {SUPPORTED}")
    if not fields.get("Baseline check", "").startswith(EVALUATED):
        problems.append(
            "report was generated without a base baseline, so control loosening was not "
            "evaluated; a SUPPORTED verdict needs `rr assurance --base FILE|--base-ref REF`"
        )
    for key, live in (("Register SHA-256", register_sha256), ("Config SHA-256", config_sha256)):
        recorded = fields.get(key, "").strip("`")
        if recorded != live:
            problems.append(f"stale report: {key} {recorded[:12] or 'missing'} != live {live[:12]}")
    if baseline_sha256 is not None:
        recorded = fields.get("Control baseline SHA-256", "").strip("`")
        if recorded != baseline_sha256:
            problems.append(
                f"stale report: Control baseline SHA-256 {recorded[:12] or 'missing'} != "
                f"live {baseline_sha256[:12]}"
            )
    for key, live in (("Source commit", source_commit), ("Working-tree fingerprint", tree_sha256)):
        if live:
            recorded = fields.get(key, "").strip("`")
            if recorded != live:
                problems.append(
                    f"stale report: {key} {recorded[:12] or 'missing'} != live {live[:12]} "
                    f"(the code changed since the report was generated)"
                )
    return GateResult("report", tuple(problems))



def policy_digest(live: Mapping[str, Mapping[str, str]]) -> str:
    """One hash over the live control-baseline components (not the file's change records)."""
    return hashlib.sha256(
        "\n".join(f"{name}:{live[name]['sha256']}" for name in sorted(live)).encode("utf-8")
    ).hexdigest()
