"""Human-readable trace report, rendered only from the trace-evidence document (provisional v1)."""

from __future__ import annotations

from typing import Any

from riskrated.tracing.seam import TracerSupport

NON_CLAIM = (
    "This report is an aid for a software or operations auditor to see which condition "
    "combinations real test runs exercised and which are missing. It makes no claim of "
    "compliance, certification, or tool qualification, and it is not suitable on its own for "
    "regulatory submission."
)

# The report text has two halves. The tracer supplies how its language is instrumented and tagged
# (`TracerSupport.how_traced`) and the limits that are specific to it (`limits`); the steps and
# limits below belong to the shared gate and read the same for every language.
HOW_TRACED_GATE = """\
3. **Rebuild vectors independently.** The gate does not trust the recorded vectors. It replays each
   observation against the decision's expression structure; an observation whose order, set of
   conditions or outcome does not match is rejected and counted.
4. **Only real passing tests count.** A test supplies a vector only if it passed in the instrumented
   run **and** in an uninstrumented run of the same suite, is not a generated scaffold stub, carries
   a requirement tag for the decision (unless the run states otherwise below), and gave the same
   observation again on reruns.
5. **Independence pairs.** For each condition the gate looks for two supplied vectors that differ in
   that condition, have different outcomes, and agree in every other condition under the masking
   rule (a condition that short-circuited away counts as unknown on that side). No pair means
   `MISSING`, and in this wave a missing pair fails the gate: there are no waivers for it. The one
   waivable case is a decision the database evaluates (a SQL predicate, `database-evaluated`): a
   dated, signed-off `waived` record turns it into `WAIVED`. A waived decision is counted apart
   from `PASS`, has no traced evidence, and is not coverage.
"""

LIMITS_SHARED = """\
- **Tamper evidence is not tamper-proofing, and hostile test code is not defended.** Hash bindings
  catch stale, copied or edited evidence; they do not stop someone who can rewrite the whole
  evidence directory. A probe called from anywhere but the instrumented decision is dropped and
  fails the gate, but test code that fakes the caller frame, or patches the runtime, can still
  author vectors. Signing is a later phase.
- **Executed is not asserted.** A pair shows the vectors ran in passing tests. The mutation check
  (when enabled) is the evidence that some test fails if the condition is wrong.
"""


def _code(text: str) -> str:
    return "`" + text.replace("`", "'") + "`"


def _vec_text(vec: dict[str, Any] | None) -> str:
    if vec is None:
        return "-"
    cells = " ".join(f"{c}={v}" for c, v in vec["values"].items())
    return f"{cells} -> {'T' if vec['outcome'] else 'F'}"


def _tests(names: list[str], limit: int = 3) -> str:
    if not names:
        return "-"
    shown = ", ".join(_code(n) for n in names[:limit])
    extra = len(names) - limit
    return shown + (f" (+{extra} more)" if extra > 0 else "")


def render_markdown(doc: dict[str, Any], tracer: TracerSupport) -> str:
    out: list[str] = []
    w = out.append
    w("# Condition trace report (provisional v1)")
    w("")
    w(
        f"**Verdict: {doc['verdict']}** | mode: {doc['mode']} | "
        f"coverage level: {doc['coverage_level']}"
    )
    w("")
    summary = doc["summary"]
    w(
        f"Decisions: {summary['passed']} passed, {summary['waived']} waived, "
        f"{summary['failed']} failed."
    )
    w("")
    git = doc["git_sha"][:12] if doc["git_sha"] else "none (not a git checkout)"
    w(
        f"Run `{doc['run_id']}` | tool {doc['tool_version']} | hook `{doc['hook_version'][:12]}` | "
        f"git `{git}` | criterion {doc['criterion']}"
    )
    w("")
    w(NON_CLAIM)
    w("")
    settings = doc["settings"]
    if not settings.get("require_req_tag", True):
        w(
            "> **Loosened run.** The requirement-tag check was switched off for this run, so tests "
            "were accepted without a `req` marker naming the decision's requirement. Do not read "
            "this report as requirement-to-test traceability."
        )
        w("")
    w("## How this was traced")
    w("")
    w(tracer.how_traced + HOW_TRACED_GATE)
    if doc["findings"]:
        w("## Gate findings (each one fails the gate)")
        w("")
        for f in doc["findings"]:
            w(f"- {f}")
        w("")
    if doc.get("notes"):
        w("## Notes (these do not fail the gate)")
        w("")
        for n in doc["notes"]:
            w(f"- {n}")
        w("")
    w("## Summary")
    w("")
    w("| Decision | Status | Conditions paired | Required vectors covered | Mutation |")
    w("|---|---|---|---|---|")
    for d in doc["decisions"]:
        pc = d.get("per_condition", [])
        paired = sum(1 for c in pc if c["status"] == "PAIR")
        rv = d.get("required_vectors", [])
        covered = sum(1 for r in rv if r["status"] == "covered")
        m = d.get("mutation")
        if m:
            killed = sum(1 for v in m["conditions"].values() if v["status"] == "killed")
            mut = f"{killed}/{len(m['conditions'])} killed"
        else:
            mut = "required, not run" if d["mutation_mandatory"] else "not run"
        w(
            f"| {_code(d['decision_id'])} | {d['status']} | {paired}/{len(pc)} | "
            f"{covered}/{len(rv)} | {mut} |"
        )
    w("")
    for d in doc["decisions"]:
        w(f"## {_code(d['decision_id'])} - {d['status']}")
        w("")
        w(
            f"Expression: {_code(d.get('expression') or '?')} | coupling: {d.get('coupling_class')}"
            f" | criterion applied: {d.get('criterion')}"
        )
        reqs = d.get("requirement_ids") or []
        w(f"Requirement link: {', '.join(reqs) if reqs else 'none in the lock'}")
        w("")
        if d.get("waived_line"):
            w(f"**{d['waived_line']}**")
            wv = d["waiver"]
            w("")
            w(
                f"Waiver by {wv['reviewer']} on {wv['date']} (register row "
                f"{_code(wv['register_row'])}, predicate hash {_code(wv['source_hash'])}). "
                "No condition of this decision was observed; it is not coverage."
            )
            w("")
        for cid, text in d["conditions"].items():
            w(f"- **{cid}** = {_code(text)}")
        w("")
        if d["reasons"]:
            w("Why this decision fails:")
            w("")
            for r in d["reasons"]:
                w(f"- {r}")
            w("")
        if "per_condition" not in d:
            continue
        w(
            f"Evaluations recorded: {d['evaluations_recorded']}"
            f" (during fixtures/setup, not counted: {d['fixture_time_evaluations']});"
            f" rejected observations: {sum(d['rejected_observations'].values())}"
        )
        for reason, count in d["rejected_observations"].items():
            w(f"  - rejected x{count}: {reason}")
        w("")
        w("### Independence pair per condition")
        w("")
        w("| Condition | Result | Vector, condition true | Vector, condition false | Tests |")
        w("|---|---|---|---|---|")
        for c in d["per_condition"]:
            if c["status"] == "PAIR":
                tests = f"true: {_tests(c['true_tests'])}; false: {_tests(c['false_tests'])}"
                w(
                    f"| {c['condition']} | PAIR | {_vec_text(c['true_vector'])} | "
                    f"{_vec_text(c['false_vector'])} | {tests} |"
                )
            else:
                note = ""
                if c["dispositions"]:
                    kinds = ", ".join(sorted({r["kind"] for r in c["dispositions"]}))
                    note = f" (disposition recorded: {kinds}; still fails in no-waivers mode)"
                else:
                    note = " (no disposition record)"
                if c["solver_note"]:
                    note += f"; solver: {c['solver_note']}"
                w(f"| {c['condition']} | **MISSING**{note} | - | - | - |")
        w("")
        w("### Required vectors (from the lockfile)")
        w("")
        w("| Vector | Feasibility | Status | Test |")
        w("|---|---|---|---|")
        for r in d["required_vectors"]:
            w(
                f"| {r['label']}: {r['text']} | {r['feasibility']} | {r['status']} | "
                f"{_tests(r['tests'], 2)} |"
            )
        w("")
        w("### Every vector observed")
        w("")
        w("| Vector | Qualifying tests | Disqualified tests that also produced it (why) |")
        w("|---|---|---|")
        for o in d["observed_vectors"]:
            dq = "; ".join(
                f"{_code(x['test'])}: {', '.join(x['reasons'])}"
                for x in o["disqualified_tests"][:3]
            )
            w(f"| {o['text']} | {_tests(o['qualifying_tests'])} | {dq or '-'} |")
        w("")
        m = d.get("mutation")
        if m:
            w("### Mutation check")
            w("")
            w("| Condition negated | Result | Killed by |")
            w("|---|---|---|")
            for cid, res in sorted(m["conditions"].items()):
                note = f" - {res['note']}" if res["note"] else ""
                w(f"| {cid} | {res['status']}{note} | {_tests(res['killed_by'], 2)} |")
            w("")
    w("## Settings in force")
    w("")
    for key, value in sorted(settings.items()):
        w(f"- {key}: {_code(str(value))}")
    w("")
    flake = doc["flake"]
    w(
        f"Flake control: {flake['reruns']} rerun(s) of each witness test; "
        f"{len(flake['checked'])} test(s) checked."
    )
    for rerun in flake.get("not_run", []):
        w("")
        w(
            f"**FAIL: {rerun['role']} did not run the tests (`rerun-not-run`, exit "
            f"{rerun['exit_code']}): {_code(rerun['first_line'])}**"
        )
    w("")
    w("## Limits of this evidence")
    w("")
    w(tracer.limits + LIMITS_SHARED)
    return "\n".join(out) + "\n"
