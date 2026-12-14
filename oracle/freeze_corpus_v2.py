#!/usr/bin/env python3
"""Generate the frozen phase 1b corpus under oracle/corpus_v2/ (provenance, not a test helper).

Run from the repo root with the dev environment active:  python oracle/freeze_corpus_v2.py

Each case is a small project (see oracle/check_v2.py for the layout) derived from one green
control by one or more deliberate defects. Two things are produced with the package itself and
are therefore frozen as bytes rather than re-derived: the control baseline file, and the control
assurance report (it runs the control's real tests once). Everything that makes a case BAD is
applied by this script directly to files, and the verdicts recorded in case.json are written by
hand in CASES below, never copied from the package. The standalone oracle and the package are
then tested against those hand-written verdicts (tests/test_oracle_corpus_v2.py).
"""
import copy
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))
CORPUS = HERE / "corpus_v2"

from riskrated.ci import CI_MARKERS  # noqa: E402
from riskrated.cli import main as rr_main  # noqa: E402

ALPHA = '''\
import pytest


def test_one():
    assert True


def test_two():
    assert True


@pytest.mark.parametrize("n", [1, 2])
def test_param(n):
    assert n
'''
TAGGED = '''\
import pytest


@pytest.mark.req("REQ-9")
def test_tagged():
    assert True
'''
BETA = "def test_three():\n    assert True\n"
COLLECTED = (
    "tests/test_alpha.py::test_one\ntests/test_alpha.py::test_two\n"
    "tests/test_alpha.py::test_param[1]\ntests/test_alpha.py::test_param[2]\n"
    "tests/test_beta.py::test_three\n"
)
SCENARIOS = "scenario_a\nscenario_b\n"

P1 = "pytest:server/tests/test_alpha.py::test_one"
P2 = "pytest:server/tests/test_alpha.py::test_two"
P3 = "pytest:server/tests/test_beta.py::test_three"
FN = "functional:scenario_a"
APPROVER = ["--approver", "corpus-approver", "--reason", "frozen corpus case",
            "--date", "2026-10-22"]

PROFILE = {
    "LOW": {"requirement_tests": "NA", "verification_tests": "R", "validation_scenarios": "NA"},
    "MEDIUM": {"requirement_tests": "R", "verification_tests": "R", "validation_scenarios": "R"},
    "HIGH": {"requirement_tests": "HR", "verification_tests": "HR", "validation_scenarios": "HR"},
    "CRITICAL": {"requirement_tests": "HR", "verification_tests": "HR",
                 "validation_scenarios": "HR"},
}


def render_toml(a):
    out = f"""\
schema_version = 1

[project]
name = "Corpus"

[register]
path = "{a['register']}"
format = "legacy-v0"

[gate]
min_score = {a['min_score']}

[[layers]]
name = "verification"
prefix = "pytest:"
kind = "pytest"
root = "server"
description = "unit tests"
"""
    if a["validation_layer"]:
        out += """
[[layers]]
name = "validation"
prefix = "functional:"
kind = "manifest"
root = "server"
command = ["python", "-c", "import sys; sys.stdout.write(open('scenarios.txt').read())"]
source = "the corpus scenario list"
description = "scenarios"
"""
    out += """
[run]
record = "run-record.json"

[scoring]
model = "impact-led-v2"
"""
    if a["matrix_i2_high"]:
        out += (
            "\n[scoring.matrix]\n"
            'I1 = ["LOW", "LOW", "LOW", "LOW", "MEDIUM"]\n'
            f'I2 = ["MEDIUM", "MEDIUM", "MEDIUM", "{a["matrix_i2_high"]}", '
            f'"{a["matrix_i2_high"]}"]\n'
            'I3 = ["HIGH", "HIGH", "HIGH", "CRITICAL", "CRITICAL"]\n'
            'I4 = ["CRITICAL", "CRITICAL", "CRITICAL", "CRITICAL", "CRITICAL"]\n'
        )
    out += '\n[profile]\nname = "custom"\n'
    for tier, cells in PROFILE.items():
        out += f"\n[profile.cells.{tier}]\n"
        for method, level in cells.items():
            if tier == "HIGH" and method == "validation_scenarios":
                level = a["high_validation"]
            if level == "HR":
                out += f'{method} = {{ level = "HR" }}\n'
            else:
                out += (f'{method} = {{ level = "{level}", '
                        f'rationale = "corpus: below the gated tiers" }}\n')
        if tier == "LOW" and a["layer_evidence_low"]:
            out += 'layer_evidence = { level = "HR" }\n'
    out += '\n[requirements]\npath = "requirements.yaml"\n'
    out += f'\n[mode]\nmutation = "{a["mutation"]}"\n'
    if a["stage"]:
        out += f'stage = "{a["stage"]}"\n'
    return out


def row(rid, domain, klass, likelihood, score, status, tests, **over):
    impact = {"I1": 1, "I2": 3, "I3": 4, "I4": 5}[klass]
    r = {"id": rid, "domain": domain, "description": f"corpus risk {rid}",
         "likelihood": likelihood, "impact": impact, "score": score, "status": status,
         "impact_class": klass, "rater": "rater-one", "rated_on": "2026-10-01",
         "rationale": f"{klass} by the rubric for {rid}", "covering_tests": tests}
    r.update(over)
    return r


def lock_entry(did, req_ids):
    return {"id": did, "language": "python", "path": "server/app.py", "function": "f",
            "conditions": [], "expression": {}, "source_hash": "h-" + did, "analyzable": True,
            "requirement_ids": req_ids, "coupling_class": "none"}


def control_state():
    return {
        "toml": {"register": "register.yaml", "min_score": 12, "mutation": "on", "stage": None,
                 "high_validation": "HR", "matrix_i2_high": None, "validation_layer": True,
                 "layer_evidence_low": False},
        "rows": [
            row("FIN-01", "FIN", "I4", 5, 25, "covered", [P1, FN]),
            row("FIN-02", "FIN", "I3", 3, 12, "partial", [P2, FN]),
            row("AUD-01", "AUD", "I2", 2, 6, "covered", []),
            row("LOW-01", "LOW", "I1", 1, 1, "covered", []),
        ],
        "reqs": [
            {"id": "REQ-1", "text": "never pay twice", "rows": ["FIN-01"], "tests": [P1],
             "decisions": ["D-1"]},
            {"id": "REQ-2", "text": "audit trail kept", "rows": ["FIN-02"], "tests": [P2],
             "decisions": ["D-2"]},
        ],
        "lock": {"schema_version": None, "schema_status": "provisional",
                 "config": {"criterion": "unique-cause"}, "scope": [],
                 "decisions": [lock_entry("D-1", ["REQ-1"]), lock_entry("D-2", ["REQ-2"])]},
        "record": None,  # filled from the control's real run
        "ratchet": None,
        "evidence": "a",
    }


def fin02(state):
    return next(r for r in state["rows"] if r["id"] == "FIN-02")


def req(state, rid):
    return next(r for r in state["reqs"] if r["id"] == rid)


# ------------------------------------------------------------------------ defect functions

def set_status(state):
    fin02(state)["status"] = "covered"


def add_req3(state, **over):
    q = {"id": "REQ-3", "text": "extra", "rows": ["AUD-01"], "tests": [P3], "decisions": []}
    q.update(over)
    state["reqs"].append(q)


def add_d3(ids):
    def mutate(state):
        state["lock"]["decisions"].append(lock_entry("D-3", ids))
    return mutate


def set_cell(**kw):
    def mutate(state):
        state["toml"].update(kw)
    return mutate


def edit_row(rid, **kw):
    def mutate(state):
        next(r for r in state["rows"] if r["id"] == rid).update(kw)
    return mutate


def drop_row(rid):
    def mutate(state):
        state["rows"] = [r for r in state["rows"] if r["id"] != rid]
    return mutate


def downgrade_consistently(state):
    r = fin02(state)
    r.update(impact_class="I2", score=8, impact=3)


def move_register(state):
    state["toml"]["register"] = "moved.yaml"


def add_ratchet(state):
    state["ratchet"] = {"schema_version": 1, "schema_status": "provisional",
                        "reason": "legacy debt", "accepted_by": "corpus",
                        "accepted": ["coverage: FIN-99 (score 20): missing x"]}


def drop_decision_d2(state):
    state["lock"]["decisions"] = [d for d in state["lock"]["decisions"] if d["id"] != "D-2"]
    req(state, "REQ-2")["decisions"] = []


def unlink_d2(state):
    next(d for d in state["lock"]["decisions"] if d["id"] == "D-2")["requirement_ids"] = []


def weaken_criterion(state):
    state["lock"]["config"]["criterion"] = "masking"


def drop_req2(state):
    state["reqs"] = [q for q in state["reqs"] if q["id"] != "REQ-2"]


def req2_no_rows(state):
    req(state, "REQ-2")["rows"] = []


def req2_no_tests(state):
    req(state, "REQ-2")["tests"] = []


def fail_layer(state):
    state["record"] = json.loads(json.dumps(state["record"]))
    for layer in state["record"]["layers"]:
        if layer["name"] == "verification":
            layer["status"] = "failed"
            layer["exit_code"] = 1


def no_record(state):
    state["record"] = None


def no_lock(state):
    state["lock"] = None


def use_evidence_c(state):
    state["evidence"] = "c"


def no_validation_layer(state):
    state["toml"]["validation_layer"] = False


def tightening(state):
    state["rows"].append(row("NEW-01", "NEW", "I1", 1, 1, "partial", []))
    add_req3(state)
    state["toml"]["min_score"] = 10


def bad_layer_name(state):
    state["record"] = json.loads(json.dumps(state["record"]))
    state["record"]["layers"][0]["name"] = ["verification"]


def compose(*fns):
    def mutate(state):
        for fn in fns:
            fn(state)
    return mutate


ALT = {}  # alternative real reports the freezer generates once (filled in main)

# ------------------------------------------------------------------------ report transforms

def split_report(text):
    mark = "<!-- rr:attestation:begin -->"
    at = text.index(mark)
    return text[: at - 1], text[at - 1:]


def refresh_digest(body, rest):
    old = rest.split("digest_sha256: ")[1][:64]
    return body + rest.replace(old, hashlib.sha256(body.encode()).hexdigest(), 1)


def rep_tampered(text, _skip):
    body, rest = split_report(text)
    assert "## 1." in body
    return body.replace("## 1.", "## 1 .", 1) + rest


def rep_flipped(text, _skip):
    body, rest = split_report(text)
    flipped = body.replace("| Verdict | SUPPORTED |", "| Verdict | NOT SUPPORTED |", 1)
    assert flipped != body
    return refresh_digest(flipped, rest)


def rep_skip(_text, skip_text):
    return skip_text


def rep_no_attestation(text, _skip):
    return split_report(text)[0] + "\n"


def rep_same(text, _skip):
    return text


def _control_value(text, key):
    return next(line for line in text.split("\n") if line.startswith(f"| {key} | "))


def rep_injected(text, _skip):
    body, rest = split_report(text)
    honest = body.replace("| Verdict | SUPPORTED |", "| Verdict | NOT SUPPORTED |", 1)
    assert honest != body
    forged = honest + "\n| Verdict | SUPPORTED |\n"
    return refresh_digest(forged, rest)


def rep_duplicate_field(text, _skip):
    body, rest = split_report(text)
    line = _control_value(body, "Verdict")
    doubled = body.replace(line, line + "\n" + line, 1)
    return refresh_digest(doubled, rest)


def rep_nobase(_text, _skip):
    return ALT["nobase"]


# ------------------------------------------------------------------------ cases

G = ("scoring", "profile", "requirements", "req-links", "baseline")


def case(desc, red, mutate=None, *, head="fresh", report=None, post=None, base="_base"):
    return {"desc": desc, "red": set(red), "mutate": mutate or (lambda s: None), "head": head,
            "report": report, "post": post, "base": base}


def _record_hash_edit(field, value):
    def post(case_dir):
        path = case_dir / "riskrated.baseline.json"
        data = json.loads(path.read_text())
        data["change_records"][0][field] = value
        path.write_text(json.dumps(data, sort_keys=True, indent=2, ensure_ascii=True) + "\n")
    return post


def _hand_edit_head(case_dir):
    path = case_dir / "riskrated.baseline.json"
    data = json.loads(path.read_text())
    data["components"]["rows"]["value"]["FIN-02"]["status"] = "covered"
    path.write_text(json.dumps(data, sort_keys=True, indent=2, ensure_ascii=True) + "\n")


CASES = {
    # ---- green controls
    "ok-control": case("the green control (real baseline and real report)", [],
                       report=rep_same),
    "ok-tightening": case("rows, requirements and the gate only tighten: no record needed",
                          [], tightening),
    "ok-loosen-recorded-profile": case(
        "HIGH validation HR -> R, with a valid change record", [],
        set_cell(high_validation="R"), head="record"),
    "ok-loosen-recorded-row-removed": case("a row removed, with a valid change record", [],
                                           drop_row("AUD-01"), head="record"),
    "ok-loosen-recorded-mode": case("stage report-only, with a valid change record", [],
                                    set_cell(stage="report-only"), head="record"),
    # ---- tampered scores (scoring gate)
    "score-band-tampered": case("FIN-02 recorded score 25 but ratings derive HIGH",
                                ["scoring"], edit_row("FIN-02", score=25)),
    "score-declared-tier-wrong": case("FIN-01 declares tier LOW; the derived tier is CRITICAL",
                                      ["scoring"], edit_row("FIN-01", tier="LOW")),
    "score-no-rater": case("FIN-01 has no rater", ["scoring"], edit_row("FIN-01", rater="")),
    "score-bad-class": case("FIN-02 impact class I9", ["scoring"],
                            edit_row("FIN-02", impact_class="I9")),
    "score-detectability-ignored": case(
        "FIN-02 detectability D3 raises it to CRITICAL but the score still says HIGH",
        ["scoring"], edit_row("FIN-02", detectability=3)),
    "score-bad-date": case("FIN-02 rated_on is not an ISO date", ["scoring"],
                           edit_row("FIN-02", rated_on="31/01/2026")),
    "score-consistent-downgrade": case(
        "FIN-02 downgraded I3 -> I2 with a matching score: only the baseline notices",
        ["baseline"], downgrade_consistently),
    # ---- loosened controls (baseline gate), each also green for the other gates
    "loosen-profile-cell": case("HIGH validation HR -> R", ["baseline"],
                                set_cell(high_validation="R")),
    "loosen-mode-report-only": case("stage enforce -> report-only", ["baseline"],
                                    set_cell(stage="report-only")),
    "loosen-mutation-off": case("mutation on -> off", ["baseline"], set_cell(mutation="off")),
    "loosen-min-score": case("min_score 12 -> 20", ["baseline"], set_cell(min_score=20)),
    "loosen-row-removed": case("row AUD-01 removed", ["baseline"], drop_row("AUD-01")),
    "loosen-status-covered": case("FIN-02 partial -> covered", ["baseline"], set_status),
    "loosen-layer-removed": case("validation layer removed", ["profile", "baseline"],
                                 no_validation_layer),
    "loosen-matrix-cell": case("matrix I2 x L4,L5 HIGH -> MEDIUM (no row uses them)", ["baseline"],
                               set_cell(matrix_i2_high="MEDIUM")),
    "loosen-ratchet-added": case("a ratchet entry accepted", ["baseline"], add_ratchet),
    "loosen-decision-dropped": case("decision D-2 leaves the scope", ["baseline"],
                                    drop_decision_d2),
    "loosen-decision-unlinked": case("D-2 loses its requirement", ["req-links", "baseline"],
                                     unlink_d2),
    "loosen-criterion": case("MC/DC criterion unique-cause -> masking", ["baseline"],
                             weaken_criterion),
    "loosen-requirement-removed": case("REQ-2 removed", ["profile", "req-links", "baseline"],
                                       drop_req2),
    "loosen-register-moved": case("register path changed", ["baseline"], move_register),
    # ---- change record problems
    "record-missing-component": case(
        "the record names the wrong component", ["baseline"], set_status, head="record",
        post=_record_hash_edit("component", "mode")),
    "record-wrong-hash": case("the record approved a different value", ["baseline"],
                              set_status, head="record",
                              post=_record_hash_edit("to_sha256", "0" * 64)),
    "record-bad-date": case("the record date is not ISO", ["baseline"], set_status,
                            head="record", post=_record_hash_edit("date", "yesterday")),
    "record-stale-after-more-edits": case(
        "a record approved the status change, then the row was also removed", ["baseline"],
        compose(set_status, drop_row("AUD-01")), head="stale-record"),
    # ---- the head's own baseline file
    "head-baseline-stale": case("rows changed, baseline file not updated", ["baseline"],
                                edit_row("FIN-02", score=13), head="stale"),
    "head-baseline-missing": case("no baseline file at the head", ["baseline"], head="missing"),
    "head-baseline-hand-edited": case("head baseline value edited without its hash",
                                      ["baseline"], head="fresh", post=_hand_edit_head),
    "base-hand-edited": case("the protected base file was edited without its hash",
                             ["baseline"], head="fresh"),
    # ---- requirements layer
    "req-orphan": case("REQ-3 links to no row and no decision", ["requirements"],
                       lambda s: add_req3(s, rows=[])),
    "req-no-test": case("REQ-3 has no test", ["requirements"],
                        lambda s: add_req3(s, tests=[])),
    "req-dead-test": case("REQ-3 cites a test that does not exist", ["requirements"],
                          lambda s: add_req3(
                              s, tests=["pytest:server/tests/test_alpha.py::test_nope"])),
    "req-unknown-row": case("REQ-3 names a row that is not in the register", ["requirements"],
                            lambda s: add_req3(s, rows=["NOPE-9"])),
    "req-unknown-prefix": case("REQ-3 cites a test with no layer prefix", ["requirements"],
                               lambda s: add_req3(s, tests=["legacy:thing"])),
    "req-unknown-decision": case("REQ-3 names a decision not in the lockfile",
                                 ["requirements"], lambda s: add_req3(s, decisions=["D-9"])),
    "req-orphan-tag": case("a test is tagged req:REQ-9 but REQ-9 does not exist",
                           ["requirements"], use_evidence_c),
    "req-layer-failed": case("the run record says the verification layer failed",
                             ["requirements"], fail_layer),
    "req-no-run-record": case("no run record: pass status is unknown", ["requirements"],
                              no_record),
    # ---- the profile gate
    "profile-no-validation": case("FIN-02 (HIGH) cites no validation evidence", ["profile"],
                                  edit_row("FIN-02", covering_tests=[P2])),
    "profile-no-verification": case("FIN-01 (CRITICAL) cites no verification evidence",
                                    ["profile"], edit_row("FIN-01", covering_tests=[FN])),
    "profile-no-requirement": case(
        "REQ-2 stops naming FIN-02: a HIGH row with no requirement",
        ["profile", "baseline"], req2_no_rows),
    "profile-requirement-no-test": case(
        "REQ-2 has no test", ["profile", "requirements", "baseline"], req2_no_tests),
    # ---- requirement links (T10)
    "link-decision-no-requirement": case("new scoped decision D-3 cites no requirement",
                                         ["req-links"], add_d3([])),
    "link-unassigned": case("new scoped decision D-3 cites only UNASSIGNED", ["req-links"],
                            add_d3(["UNASSIGNED"])),
    "link-dangling": case("new scoped decision D-3 cites REQ-77, which does not exist",
                          ["req-links"], add_d3(["REQ-77"])),
    "link-lock-missing": case("the decisions lockfile is gone", ["req-links", "baseline"],
                              no_lock),
    # ---- report (5.7)
    "report-tampered-body": case("report edited after generation", ["report"],
                                 report=rep_tampered),
    "report-verdict-flipped": case("verdict row edited to NOT SUPPORTED, digest recomputed",
                                   ["report"], report=rep_flipped),
    "report-skip-tests": case("a --skip-tests report: non-evidential", ["report"],
                              report=rep_skip),
    "report-no-attestation": case("attestation block removed", ["report"],
                                  report=rep_no_attestation),
    "report-stale-register": case("register changed after the report was written",
                                  ["report"], edit_row("AUD-01", description="reworded"),
                                  report=rep_same),
    "report-stale-baseline": case("policy changed (REQ-3 added) after the report",
                                  ["report"], add_req3, report=rep_same),
    "report-injected-verdict": case(
        "verdict genuinely NOT SUPPORTED, a forged `| Verdict | SUPPORTED |` row after it, "
        "digest recomputed", ["report"], report=rep_injected),
    "report-duplicate-control-field": case(
        "a second `| Verdict | SUPPORTED |` row inside the Document control table",
        ["report"], report=rep_duplicate_field),
    "report-no-baseline-evaluation": case(
        "a real report generated without --base: loosening never evaluated", ["report"],
        report=rep_nobase),
    # ---- review fixes (B1-B4, S2)
    "profile-layer-evidence-hr": case(
        "LOW tier requires layer_evidence HR; LOW-01 cites no layer", ["profile"],
        set_cell(layer_evidence_low=True)),
    "loosen-status-unranked": case(
        "FIN-02 partial -> closed: a status outside the vocabulary cannot be ranked",
        ["baseline"], edit_row("FIN-02", status="closed")),
    "loosen-status-case-changed": case(
        "AUD-01 covered -> Covered: not the documented spelling, so not provably neutral",
        ["baseline"], edit_row("AUD-01", status="Covered")),
    "record-spent-in-base": case(
        "min_score 12 -> 20 again; the only matching record is already in the base",
        ["baseline"], set_cell(min_score=20), head="spent", base="_base-spent"),
    "ok-loosen-recorded-again": case(
        "the same loosening again, with a NEW change record", [],
        set_cell(min_score=20), head="spent-fresh", base="_base-spent"),
    "req-run-record-bad-layer-name": case(
        "the run record's first layer name is a list, not a string", ["requirements"],
        bad_layer_name),
}


# ------------------------------------------------------------------------ writing

def sha(data):
    return hashlib.sha256(data).hexdigest()


def dump(obj):
    return json.dumps(obj, indent=2) + "\n"


def write_evidence(name):
    server = CORPUS / f"_evidence-{name}" / "server"
    (server / "tests").mkdir(parents=True)
    (server / "pytest.ini").write_text("[pytest]\n")
    (server / "tests" / "test_alpha.py").write_text(ALPHA)
    (server / "tests" / "test_beta.py").write_text(BETA)
    collected = COLLECTED
    if name == "c":
        (server / "tests" / "test_tagged.py").write_text(TAGGED)
        collected += "tests/test_tagged.py::test_tagged\n"
    (server / "collected.txt").write_text(collected)
    (server / "scenarios.txt").write_text(SCENARIOS)


def write_case(case_dir, state, base_link="_base"):
    case_dir.mkdir()
    (case_dir / "server").symlink_to(f"../_evidence-{state['evidence']}/server")
    (case_dir / "riskrated.toml").write_text(render_toml(state["toml"]))
    (case_dir / state["toml"]["register"]).write_text(dump(state["rows"]))
    (case_dir / "requirements.yaml").write_text(dump(state["reqs"]))
    if state["lock"] is not None:
        from riskrated.decisions.lockfile import SCHEMA_VERSION
        lock = dict(state["lock"], schema_version=SCHEMA_VERSION)
        (case_dir / "riskrated.decisions.lock.json").write_text(
            json.dumps(lock, sort_keys=True, indent=2) + "\n")
    if state["record"] is not None:
        (case_dir / "run-record.json").write_text(dump(state["record"]))
    if state["ratchet"] is not None:
        (case_dir / "riskrated.ratchet.json").write_text(
            json.dumps(state["ratchet"], indent=2, sort_keys=True) + "\n")
    if base_link:
        (case_dir / "base").symlink_to(f"../{base_link}")


def rr(case_dir, *argv):
    code = rr_main([*argv, "--config", str(case_dir / "riskrated.toml")])
    if code != 0:
        raise SystemExit(f"rr {' '.join(argv)} failed ({code}) in {case_dir.name}")


def baseline_update(case_dir, *extra):
    rr(case_dir, "baseline", "update", *extra)


def make_spent_base(control):
    """_base-spent: a baseline whose own change records already carry one approved loosening
    (min_score 12 -> 20, approved once, then reverted). Cases that loosen it again must bring a
    NEW record: the spent one cannot approve the second loosening."""
    scratch = CORPUS / "_scratch"
    state = copy.deepcopy(control_state())
    state["record"] = copy.deepcopy(control["record"])
    state["toml"]["min_score"] = 20
    write_case(scratch, state, base_link="_base")
    baseline_update(scratch, "--base", str(CORPUS / "_base" / "riskrated.baseline.json"),
                    *APPROVER)
    state["toml"]["min_score"] = 12
    (scratch / "riskrated.toml").write_text(render_toml(state["toml"]))
    baseline_update(scratch)
    spent = CORPUS / "_base-spent"
    spent.mkdir()
    shutil.copy(scratch / "riskrated.baseline.json", spent / "riskrated.baseline.json")
    shutil.rmtree(scratch)


def main():
    if CORPUS.exists():
        shutil.rmtree(CORPUS)
    CORPUS.mkdir()
    os.environ["PATH"] = f"{Path(sys.executable).parent}:/usr/bin:/bin"
    os.environ["PYTEST_ADDOPTS"] = "-p no:cacheprovider"
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    os.environ["GIT_CEILING_DIRECTORIES"] = str(CORPUS.resolve())  # the cases are not a git tree
    for marker in CI_MARKERS:  # the skip-tests report must be producible: it is a defect case
        os.environ.pop(marker, None)
    for name in ("a", "c"):
        write_evidence(name)

    # the control: real baseline, real run record, real evidential report, real skip-tests report
    control = control_state()
    ctl = CORPUS / "ok-control"
    write_case(ctl, control, base_link=None)
    baseline_update(ctl)
    base_dir = CORPUS / "_base"
    base_dir.mkdir()
    shutil.copy(ctl / "riskrated.baseline.json", base_dir / "riskrated.baseline.json")
    (ctl / "base").symlink_to("../_base")
    here = Path.cwd()
    os.chdir(CORPUS)  # so the report records a relative base path, not this machine's
    try:
        rr(ctl, "assurance", "--report-version", "1.0.0", "--out", str(ctl / "report.md"),
           "--base", "_base/riskrated.baseline.json")
    finally:
        os.chdir(here)
    rr(ctl, "assurance", "--report-version", "1.0.0", "--skip-tests", "--out",
       str(ctl / "skip-report.md"))
    rr(ctl, "assurance", "--report-version", "1.0.0", "--out", str(ctl / "nobase-report.md"))
    ALT["nobase"] = (ctl / "nobase-report.md").read_text()
    (ctl / "nobase-report.md").unlink()
    control_report = (ctl / "report.md").read_text()
    skip_report = (ctl / "skip-report.md").read_text()
    (ctl / "skip-report.md").unlink()
    control["record"] = json.loads((ctl / "run-record.json").read_text())
    make_spent_base(control)

    expected = {}
    for case_id, spec in CASES.items():
        state = copy.deepcopy(control_state())
        state["record"] = copy.deepcopy(control["record"])
        spec["mutate"](state)
        if case_id == "ok-control":
            expected[case_id] = spec
            continue
        case_dir = CORPUS / case_id
        is_base_edit = case_id == "base-hand-edited"
        write_case(case_dir, state, base_link=None if is_base_edit else spec["base"])
        base_file = (CORPUS / spec["base"] / "riskrated.baseline.json")
        if is_base_edit:
            (case_dir / "base").mkdir()
            data = json.loads(base_file.read_text())
            data["components"]["rows"]["value"]["FIN-02"]["status"] = "covered"
            (case_dir / "base" / "riskrated.baseline.json").write_text(
                json.dumps(data, sort_keys=True, indent=2, ensure_ascii=True) + "\n")
            base_file = case_dir / "base" / "riskrated.baseline.json"
        head = spec["head"]
        if head == "fresh":
            baseline_update(case_dir)
        elif head == "record":
            baseline_update(case_dir, "--base", str(base_file), *APPROVER)
        elif head == "stale":
            shutil.copy(base_file, case_dir / "riskrated.baseline.json")
        elif head == "stale-record":
            phase_one = copy.deepcopy(state)
            phase_one["rows"] = copy.deepcopy(control_state()["rows"])
            set_status(phase_one)
            (case_dir / "register.yaml").write_text(dump(phase_one["rows"]))
            baseline_update(case_dir, "--base", str(base_file), *APPROVER)
            (case_dir / "register.yaml").write_text(dump(state["rows"]))
            baseline_update(case_dir)  # refresh components, keep the (now stale) record
        elif head in ("spent", "spent-fresh"):  # a base that already carries a spent record
            shutil.copy(base_file, case_dir / "riskrated.baseline.json")
            baseline_update(case_dir, *(["--base", str(base_file), *APPROVER]
                                        if head == "spent-fresh" else []))
        elif head == "missing":
            pass
        if spec["post"]:
            spec["post"](case_dir)
        if spec["report"]:
            (case_dir / "report.md").write_text(spec["report"](control_report, skip_report))
        expected[case_id] = spec

    for case_id, spec in expected.items():
        case_dir = CORPUS / case_id
        gates = list(G) + (["report"] if (case_dir / "report.md").is_file() else [])
        verdict = {g: ("red" if g in spec["red"] else "green") for g in gates}
        meta = {"id": case_id, "description": spec["desc"], "expect": verdict}
        (case_dir / "case.json").write_text(json.dumps(meta, indent=2) + "\n")
    for cache in CORPUS.rglob("__pycache__"):
        shutil.rmtree(cache)
    shutil.rmtree(CORPUS / "ok-control" / ".riskrated", ignore_errors=True)

    lines = []
    for path in sorted(p for p in CORPUS.rglob("*") if p.is_file() or p.is_symlink()):
        rel = path.relative_to(CORPUS).as_posix()
        if rel == "MANIFEST.sha256":
            continue
        body = path.readlink().as_posix().encode() if path.is_symlink() else path.read_bytes()
        lines.append(f"{sha(body)}  {rel}")
    (CORPUS / "MANIFEST.sha256").write_text("\n".join(lines) + "\n")
    print(f"froze {len(CASES)} cases, {len(lines)} files")


if __name__ == "__main__":
    main()
