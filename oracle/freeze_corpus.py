#!/usr/bin/env python3
"""Generate the frozen mutation corpus under oracle/corpus/ (provenance, not a test helper).

Each case is a deliberately broken (or deliberately fine, as a control) register, evidence set
or run record. Run once, review, commit; tests/test_oracle_corpus.py then verifies the committed
files against oracle/corpus/MANIFEST.sha256, so a case cannot be quietly edited to make a gate
pass. Re-freezing is a conscious act: it changes the manifest in the diff.

Standard library only; imports nothing from riskrated (it writes the run-record format itself,
so a drift in the package's format shows up as a corpus failure, not as silent agreement).

Cases expect {"coverage": red|green, "trace": red|green}. A broken register or run record is red
on both gates (fail closed). Every case except the `ok-*` controls is red on at least one gate.
"""
import hashlib
import json
import shutil
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORPUS = HERE / "corpus"

CONFIG = """\
schema_version = 1

[register]
path = "register.yaml"
format = "legacy-v0"

[gate]
min_score = 12

[[layers]]
name = "verification"
prefix = "pytest:"
kind = "pytest"
root = "server"

[[layers]]
name = "validation"
prefix = "functional:"
kind = "manifest"
root = "server"
command = ["python", "-c", "import sys; sys.stdout.write(open('scenarios.txt').read())"]

[run]
record = "run-record.json"
"""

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
BETA = "def test_three():\n    assert True\n"
BROKEN = (
    "import module_that_does_not_exist  # noqa: F401\n\n\ndef test_never_collected():\n    pass\n"
)
COLLECTED = (
    "tests/test_alpha.py::test_one\ntests/test_alpha.py::test_two\n"
    "tests/test_alpha.py::test_param[1]\ntests/test_alpha.py::test_param[2]\n"
    "tests/test_beta.py::test_three\n"
)
SCENARIOS = "scenario_a\nscenario_b\n"

PT = "pytest:server/tests/test_alpha.py::test_one"
FN = "functional:scenario_a"


def good(**over):
    row = {"id": "FIN-01", "domain": "FIN", "description": "money moves twice", "likelihood": 5,
           "impact": 5, "score": 25, "covering_tests": [PT, FN], "status": "covered"}
    row.update(over)
    return row


LOW = {"id": "AUD-01", "domain": "AUD", "description": "minor", "likelihood": 1, "impact": 3,
       "score": 3, "covering_tests": [], "status": "covered"}

G, R = "green", "red"
BOTH_RED = {"coverage": R, "trace": R}


def _no_score():
    row = good()
    del row["score"]
    return [row, LOW]


# id -> (description, register (object or raw text), evidence set, record mode, expected)
CASES = {
    "ok-baseline": ("control: fully covered and live", [good(), LOW], "a", "good",
                    {"coverage": G, "trace": G}),
    "ok-below-threshold": ("control: score 11 with no evidence is not gated",
                           [good(), dict(LOW, id="OPS-01", score=11)], "a", "good",
                           {"coverage": G, "trace": G}),
    "ok-parametrized-and-file-refs": (
        "control: base name of a parametrized test and a whole-file ref are live",
        [good(covering_tests=["pytest:server/tests/test_alpha.py::test_param",
                              "pytest:server/tests/test_beta.py", FN]), LOW],
        "a", "good", {"coverage": G, "trace": G}),
    "ok-bare-path": ("control: citation without the server/ prefix resolves",
                     [good(covering_tests=["pytest:tests/test_alpha.py::test_one", FN]), LOW],
                     "a", "good", {"coverage": G, "trace": G}),
    "cov-missing-functional": ("score 20, verification only",
                               [good(score=20, covering_tests=[PT]), LOW], "a", "good",
                               {"coverage": R, "trace": G}),
    "cov-missing-pytest": ("score 12, validation only",
                           [good(score=12, covering_tests=[FN]), LOW], "a", "good",
                           {"coverage": R, "trace": G}),
    "cov-no-evidence": ("score 25, empty covering_tests",
                        [good(covering_tests=[]), LOW], "a", "good", {"coverage": R, "trace": G}),
    "cov-key-absent": ("score 25, covering_tests key absent",
                       [{k: v for k, v in good().items() if k != "covering_tests"}, LOW],
                       "a", "good", {"coverage": R, "trace": G}),
    "cov-boundary-12": ("score exactly 12 with nothing cited",
                        [good(), dict(LOW, id="OPS-02", score=12, covering_tests=[])], "a",
                        "good", {"coverage": R, "trace": G}),
    "cov-many-pytest-no-functional": (
        "score 25, three pytest entries but no validation entry",
        [good(covering_tests=[PT, "pytest:server/tests/test_alpha.py::test_two",
                              "pytest:server/tests/test_beta.py"]), LOW], "a", "good",
        {"coverage": R, "trace": G}),
    "cov-prefix-lookalikes": (
        "entries that only look like the layer prefixes (pytests:, PYTEST:, 'functional :')",
        [good(covering_tests=["pytests:server/tests/test_alpha.py::test_one",
                              "PYTEST:server/tests/test_alpha.py::test_one",
                              "functional :scenario_a"]), LOW], "a", "good", BOTH_RED),
    "cov-leading-space": ("citation with a leading space is not a prefix match",
                          [good(covering_tests=[" " + PT, FN]), LOW], "a", "good", BOTH_RED),
    "trace-renamed-test": ("citation of a test that was renamed",
                           [good(covering_tests=["pytest:server/tests/test_alpha.py::test_renamed",
                                                 FN]), LOW], "a", "good",
                           {"coverage": G, "trace": R}),
    "trace-deleted-file": ("whole-file citation of a deleted file",
                           [good(covering_tests=["pytest:server/tests/test_gone.py", FN]), LOW],
                           "a", "good", {"coverage": G, "trace": R}),
    "trace-scenario-removed": ("citation of a scenario that is no longer registered",
                               [good(covering_tests=[PT, "functional:scenario_gone"]), LOW],
                               "a", "good", {"coverage": G, "trace": R}),
    "trace-param-prefix-only": (
        "::test_par is a prefix of test_param but not a test",
        [good(covering_tests=["pytest:server/tests/test_alpha.py::test_par", FN]), LOW], "a",
        "good", {"coverage": G, "trace": R}),
    "trace-param-unknown-id": (
        "::test_param[3] does not exist (only [1] and [2])",
        [good(covering_tests=["pytest:server/tests/test_alpha.py::test_param[3]", FN]), LOW],
        "a", "good", {"coverage": G, "trace": R}),
    "trace-unknown-prefix": ("a third, unrecognised citation kind",
                             [good(covering_tests=[PT, FN, "manual:reviewed-by-bob"]), LOW], "a",
                             "good", {"coverage": G, "trace": R}),
    "trace-case-mismatch": ("citation differs from the real file name only by case",
                            [good(covering_tests=["pytest:server/tests/Test_Alpha.py::test_one",
                                                  FN]), LOW], "a", "good",
                            {"coverage": G, "trace": R}),
    "trace-collection-error": (
        "evidence set B: tests/test_broken.py fails to import, so its tests are not real",
        [good(covering_tests=["pytest:server/tests/test_broken.py::test_never_collected", FN]),
         LOW], "b", "good", {"coverage": G, "trace": R}),
    "reg-top-level-mapping": ("register is a mapping, not a list",
                              {"rows": [good()]}, "a", "good", BOTH_RED),
    "reg-row-not-mapping": ("a row is a string", [good(), "FIN-02"], "a", "good", BOTH_RED),
    "reg-missing-id": ("a row has no id", [good(), {"score": 25, "covering_tests": []}], "a",
                       "good", BOTH_RED),
    "reg-duplicate-id": ("two rows share an id", [good(), good(score=3)], "a", "good", BOTH_RED),
    "reg-missing-score": ("a high-risk row lacks `score` (old code reads it as 0: exempt)",
                          _no_score(), "a", "good", BOTH_RED),
    "reg-score-string": ('score is the string "25"', [good(score="25"), LOW], "a", "good",
                         BOTH_RED),
    "reg-score-bool": ("score is true", [good(score=True), LOW], "a", "good", BOTH_RED),
    "reg-score-negative": ("score is -5", [good(score=-5), LOW], "a", "good", BOTH_RED),
    "reg-covering-not-list": ("covering_tests is a bare string",
                              [good(covering_tests=PT), LOW], "a", "good", BOTH_RED),
    "reg-covering-entry-not-string": ("a covering_tests entry is the number 123",
                                      [good(covering_tests=[PT, FN, 123]), LOW], "a", "good",
                                      BOTH_RED),
    "reg-covering-entry-empty": ("a covering_tests entry is an empty string",
                                 [good(covering_tests=[PT, FN, ""]), LOW], "a", "good", BOTH_RED),
    "reg-duplicate-key": (
        "row repeats `score` (25 then 3); a YAML loader keeps the last and hides the 25",
        '[\n  {\n    "id": "FIN-01",\n    "score": 25,\n    "score": 3,\n'
        '    "covering_tests": []\n  }\n]\n', "a", "good", BOTH_RED),
    "reg-empty-list": ("register is []", [], "a", "good", BOTH_RED),
    "reg-empty-file": ("register file is empty", "", "a", "good", BOTH_RED),
    "reg-truncated": ("register file is cut off mid-row", '[\n  {\n    "id": "FIN-01",\n    "sc',
                      "a", "good", BOTH_RED),
    "rec-missing": ("no run record at all (fail closed, no --allow-missing-run)",
                    [good(), LOW], "a", "missing", BOTH_RED),
    "rec-corrupt": ("run record is not JSON", [good(), LOW], "a", "corrupt", BOTH_RED),
    "rec-empty-object": ("run record is {}", [good(), LOW], "a", "empty", BOTH_RED),
    "rec-wrong-schema": ("run record schema_version 2", [good(), LOW], "a", "schema2", BOTH_RED),
    "rec-stale-config": ("run record config hash differs from riskrated.toml",
                         [good(), LOW], "a", "stale-config", BOTH_RED),
    "rec-stale-register": ("run record register hash differs from the register",
                           [good(), LOW], "a", "stale-register", BOTH_RED),
    "rec-layer-failed": ("the verification suite failed in the recorded run",
                         [good(), LOW], "a", "layer-failed", BOTH_RED),
    "rec-layer-missing": ("run record lacks the validation layer",
                          [good(), LOW], "a", "layer-missing", BOTH_RED),
    "rec-pytest-not-run": ("run record says the pytest layer was not run",
                           [good(), LOW], "a", "pytest-not-run", BOTH_RED),
    "rec-unknown-field": ("run record carries an unknown field",
                          [good(), LOW], "a", "unknown-field", BOTH_RED),
}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def layer(name, kind, status, exit_code):
    return {"name": name, "kind": kind, "command": ["x"], "status": status, "exit_code": exit_code,
            "summary": "frozen", "elapsed_s": 0.1, "output_sha256": "0" * 64}


def record(mode, config_sha, register_sha):
    rec = {"schema_version": 1, "tool_version": "0.0.1", "git_sha": None,
           "config_sha256": config_sha, "register_sha256": register_sha,
           "started_at": "2026-10-21T00:00:00Z",
           "layers": [layer("verification", "pytest", "passed", 0),
                      layer("validation", "manifest", "not-run", None)]}
    if mode == "schema2":
        rec["schema_version"] = 2
    elif mode == "stale-config":
        rec["config_sha256"] = "f" * 64
    elif mode == "stale-register":
        rec["register_sha256"] = "e" * 64
    elif mode == "layer-failed":
        rec["layers"][0] = layer("verification", "pytest", "failed", 1)
    elif mode == "layer-missing":
        rec["layers"].pop()
    elif mode == "pytest-not-run":
        rec["layers"][0] = layer("verification", "pytest", "not-run", None)
    elif mode == "unknown-field":
        rec["extra"] = True
    elif mode == "empty":
        return {}
    return rec


def write_evidence(name: str, *, broken: bool) -> None:
    server = CORPUS / f"_evidence-{name}" / "server"
    (server / "tests").mkdir(parents=True)
    (server / "pytest.ini").write_text("[pytest]\n")
    (server / "tests" / "test_alpha.py").write_text(ALPHA)
    (server / "tests" / "test_beta.py").write_text(BETA)
    if broken:
        (server / "tests" / "test_broken.py").write_text(BROKEN)
    (server / "collected.txt").write_text(COLLECTED)
    (server / "scenarios.txt").write_text(SCENARIOS)


def main() -> None:
    if CORPUS.exists():
        shutil.rmtree(CORPUS)
    CORPUS.mkdir()
    write_evidence("a", broken=False)
    write_evidence("b", broken=True)
    for case_id, (description, register, evidence, rec_mode, expected) in CASES.items():
        case = CORPUS / case_id
        case.mkdir()
        (case / "server").symlink_to(f"../_evidence-{evidence}/server")
        config = CONFIG.encode()
        (case / "riskrated.toml").write_bytes(config)
        reg_bytes = (register if isinstance(register, str)
                     else json.dumps(register, indent=2) + "\n").encode()
        (case / "register.yaml").write_bytes(reg_bytes)
        if rec_mode == "corrupt":
            (case / "run-record.json").write_text("{not json")
        elif rec_mode != "missing":
            body = record(rec_mode, sha(config), sha(reg_bytes))
            (case / "run-record.json").write_text(json.dumps(body, indent=2) + "\n")
        meta = {"id": case_id, "description": description, "evidence": evidence,
                "expect": expected}
        (case / "case.json").write_text(json.dumps(meta, indent=2) + "\n")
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
