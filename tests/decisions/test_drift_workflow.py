"""T9 scope-from-register, T12 drift kinds, T14 review records, T15 dispositions.

Layout (repo root = tmp_path, scan root = tmp_path/src/pkg so register paths need the prefix):

    src/pkg/auth/gate.py   two compound decisions      -> register rows SEC-1 (20), FIN-1 (12)
    src/pkg/billing.py     one compound decision       -> FIN-1
    src/pkg/util.py        one compound decision       -> LOW-1 (score 3, below the tier)
    tests/test_gate.py     mcdc tags for gate decisions
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from riskrated.cli import main as rr_main
from riskrated.decisions.lockfile import LOCK_FILENAME
from riskrated.decisions.register_scope import (
    RegisterScopeError,
    build_register_scope,
    select_rows,
)
from riskrated.decisions.reviews import REVIEWS_DIRNAME
from riskrated.register import load_register

GATE = (
    "def gate(account, tok):\n"
    "    if account is None or account.status != 'active':\n"
    "        raise ValueError\n"
    "    if tok and tok.expired:\n"
    "        raise ValueError\n"
)
BILLING = "def bill(x, y):\n    if x and y:\n        return 1\n    return 0\n"
UTIL = "def u(a, b):\n    return a or b\n"
TESTS = (
    "import pytest\n"
    "\n"
    '@pytest.mark.mcdc("auth/gate.py::gate::1 v1")\n'
    "def test_a():\n"
    "    pass\n"
    "\n"
    '@pytest.mark.mcdc("auth/gate.py::gate::2 v2")\n'
    "def test_b():\n"
    "    pass\n"
)
REGISTER = """\
- id: SEC-1
  score: 20
  implementation: ["src/pkg/auth/gate.py::gate"]
  covering_tests: ["pytest:tests/test_gate.py::test_a", "functional:gate_flow"]
- id: FIN-1
  score: 12
  implementation: ["src/pkg/billing.py::bill", "src/pkg/auth/gate.py::gate"]
- id: LOW-1
  score: 3
  implementation: ["src/pkg/util.py::u"]
- id: MISS-1
  score: 15
  implementation: ["src/pkg/missing.py", "src/pkg/billing.py::nope", "src/pkg/config.yaml"]
"""


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    pkg = tmp_path / "src" / "pkg"
    (pkg / "auth").mkdir(parents=True)
    (pkg / "auth" / "gate.py").write_text(GATE, encoding="utf-8")
    (pkg / "billing.py").write_text(BILLING, encoding="utf-8")
    (pkg / "util.py").write_text(UTIL, encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_gate.py").write_text(TESTS, encoding="utf-8")
    (pkg / "config.yaml").write_text("x: 1\n", encoding="utf-8")
    (tmp_path / "register.yaml").write_text(REGISTER, encoding="utf-8")
    return tmp_path


def run(*argv: str) -> int:
    return rr_main(["scan", *argv])


def common(repo: Path) -> list[str]:
    return [
        str(repo / "src" / "pkg"),
        "--tests",
        str(repo / "tests"),
        "--register",
        str(repo / "register.yaml"),
        "--repo-root",
        str(repo),
    ]


def update(repo: Path, *extra: str, reviewer: str = "Ada") -> int:
    return run("--update", *common(repo), "--min-band", "HIGH", "--reviewer", reviewer, *extra)


def check(repo: Path, *extra: str) -> int:
    return run("--check", *common(repo), *extra)


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


# ------------------------------------------------------------------------------------ T9


def test_select_rows_by_tier_score_and_explicit_ids(repo: Path) -> None:
    rows = load_register(repo / "register.yaml", "legacy-v0").rows
    chosen, rule = select_rows(rows, min_band="HIGH")
    assert {r.id for r in chosen if r.selected} == {"SEC-1", "FIN-1", "MISS-1"}
    assert "tier >= HIGH" in rule
    chosen, _ = select_rows(rows, min_score=20)
    assert {r.id for r in chosen if r.selected} == {"SEC-1"}
    chosen, _ = select_rows(rows, min_score=20, row_ids=["LOW-1"])  # explicit beats the tier
    assert {r.id for r in chosen if r.selected} == {"SEC-1", "LOW-1"}
    low = next(r for r in chosen if r.id == "FIN-1")
    assert not low.selected and "below the threshold" in low.reason


@pytest.mark.parametrize(
    "kwargs",
    [
        {},
        {"min_score": 1, "min_band": "HIGH"},
        {"min_band": "SEVERE"},
        {"row_ids": ["NOPE-9"]},
    ],
)
def test_bad_scope_requests_are_errors(repo: Path, kwargs: dict[str, object]) -> None:
    rows = load_register(repo / "register.yaml", "legacy-v0").rows
    with pytest.raises(RegisterScopeError):
        select_rows(rows, **kwargs)  # type: ignore[arg-type]


def test_register_scope_resolves_entries_and_reports_unresolved(repo: Path) -> None:
    rows = load_register(repo / "register.yaml", "legacy-v0").rows
    scope = build_register_scope(rows, repo / "src" / "pkg", repo, min_band="HIGH")
    by = {(e["row"], e["path"], e.get("function")) for e in scope.entries}
    assert ("SEC-1", "auth/gate.py", "gate") in by and ("SEC-1", "auth/gate.py", "gate.*") in by
    assert ("FIN-1", "billing.py", "bill") in by
    reasons = {(u.row_id, u.reference): u.reason for u in scope.unresolved}
    assert "does not exist" in reasons[("MISS-1", "src/pkg/missing.py")]
    assert "not found" in reasons[("MISS-1", "src/pkg/billing.py::nope")]
    assert "not a Python file" in reasons[("MISS-1", "src/pkg/config.yaml")]
    assert {r.id for r in scope.excluded_rows} == {"LOW-1"}


def test_scope_command_logs_every_exclusion(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run("scope", *common(repo)[:1], *common(repo)[3:], "--min-band", "HIGH") == 0
    out = capsys.readouterr().out
    assert "util.py::u::1" in out and "LOW-1 (score 3, LOW)" in out
    assert "MISS-1" in out and "not a Python file" in out
    assert (
        run("scope", *common(repo)[:1], *common(repo)[3:], "--min-band", "HIGH", "--format", "json")
        == 0
    )
    data = json.loads(capsys.readouterr().out)
    assert [e["id"] for e in data["excluded_decisions"]] == ["util.py::u::1"]
    assert [r["id"] for r in data["excluded_rows"]] == ["LOW-1"]
    assert data["in_scope_decisions"] == 3


def test_scope_command_explains_a_file_no_row_lists(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (repo / "src" / "pkg" / "orphan.py").write_text("def o(a, b):\n    return a and b\n", "utf-8")
    assert run("scope", *common(repo)[:1], *common(repo)[3:], "--min-band", "HIGH") == 0
    assert "orphan.py::o::1: no register row lists this file" in capsys.readouterr().out


def test_register_rule_without_register_is_a_config_error(repo: Path) -> None:
    assert run("scope", str(repo / "src" / "pkg"), "--min-band", "HIGH") == 2
    assert run("scope", *common(repo)[:1], *common(repo)[3:], "--min-band", "NOPE") == 2


def test_update_from_register_records_why_and_writes_the_exclusion_log(
    repo: Path,
) -> None:
    log = repo / "scope-log.md"
    assert update(repo, "--exclusion-log", str(log)) == 0
    lock = json.loads((repo / "src" / "pkg" / LOCK_FILENAME).read_text(encoding="utf-8"))
    assert {e["row"] for e in lock["scope"]} == {"SEC-1", "FIN-1"}
    assert [d["id"] for d in lock["decisions"]] == [
        "auth/gate.py::gate::1",
        "auth/gate.py::gate::2",
        "billing.py::bill::1",
    ]
    text = log.read_text(encoding="utf-8")
    assert "util.py::u::1" in text and "LOW-1" in text and "Scope-exclusion log" in text


# ------------------------------------------------------------------------------------ T12


def drift(repo: Path, capsys: pytest.CaptureFixture[str], *extra: str) -> tuple[int, str]:
    capsys.readouterr()
    code = check(repo, *extra)
    return code, capsys.readouterr().out


def test_noop_changes_are_clean(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert update(repo) == 0
    gate = repo / "src" / "pkg" / "auth" / "gate.py"
    gate.write_text(
        "# a comment\n\n\ndef gate(account,   tok):\n"
        "    if (account is None or\n        account.status != 'active'):   # why\n"
        "        raise ValueError\n"
        "    if tok and tok.expired:\n        raise ValueError\n",
        encoding="utf-8",
    )
    (repo / "src" / "pkg" / "auth" / "extra.py").write_text("x = 1\n", encoding="utf-8")
    code, out = drift(repo, capsys)
    assert code == 0 and "0 finding(s)" in out


def test_new_decision_is_reported_with_its_impact(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert update(repo) == 0
    gate = repo / "src" / "pkg" / "auth" / "gate.py"
    gate.write_text(GATE + "    if tok and tok.revoked:\n        raise ValueError\n", "utf-8")
    code, out = drift(repo, capsys)
    assert code == 1
    assert "[new-decision] auth/gate.py::gate::3" in out
    assert "impact: register row SEC-1 (score 20" in out and "FIN-1" in out


def test_changed_hash_lists_tests_and_rows_that_depend_on_it(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert update(repo) == 0
    gate = repo / "src" / "pkg" / "auth" / "gate.py"
    gate.write_text(GATE.replace("'active'", "'trial'"), encoding="utf-8")
    code, out = drift(repo, capsys)
    assert code == 1 and "[changed-hash] auth/gate.py::gate::1" in out
    assert "impact: test tag mcdc: auth/gate.py::gate::1 v1 at tests/test_gate.py:3" in out
    assert "impact: register row SEC-1" in out
    assert "orphaned-tag" not in out


def test_removed_decision_and_its_orphaned_tag_are_distinct_findings(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert update(repo) == 0
    (repo / "src" / "pkg" / "auth" / "gate.py").write_text(
        "def gate(account, tok):\n    return account\n", encoding="utf-8"
    )
    code, out = drift(repo, capsys)
    assert code == 1
    assert "[removed-decision] auth/gate.py::gate::1" in out
    assert "[removed-decision] auth/gate.py::gate::2" in out
    assert "[orphaned-tag] auth/gate.py::gate::2: test tag `mcdc: auth/gate.py::gate::2 v2`" in out
    assert "tests/test_gate.py:7" in out and "no decision with that id exists" in out


def test_orphaned_tag_for_a_vector_the_decision_no_longer_has(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert update(repo) == 0
    tests = repo / "tests" / "test_gate.py"
    tests.write_text(
        TESTS + '\n@pytest.mark.mcdc("auth/gate.py::gate::1 v9")\ndef test_c():\n    pass\n',
        encoding="utf-8",
    )
    code, out = drift(repo, capsys)
    assert code == 1
    assert "[orphaned-tag] auth/gate.py::gate::1" in out and "v9 does not exist" in out


def test_orphaned_tag_for_a_decision_that_left_scope(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert update(repo) == 0
    tests = repo / "tests" / "test_gate.py"
    tests.write_text(TESTS + "\n# mcdc: util.py::u::1 v1\n", encoding="utf-8")
    code, out = drift(repo, capsys)
    assert code == 1
    assert "[orphaned-tag] util.py::u::1" in out and "no longer in scope" in out


def test_stale_lock_when_the_lock_is_hand_edited(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert update(repo) == 0
    lock_path = repo / "src" / "pkg" / LOCK_FILENAME
    data = json.loads(lock_path.read_text(encoding="utf-8"))
    data["decisions"][0]["vectors"].pop()
    lock_path.write_text(json.dumps(data), encoding="utf-8")
    code, out = drift(repo, capsys)
    assert code == 1 and "[stale-lock] auth/gate.py::gate::1" in out


def test_older_analyzer_is_config_drift(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert update(repo) == 0
    lock_path = repo / "src" / "pkg" / LOCK_FILENAME
    data = json.loads(lock_path.read_text(encoding="utf-8"))
    data["config"]["analyzer"] = "python-ast-v1"
    lock_path.write_text(json.dumps(data), encoding="utf-8")
    code, out = drift(repo, capsys, "--skip-review-check")
    assert code == 1 and "[config-changed]" in out and "python-ast-v1" in out


def test_register_scope_change_is_drift(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert update(repo) == 0
    code, out = drift(repo, capsys, "--min-score", "1")
    assert code == 1 and "[scope-changed]" in out


# ------------------------------------------------------------------------------------ T14


def test_update_needs_a_reviewer_when_the_lock_changes_and_writes_nothing(repo: Path) -> None:
    assert run("--update", *common(repo), "--min-band", "HIGH") == 2
    assert not (repo / "src" / "pkg" / LOCK_FILENAME).exists()


def test_update_writes_a_review_record_and_never_touches_tests(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    before = {p: sha(p) for p in (repo / "tests").rglob("*") if p.is_file()}
    assert update(repo, reviewer="Grace Hopper") == 0
    lock_path = repo / "src" / "pkg" / LOCK_FILENAME
    records = sorted((lock_path.parent / REVIEWS_DIRNAME).glob("*.json"))
    assert len(records) == 1
    rec = json.loads(records[0].read_text(encoding="utf-8"))
    assert rec["reviewer"] == "Grace Hopper" and rec["reviewed_at"].endswith("Z")
    assert rec["lock_sha256"] == sha(lock_path) and rec["previous_lock_sha256"] is None
    assert rec["scope"]["in_scope_decisions"] == 3 and rec["scope"]["excluded_decisions"] == 1
    assert rec["re_review"][0]["kind"] == "initial-lock"
    assert rec["schema_status"] == "provisional" and "not authenticated" in rec["attestation"]
    assert {p: sha(p) for p in (repo / "tests").rglob("*") if p.is_file()} == before
    assert check(repo) == 0


def test_update_lists_what_must_be_re_reviewed_and_records_it(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert update(repo) == 0
    (repo / "src" / "pkg" / "billing.py").write_text(BILLING.replace("x and y", "x or y"), "utf-8")
    capsys.readouterr()
    assert update(repo, reviewer="Linus") == 0
    out = capsys.readouterr().out
    assert "A human must re-review" in out and "[changed-hash] billing.py::bill::1" in out
    recs = [
        json.loads(f.read_text(encoding="utf-8"))
        for f in (repo / "src" / "pkg" / REVIEWS_DIRNAME).glob("*.json")
    ]
    (rec,) = [r for r in recs if r["previous_lock_sha256"] is not None]
    assert [r["id"] for r in rec["re_review"]] == ["billing.py::bill::1"]
    assert rec["previous_lock_sha256"] is not None


def test_unchanged_update_needs_no_reviewer_and_writes_no_record(repo: Path) -> None:
    assert update(repo) == 0
    n = len(list((repo / "src" / "pkg" / REVIEWS_DIRNAME).glob("*.json")))
    assert run("--update", *common(repo)) == 0
    assert len(list((repo / "src" / "pkg" / REVIEWS_DIRNAME).glob("*.json"))) == n


def test_dry_run_writes_nothing(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run("--update", *common(repo), "--min-band", "HIGH", "--dry-run") == 0
    assert not (repo / "src" / "pkg" / LOCK_FILENAME).exists()
    assert "dry run: nothing written" in capsys.readouterr().out


def test_check_fails_when_the_lock_has_no_review_record(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert update(repo) == 0
    lock_path = repo / "src" / "pkg" / LOCK_FILENAME
    # a lock changed without going through --update --reviewer (here: whitespace-only edit)
    lock_path.write_text(lock_path.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    code, out = drift(repo, capsys)
    assert code == 1 and "[lock-unreviewed]" in out
    code, out = drift(repo, capsys, "--skip-review-check")
    assert code == 0


def test_reviewer_can_come_from_the_environment(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RR_REVIEWER", "Env Person")
    assert run("--update", *common(repo), "--min-band", "HIGH") == 0
    rec = next((repo / "src" / "pkg" / REVIEWS_DIRNAME).glob("*.json"))
    assert json.loads(rec.read_text(encoding="utf-8"))["reviewer"] == "Env Person"


# ------------------------------------------------------------------------------------ T15


def lock_with_gap(repo: Path) -> None:
    """Replace billing with a decision that has a real coverage gap (`x and not x`)."""
    (repo / "src" / "pkg" / "billing.py").write_text(
        "def bill(x):\n    if x and not x:\n        return 1\n    return 0\n", encoding="utf-8"
    )


def test_gaps_need_dispositions_and_dispositions_are_validated(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    lock_with_gap(repo)
    assert update(repo) == 0
    capsys.readouterr()
    disp = repo / "riskrated.dispositions.json"
    assert check(repo, "--dispositions", str(disp)) == 2  # file missing
    capsys.readouterr()
    disp.write_text(json.dumps({"schema_version": 1, "dispositions": []}), encoding="utf-8")
    code, out = drift(repo, capsys, "--dispositions", str(disp))
    assert code == 1 and "[gap-without-disposition] billing.py::bill::1" in out

    gap = "billing.py::bill::1#"
    good = {
        "gap": "",
        "kind": "dead-or-deactivated-code",
        "register_row": "FIN-1",
        "reviewer": "Ada",
        "date": "2026-10-01",
        "independence": "did not write this code or its tests",
        "justification": "x and not x is constant False",
        "reachability_argument": "contradiction in the source",
    }
    template = capsys.readouterr()
    del template
    assert (
        run(
            "gaps",
            *common(repo)[:1],
            "--register",
            str(repo / "register.yaml"),
            "--repo-root",
            str(repo),
            "--template",
        )
        == 0
    )
    keys = [r["gap"] for r in json.loads(capsys.readouterr().out)["dispositions"]]
    assert keys and all(k.startswith(gap) for k in keys)

    def write(records: list[dict[str, object]]) -> None:
        disp.write_text(
            json.dumps({"schema_version": 1, "dispositions": records}), encoding="utf-8"
        )

    write([{**good, "gap": k} for k in keys])
    code, out = drift(repo, capsys, "--dispositions", str(disp))
    assert code == 0, out
    # each way a record can be wrong
    write(
        [{**good, "gap": keys[0], "register_row": "LOW-1"}, *[{**good, "gap": k} for k in keys[1:]]]
    )
    code, out = drift(repo, capsys, "--dispositions", str(disp))
    assert code == 1 and "[invalid-disposition]" in out and "does not list" in out
    write([{**good, "gap": keys[0], "kind": "waived"}, *[{**good, "gap": k} for k in keys[1:]]])
    code, out = drift(repo, capsys, "--dispositions", str(disp))
    assert code == 1 and "kind `waived` needs `expires`" in out
    write(
        [
            {**good, "gap": keys[0], "kind": "waived", "expires": "2020-01-01"},
            *[{**good, "gap": k} for k in keys[1:]],
        ]
    )
    code, out = drift(repo, capsys, "--dispositions", str(disp))
    assert code == 1 and "[expired-waiver]" in out
    write(
        [
            {k: v for k, v in {**good, "gap": keys[0]}.items() if k != "independence"},
            *[{**good, "gap": k} for k in keys[1:]],
        ]
    )
    code, out = drift(repo, capsys, "--dispositions", str(disp))
    assert code == 1 and "missing `independence`" in out
    write([{**good, "gap": k} for k in keys] + [{**good, "gap": "billing.py::bill::9#A"}])
    code, out = drift(repo, capsys, "--dispositions", str(disp))
    assert code == 1 and "[orphaned-disposition]" in out
    write([{**good, "gap": k} for k in keys] + [{**good, "gap": keys[0]}])
    code, out = drift(repo, capsys, "--dispositions", str(disp))
    assert code == 1 and "second record for the same gap" in out
    write([{**good, "gap": keys[0], "kind": "ignored"}, *[{**good, "gap": k} for k in keys[1:]]])
    code, out = drift(repo, capsys, "--dispositions", str(disp))
    assert code == 1 and "unknown kind" in out


def test_a_disposition_answers_an_unanalyzable_decision_but_nothing_else(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (repo / "src" / "pkg" / "billing.py").write_text(
        "def bill(a, b):\n    ok = a and b\n    log(ok)\n    return ok\n", encoding="utf-8"
    )
    assert update(repo) == 0
    capsys.readouterr()
    code, out = drift(repo, capsys)
    assert code == 1 and "[unanalyzable-in-scope] billing.py::bill::1" in out
    disp = repo / "riskrated.dispositions.json"
    record = {
        "gap": "billing.py::bill::1#decision",
        "kind": "derived-requirement",
        "requirement_id": "REQ-7",
        "register_row": "FIN-1",
        "reviewer": "Ada",
        "date": "2026-10-01",
        "independence": "did not write this code",
        "justification": "reviewed by hand; bool is logged then returned",
    }
    disp.write_text(json.dumps({"schema_version": 1, "dispositions": [record]}), encoding="utf-8")
    code, out = drift(repo, capsys, "--dispositions", str(disp))
    assert code == 0 and "unanalyzable-in-scope" not in out, out
    # an incomplete record does not clear it
    record.pop("justification")
    disp.write_text(json.dumps({"schema_version": 1, "dispositions": [record]}), encoding="utf-8")
    code, out = drift(repo, capsys, "--dispositions", str(disp))
    assert code == 1 and "[unanalyzable-in-scope]" in out and "[invalid-disposition]" in out
