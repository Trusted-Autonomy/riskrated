"""Route-to-risk map and gate on throwaway git repositories shaped like a small service."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from riskrated.cli import EXIT_CONFIG_ERROR, EXIT_GATE_FAILURE, EXIT_OK, main

from ..conftest import config_text, good_row
from ..scans.helpers import commit_all, git, init_git

ROUTES = '\n[routes]\nglobs = ["server/src/**/routes/*.py"]\nsecurity_domains = ["SEC"]\n'
R = "server/src/app/routes/"


def sec(row_id: str, route: str, score: int = 20, **over: Any) -> dict[str, Any]:
    return good_row(
        id=row_id, domain="SEC", score=score, description=f"authorization on {route}",
        implementation=[f"{R}{route}::handler"], **over,
    )


class Repo:
    def __init__(self, root: Path, extra: str = ROUTES) -> None:
        self.root = root
        root.mkdir(parents=True)
        (root / "app" / "tests").mkdir(parents=True)
        (root / "app" / "tests" / "test_x.py").write_text("def test_alpha():\n    assert True\n")
        (root / "server" / "src" / "app" / "routes").mkdir(parents=True)
        self.route("__init__.py")
        self.route("reports.py")
        self.cfg = root / "riskrated.toml"
        self.cfg.write_text(config_text(extra=extra))
        self.register([sec("SEC-01", "reports.py")])

    def route(self, name: str, text: str = "ROUTES = []\n") -> None:
        (self.root / "server" / "src" / "app" / "routes" / name).write_text(text)

    def register(self, rows: list[dict[str, Any]], raw: str | None = None) -> None:
        (self.root / "register.yaml").write_text(raw if raw is not None else json.dumps(rows))

    def rr(self, *argv: str) -> int:
        tail = ["--config", str(self.cfg)]
        if argv[0] == "check":
            return main(["check", "routes", *argv[1:], *tail])
        return main(["routes", *argv, *tail])

    def baseline_file(self) -> dict[str, Any]:
        data = json.loads((self.root / ".riskrated" / "routes.json").read_text())
        assert isinstance(data, dict)
        return data


@pytest.fixture
def repo(tmp_path: Path) -> Repo:
    r = Repo(tmp_path / "proj")
    init_git(r.root)
    git(r.root, "tag", "base")
    return r


def test_new_route_file_without_a_security_row_fails_and_with_one_passes(
    repo: Repo, capsys: pytest.CaptureFixture[str]
) -> None:
    repo.route("payments.py")
    commit_all(repo.root, "add payments route")
    assert repo.rr("check", "--base-ref", "base") == EXIT_GATE_FAILURE
    out = capsys.readouterr().out
    assert "1 route file(s) in scope (route files added since base)" in out
    assert f"route-no-security-row: {R}payments.py: no security row covers this route file" in out
    assert f"rr routes accept {R}payments.py --reason TEXT" in out
    repo.register([sec("SEC-01", "reports.py"), sec("SEC-02", "payments.py")])
    assert repo.rr("check", "--base-ref", "base") == EXIT_OK
    assert "PASS" in capsys.readouterr().out


def test_base_ref_scopes_the_gate_to_files_added_since(
    repo: Repo, capsys: pytest.CaptureFixture[str]
) -> None:
    repo.route("health.py")  # added in the baseline commit's successor, but before `base2`
    commit_all(repo.root, "legacy unmapped route")
    git(repo.root, "tag", "base2")
    repo.route("payments.py")
    repo.register([sec("SEC-01", "reports.py"), sec("SEC-02", "payments.py")])
    commit_all(repo.root, "payments with its row")
    assert repo.rr("check", "--base-ref", "base2") == EXIT_OK  # health.py predates base2
    assert repo.rr("check") == EXIT_GATE_FAILURE  # without a ref every route file is in scope
    assert f"{R}health.py" in capsys.readouterr().out


def test_a_modified_existing_route_is_not_new(repo: Repo) -> None:
    repo.route("reports.py", "ROUTES = [1]\n")
    commit_all(repo.root, "edit")
    assert repo.rr("check", "--base-ref", "base") == EXIT_OK


def test_uncommitted_and_untracked_new_routes_count_as_new(repo: Repo) -> None:
    repo.route("draft.py")  # untracked
    assert repo.rr("check", "--base-ref", "base") == EXIT_GATE_FAILURE
    git(repo.root, "add", f"{R}draft.py")  # staged
    assert repo.rr("check", "--base-ref", "base") == EXIT_GATE_FAILURE


def test_init_py_is_excluded_by_default(repo: Repo) -> None:
    repo.route("__init__.py", "# changed\n")
    assert repo.rr("check") == EXIT_OK


def test_non_security_rows_do_not_satisfy_the_gate(
    repo: Repo, capsys: pytest.CaptureFixture[str]
) -> None:
    repo.route("payments.py")
    fin = good_row(id="FIN-07", domain="FIN", implementation=[f"{R}payments.py:10-40"])
    repo.register([sec("SEC-01", "reports.py"), fin])
    assert repo.rr("check") == EXIT_GATE_FAILURE
    assert "only non-security rows cover it: FIN-07" in capsys.readouterr().out


def test_security_row_below_the_gate_needs_a_recorded_reason(
    repo: Repo, capsys: pytest.CaptureFixture[str]
) -> None:
    repo.register([sec("SEC-01", "reports.py", score=6)])
    assert repo.rr("check") == EXIT_GATE_FAILURE
    out = capsys.readouterr().out
    assert "route-row-below-gate" in out and "SEC-01 (score 6)" in out and "min_score = 12" in out
    assert repo.rr("accept", f"{R}reports.py", "--low-score", "--reason",
                   "static metadata only", "--by", "A. Auditor") == EXIT_OK
    assert repo.rr("check") == EXIT_OK
    entry = repo.baseline_file()["low_score_reasons"][0]
    assert entry["reason"] == "static metadata only" and entry["recorded_by"] == "A. Auditor"


def test_a_row_citing_a_deleted_route_file_fails(
    repo: Repo, capsys: pytest.CaptureFixture[str]
) -> None:
    repo.register([sec("SEC-01", "reports.py"), sec("SEC-09", "removed.py")])
    assert repo.rr("check") == EXIT_GATE_FAILURE
    out = capsys.readouterr().out
    assert f"route-reference-dead: {R}removed.py: cited by SEC-09 but the file no longer " in out
    # a dead reference is project-wide: it fails even when --base-ref scopes the files out
    assert repo.rr("check", "--base-ref", "base") == EXIT_GATE_FAILURE


def test_baseline_accepts_existing_unmapped_routes_but_not_new_ones(
    repo: Repo, capsys: pytest.CaptureFixture[str]
) -> None:
    repo.route("health.py")
    assert repo.rr("check") == EXIT_GATE_FAILURE
    capsys.readouterr()
    assert repo.rr("baseline", "--reason", "existing at adoption", "--by", "A. Auditor") == EXIT_OK
    assert "Accepted 1 route file(s)" in capsys.readouterr().out
    assert repo.baseline_file()["accepted"][0]["path"] == f"{R}health.py"
    assert repo.rr("check") == EXIT_OK
    repo.route("payments.py")
    assert repo.rr("check") == EXIT_GATE_FAILURE
    assert f"{R}health.py" not in capsys.readouterr().out.split("gap(s)")[1]


def test_accept_one_file_with_a_reason(repo: Repo) -> None:
    repo.route("health.py")
    assert repo.rr("accept", f"{R}health.py", "--reason", "liveness probe", "--by", "me") == EXIT_OK
    assert repo.rr("check") == EXIT_OK


def test_accept_refuses_files_that_are_not_route_files(
    repo: Repo, capsys: pytest.CaptureFixture[str]
) -> None:
    assert repo.rr("accept", "README.md", "--reason", "r", "--by", "me") == EXIT_CONFIG_ERROR
    assert "does not match [routes].globs" in capsys.readouterr().err
    assert repo.rr("accept", f"{R}ghost.py", "--reason", "r", "--by", "me") == EXIT_CONFIG_ERROR
    assert "does not exist" in capsys.readouterr().err


def test_stale_baseline_entries_are_noted(repo: Repo, capsys: pytest.CaptureFixture[str]) -> None:
    repo.route("health.py")
    repo.rr("baseline", "--reason", "r", "--by", "me")
    (repo.root / R / "health.py").unlink()
    assert repo.rr("check") == EXIT_OK
    assert "note: baseline entry for" in capsys.readouterr().out


def test_an_explicit_baseline_path_must_exist(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    r = Repo(tmp_path / "p", ROUTES + 'baseline = "ci/routes.json"\n')
    assert r.rr("check") == EXIT_CONFIG_ERROR
    assert "ci/routes.json does not exist" in capsys.readouterr().err
    assert r.rr("baseline", "--reason", "r", "--by", "me") == EXIT_OK  # creates it
    assert (r.root / "ci" / "routes.json").is_file()
    assert r.rr("check") == EXIT_OK


def test_malformed_baseline_is_exit_2(repo: Repo, capsys: pytest.CaptureFixture[str]) -> None:
    (repo.root / ".riskrated").mkdir()
    (repo.root / ".riskrated" / "routes.json").write_text('{"schema": "wrong"}')
    assert repo.rr("check") == EXIT_CONFIG_ERROR
    assert "routes.json" in capsys.readouterr().err


def test_bad_refs_are_exit_2(repo: Repo, capsys: pytest.CaptureFixture[str]) -> None:
    assert repo.rr("check", "--base-ref", "no-such-ref") == EXIT_CONFIG_ERROR
    assert "failed while finding route files added" in capsys.readouterr().err
    assert repo.rr("check", "--base-ref=--output=x") == EXIT_CONFIG_ERROR
    assert "looks like an option" in capsys.readouterr().err


def test_base_ref_outside_a_git_checkout_is_exit_2(tmp_path: Path) -> None:
    r = Repo(tmp_path / "plain")
    assert r.rr("check", "--base-ref", "main") == EXIT_CONFIG_ERROR
    assert r.rr("check") == EXIT_OK  # without a ref the gate needs no git


def test_routes_and_tags_keys_on_a_row(tmp_path: Path) -> None:
    extra = '\n[routes]\nglobs = ["server/src/**/routes/*.py"]\nsecurity_tags = ["security"]\n'
    r = Repo(tmp_path / "p", extra)
    r.route("payments.py")
    plain = good_row(id="API-03", domain="API", routes=[f"{R}payments.py"])
    r.register([], raw=json.dumps([sec("SEC-01", "reports.py", tags=["security"]), plain]))
    assert r.rr("check") == EXIT_GATE_FAILURE  # API-03 is not a security row
    tagged = good_row(id="API-03", domain="API", routes=[f"{R}payments.py"], tags=["security"])
    r.register([], raw=json.dumps([sec("SEC-01", "reports.py", tags=["security"]), tagged]))
    assert r.rr("check") == EXIT_OK


def test_security_row_pattern(tmp_path: Path) -> None:
    extra = '\n[routes]\nglobs = ["server/src/**/routes/*.py"]\nsecurity_row_pattern = "^SEC-"\n'
    r = Repo(tmp_path / "p", extra)
    r.register([good_row(id="SEC-77", domain="X", implementation=[f"{R}reports.py"])])
    assert r.rr("check") == EXIT_OK


def test_bad_row_keys_are_exit_2_and_name_the_row(
    repo: Repo, capsys: pytest.CaptureFixture[str]
) -> None:
    repo.register([sec("SEC-01", "reports.py", routes="not-a-list")])
    assert repo.rr("check") == EXIT_CONFIG_ERROR
    assert "row 'SEC-01': `routes` must be a list of non-empty strings" in capsys.readouterr().err


def test_map_lists_every_route_file_with_its_rows(
    repo: Repo, capsys: pytest.CaptureFixture[str]
) -> None:
    repo.route("payments.py")
    repo.register([sec("SEC-01", "reports.py"), sec("SEC-09", "removed.py")])
    assert repo.rr("map") == EXIT_OK
    out = capsys.readouterr().out
    assert "Route-to-risk map: 2 route file(s); scope: every route file" in out
    assert f"{R}reports.py" in out and "SEC-01(20)" in out and "mapped" in out
    assert f"{R}payments.py" in out and "UNMAPPED" in out
    assert f"{R}removed.py  (cited by SEC-09)" in out


def test_map_output_is_deterministic(repo: Repo, capsys: pytest.CaptureFixture[str]) -> None:
    repo.route("b.py")
    repo.route("a.py")
    repo.rr("map")
    first = capsys.readouterr().out
    repo.rr("map")
    assert capsys.readouterr().out == first
    assert first.index("a.py") < first.index("b.py") < first.index("reports.py")


def test_report_only_stage_prints_gaps_and_exits_zero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    r = Repo(tmp_path / "p", ROUTES + '\n[mode]\nstage = "report-only"\n')
    r.route("payments.py")
    assert r.rr("check") == EXIT_OK
    out = capsys.readouterr().out
    assert "route-no-security-row" in out
    assert "stage report-only: findings reported, build not failed" in out


def test_without_a_routes_table_the_commands_exit_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    r = Repo(tmp_path / "p", extra="")
    for argv in (["check"], ["map"], ["baseline", "--reason", "r", "--by", "me"]):
        assert r.rr(*argv) == EXIT_CONFIG_ERROR
        assert "no [routes] table" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("extra", "message"),
    [
        ('[routes]\nsecurity_domains = ["SEC"]\n', "needs `globs`"),
        ('[routes]\nglobs = ["x/*.py"]\n', "definition of a security row"),
        ('[routes]\nglobs = ["x/*.py"]\nsecurity_row_pattern = "("\n', "not a valid regex"),
        ('[routes]\nglobs = ["x/*.py"]\nsecurity_domains = ["S"]\nbogus = 1\n', "unknown key"),
        ('[routes]\nglobs = ["/abs/*.py"]\nsecurity_domains = ["S"]\n', "relative"),
    ],
)
def test_routes_table_is_strict(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], extra: str, message: str
) -> None:
    r = Repo(tmp_path / "p", "\n" + extra)
    assert r.rr("check") == EXIT_CONFIG_ERROR
    assert message in capsys.readouterr().err


def test_a_renamed_route_file_is_treated_as_added(repo: Repo) -> None:
    git(repo.root, "mv", f"{R}reports.py", f"{R}tokens.py")
    commit_all(repo.root, "rename")
    # the row still cites the old name: the new name is unmapped and the old one is dead
    assert repo.rr("check", "--base-ref", "base") == EXIT_GATE_FAILURE


def test_a_second_handler_in_a_mapped_file_passes_the_gate_unseen(
    repo: Repo, capsys: pytest.CaptureFixture[str]
) -> None:
    # The gate works per file: one row covers every handler the file will ever hold.
    repo.route("reports.py", "def list_reports(): ...\n\ndef delete_all_reports(): ...\n")
    assert repo.rr("check") == EXIT_OK
    out = capsys.readouterr().out
    assert "PASS" in out and "delete_all_reports" not in out
    assert "note:" not in out  # the row cites a test, so there is nothing to add


def test_a_passing_file_whose_security_row_cites_no_test_gets_a_note_and_no_gap(
    repo: Repo, capsys: pytest.CaptureFixture[str]
) -> None:
    repo.register([sec("SEC-01", "reports.py", covering_tests=[])])
    assert repo.rr("check") == EXIT_OK
    out = capsys.readouterr().out
    assert "PASS" in out
    assert "note: 1 route file(s) pass on a security row that cites no test" in out
    assert f"({R}reports.py)" in out
    repo.register([sec("SEC-01", "reports.py", covering_tests=[]), sec("SEC-02", "reports.py")])
    assert repo.rr("check") == EXIT_OK  # a second row with a test: the file has a test cited
    assert "cites no test" not in capsys.readouterr().out


def test_the_untested_note_never_lists_a_file_the_gate_already_fails(
    repo: Repo, capsys: pytest.CaptureFixture[str]
) -> None:
    repo.route("payments.py")
    repo.register([
        sec("SEC-01", "reports.py", score=6, covering_tests=[]),
        sec("SEC-02", "payments.py", score=20, covering_tests=[]),
    ])
    assert repo.rr("check") == EXIT_GATE_FAILURE
    out = capsys.readouterr().out
    assert f"route-row-below-gate: {R}reports.py" in out
    assert "note: 1 route file(s) pass on a security row that cites no test" in out
    assert f"({R}payments.py)" in out and f"({R}reports.py)" not in out
    # once a reason is recorded the file passes the gate, and the note lists it as passing
    assert repo.rr("accept", f"{R}reports.py", "--low-score", "--reason", "static only",
                   "--by", "A. Auditor") == EXIT_OK
    assert repo.rr("check") == EXIT_OK
    out = capsys.readouterr().out
    assert "note: 2 route file(s) pass on a security row that cites no test" in out
