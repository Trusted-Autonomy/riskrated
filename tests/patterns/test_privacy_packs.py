"""The data-subject-rights and privacy-controls pattern packs, run end to end.

Each pack is applied into a temp project, the stub conftest is replaced by a wired one backed by a
tiny in-memory app (tests/patterns/privacy_fakeapp.py), and the GENERATED tests run in a child
pytest. A correct app must pass every test. Each flawed app must fail exactly the generated tests
that cover its flaw, and the failure message must say what is wrong.
"""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path
from typing import Any

import pytest
import yaml

from riskrated.cli import main
from riskrated.patterns.registry import SHIPPED_ROOT

from .helpers import Outcome, pytest_in, run_rr

RIGHTS = "data-subject-rights"
CONTROLS = "privacy-controls"
RIGHTS_FILE = "test_rr_pattern_data_subject_rights.py"
CONTROLS_FILE = "test_rr_pattern_privacy_controls.py"
FAKE = Path(__file__).with_name("privacy_fakeapp.py")

ERASE_REMOVES = "test_erasure_removes_subject_from_every_system"
ERASE_OTHER = "test_erasure_leaves_other_subject_untouched"
ERASE_IDEMPOTENT = "test_erasure_is_idempotent"
EXPORT_PARSES = "test_export_is_machine_readable"
EXPORT_COMPLETE = "test_export_contains_every_held_field"
EXPORT_NO_LEAK = "test_export_contains_none_of_the_other_subjects_values"
RECT_NEW = "test_rectification_shows_the_new_value_and_no_stale_copy"
RECT_OTHER = "test_rectification_leaves_the_other_subject_untouched"
PROCESSING = "test_processing_stops_for_the_subject_only"
RIGHTS_TESTS = {
    ERASE_REMOVES, ERASE_OTHER, ERASE_IDEMPOTENT, EXPORT_PARSES, EXPORT_COMPLETE, EXPORT_NO_LEAK,
    RECT_NEW, RECT_OTHER, PROCESSING,
}  # fmt: skip

WITHDRAW_STOPS = "test_withdrawal_stops_that_purpose_for_that_subject"
WITHDRAW_SCOPED = "test_withdrawal_leaves_other_subjects_and_purposes_alone"
PURPOSE_PAIR = "test_guard_refuses_a_purpose_the_subject_was_not_given"
RETAIN_REMOVES = "test_retention_job_removes_records_older_than_the_limit"
RETAIN_KEEPS = "test_retention_job_keeps_records_inside_the_limit"
LOGS = "test_operation_logs_no_personal_data"
CONTROLS_TESTS = {
    WITHDRAW_STOPS, WITHDRAW_SCOPED, PURPOSE_PAIR, RETAIN_REMOVES, RETAIN_KEEPS, LOGS,
}  # fmt: skip

RIGHTS_CONFTEST = """\
import json
import pathlib

import pytest
from privacy_fakeapp import FakeRightsApp


@pytest.fixture
def app():
    flaws = json.loads((pathlib.Path(__file__).parent / "flaws.json").read_text())
    return FakeRightsApp(**flaws)


@pytest.fixture
def subject_factory(app):
    return app.create


@pytest.fixture
def crm_probe(app):
    return app.read_crm


@pytest.fixture
def mailing_probe(app):
    return app.read_mailing


@pytest.fixture
def analytics_probe(app):
    return app.read_analytics


@pytest.fixture
def erase_subject(app):
    return app.erase


@pytest.fixture
def export_subject_data(app):
    return lambda sid: app.export(sid, "json")


@pytest.fixture
def export_portable_data(app):
    return lambda sid: app.export(sid, "csv")


@pytest.fixture
def correct_subject(app):
    return app.correct


@pytest.fixture
def object_to_processing(app):
    return lambda sid: app.act(sid, "objection")


@pytest.fixture
def opt_out_of_marketing(app):
    return lambda sid: app.act(sid, "opt-out")


@pytest.fixture
def processing_probe(app):
    return app.is_processed
"""

CONTROLS_CONFTEST = """\
import json
import pathlib

import pytest
from privacy_fakeapp import FakeControlsApp


@pytest.fixture
def app():
    flaws = json.loads((pathlib.Path(__file__).parent / "flaws.json").read_text())
    return FakeControlsApp(**flaws)


@pytest.fixture
def subject_factory(app):
    return app.create


@pytest.fixture
def processing_guard(app):
    return app.guard


@pytest.fixture
def grant_purpose(app):
    return app.grant


@pytest.fixture
def withdraw_consent(app):
    return app.withdraw


@pytest.fixture
def clock(app):
    return app.set_now


@pytest.fixture
def retention_job(app):
    return lambda: app.run_retention(730)


@pytest.fixture
def create_crm_record(app):
    return app.create_record


@pytest.fixture
def crm_record_exists(app):
    return lambda rid: rid in app.records


@pytest.fixture
def sign_up_subject(app):
    return app.sign_up


@pytest.fixture
def export_subject(app):
    return app.export
"""


def _example(pack: str, capsys: pytest.CaptureFixture[str]) -> str:
    assert main(["pattern", "show", pack, "--example"]) == 0
    return capsys.readouterr().out


def _apply(root: Path, pack: str, spec_text: str, name: str = "out") -> Path:
    spec = root / f"{name}.spec.yaml"
    spec.write_text(spec_text, encoding="utf-8")
    out = root / name
    assert run_rr("pattern", "apply", pack, "--spec", str(spec), "--out", str(out)) == 0
    return out


def _wire(out: Path, conftest: str, flaws: dict[str, Any] | None = None) -> None:
    shutil.copy(FAKE, out / "privacy_fakeapp.py")
    (out / "conftest.py").write_text(conftest, encoding="utf-8")
    (out / "flaws.json").write_text(json.dumps(flaws or {}), encoding="utf-8")


@pytest.fixture
def rights_spec(capsys: pytest.CaptureFixture[str]) -> str:
    return _example(RIGHTS, capsys)


@pytest.fixture
def controls_spec(capsys: pytest.CaptureFixture[str]) -> str:
    return _example(CONTROLS, capsys)


def _run_rights(tmp_path: Path, spec: str, flaws: dict[str, Any] | None = None) -> Outcome:
    out = _apply(tmp_path, RIGHTS, spec)
    _wire(out, RIGHTS_CONFTEST, flaws)
    return pytest_in(out)


def _run_controls(tmp_path: Path, spec: str, flaws: dict[str, Any] | None = None) -> Outcome:
    out = _apply(tmp_path, CONTROLS, spec)
    _wire(out, CONTROLS_CONFTEST, flaws)
    return pytest_in(out)


# --- packs load and are labelled honestly -----------------------------------------------------


@pytest.mark.parametrize("pack", [RIGHTS, CONTROLS])
def test_the_pack_is_listed_and_an_unreviewed_draft_with_strong_non_claims(
    pack: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["pattern", "list"]) == 0
    assert re.search(rf"^{pack}\s+0\.1\.0\s+unreviewed-draft", capsys.readouterr().out, re.M)
    raw = yaml.safe_load((SHIPPED_ROOT / pack / "pack.yaml").read_text(encoding="utf-8"))
    assert raw["status"] == "unreviewed-draft"
    assert len(raw["non_claims"]) >= 6
    assert all("UNVERIFIED" in s for s in raw["standards"])
    joined = " ".join(raw["non_claims"])
    assert "does not claim" in joined and "NotImplementedError" in joined


# --- the rights pack ---------------------------------------------------------------------------


def test_a_correct_app_passes_every_generated_rights_test(tmp_path: Path, rights_spec: str) -> None:
    outcome = _run_rights(tmp_path, rights_spec)
    assert outcome.returncode == 0, outcome.stdout
    assert outcome.passed == RIGHTS_TESTS
    assert not outcome.failed and not outcome.errored


@pytest.mark.parametrize(
    ("flaws", "failing", "needle"),
    [
        ({"skip_system": "mailing"}, {ERASE_REMOVES, ERASE_IDEMPOTENT}, "'mailing'"),
        ({"skip_system": "analytics"}, {ERASE_REMOVES, ERASE_IDEMPOTENT}, "'analytics'"),
        ({"erase_everyone": True}, {ERASE_OTHER}, "control subject B"),
        ({"not_idempotent": True}, {ERASE_IDEMPOTENT}, "raised KeyError"),
        ({"resurrect": True}, {ERASE_IDEMPOTENT}, "is back or still there"),
        ({"export_leaks_other": True}, {EXPORT_NO_LEAK}, "control subject B"),
        ({"export_incomplete": True}, {EXPORT_COMPLETE}, "['phone']"),
        ({"stale_copy": "mailing"}, {RECT_NEW}, "'mailing'"),
        ({"correct_everyone": True}, {RECT_OTHER}, "control subject B"),
        ({"act_noop": True}, {PROCESSING}, "had no effect"),
        ({"act_everyone": True}, {PROCESSING}, "did not make it"),
    ],
    ids=lambda v: v if isinstance(v, str) else "",
)
def test_each_rights_flaw_fails_exactly_the_tests_that_cover_it(
    tmp_path: Path, rights_spec: str, flaws: dict[str, Any], failing: set[str], needle: str
) -> None:
    outcome = _run_rights(tmp_path, rights_spec, flaws)
    assert outcome.failed_names() == failing, outcome.stdout
    assert not outcome.errored
    assert any(needle in message for message in outcome.failed.values()), outcome.failed


def test_an_export_that_does_not_parse_is_reported_in_the_declared_format(
    tmp_path: Path, rights_spec: str
) -> None:
    outcome = _run_rights(tmp_path, rights_spec, {"export_not_parseable": True})
    assert outcome.failed_names() == {EXPORT_PARSES, EXPORT_COMPLETE, EXPORT_NO_LEAK}
    assert "not valid JSON" in outcome.failed[EXPORT_PARSES]
    assert "not valid CSV" in outcome.failed[EXPORT_PARSES] or (
        "non-blank row" in outcome.failed[EXPORT_PARSES]
    )


def test_a_probe_wired_to_nothing_fails_the_control_instead_of_passing_vacuously(
    tmp_path: Path, rights_spec: str
) -> None:
    out = _apply(tmp_path, RIGHTS, rights_spec)
    _wire(out, RIGHTS_CONFTEST.replace("return app.read_mailing", "return lambda sid: None"))
    outcome = pytest_in(out)
    assert {ERASE_REMOVES, ERASE_OTHER, ERASE_IDEMPOTENT, RECT_NEW} <= outcome.failed_names()
    assert "control failed" in outcome.failed[ERASE_REMOVES]


def test_an_anonymise_system_may_keep_a_row_but_a_delete_system_may_not(
    tmp_path: Path, rights_spec: str
) -> None:
    # analytics keeps an (emptied) row after erasure and is `anonymise`: that passes.
    assert _run_rights(tmp_path, rights_spec).passed >= {ERASE_REMOVES}
    other = tmp_path / "strict"
    other.mkdir()
    strict = rights_spec.replace("erasure: anonymise", "erasure: delete")
    outcome = _run_rights(other, strict)
    assert ERASE_REMOVES in outcome.failed
    assert "not nothing" in outcome.failed[ERASE_REMOVES]


def test_only_the_listed_rights_are_generated_and_rows_use_the_stable_id_scheme(
    tmp_path: Path, rights_spec: str
) -> None:
    spec = yaml.safe_load(rights_spec)
    spec["rights"] = [r for r in spec["rights"] if r["right"] in ("erasure", "opt-out")]
    out = _apply(tmp_path, RIGHTS, yaml.safe_dump(spec, sort_keys=False))
    code = (out / RIGHTS_FILE).read_text(encoding="utf-8")
    assert "def test_erasure_removes_subject_from_every_system" in code
    assert "def test_processing_stops_for_the_subject_only" in code
    assert "def test_export_is_machine_readable" not in code
    assert "def test_rectification" not in code
    stub = (out / "conftest.py").read_text(encoding="utf-8")
    assert "def erase_subject" in stub and "def opt_out_of_marketing" in stub
    assert "def export_subject_data" not in stub

    rows = yaml.safe_load((out / "register-proposals.yaml").read_text(encoding="utf-8"))["rows"]
    ids = [row["id"] for row in rows]
    assert ids == [
        "RR-ERASURE-CRM", "RR-ERASURE-MAILING", "RR-ERASURE-ANALYTICS",
        "RR-OPT-OUT-CRM", "RR-OPT-OUT-MAILING", "RR-OPT-OUT-ANALYTICS",
    ]  # fmt: skip
    first = rows[0]
    assert first["domain"] == "COMP" and first["status"] == "proposed"
    assert first["likelihood"] is None and first["impact"] is None and first["score"] is None
    assert first["data_systems"] == ["crm", "mailing", "analytics"]
    assert first["implementation"] == ["src/service/crm.py"]
    assert rows[1]["implementation"] == []
    assert any(t.endswith("::test_erasure_is_idempotent") for t in first["covering_tests"])
    assert all(
        t.endswith("::test_processing_stops_for_the_subject_only")
        for t in rows[3]["covering_tests"]
    )  # noqa: E501


def test_an_unknown_right_or_a_duplicate_system_is_a_spec_error(
    tmp_path: Path, rights_spec: str, capsys: pytest.CaptureFixture[str]
) -> None:
    spec = yaml.safe_load(rights_spec)
    spec["rights"][0]["right"] = "forgetting"
    (tmp_path / "s.yaml").write_text(yaml.safe_dump(spec), encoding="utf-8")
    code = run_rr(
        "pattern", "apply", RIGHTS, "--spec", str(tmp_path / "s.yaml"), "--out", str(tmp_path / "o")
    )  # noqa: E501
    assert code == 2
    assert "rights[0].right" in capsys.readouterr().err
    spec = yaml.safe_load(rights_spec)
    spec["systems"].append(dict(spec["systems"][0]))
    (tmp_path / "t.yaml").write_text(yaml.safe_dump(spec), encoding="utf-8")
    code = run_rr(
        "pattern",
        "apply",
        RIGHTS,
        "--spec",
        str(tmp_path / "t.yaml"),
        "--out",
        str(tmp_path / "o2"),
    )  # noqa: E501
    assert code == 2
    assert "duplicates entry" in capsys.readouterr().err


# --- the controls pack -------------------------------------------------------------------------


def test_a_correct_app_passes_every_generated_controls_test(
    tmp_path: Path, controls_spec: str
) -> None:
    outcome = _run_controls(tmp_path, controls_spec)
    assert outcome.returncode == 0, outcome.stdout
    assert outcome.passed == CONTROLS_TESTS
    assert not outcome.failed and not outcome.errored


@pytest.mark.parametrize(
    ("flaws", "failing", "needle"),
    [
        ({"ignore_withdrawal": True}, {WITHDRAW_STOPS}, "has no effect"),
        ({"withdraw_all_subjects": True}, {WITHDRAW_SCOPED}, "control subject B"),
        ({"withdraw_all_purposes": True}, {WITHDRAW_SCOPED}, "also refuses"),
        ({"guard_allows_any_purpose": True}, {WITHDRAW_STOPS, PURPOSE_PAIR}, "purpose limitation"),
        ({"keep_past_retention": True}, {RETAIN_REMOVES}, "one day past the declared limit"),
        ({"remove_early": True}, {RETAIN_KEEPS}, "inside the declared limit"),
        ({"log_email": True}, {LOGS}, "'sign_up'"),
        ({"log_email_local_part": True}, {LOGS}, "'sign_up'"),
        ({"print_name": True}, {LOGS}, "'sign_up'"),
        ({"log_phone_digits": True}, {LOGS}, "'export'"),
    ],
    ids=lambda v: v if isinstance(v, str) else "",
)
def test_each_controls_flaw_fails_exactly_the_tests_that_cover_it(
    tmp_path: Path, controls_spec: str, flaws: dict[str, Any], failing: set[str], needle: str
) -> None:
    outcome = _run_controls(tmp_path, controls_spec, flaws)
    assert outcome.failed_names() == failing, outcome.stdout
    assert not outcome.errored
    assert needle in "".join(outcome.failed.values()), outcome.failed


def test_a_leaking_operation_is_named_and_the_clean_one_is_not(
    tmp_path: Path, controls_spec: str
) -> None:
    outcome = _run_controls(tmp_path, controls_spec, {"log_email": True})
    assert "'sign_up'" in outcome.failed[LOGS]
    assert "operation 'export'" not in outcome.failed[LOGS]


def test_the_breach_clock_is_a_judgment_note_and_has_no_generated_test(
    tmp_path: Path, controls_spec: str
) -> None:
    out = _apply(tmp_path, CONTROLS, controls_spec)
    code = (out / CONTROLS_FILE).read_text(encoding="utf-8")
    assert not re.search(r"def test_\w*breach", code)
    assert "JUDGMENT, NOT TESTED" in code
    proposals = yaml.safe_load((out / "register-proposals.yaml").read_text(encoding="utf-8"))
    assert [n["id"] for n in proposals["judgment_notes"]] == ["breach-clock"]
    assert proposals["evidence_status"] == "not-evidence"


def test_controls_rows_use_the_stable_id_scheme_and_name_their_systems(
    tmp_path: Path, controls_spec: str
) -> None:
    out = _apply(tmp_path, CONTROLS, controls_spec)
    rows = yaml.safe_load((out / "register-proposals.yaml").read_text(encoding="utf-8"))["rows"]
    assert [r["id"] for r in rows] == [
        "RR-CONSENT-WITHDRAWAL-CRM", "RR-CONSENT-WITHDRAWAL-MAILING",
        "RR-PURPOSE-LIMITATION-CRM", "RR-PURPOSE-LIMITATION-MAILING",
        "RR-LOG-HYGIENE-CRM", "RR-LOG-HYGIENE-MAILING",
        "RR-RETENTION-CRM",
    ]  # fmt: skip
    retention = rows[-1]
    assert retention["data_systems"] == ["crm"] and retention["domain"] == "COMP"
    assert all(r["likelihood"] is None and r["impact"] is None for r in rows)
    assert len({r["id"] for r in rows}) == len(rows)


def test_omitted_sections_generate_no_tests_and_no_stubs(
    tmp_path: Path, controls_spec: str
) -> None:
    spec = yaml.safe_load(controls_spec)
    for key in ("purposes", "retention", "log_operations"):
        del spec[key]
    spec["log_operations"] = [{"name": "sign_up", "operation": "sign_up_subject"}]
    out = _apply(tmp_path, CONTROLS, yaml.safe_dump(spec, sort_keys=False))
    code = (out / CONTROLS_FILE).read_text(encoding="utf-8")
    assert "def test_operation_logs_no_personal_data" in code
    assert "def test_withdrawal" not in code and "def test_retention" not in code
    stub = (out / "conftest.py").read_text(encoding="utf-8")
    assert "def sign_up_subject" in stub and "def clock" not in stub
    assert "def processing_guard" not in stub


# --- scaffolds, wiring and wording, both packs -------------------------------------------------


@pytest.mark.parametrize(
    ("pack", "tests"), [(RIGHTS, RIGHTS_TESTS), (CONTROLS, CONTROLS_TESTS)], ids=[RIGHTS, CONTROLS]
)
def test_unwired_stubs_error_with_not_implemented_and_carry_the_scaffold_marker(
    pack: str, tests: set[str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = _apply(tmp_path, pack, _example(pack, capsys))
    assert (
        (out / "conftest.py").read_text(encoding="utf-8").startswith("# rr-pattern-stub: unwired\n")
    )
    # The fixtures are looked up by the names in the spec while the test runs, so the stub's
    # NotImplementedError surfaces as the test's own failure (pytest reports it as red either way).
    everything = pytest_in(out)
    red = {**everything.failed, **everything.errored}
    assert everything.returncode != 0 and not everything.passed
    assert red.keys() == tests
    assert all("NotImplementedError" in m for m in red.values())
    assert all("RISKRATED-SCAFFOLD-NOT-SATISFYING" in m for m in red.values())
    marked = pytest_in(out, "-m", "riskrated_scaffold")
    assert {**marked.failed, **marked.errored}.keys() == tests
    unmarked = pytest_in(out, "-m", "not riskrated_scaffold")
    assert not unmarked.failed and not unmarked.errored and not unmarked.passed
    assert run_rr("pattern", "apply", pack, "--spec", str(tmp_path / "out.spec.yaml"),
                  "--out", str(out), "--check", "--require-wired") == 1  # fmt: skip
    assert "unwired" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("pack", "conftest"), [(RIGHTS, RIGHTS_CONFTEST), (CONTROLS, CONTROLS_CONFTEST)]
)
def test_a_wired_directory_passes_check_require_wired(
    pack: str, conftest: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = _apply(tmp_path, pack, _example(pack, capsys))
    _wire(out, conftest)
    spec = tmp_path / "out.spec.yaml"
    assert run_rr("pattern", "apply", pack, "--spec", str(spec), "--out", str(out),
                  "--check", "--require-wired") == 0  # fmt: skip


@pytest.mark.parametrize("pack", [RIGHTS, CONTROLS])
def test_generated_code_names_no_law_and_uses_only_fake_data(
    pack: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = _apply(tmp_path, pack, _example(pack, capsys))
    for path in out.iterdir():
        text = path.read_text(encoding="utf-8").lower()
        assert not re.search(r"gdpr|ccpa|cpra|lgpd|hipaa|pipeda", text), path.name
        assert "\u2014" not in text and "\u2013" not in text, path.name
    code = (out / (RIGHTS_FILE if pack == RIGHTS else CONTROLS_FILE)).read_text(encoding="utf-8")
    assert "@example.com" in code and "+1-555-" in code
