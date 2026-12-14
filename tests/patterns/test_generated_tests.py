"""Run the GENERATED tests (in a child pytest) against a fake app, correct and flawed.

The point: the generated file must pass on a correct service and fail, with a message that says
what is wrong, on each kind of authorization bug. Each flawed variant must fail exactly the tests
that cover that flaw, no more and no fewer.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from .helpers import TESTS_FILE, Outcome, apply_and_wire, example_spec_text, pytest_in

OWN = "test_owner_reaches_own_object"
STATUS = "test_foreign_object_is_404_not_403_not_2xx"
LOOKS_MISSING = "test_foreign_object_looks_like_a_missing_one"
UNAUTH = "test_unauthenticated_caller_is_rejected"
LIST_TEST = "test_list_never_shows_the_other_accounts_ids"
STATE = "test_refused_write_changes_nothing"
ALL_TESTS = {OWN, STATUS, LOOKS_MISSING, UNAUTH, LIST_TEST, STATE}


@pytest.fixture
def spec_text(capsys: pytest.CaptureFixture[str]) -> str:
    return example_spec_text(capsys)


def _run(tmp_path: Path, spec_text: str, flaws: dict[str, object] | None = None) -> Outcome:
    return pytest_in(apply_and_wire(tmp_path, spec_text, flaws))


def test_correct_service_passes_every_generated_test(tmp_path: Path, spec_text: str) -> None:
    outcome = _run(tmp_path, spec_text)
    assert outcome.returncode == 0, outcome.stdout
    assert outcome.passed == ALL_TESTS
    assert not outcome.failed and not outcome.errored


def test_403_for_a_foreign_object_fails_with_the_leak_explained(
    tmp_path: Path, spec_text: str
) -> None:
    outcome = _run(tmp_path, spec_text, {"foreign_status": 403})
    assert outcome.failed_names() == {STATUS, LOOKS_MISSING}
    assert "got 403" in outcome.failed[STATUS]
    assert "object exists" in outcome.failed[STATUS]
    assert "reveals which ids exist" in outcome.failed[LOOKS_MISSING]


def test_200_for_a_foreign_object_is_reported_as_bola(tmp_path: Path, spec_text: str) -> None:
    outcome = _run(tmp_path, spec_text, {"foreign_status": 200})
    assert STATUS in outcome.failed
    assert "BOLA" in outcome.failed[STATUS]
    assert "does not own" in outcome.failed[STATUS]
    assert LOOKS_MISSING in outcome.failed
    assert OWN not in outcome.failed and UNAUTH not in outcome.failed


def test_a_different_body_for_foreign_and_missing_fails_only_the_indistinguishable_test(
    tmp_path: Path, spec_text: str
) -> None:
    outcome = _run(tmp_path, spec_text, {"foreign_body": "different"})
    assert outcome.failed_names() == {LOOKS_MISSING}
    assert "body" in outcome.failed[LOOKS_MISSING]
    assert "does not exist" in outcome.failed[LOOKS_MISSING]


def test_list_leaking_the_other_accounts_ids_fails_the_list_test(
    tmp_path: Path, spec_text: str
) -> None:
    outcome = _run(tmp_path, spec_text, {"list_leak": True})
    assert outcome.failed_names() == {LIST_TEST}
    assert "BOLA through the list route" in outcome.failed[LIST_TEST]


def test_anonymous_access_fails_the_unauthenticated_test(tmp_path: Path, spec_text: str) -> None:
    outcome = _run(tmp_path, spec_text, {"unauth_status": 200})
    assert outcome.failed_names() == {UNAUTH}
    assert "got 200, expected 401" in outcome.failed[UNAUTH]


def test_a_refused_write_that_still_changes_state_fails_the_state_test(
    tmp_path: Path, spec_text: str
) -> None:
    outcome = _run(tmp_path, spec_text, {"foreign_write_effect": True})
    assert outcome.failed_names() == {STATE}
    assert "changed the object's state" in outcome.failed[STATE]


def test_a_broken_client_is_caught_by_the_control_so_404s_prove_nothing(
    tmp_path: Path, spec_text: str
) -> None:
    outcome = _run(tmp_path, spec_text, {"broken_client": True})
    assert OWN in outcome.failed
    assert "not wired correctly" in outcome.failed[OWN]


def test_the_state_test_exists_only_when_the_spec_asks_for_it(
    tmp_path: Path, spec_text: str
) -> None:
    without = spec_text.replace("state_probe: true", "state_probe: false")
    outcome = _run(tmp_path, without)
    assert outcome.returncode == 0, outcome.stdout
    assert outcome.passed == ALL_TESTS - {STATE}
    generated = (tmp_path / "tests_out" / TESTS_FILE).read_text(encoding="utf-8")
    assert STATE not in generated


def test_the_unwired_stub_errors_with_instructions_and_marks_every_test_as_scaffold(
    tmp_path: Path, spec_text: str
) -> None:
    from .helpers import PACK, run_rr

    spec = tmp_path / "spec.yaml"
    spec.write_text(spec_text, encoding="utf-8")
    out = tmp_path / "tests_out"
    assert run_rr("pattern", "apply", PACK, "--spec", str(spec), "--out", str(out)) == 0
    outcome = pytest_in(out)
    assert outcome.returncode != 0
    assert not outcome.passed and not outcome.failed
    assert ALL_TESTS <= set(outcome.errored)
    assert "RISKRATED-SCAFFOLD-NOT-SATISFYING" in outcome.stdout
    assert "unwired stub" in outcome.stdout
    selected = pytest_in(out, "-m", "riskrated_scaffold", "--collect-only")
    assert "no tests collected" not in selected.stdout
    assert "deselected" not in selected.stdout


def test_integer_ids_and_the_integer_probe_work_end_to_end(tmp_path: Path, spec_text: str) -> None:
    """With id_kind integer the missing-id probe is numeric and every test still passes."""
    spec = spec_text.replace("id_kind: uuid", "id_kind: integer")
    out = apply_and_wire(tmp_path, spec)
    conftest = (out / "conftest.py").read_text(encoding="utf-8")
    (out / "conftest.py").write_text(
        conftest.replace('app.create("account_a")', 'app.create_int("account_a")').replace(
            'app.create("account_b")', 'app.create_int("account_b")'
        ),
        encoding="utf-8",
    )
    fake = (out / "fakeapp.py").read_text(encoding="utf-8")
    (out / "fakeapp.py").write_text(
        fake.replace(
            "    def snapshot(",
            "    def create_int(self, owner: str) -> str:\n"
            "        object_id = str(len(self.store) + 1)\n"
            "        self.store[object_id] = {'id': object_id, 'owner': owner, 'note': 'x'}\n"
            "        return object_id\n\n    def snapshot(",
        ),
        encoding="utf-8",
    )
    outcome = pytest_in(out)
    assert outcome.returncode == 0, outcome.stdout
