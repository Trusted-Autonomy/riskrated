"""`rr pattern list|show|apply [--check]` through `riskrated.cli.main`: output and exit codes."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
import yaml

from riskrated.patterns.registry import SHIPPED_ROOT

from .helpers import PACK, TESTS_FILE, example_spec_text, run_rr


@pytest.fixture
def spec(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> Path:
    path = tmp_path / "spec.yaml"
    path.write_text(example_spec_text(capsys), encoding="utf-8")
    return path


def apply(spec: Path, out: Path, *extra: str) -> int:
    return run_rr("pattern", "apply", PACK, "--spec", str(spec), "--out", str(out), *extra)


def test_list_names_the_shipped_pack(capsys: pytest.CaptureFixture[str]) -> None:
    assert run_rr("pattern", "list") == 0
    line = capsys.readouterr().out.strip()
    assert line.startswith(f"{PACK}  0.1.0  unreviewed-draft")


def test_show_states_the_fields_the_outputs_and_what_is_not_proved(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert run_rr("pattern", "show", PACK) == 0
    out = capsys.readouterr().out
    assert "resources (list)" in out and "owner_fixture (str, required)" in out
    assert "register-proposals.yaml" in out
    assert "What this pack does NOT prove" in out
    assert "A scaffold is not evidence" in out


def test_show_example_is_a_valid_spec_that_applies(
    tmp_path: Path, spec: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert apply(spec, tmp_path / "out") == 0
    out = capsys.readouterr().out
    assert "written: conftest.py" in out and f"written: {TESTS_FILE}" in out
    assert "unwired stub" in out and "This is not evidence" in out


def test_unknown_pack_is_exit_2_and_lists_what_exists(
    tmp_path: Path, spec: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = run_rr("pattern", "show", "nope")
    assert code == 2
    err = capsys.readouterr().err
    assert "no pattern pack 'nope'" in err and PACK in err and "--pack-dir" in err


def test_output_is_deterministic_and_the_second_apply_changes_nothing(
    tmp_path: Path, spec: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    a, b = tmp_path / "a" / "out", tmp_path / "b" / "out"
    assert apply(spec, a) == 0 and apply(spec, b) == 0
    for name in (TESTS_FILE, "conftest.py", "register-proposals.yaml"):
        assert (a / name).read_bytes() == (b / name).read_bytes()
    capsys.readouterr()
    assert apply(spec, a) == 0
    out = capsys.readouterr().out
    assert "unchanged: " + TESTS_FILE in out
    assert "kept (yours, not overwritten): conftest.py" in out


def test_generated_files_carry_the_header_and_no_timestamp(tmp_path: Path, spec: Path) -> None:
    assert apply(spec, tmp_path / "out") == 0
    head = (tmp_path / "out" / TESTS_FILE).read_text(encoding="utf-8").splitlines()[:4]
    assert head[0] == f"# rr-pattern: {PACK} 0.1.0"
    assert head[1].startswith("# rr-spec-sha256: ") and head[2].startswith("# rr-body-sha256: ")
    assert "GENERATED" in head[3]


def test_a_spec_change_regenerates_the_untouched_file(tmp_path: Path, spec: Path) -> None:
    out = tmp_path / "out"
    assert apply(spec, out) == 0
    spec.write_text(
        spec.read_text().replace("unauthenticated_status: 401", "unauthenticated_status: 403")
    )
    assert apply(spec, out) == 0
    assert "'unauthenticated_status': 403" in (out / TESTS_FILE).read_text()


def test_a_hand_edited_generated_file_is_never_overwritten_and_nothing_is_written(
    tmp_path: Path, spec: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "out"
    assert apply(spec, out) == 0
    target = out / TESTS_FILE
    target.write_text(target.read_text() + "\n# my change\n")
    proposals = out / "register-proposals.yaml"
    before = proposals.read_text()
    spec.write_text(spec.read_text().replace("service: example service", "service: other"))
    capsys.readouterr()
    assert apply(spec, out) == 2
    err = capsys.readouterr().err
    assert "refusing to overwrite" in err and TESTS_FILE in err and "edited by hand" in err
    assert "# my change" in target.read_text()
    assert proposals.read_text() == before  # nothing at all was written


def test_a_file_without_a_header_is_refused(tmp_path: Path, spec: Path) -> None:
    out = tmp_path / "out"
    out.mkdir()
    (out / TESTS_FILE).write_text("def test_mine(): ...\n")
    assert apply(spec, out) == 2
    assert (out / TESTS_FILE).read_text() == "def test_mine(): ...\n"
    assert not (out / "conftest.py").exists()


def test_an_edited_stub_is_kept_when_apply_runs_again(tmp_path: Path, spec: Path) -> None:
    out = tmp_path / "out"
    assert apply(spec, out) == 0
    (out / "conftest.py").write_text("# my wired fixtures\n")
    assert apply(spec, out) == 0
    assert (out / "conftest.py").read_text() == "# my wired fixtures\n"


def test_register_proposals_parse_and_leave_the_decisions_to_a_person(
    tmp_path: Path, spec: Path
) -> None:
    register = tmp_path / "risk_register.yaml"
    register.write_text("risks: []\n")
    out = tmp_path / "tests_out"
    assert apply(spec, out) == 0
    doc = yaml.safe_load((out / "register-proposals.yaml").read_text())
    assert doc["status"] == "proposed" and doc["evidence_status"] == "not-evidence"
    (row,) = doc["rows"]
    assert row["id"] is None and row["likelihood"] is None and row["impact"] is None
    assert row["domain"] == "SEC" and row["implementation"] == ["src/service/routes/licenses.py"]
    assert row["covering_tests"][0] == (
        f"pytest:tests_out/{TESTS_FILE}::test_owner_reaches_own_object"
    )
    assert len(row["covering_tests"]) == 6
    assert register.read_text() == "risks: []\n"


def test_proposals_cite_the_directory_name_when_out_is_absolute(tmp_path: Path, spec: Path) -> None:
    out = tmp_path / "somewhere" / "pack_tests"
    assert apply(spec, out) == 0
    doc = yaml.safe_load((out / "register-proposals.yaml").read_text())
    assert doc["rows"][0]["covering_tests"][0].startswith(f"pytest:pack_tests/{TESTS_FILE}::")


def test_a_second_resource_gets_its_own_proposed_row(tmp_path: Path, spec: Path) -> None:
    spec.write_text(
        spec.read_text()
        + """  - resource: report
    owner_fixture: report_of_a
    intruder_fixture: report_of_b
    routes:
      - {method: GET, path: "/reports/{id}"}
"""
    )
    out = tmp_path / "out"
    assert apply(spec, out) == 0
    doc = yaml.safe_load((out / "register-proposals.yaml").read_text())
    assert [r["suggested_slug"] for r in doc["rows"]] == ["bola-license", "bola-report"]
    assert doc["rows"][1]["implementation"] == []
    assert len(doc["rows"][1]["covering_tests"]) == 5  # no list route row
    stub = (out / "conftest.py").read_text()
    for name in ("license_of_a", "license_of_b", "report_of_a", "report_of_b"):
        assert f"def {name}()" in stub


# --- apply --check ---------------------------------------------------------------------------


def test_check_passes_on_a_fresh_directory_and_notes_the_unwired_stub(
    tmp_path: Path, spec: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "out"
    assert apply(spec, out) == 0
    capsys.readouterr()
    assert apply(spec, out, "--check") == 0
    text = capsys.readouterr().out
    assert "UP TO DATE" in text and "still the unwired stub" in text


def test_check_writes_nothing(tmp_path: Path, spec: Path) -> None:
    out = tmp_path / "out"
    assert apply(spec, out, "--check") == 1
    assert not out.exists()


def test_check_reports_a_changed_spec(
    tmp_path: Path, spec: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "out"
    assert apply(spec, out) == 0
    spec.write_text(spec.read_text().replace("service: example service", "service: other"))
    capsys.readouterr()
    assert apply(spec, out, "--check") == 1
    text = capsys.readouterr().out
    assert "STALE" in text and "generated from a different spec" in text


def test_check_reports_a_hand_edit_and_a_missing_file(
    tmp_path: Path, spec: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "out"
    assert apply(spec, out) == 0
    (out / TESTS_FILE).write_text((out / TESTS_FILE).read_text() + "\n# edit\n")
    (out / "register-proposals.yaml").unlink()
    capsys.readouterr()
    assert apply(spec, out, "--check") == 1
    text = capsys.readouterr().out
    assert "edited by hand" in text and "register-proposals.yaml: missing" in text


def test_check_reports_a_new_pack_version(
    tmp_path: Path, spec: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    copy = tmp_path / "newer" / "pack"
    shutil.copytree(SHIPPED_ROOT / PACK, copy)
    pack_yaml = copy / "pack.yaml"
    pack_yaml.write_text(pack_yaml.read_text().replace('version: "0.1.0"', 'version: "0.2.0"'))
    capsys.readouterr()
    # the shipped id may not be reused: give the copy its own id, and regenerate under it
    pack_yaml.write_text(pack_yaml.read_text().replace(f"id: {PACK}", "id: ct-copy"))
    example = copy / "templates" / "spec.example.yaml"
    example.write_text(example.read_text().replace(f"pattern: {PACK}", "pattern: ct-copy"))
    spec_copy = tmp_path / "spec-copy.yaml"
    spec_copy.write_text(spec.read_text().replace(f"pattern: {PACK}", "pattern: ct-copy"))
    out2 = tmp_path / "out2"
    argv = ["pattern", "--pack-dir", str(copy), "apply", "ct-copy", "--spec", str(spec_copy)]
    assert run_rr(*argv, "--out", str(out2)) == 0
    pack_yaml.write_text(pack_yaml.read_text().replace('version: "0.2.0"', 'version: "0.3.0"'))
    capsys.readouterr()
    assert run_rr(*argv, "--out", str(out2), "--check") == 1
    text = capsys.readouterr().out
    assert "generated by pack version 0.2.0, the pack is now 0.3.0" in text


def test_check_require_wired_fails_until_the_marker_line_is_removed(
    tmp_path: Path, spec: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "out"
    assert apply(spec, out) == 0
    capsys.readouterr()
    assert apply(spec, out, "--check", "--require-wired") == 1
    assert "--require-wired" in capsys.readouterr().out
    stub = out / "conftest.py"
    stub.write_text(stub.read_text().split("\n", 1)[1])
    assert apply(spec, out, "--check", "--require-wired") == 0


def test_the_marker_mentioned_in_the_stub_docstring_does_not_count_as_unwired(
    tmp_path: Path, spec: Path
) -> None:
    out = tmp_path / "out"
    assert apply(spec, out) == 0
    stub = out / "conftest.py"
    assert "rr-pattern-stub: unwired" in stub.read_text().split("\n", 1)[1]  # in the docstring
    stub.write_text(stub.read_text().split("\n", 1)[1])
    assert apply(spec, out, "--check", "--require-wired") == 0


# --- spec validation -------------------------------------------------------------------------


def _bad(tmp_path: Path, spec: Path, find: str, replace: str) -> str:
    text = spec.read_text()
    assert find in text
    spec.write_text(text.replace(find, replace))
    return find


@pytest.mark.parametrize(
    ("find", "replace", "message"),
    [
        ('"/licenses/{id}", body', '"/licenses/", body', "{id}"),
        ('{method: GET, path: "/licenses/{id}"}', '{method: GET, path: "/a/{id}/{id}"}', "path"),
        ("method: GET,", "method: FETCH,", "method"),
        ("unauthenticated_status: 401", "unauthenticated_status: 200", "unauthenticated_status"),
        ("id_kind: uuid", "id_kind: ulid", "id_kind"),
        ("state_probe: true", "state_probe: yes please", "state_probe"),
        ("owner_fixture: license_of_a", "owner_fixture: License-Of-A", "owner_fixture"),
        ("schema_version: 1", "schema_version: 2", "schema_version"),
        (f"pattern: {PACK}", "pattern: something-else", "something-else"),
        ("service: example service", "service: x\nsurprise: 1", "unknown key 'surprise'"),
        ("allow_status: [200, 204]", "allow_status: [200, 'no']", "allow_status"),
    ],
)
def test_a_bad_spec_is_exit_2_and_names_the_file_and_the_field(
    tmp_path: Path,
    spec: Path,
    capsys: pytest.CaptureFixture[str],
    find: str,
    replace: str,
    message: str,
) -> None:
    _bad(tmp_path, spec, find, replace)
    capsys.readouterr()
    assert apply(spec, tmp_path / "out") == 2
    err = capsys.readouterr().err
    assert str(spec) in err and message in err
    assert not (tmp_path / "out").exists()


def test_duplicate_routes_and_resources_are_rejected(
    tmp_path: Path, spec: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    spec.write_text(spec.read_text() + '      - {method: GET, path: "/licenses/{id}"}\n')
    assert apply(spec, tmp_path / "out") == 2
    assert "duplicate" in capsys.readouterr().err


def test_a_spec_that_is_not_yaml_mapping_is_exit_2(
    tmp_path: Path, spec: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    spec.write_text("- just\n- a list\n")
    assert apply(spec, tmp_path / "out") == 2
    assert "must be a mapping" in capsys.readouterr().err


def test_a_missing_spec_is_exit_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert apply(tmp_path / "absent.yaml", tmp_path / "out") == 2
    assert "absent.yaml" in capsys.readouterr().err
