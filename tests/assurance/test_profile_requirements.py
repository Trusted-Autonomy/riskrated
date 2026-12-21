"""Method-table profile (5.4), requirements layer (5.5) and the requirement-link gate (T10)."""

from __future__ import annotations

from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from riskrated.assurance.profilegate import check_profile
from riskrated.config import Config, load_config
from riskrated.gates import check_coverage
from riskrated.register import Row

from ..conftest import config_text
from .conftest import MakeV2, T, lock_entry, requirement, rr, v2_row, write_lock

_ENTRIES = (T + "test_alpha", "functional:scenario_a", "pytest:other", "functional:other")


def _row(i: int, score: int, tests: tuple[str, ...]) -> Row:
    return Row(
        id=f"R-{i}", score=score, line=i, domain=None, architecture=None, description="d",
        likelihood=None, impact=None, status=None, implementation=(), mitigations=(),
        covering_tests=tests,
    )


@pytest.fixture(scope="module")
def legacy_config(tmp_path_factory: pytest.TempPathFactory) -> Config:
    root = tmp_path_factory.mktemp("legacy")
    (root / "riskrated.toml").write_text(config_text())
    return load_config(root / "riskrated.toml", None)


@settings(suppress_health_check=[HealthCheck.function_scoped_fixture], max_examples=200)
@given(
    st.lists(
        st.tuples(
            st.integers(1, 25),
            st.lists(st.sampled_from(_ENTRIES), max_size=4, unique=True).map(tuple),
        ),
        min_size=1,
        max_size=12,
    )
)
def test_legacy_profile_is_exactly_the_1a_coverage_gate(
    legacy_config: Config, spec: list[tuple[int, tuple[str, ...]]]
) -> None:
    rows = tuple(_row(i, score, tests) for i, (score, tests) in enumerate(spec))
    tiers = {r.id: "LOW" for r in rows}  # the legacy profile ignores tiers
    assert legacy_config.assurance.profile.name == "legacy"
    got = check_profile(legacy_config, rows, tiers, (), {})
    want = check_coverage(rows, legacy_config.layers, legacy_config.min_score)
    assert got.problems == want.problems


def test_default_v2_green(make_v2: MakeV2) -> None:
    assert rr(make_v2(), "run") == 0
    assert rr(make_v2(), "check", "profile") == 0


@pytest.mark.parametrize(
    "row, reqs, needle",
    [
        (v2_row(covering_tests=[T + "test_alpha"]), None,
         "validation_scenarios is HR but the row cites no validation (functional:) evidence"),
        (v2_row(covering_tests=["functional:scenario_a"]), None,
         "verification_tests is HR but the row cites no verification (pytest:) evidence"),
        (v2_row(), [],
         "requirement_tests is HR but the row linked to no requirement"),
        (v2_row(), [requirement(tests=[])],
         "requirement_tests is HR but the row requirement(s) without a test: REQ-1"),
    ],
)
def test_default_v2_red_cases(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str], row: dict, reqs: list | None,  # type: ignore[type-arg]
    needle: str,
) -> None:
    cfg = make_v2([row], reqs)
    assert rr(cfg, "check", "profile") == 1
    assert needle in capsys.readouterr().out


def test_lower_tiers_are_reported_not_gated(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str]
) -> None:
    low = v2_row(impact_class="I1", likelihood=1, score=1, covering_tests=[])
    cfg = make_v2([low], [])
    assert rr(cfg, "check", "profile") == 0
    out = capsys.readouterr().out
    assert "recommended (R), not gated: verification_tests at LOW" in out


def test_hr_on_a_method_without_a_checker_is_a_config_error(make_v2: MakeV2) -> None:
    extra = """
[scoring]
model = "impact-led-v2"

[profile]
name = "custom"

[profile.cells.LOW]
layer_evidence = { level = "NA" }
[profile.cells.MEDIUM]
validation_scenarios = { level = "R", rationale = "reported" }
[profile.cells.HIGH]
structural_coverage = { level = "HR", target = "mcdc" }
validation_scenarios = { level = "HR" }
[profile.cells.CRITICAL]
validation_scenarios = { level = "HR" }
"""
    assert rr(make_v2(extra=extra), "check", "profile") == 2


def test_cell_below_hr_needs_a_rationale(make_v2: MakeV2) -> None:
    extra = """
[scoring]
model = "impact-led-v2"

[profile]
name = "custom"

[profile.cells.LOW]
validation_scenarios = { level = "R" }
[profile.cells.MEDIUM]
validation_scenarios = { level = "R", rationale = "x" }
[profile.cells.HIGH]
validation_scenarios = { level = "HR" }
[profile.cells.CRITICAL]
validation_scenarios = { level = "HR" }
"""
    assert rr(make_v2(extra=extra), "check", "profile") == 2


# ---------------------------------------------------------------- requirements layer


def test_requirements_green(make_v2: MakeV2) -> None:
    cfg = make_v2()
    assert rr(cfg, "run") == 0
    assert rr(cfg, "check", "requirements") == 0


@pytest.mark.parametrize(
    "reqs, needle",
    [
        ([requirement(rows=[], decisions=[])], "orphan requirement"),
        ([requirement(rows=["NOPE-9"])], "names row 'NOPE-9', which is not in the register"),
        ([requirement(tests=[])], "no linked test"),
        ([requirement(tests=[T + "test_gone"])], "dead pytest reference"),
        ([requirement(decisions=["app/x.py::f:1"])], "not in the decisions lockfile"),
    ],
)
def test_requirements_red_cases(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str], reqs: list, needle: str  # type: ignore[type-arg]
) -> None:
    cfg = make_v2(requirements=reqs)
    write_lock(cfg, [lock_entry("other", ["REQ-1"])])
    assert rr(cfg, "run") == 0
    assert rr(cfg, "check", "requirements") == 1
    assert needle in capsys.readouterr().out


def test_test_side_tags_link_and_orphan_tags_fail(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_v2(requirements=[requirement(tests=[])])
    tests = cfg.parent / "app" / "tests" / "test_tagged.py"
    tests.write_text(
        "import pytest\n\n@pytest.mark.req('REQ-1')\ndef test_a():\n    assert True\n"
    )
    assert rr(cfg, "run") == 0
    assert rr(cfg, "check", "requirements") == 0  # the tag alone links the requirement
    tests.write_text(
        "import pytest\n\n@pytest.mark.req('req:REQ-404')\ndef test_a():\n    assert True\n"
    )
    assert rr(cfg, "run") == 0
    assert rr(cfg, "check", "requirements") == 1
    out = capsys.readouterr().out
    assert "orphan test -- tagged req:REQ-404" in out
    assert "REQ-1: no linked test" in out


def test_requirement_in_a_failed_layer_is_red(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_v2()
    (cfg.parent / "app" / "tests" / "test_fail.py").write_text("def test_f():\n    assert False\n")
    assert rr(cfg, "run") == 1  # the verification layer fails
    assert rr(cfg, "check", "requirements") == 1
    assert "none of its linked tests is in a layer whose recorded run passed" in (
        capsys.readouterr().out
    )


# ---------------------------------------------------------------- T10: requirement links


def test_req_links_green_and_prefix_is_accepted(make_v2: MakeV2) -> None:
    cfg = make_v2()
    write_lock(cfg, [lock_entry("d1", ["REQ-1"]), lock_entry("d2", ["req:REQ-1"])])
    assert rr(cfg, "check", "req-links") == 0


@pytest.mark.parametrize(
    "entries, needle",
    [
        ([lock_entry("d1", [])], "d1: MC/DC-scoped decision cites no requirement"),
        ([lock_entry("d1", ["UNASSIGNED"])], "cites no requirement"),
        ([lock_entry("d1", ["  "])], "blank requirement id"),
        ([lock_entry("d1", ["REQ-TYPO"])], "cites requirement 'REQ-TYPO', which the requirements"),
    ],
)
def test_req_links_red(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str], entries: list, needle: str  # type: ignore[type-arg]
) -> None:
    cfg = make_v2()
    write_lock(cfg, entries)
    assert rr(cfg, "check", "req-links") == 1
    assert needle in capsys.readouterr().out


def test_req_links_red_says_what_to_do_once(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_v2()
    write_lock(cfg, [lock_entry("d1", []), lock_entry("d2", [])])
    assert rr(cfg, "check", "req-links") == 1
    out = capsys.readouterr().out
    assert out.count("docs/vv-tags.md") == 1
    assert "2 decision(s) cite no requirement" in out
    assert "--allow-untagged-tests" in out


def test_req_links_green_has_no_hint(make_v2: MakeV2, capsys: pytest.CaptureFixture[str]) -> None:
    cfg = make_v2()
    write_lock(cfg, [lock_entry("d1", ["REQ-1"])])
    assert rr(cfg, "check", "req-links") == 0
    assert "vv-tags" not in capsys.readouterr().out


def test_req_links_missing_or_corrupt_lock_is_a_tool_error(make_v2: MakeV2) -> None:
    cfg = make_v2()
    assert rr(cfg, "check", "req-links") == 2
    Path(cfg.parent / "riskrated.decisions.lock.json").write_text("{not json")
    assert rr(cfg, "check", "req-links") == 2
