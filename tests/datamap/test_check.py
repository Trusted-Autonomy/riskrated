"""Declaration checks: each rule fails closed and names the object it fails."""

from __future__ import annotations

from datetime import date, timedelta

import pytest

from riskrated.datamap.check import MapResult, check_data_map
from riskrated.datamap.settings import DataSettings
from riskrated.errors import ConfigError
from riskrated.register import Row

from .conftest import AS_OF_TEXT, LoadMap, base_map, system, vendor

AS_OF = date.fromisoformat(AS_OF_TEXT)
SETTINGS = DataSettings(map_path="riskrated.data.yaml")


def make_row(rid: str = "SEC-01", score: int = 20, systems: tuple[str, ...] = ()) -> Row:
    return Row(
        id=rid, score=score, line=3, domain=None, architecture=None, description="",
        likelihood=None, impact=None, status=None, implementation=(), mitigations=(),
        covering_tests=(), data_systems=systems,
    )


def run(
    load_map: LoadMap, raw: dict | None = None, rows: tuple[Row, ...] = (),
    settings: DataSettings = SETTINGS, as_of: date = AS_OF, min_score: int = 12,
) -> MapResult:
    return check_data_map(load_map(raw), rows, settings, min_score, as_of)


def only(result: MapResult, fragment: str) -> list[str]:
    return [p for p in result.problems if fragment in p]


def test_base_map_passes(load_map: LoadMap) -> None:
    result = run(load_map)
    assert result.passed, result.problems
    assert any("ledger: no declared flow" in n for n in result.notes)


def test_class_above_vendor_ceiling_fails(load_map: LoadMap) -> None:
    raw = base_map()
    system(raw, "support")["class"] = "confidential"
    problems = only(run(load_map, raw), "above the vendor's approved ceiling")
    assert len(problems) == 1 and "support -> example-llm" in problems[0]


def test_mnpi_system_to_a_vendor_without_mnpi_approval_fails_on_every_axis(
    load_map: LoadMap,
) -> None:
    raw = base_map()
    raw["flows"].append({"system": "ledger", "vendor": "example-llm", "purpose": "x"})
    result = run(load_map, raw)
    assert only(result, "above the vendor's approved ceiling")
    assert only(result, "not approved for MNPI")
    assert only(result, "no recorded determination that outside processing is permitted")


def test_mnpi_vendor_approval_alone_does_not_open_a_restricted_system(load_map: LoadMap) -> None:
    raw = base_map()
    vendor(raw).update(mnpi_allowed=True, max_class="restricted")
    raw["flows"].append({"system": "ledger", "vendor": "example-llm", "purpose": "x"})
    result = run(load_map, raw)
    assert not only(result, "above the vendor's approved ceiling")
    assert not only(result, "not approved for MNPI")
    assert only(result, "no recorded determination")  # still needs counsel's determination


def test_mnpi_system_below_the_top_class_fails(load_map: LoadMap) -> None:
    raw = base_map()
    system(raw, "ledger")["class"] = "confidential"
    assert only(run(load_map, raw), "an MNPI system must be classed 'restricted'")


def test_training_use_and_unreviewed_subprocessors_fail_above_the_lowest_class(
    load_map: LoadMap,
) -> None:
    raw = base_map()
    vendor(raw)["terms"].update(training_use=True, subprocessors_reviewed=False)
    result = run(load_map, raw)
    assert only(result, "allow training on inputs")
    assert only(result, "sub-processors have not been reviewed")


def test_lowest_class_flow_needs_neither_permission_nor_clean_terms(load_map: LoadMap) -> None:
    raw = base_map()
    vendor(raw)["terms"].update(training_use=True, subprocessors_reviewed=False)
    raw["flows"] = [{"system": "site", "vendor": "example-llm", "purpose": "alt text"}]
    assert run(load_map, raw).passed


@pytest.mark.parametrize(
    ("approved", "ok"),
    [
        ("2026-10-23", True),
        ("2025-10-23", True),   # exactly 365 days
        ("2025-10-22", False),  # 366 days
        ("2026-10-24", False),  # dated after the check date
    ],
)
def test_vendor_approval_age_boundaries(approved: str, ok: bool, load_map: LoadMap) -> None:
    raw = base_map()
    vendor(raw)["approval"]["date"] = approved
    assert run(load_map, raw).passed is ok


def test_as_of_is_an_input_not_the_clock(load_map: LoadMap) -> None:
    assert run(load_map, as_of=AS_OF + timedelta(days=400)).problems
    assert run(load_map, as_of=AS_OF).passed


def test_flowing_vendor_without_approval_fails_but_an_idle_one_does_not(
    load_map: LoadMap,
) -> None:
    raw = base_map()
    vendor(raw).pop("approval")
    assert only(run(load_map, raw), "no approval record")
    raw["flows"] = []
    result = run(load_map, raw)
    assert result.passed
    assert any("registered, no declared flow" in n for n in result.notes)


def test_dangling_flow_references_fail(load_map: LoadMap) -> None:
    raw = base_map()
    raw["flows"] += [
        {"system": "ghost", "vendor": "example-llm", "purpose": "x"},
        {"system": "site", "vendor": "ghost", "purpose": "x"},
    ]
    result = run(load_map, raw)
    assert only(result, "system 'ghost' is not in the data map")
    assert only(result, "vendor 'ghost' is not in the vendor register")


def test_row_naming_restricted_data_cannot_score_below_the_gate_threshold(
    load_map: LoadMap,
) -> None:
    low = run(load_map, rows=(make_row(score=6, systems=("ledger",)),))
    assert only(low, "scores 6, below the floor 12")
    assert run(load_map, rows=(make_row(score=12, systems=("ledger",)),)).passed


def test_floor_follows_the_gate_min_score_and_lower_classes_have_none_by_default(
    load_map: LoadMap,
) -> None:
    assert only(
        run(load_map, rows=(make_row(score=14, systems=("ledger",)),), min_score=15),
        "below the floor 15",
    )
    assert run(load_map, rows=(make_row(score=1, systems=("site", "support")),)).passed


def test_explicit_floors_apply_to_their_class_and_to_every_higher_class(
    load_map: LoadMap,
) -> None:
    settings = DataSettings(map_path="m", floors={"internal": 15})
    assert only(run(load_map, rows=(make_row(score=12, systems=("support",)),),
                    settings=settings), "below the floor 15")
    # restricted is above internal, so it inherits the internal floor on top of its own
    assert only(run(load_map, rows=(make_row(score=12, systems=("ledger",)),),
                    settings=settings), "below the floor 15")
    assert run(load_map, rows=(make_row(score=1, systems=("site",)),), settings=settings).passed


def test_row_uses_the_highest_class_among_its_systems(load_map: LoadMap) -> None:
    result = run(load_map, rows=(make_row(score=6, systems=("site", "ledger")),))
    assert only(result, "names ledger (class 'restricted')")


def test_row_naming_an_unknown_system_fails(load_map: LoadMap) -> None:
    assert only(run(load_map, rows=(make_row(systems=("ghost",)),)),
                "names unknown data system 'ghost'")


def test_floor_for_an_undefined_class_is_a_config_error_not_a_silent_no_op(
    load_map: LoadMap,
) -> None:
    with pytest.raises(ConfigError, match="'secret'"):
        run(load_map, settings=DataSettings(map_path="m", floors={"secret": 20}))
