"""The data map loader is strict: malformed input is an error (exit 2), never a quiet default."""

from __future__ import annotations

import copy
from collections.abc import Callable
from datetime import date
from pathlib import Path
from typing import Any

import pytest
import yaml

from riskrated.datamap.check import check_data_map
from riskrated.datamap.model import DataMapError, load_data_map
from riskrated.datamap.settings import DataSettings
from riskrated.errors import RiskratedError

from .conftest import LoadMap, WriteMap, base_map, system, vendor


def test_valid_map_loads_with_ranks(load_map: LoadMap) -> None:
    dm = load_map(None)
    assert dm.top_class == "restricted"
    assert [s.rank for s in dm.systems] == [3, 1, 0]
    assert dm.vendors[0].max_rank == 1
    assert dm.vendors[0].approval is not None
    assert dm.vendors[0].approval.date == date(2026, 9, 1)
    assert dm.flows[0].purpose == "summarise tickets"


def test_unquoted_yaml_date_is_accepted_but_a_timestamp_is_not(
    write_map: WriteMap,
) -> None:
    text = yaml.safe_dump(base_map(), sort_keys=False).replace("'2026-09-01'", "2026-09-01")
    approval = load_data_map(write_map(text)).vendors[0].approval
    assert approval is not None and approval.date == date(2026, 9, 1)
    with pytest.raises(DataMapError, match="not a timestamp"):
        load_data_map(write_map(text.replace("2026-09-01", "2026-09-01 10:00:00")))


def _mutate(fn: Callable[[dict[str, Any]], None]) -> dict[str, Any]:
    raw = base_map()
    fn(raw)
    return raw


MALFORMED = {
    "unknown top-level key": (lambda r: r.update(extra=1), "unknown key"),
    "unknown system key": (lambda r: system(r, "ledger").update(oops=1), "unknown key"),
    "wrong schema": (lambda r: r.update(schema="other"), "`schema` must be"),
    "wrong version": (lambda r: r.update(schema_version=2), "schema_version"),
    "one class only": (lambda r: r.update(classes=["only"]), "at least two"),
    "duplicate class": (lambda r: r.update(classes=["a", "a"]), "duplicate"),
    "system class not declared": (lambda r: system(r, "site").update({"class": "secret"}),
                                  "is not one of"),
    "vendor ceiling not declared": (lambda r: vendor(r).update(max_class="secret"),
                                    "is not one of"),
    "mnpi not a bool": (lambda r: system(r, "ledger").update(mnpi="yes"), "true or false"),
    "no owner": (lambda r: system(r, "site").pop("owner"), "`owner`"),
    "empty paths": (lambda r: system(r, "site").update(paths=[]), "non-empty list"),
    "escaping path": (lambda r: system(r, "site").update(paths=["../x/**"]), "inside the project"),
    "absolute path": (lambda r: system(r, "site").update(paths=["/etc/**"]), "inside the project"),
    "permitted without a reference": (
        lambda r: system(r, "support").update(external_processing={"permitted": True}),
        "`ref`"),
    "permitted missing": (
        lambda r: system(r, "support").update(external_processing={"ref": "x"}),
        "`permitted` is required"),
    "duplicate system": (lambda r: r["systems"].append(copy.deepcopy(system(r, "site"))),
                         "duplicate system"),
    "bad slug": (lambda r: system(r, "site").update(id="Site One"), "lowercase slug"),
    "terms key missing": (lambda r: vendor(r)["terms"].pop("training_use"), "required"),
    "negative retention": (lambda r: vendor(r)["terms"].update(retention_days=-1),
                           "non-negative"),
    "bad module name": (lambda r: vendor(r).update(modules=["not a module"]), "not a valid"),
    "bad host": (lambda r: vendor(r).update(hosts=["localhost"]), "not a valid"),
    "approval date garbage": (lambda r: vendor(r)["approval"].update(date="last spring"),
                              "YYYY-MM-DD"),
    "flow without purpose": (lambda r: r["flows"][0].pop("purpose"), "`purpose`"),
    "duplicate flow": (lambda r: r["flows"].append(copy.deepcopy(r["flows"][0])),
                       "duplicate flow"),
}


@pytest.mark.parametrize("name", sorted(MALFORMED))
def test_malformed_map_is_a_load_error(name: str, load_map: LoadMap) -> None:
    mutate, expected = MALFORMED[name]
    with pytest.raises(DataMapError, match=expected):
        load_map(_mutate(mutate))


def test_duplicate_yaml_keys_and_aliases_are_rejected(write_map: WriteMap) -> None:
    with pytest.raises(RiskratedError, match="duplicate key"):
        load_data_map(write_map("schema: rr-data-map\nschema: rr-data-map\n"))
    with pytest.raises(RiskratedError, match="anchors and aliases"):
        load_data_map(write_map("a: &x [1]\nb: *x\n"))


def test_missing_and_empty_files_are_errors(tmp_path: Any, write_map: WriteMap) -> None:
    with pytest.raises(DataMapError, match="not found"):
        load_data_map(tmp_path / "nope.yaml")
    with pytest.raises(DataMapError, match="empty"):
        load_data_map(write_map(""))


def test_shipped_example_loads_and_passes_the_declaration_checks() -> None:
    """Users copy docs/examples/riskrated.data.example.yaml; it must stay valid."""
    example = Path(__file__).parents[2] / "docs" / "examples" / "riskrated.data.example.yaml"
    result = check_data_map(
        load_data_map(example), (), DataSettings(map_path="m"), 12, date(2026, 10, 23)
    )
    assert result.passed, result.problems
