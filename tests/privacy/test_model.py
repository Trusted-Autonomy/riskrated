"""The `privacy:` section parser: strict shape, v1 files unchanged."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import pytest

from riskrated.datamap.model import DataMapError, load_data_map
from riskrated.errors import RiskratedError

from ..datamap.conftest import base_map
from .core_support import good_map, privacy_of, write


def _text(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "riskrated.data.yaml"
    path.write_text(text)
    return path


def test_file_without_privacy_loads_with_none(tmp_path: Path) -> None:
    assert write(tmp_path, base_map()).privacy is None


def test_section_parses_into_typed_values(tmp_path: Path) -> None:
    raw = good_map()
    privacy_of(raw, "support")["special_categories"] = ["health"]
    privacy_of(raw, "support")["rights"]["objection"] = {"not_applicable": "DPO-2026-04"}
    privacy = write(tmp_path, raw).privacy
    assert privacy is not None
    assert privacy.regimes == ("gdpr",) and privacy.allowed_regions == ("eu", "eea")
    support = next(s for s in privacy.systems if s.system == "support")
    assert support.retention_days == 730 and support.special_categories == ("health",)
    objection = support.right("objection")
    assert objection is not None and objection.row_id is None
    assert objection.not_applicable_ref == "DPO-2026-04"
    erasure = support.right("erasure")
    assert erasure is not None and erasure.row_id == "RR-SUPPORT-ERASURE"
    assert privacy.vendors[0].processor_agreement_ref == "DPA-2026-02"


def test_yaml_booleans_are_read_as_yes_and_no(tmp_path: Path) -> None:
    text = (
        "schema: rr-data-map\nschema_version: 1\nclasses: [a, b]\n"
        "systems:\n  - {id: s1, description: d, class: a, owner: o, paths: ['x/**']}\n"
        "  - {id: s2, description: d, class: a, owner: o, paths: ['y/**']}\n"
        "privacy:\n  regimes: [gdpr]\n  systems:\n    - {system: s1, personal_data: yes}\n"
        "    - {system: s2, personal_data: false}\n"
    )
    privacy = load_data_map(_text(tmp_path, text)).privacy
    assert privacy is not None
    assert [s.personal_data for s in privacy.systems] == ["yes", "no"]


@pytest.mark.parametrize(
    ("mutate", "fragment"),
    [
        (lambda p: p.update(extra=1), r"unknown key\(s\): extra"),
        (lambda p: p.pop("regimes"), "`regimes` is required"),
        (lambda p: p.update(regimes=[]), "non-empty list"),
        (lambda p: p.update(regimes=["GDPR"]), "lowercase slug"),
        (lambda p: p.update(regime_files=["/etc/x.yaml"]), "relative posix path"),
        (lambda p: p.update(regime_files=["../x.yaml"]), "relative posix path"),
        (lambda p: p.update(allowed_regions="eu"), "must be a list"),
        (lambda p: p["systems"][0].update(personal_data="maybe"), "must be one of"),
        (lambda p: p["systems"][0].pop("personal_data"), "`personal_data` is required"),
        (lambda p: p["systems"][0].update(retention_days=-1), "non-negative integer"),
        (lambda p: p["systems"][0].update(retention_days=True), "non-negative integer"),
        (lambda p: p["systems"][0].update(retention_days="730"), "non-negative integer"),
        (lambda p: p["systems"][0].update(system="nope"), "is not a system in the data map"),
        (lambda p: p["systems"][0].update(bogus=1), r"unknown key\(s\): bogus"),
        (lambda p: p["systems"][0].update(purposes="x"), "must be a list"),
        (lambda p: p["systems"][0].update(special_categories=["Health"]), "lowercase slug"),
        (lambda p: p["systems"][0]["rights"].update(erasure=5), "register row id or"),
        (lambda p: p["systems"][0]["rights"].update(erasure={"why": "x"}),
         r"unknown key\(s\): why"),
        (lambda p: p["systems"][0]["rights"].update(erasure={"not_applicable": ""}),
         "non-empty string"),
        (lambda p: p["systems"].append(copy.deepcopy(p["systems"][0])), "duplicate privacy system"),
        (lambda p: p["vendors"][0].update(vendor="nope"), "is not a vendor in the data map"),
        (lambda p: p["vendors"][0].update(processor_agreement_ref=3), "non-empty string"),
    ],
)
def test_malformed_sections_are_errors(
    tmp_path: Path, mutate: Any, fragment: str
) -> None:
    raw = good_map()
    mutate(raw["privacy"])
    with pytest.raises(DataMapError, match=fragment):
        write(tmp_path, raw)


def test_privacy_must_be_a_mapping(tmp_path: Path) -> None:
    raw = good_map()
    raw["privacy"] = ["gdpr"]
    with pytest.raises(DataMapError, match="must be a mapping"):
        write(tmp_path, raw)


def test_duplicate_keys_inside_privacy_are_errors(tmp_path: Path) -> None:
    text = (
        "schema: rr-data-map\nschema_version: 1\nclasses: [a, b]\n"
        "systems:\n  - {id: s1, description: d, class: a, owner: o, paths: ['x/**']}\n"
        "privacy:\n  regimes: [gdpr]\n  regimes: [gdpr]\n"
    )
    with pytest.raises(RiskratedError, match="duplicate key"):
        load_data_map(_text(tmp_path, text))


def test_locations_parse_into_typed_values(tmp_path: Path) -> None:
    privacy = write(tmp_path, good_map()).privacy
    assert privacy is not None
    ledger = next(s for s in privacy.systems if s.system == "ledger")
    db, log = ledger.locations
    assert (db.id, db.kind, db.ref, db.fields) == ("db", "database", "customers table", ("email",))
    assert db.retention_days is None and db.erasure is not None
    assert db.erasure.row_id == "RR-LEDGER-ERASURE"
    assert log.retention_days == 30 and log.erasure is not None
    assert log.erasure.not_applicable_ref == "DPO-2026-07"


def _loc(p: dict[str, Any], index: int = 0) -> dict[str, Any]:
    loc: dict[str, Any] = p["systems"][0]["locations"][index]
    return loc


@pytest.mark.parametrize(
    ("mutate", "fragment"),
    [
        (lambda p: p["systems"][0].update(locations={}), "`locations` must be a list"),
        (lambda p: _loc(p).update(bogus=1), r"unknown key\(s\): bogus"),
        (lambda p: _loc(p).pop("id"), "`id` must be a non-empty string"),
        (lambda p: _loc(p).update(id="DB"), "lowercase slug"),
        (lambda p: _loc(p).update(kind="drawer"), "`kind` must be one of"),
        (lambda p: _loc(p).pop("ref"), "`ref` must be a non-empty string"),
        (lambda p: _loc(p).pop("fields"), "`fields` is required"),
        (lambda p: _loc(p).update(fields=[]), "`fields`"),
        (lambda p: _loc(p).update(retention_days=-5), "non-negative integer"),
        (lambda p: _loc(p).update(paths=["/etc/passwd"]), "relative posix path"),
        (lambda p: _loc(p).update(paths=["../x.py"]), "relative posix path"),
        (lambda p: _loc(p).update(erasure=7), "register row id or"),
        (lambda p: _loc(p).update(erasure={"why": "x"}), r"unknown key\(s\): why"),
        (lambda p: _loc(p, 1).update(id="db"), "duplicate"),
    ],
)
def test_malformed_locations_are_errors(tmp_path: Path, mutate: Any, fragment: str) -> None:
    raw = good_map()
    mutate(raw["privacy"])
    with pytest.raises(DataMapError, match=fragment):
        write(tmp_path, raw)
