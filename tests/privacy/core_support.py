"""Shared builders for the privacy core tests: a clean data map with a `privacy:` section, the
register rows its rights point at, and a runner. Every value is synthetic."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import yaml

from riskrated.datamap.check import MapResult, check_data_map
from riskrated.datamap.model import DataMap, load_data_map
from riskrated.datamap.settings import DataSettings
from riskrated.register import Row

from ..datamap.conftest import AS_OF_TEXT, base_map

RIGHTS = ("access", "erasure", "portability", "rectification", "objection", "restriction")
PERSONAL = ("ledger", "support")  # the systems that say personal_data: yes


def row_id(system: str, right: str) -> str:
    return f"RR-{system}-{right}".upper()


def make_row(
    rid: str, systems: tuple[str, ...], tests: tuple[str, ...] = ("pytest:t::a",),
    locations: tuple[str, ...] = (),
) -> Row:
    return Row(
        id=rid, score=20, line=3, domain=None, architecture=None, description="", likelihood=None,
        impact=None, status=None, implementation=(), mitigations=(), covering_tests=tests,
        data_systems=systems, data_locations=locations,
    )


def good_rows() -> list[Row]:
    return [
        make_row(row_id(s, r), (s,), locations=(f"{s}/db",) if r == "erasure" else ())
        for s in PERSONAL for r in RIGHTS
    ]


def privacy_system(sid: str) -> dict[str, Any]:
    return {
        "system": sid, "personal_data": "yes", "subjects": ["customers"],
        "purposes": ["order fulfilment", "summarise tickets"], "legal_basis_ref": "DPO-2026-03",
        "retention_days": 730, "region": "eu",
        "rights": {r: row_id(sid, r) for r in RIGHTS},
        "locations": [
            {"id": "db", "kind": "database", "ref": "customers table", "fields": ["email"],
             "erasure": row_id(sid, "erasure")},
            {"id": "app-log", "kind": "log", "ref": "request log", "fields": ["email"],
             "retention_days": 30, "erasure": {"not_applicable": "DPO-2026-07"}},
        ],
    }


def good_map() -> dict[str, Any]:
    raw = base_map()
    raw["vendors"][0]["terms"]["region"] = "eu"
    raw["privacy"] = {
        "regimes": ["gdpr"],
        "allowed_regions": ["eu", "eea"],
        "systems": [
            privacy_system("ledger"), privacy_system("support"),
            {"system": "site", "personal_data": "no"},
        ],
        "vendors": [{"vendor": "example-llm", "processor_agreement_ref": "DPA-2026-02"}],
    }
    return raw


def privacy_of(raw: dict[str, Any], sid: str) -> dict[str, Any]:
    return next(s for s in raw["privacy"]["systems"] if s["system"] == sid)


def write(tmp_path: Path, raw: dict[str, Any]) -> DataMap:
    path = tmp_path / "riskrated.data.yaml"
    path.write_text(yaml.safe_dump(copy.deepcopy(raw), sort_keys=False))
    return load_data_map(path)


def run(
    tmp_path: Path, raw: dict[str, Any], rows: list[Row] | None = None
) -> MapResult:
    from datetime import date

    return check_data_map(
        write(tmp_path, raw), tuple(good_rows() if rows is None else rows),
        DataSettings(map_path="riskrated.data.yaml"), 12, date.fromisoformat(AS_OF_TEXT),
        tmp_path,
    )
