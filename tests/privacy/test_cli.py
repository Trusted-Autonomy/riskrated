"""`rr privacy regimes` and `rr check data-map` with a `privacy:` section, end to end."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from riskrated.cli import EXIT_CONFIG_ERROR, EXIT_GATE_FAILURE, EXIT_OK, main

from ..conftest import MakeProject, good_row
from ..datamap.conftest import AS_OF_TEXT, base_map
from .core_support import RIGHTS, good_map, privacy_of, row_id

DATA_TABLE = '\n[data]\nmap = "riskrated.data.yaml"\n'


def project(
    make_project: MakeProject, raw: dict[str, Any], rows: list[dict[str, Any]] | None = None
) -> Path:
    if rows is None:
        rows = [good_row()] + [
            good_row(
                id=row_id(s, r), data_systems=[s], score=20,
                data_locations=[f"{s}/db"] if r == "erasure" else [],
            )
            for s in ("ledger", "support") for r in RIGHTS
        ]
    cfg = make_project(rows, extra=DATA_TABLE)
    (cfg.parent / "riskrated.data.yaml").write_text(yaml.safe_dump(raw, sort_keys=False))
    return cfg


def check(cfg: Path) -> int:
    return main(["check", "data-map", "--config", str(cfg), "--as-of", AS_OF_TEXT])


def test_privacy_section_passes_and_prints_its_summary(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = project(make_project, good_map())
    assert check(cfg) == EXIT_OK
    out = capsys.readouterr().out
    assert "privacy: regime(s) gdpr (unreviewed-draft); 2 system(s) hold personal data" in out
    assert "judgment, not machine-checked: gdpr consent_withdrawal" in out
    assert "rr check data-map: PASS" in out


def test_broken_privacy_rule_fails_with_a_named_problem(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    raw = good_map()
    privacy_of(raw, "ledger").pop("legal_basis_ref")
    assert check(project(make_project, raw)) == EXIT_GATE_FAILURE
    out = capsys.readouterr().out
    assert "FAIL: system ledger: personal data but no legal_basis_ref [regime: gdpr]" in out
    assert "failing rule legal_basis relates to clause(s) gdpr: Art. 6" in out
    assert "rr check data-map: FAIL (1 problem(s))" in out


def test_unknown_regime_is_a_config_error(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    raw = good_map()
    raw["privacy"]["regimes"] = ["atlantis"]
    assert check(project(make_project, raw)) == EXIT_CONFIG_ERROR
    assert "unknown regime" in capsys.readouterr().err


def test_project_regime_file_is_used(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    raw = good_map()
    raw["privacy"]["regimes"] = ["example-law"]
    raw["privacy"]["regime_files"] = ["example-law.yaml"]
    cfg = project(make_project, raw)
    profile = {
        "schema": "rr-privacy-regime", "schema_version": 1, "id": "example-law",
        "title": "Made up", "jurisdiction": "Nowhere", "status": "unreviewed-draft",
        "non_claims": ["invented"],
        "concepts": {"retention_limit": {"refs": ["X-1"], "paraphrase": "keep it short"}},
    }
    (cfg.parent / "example-law.yaml").write_text(yaml.safe_dump(profile))
    assert check(cfg) == EXIT_OK
    assert "regime(s) example-law (unreviewed-draft)" in capsys.readouterr().out


def test_output_without_privacy_section_is_unchanged(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = project(make_project, base_map(), [good_row()])
    assert check(cfg) == EXIT_OK
    digest = hashlib.sha256((cfg.parent / "riskrated.data.yaml").read_bytes()).hexdigest()[:12]
    limits = (
        "  Limits: declared facts only; static scan of Python source only; known and registered "
        "AI signatures only (no completeness claim); runtime data flows and the truth of the "
        "declaration are not examined. Not a compliance determination."
    )
    expected = "\n".join([
        "rr check data-map: Demo (as of 2026-10-23)",
        f"  data map riskrated.data.yaml sha256 {digest}; classes public < internal < "
        "confidential < restricted",
        "  3 system(s), 1 vendor(s), 1 declared flow(s); 0 register row(s) name a data system",
        "  egress scan (Python, static): 1 file(s) read, 0 excluded by exclude_paths , "
        "0 use(s) of AI processor signatures",
    ])
    out = capsys.readouterr().out.splitlines()
    assert out[:4] == expected.splitlines()
    assert "privacy" not in "\n".join(out)
    assert limits in out and out[-1] == "rr check data-map: PASS"


def test_regimes_list_and_show(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["privacy", "regimes"]) == EXIT_OK
    assert "gdpr  unreviewed-draft" in capsys.readouterr().out
    assert main(["privacy", "regimes", "show", "gdpr"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "legal_basis: Art. 6, Art. 6(1)" in out
    assert "rights.rights: access, erasure, portability, rectification, objection" in out
    assert "breach_notification.hours: 72" in out and "non-claims:" in out
    assert main(["privacy", "regimes", "show", "atlantis"]) == EXIT_CONFIG_ERROR
    assert "unknown regime" in capsys.readouterr().err
    assert main(["privacy", "regimes", "show"]) == EXIT_CONFIG_ERROR


def test_regimes_file_option_and_bad_profile(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    good = tmp_path / "ok.yaml"
    good.write_text(json.dumps({
        "schema": "rr-privacy-regime", "schema_version": 1, "id": "example-law", "title": "T",
        "jurisdiction": "J", "status": "unreviewed-draft", "non_claims": ["n"],
        "concepts": {"legal_basis": {"refs": ["X"], "paraphrase": "p"}},
    }))
    assert main(["privacy", "regimes", "--file", str(good)]) == EXIT_OK
    assert "example-law  unreviewed-draft  1 concepts" in capsys.readouterr().out
    bad = tmp_path / "bad.yaml"
    bad.write_text("schema: nope\n")
    assert main(["privacy", "regimes", "--file", str(bad)]) == EXIT_CONFIG_ERROR


def test_where_lists_locations_erasure_and_vendor_flows(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = project(make_project, good_map())
    assert main(["privacy", "where", "--config", str(cfg)]) == EXIT_OK
    out = capsys.readouterr().out
    assert "ledger (personal_data yes, region eu, retention 730 d)" in out
    assert "db: database, customers table" in out
    assert "erasure row RR-LEDGER-ERASURE" in out
    assert "retention 30 d; region eu; erasure not applicable (DPO-2026-07)" in out
    assert "retention 730 d (system's)" in out
    assert (
        "sent to vendor example-llm for 'summarise tickets'; region eu; agreement DPA-2026-02"
    ) in out
    assert "Declared facts only" in out


def test_where_json_and_markdown_forms(
    make_project: MakeProject, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = project(make_project, good_map())
    assert main(["privacy", "where", "--config", str(cfg), "--format", "json"]) == EXIT_OK
    report = json.loads(capsys.readouterr().out)
    assert report["schema"] == "rr-privacy-where-report"
    ledger = next(s for s in report["systems"] if s["system"] == "ledger")
    assert [loc["id"] for loc in ledger["locations"]] == ["db", "app-log"]
    assert ledger["locations"][0]["retention_inherited"] is True
    target = tmp_path / "where.md"
    assert main(["privacy", "where", "--config", str(cfg), "--format", "md",
                 "--output", str(target)]) == EXIT_OK
    text = target.read_text()
    assert "## ledger (personal_data yes" in text
    assert (
        "| db | database | customers table | email | 730 d (system's) | eu | "
        "row RR-LEDGER-ERASURE |"
    ) in text


def test_where_without_a_privacy_section_is_a_configuration_error(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = project(make_project, base_map(), rows=[good_row()])
    assert main(["privacy", "where", "--config", str(cfg)]) == EXIT_CONFIG_ERROR
    assert "has no `privacy:` section" in capsys.readouterr().err
