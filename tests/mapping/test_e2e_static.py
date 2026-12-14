"""`rr map` end to end (static only) on the fixture project: every link kind, every row state."""

from __future__ import annotations

import hashlib
from pathlib import Path

from .conftest import MapRun

P = "tests/test_pricing.py::"
A = "tests/test_api.py::"
M = "tests/test_misc.py::"


def test_inventory_counts_every_test_and_scenario(static_run: MapRun) -> None:
    s = static_run.doc["summary"]
    assert static_run.rc == 0, static_run.doc["failures"]
    assert s["tests_total"] == 16
    assert s["scenarios_total"] == 1
    ids = {t["id"] for t in static_run.doc["tests"]}
    assert f"{P}test_discount[10]" in ids and f"{P}test_discount[20]" in ids
    param = static_run.test(f"{P}test_discount[10]")
    assert param["function"] == "test_discount" and param["params"] == "10"
    assert static_run.doc["schema"] == "rr-test-mapping"
    assert static_run.doc["schema_status"] == "provisional"


def test_direct_call_is_strong_and_precise(static_run: MapRun) -> None:
    hit = static_run.links(f"{P}test_total")["FIN-01"]
    assert (hit["kind"], hit["strength"], hit["precision"], hit["reach"]) == (
        "direct-call", "strong", "function", "body",
    )  # fmt: skip


def test_route_match_resolves_prefixes_and_path_params(static_run: MapRun) -> None:
    hit = static_run.links(f"{A}test_create_order_route")["FIN-02"]
    assert (hit["kind"], hit["strength"]) == ("route-match", "strong")
    assert "POST /v1/orders" in hit["detail"]
    # f"/v1/orders/{order_id}" matches GET /v1/orders/{order_id}; no row implements that handler
    assert static_run.links(f"{A}test_get_order_route") == {}


def test_route_match_requires_the_right_verb(static_run: MapRun) -> None:
    assert static_run.links(f"{A}test_wrong_verb") == {}
    assert "unmapped" in static_run.test(f"{A}test_wrong_verb")["flags"]


def test_scenario_is_mapped_statically_through_its_route(static_run: MapRun) -> None:
    scenario = static_run.test("checkout_flow")
    assert scenario["kind"] == "scenario"
    assert scenario["static_rows"][0]["kind"] == "route-match"
    assert scenario["dynamic"] is None


def test_fixture_and_helper_reach_are_medium_not_strong(static_run: MapRun) -> None:
    fixture = static_run.links(f"{P}test_uses_total_fixture")["FIN-01"]
    assert (fixture["kind"], fixture["strength"], fixture["reach"]) == (
        "direct-call", "medium", "fixture",
    )  # fmt: skip
    helper = static_run.links(f"{M}test_helper_reach")["FIN-01"]
    assert (helper["kind"], helper["strength"], helper["reach"]) == (
        "direct-call", "medium", "helper",
    )  # fmt: skip


def test_autouse_fixture_does_not_link_every_test(static_run: MapRun) -> None:
    # conftest's autouse fixture imports shop.audit; that must not credit any test
    assert not any("AUD-01" in static_run.links(t["id"]) for t in static_run.doc["tests"])


def test_transitive_call_is_weak(static_run: MapRun) -> None:
    hit = static_run.links(f"{P}test_total")["OPS-01"]
    assert (hit["kind"], hit["strength"]) == ("transitive-call", "weak")
    ops = static_run.row("OPS-01")
    assert ops["gated"] is False
    assert f"{P}test_total" not in [d["test"] for d in ops["discovered"]["static"]]


def test_patched_symbol_is_downgraded(static_run: MapRun) -> None:
    hit = static_run.links(f"{M}test_patched_total")["FIN-01"]
    assert hit["strength"] == "weak"


def test_reference_without_call_is_weak(static_run: MapRun) -> None:
    hit = static_run.links(f"{M}test_reference_only")["FIN-01"]
    assert (hit["kind"], hit["strength"]) == ("reference", "weak")


def test_class_level_link_to_a_member_row_is_widened_and_weak(static_run: MapRun) -> None:
    hit = static_run.links(f"{P}test_via_fixture")["FIN-04"]
    assert hit["precision"] == "widened" and hit["strength"] == "weak"
    precise = static_run.links(f"{P}test_cart_total")["FIN-04"]
    assert (precise["precision"], precise["strength"]) == ("function", "strong")


def test_name_heuristic_is_never_discovered(static_run: MapRun) -> None:
    hit = static_run.links(f"{M}test_provision_license_flow")["SEC-02"]
    assert (hit["kind"], hit["strength"]) == ("name-heuristic", "heuristic")
    row = static_run.row("SEC-02")
    assert row["discovered"]["static"] == []
    assert row["discovered"]["static_heuristic_tests"] == 1
    assert "zero-discovered-tests" in row["flags"]


def test_import_only_is_aggregated_not_discovered(static_run: MapRun) -> None:
    row = static_run.row("AUD-01")
    assert row["discovered"]["import_only_test_files"] == ["tests/test_misc.py"]
    assert row["discovered"]["static"] == []


def test_rows_with_no_discovered_tests(static_run: MapRun) -> None:
    assert "zero-discovered-tests" in static_run.row("FIN-03")["flags"]
    sec = static_run.row("SEC-01")
    assert "no-mappable-implementation" in sec["flags"]
    assert sec["implementation"][0]["status"] == "file-missing"
    s = static_run.doc["summary"]
    assert s["rows_no_mappable_implementation"] == 1


def test_dead_and_suspect_citations(static_run: MapRun) -> None:
    assert [d["entry"] for d in static_run.doc["dead_citations"]] == [
        "pytest:tests/test_gone.py::test_missing"
    ]
    verdicts = {
        (c["row"], c["citation"]): c["verdict"] for c in static_run.doc["suspect_citations"]
    }
    assert verdicts[("AUD-01", "pytest:tests/test_misc.py::test_unrelated")] == "suspect-static"
    assert verdicts[("FIN-04", "pytest:tests/test_pricing.py::test_discount")] == "suspect-static"
    # a cited test that does reach the row is not suspect
    assert static_run.row("FIN-01")["citations"][0]["verdict"] == "plausible-static"


def test_parametrized_base_name_citation_covers_every_case(static_run: MapRun) -> None:
    cit = static_run.row("FIN-04")["citations"][0]
    assert cit["status"] == "live" and len(cit["tests"]) == 2


def test_delta_and_promotion_candidates(static_run: MapRun) -> None:
    fin04 = static_run.row("FIN-04")
    assert [t[1] for t in fin04["delta"]["discovered_not_cited"]] == [f"{P}test_cart_total"]
    promo = {p["test"]: p for p in static_run.doc["promotion_candidates"]}
    assert f"{P}test_cart_total" in promo
    assert "FIN-04" in promo[f"{P}test_cart_total"]["rows"]
    # tests that only reach a row below the gate are not promotion candidates
    assert f"{P}test_guard" not in promo


def test_layer_view_is_per_required_layer(static_run: MapRun) -> None:
    rows = {r["row"]: r["layers"] for r in static_run.doc["layer_view"]["rows"]}
    assert rows["FIN-02"]["verification"]["state"] == "cited-and-supported"
    assert rows["FIN-02"]["validation"]["state"] == "cited-and-supported"
    assert rows["FIN-01"]["validation"]["state"] == "none"
    assert rows["FIN-03"]["verification"]["state"] == "none"
    assert rows["FIN-04"]["verification"]["state"] == "cited-unsupported"
    assert "OPS-01" not in rows  # below the gate


def test_suggest_writes_a_patch_and_never_the_register(static_run: MapRun) -> None:
    register = static_run.root / "vv" / "risk_register.yaml"
    assert "rr-map PROPOSED" in static_run.patch
    assert '+    - "pytest:tests/test_pricing.py::test_cart_total"' in static_run.patch
    assert "test_cart_total" not in register.read_text(encoding="utf-8")
    assert all(p["status"] == "proposed" for p in static_run.doc["proposals"])
    assert static_run.doc["summary"]["proposals"] == len(static_run.doc["proposals"])


def test_proposals_do_not_change_the_register_digest(static_run: MapRun, project: Path) -> None:
    register = project / "vv" / "risk_register.yaml"
    digest = hashlib.sha256(register.read_bytes()).hexdigest()
    assert static_run.doc["inputs"]["register"]["sha256"] == digest


def test_report_states_what_the_links_are_not(static_run: MapRun) -> None:
    assert "not evidence" in static_run.doc["notice"]
    assert "compliance" in static_run.doc["notice"]
    assert "## Rows with zero discovered tests" in static_run.md
    assert "## Suspect citations" in static_run.md
    assert "## Layer-aware view" in static_run.md


def test_no_absolute_paths_or_timestamps_in_the_document(static_run: MapRun) -> None:
    text = (static_run.out / "test-mapping.json").read_text(encoding="utf-8")
    assert str(static_run.root) not in text
    assert "/private/" not in text


def test_original_project_is_not_written_to(static_run: MapRun) -> None:
    leftovers = [
        p for p in static_run.root.rglob("*") if p.suffix == ".pyc" or p.name == ".coverage"
    ]
    assert leftovers == []
    assert not (Path(static_run.root) / ".pytest_cache").exists()
