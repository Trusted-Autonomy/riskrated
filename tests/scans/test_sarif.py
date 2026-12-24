"""SARIF 2.1.0 input: shapes of five scanners (invented), stable ids, and hostile input."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from riskrated.cli import EXIT_GATE_FAILURE, EXIT_OK
from riskrated.scans import parsers
from riskrated.scans.model import ScanError, load_record
from riskrated.scans.parsers import (
    FORMAT_SARIF,
    ParsedReport,
    load_json,
    looks_like_sarif,
    parse_report,
)

from .helpers import write_json
from .sarif_helpers import (
    codeql_run,
    gosec_run,
    location,
    osv_run,
    sarif,
    semgrep_result,
    semgrep_run,
    trivy_run,
)
from .test_scans_cli import Env


def parse(tmp_path: Path, data: object, root: Path | None = None) -> ParsedReport:
    path = write_json(tmp_path / "r.sarif", data)
    loaded, _ = load_json(path)
    return parse_report(path, loaded, FORMAT_SARIF, root)


# ---------------------------------------------------------------------------- tool shapes


def test_semgrep_shape(tmp_path: Path) -> None:
    parsed = parse(tmp_path, sarif(semgrep_run()))
    assert parsed.tool_name == "Semgrep OSS" and parsed.tool_version == "1.99.0"
    (finding,) = parsed.findings
    rule = "python.lang.security.audit.sqli"
    assert finding.id.startswith(f"{rule}:server/src/app/db.py:")
    assert len(finding.id.rsplit(":", 1)[1]) == 12
    assert finding.severity == "high"  # level error, no security-severity
    assert finding.rule == rule and finding.path == "server/src/app/db.py"
    assert finding.tags == ("CWE-89",)
    assert "Detected SQL built by string concatenation" in finding.title
    assert not parsed.notes


def test_gosec_shape_reads_cwe_from_relationships(tmp_path: Path) -> None:
    parsed = parse(tmp_path, sarif(gosec_run()))
    (finding,) = parsed.findings
    assert parsed.tool_version == "2.99.0"
    assert finding.id.startswith("G201:pkg/store/query.go:")
    assert finding.severity == "medium" and finding.tags == ("CWE-89",)


def test_trivy_shape_uses_security_severity_and_message_ids(tmp_path: Path) -> None:
    parsed = parse(tmp_path, sarif(trivy_run()))
    by_rule = {f.rule: f for f in parsed.findings}
    assert by_rule["CVE-2099-0001"].severity == "high"  # 7.5
    assert by_rule["CVE-2099-0002"].severity == "medium"  # 5.3, although the level is warning
    for finding in parsed.findings:
        assert finding.id.split(":")[-1].startswith("m")  # no snippet: hash of the message
        assert finding.path == "web/package-lock.json"
    assert any("carry no code snippet" in n for n in parsed.notes)
    assert len({f.id for f in parsed.findings}) == 2


def test_codeql_shape_context_region_cwe_and_query_pack(tmp_path: Path) -> None:
    parsed = parse(tmp_path, sarif(codeql_run()))
    (finding,) = parsed.findings
    assert finding.severity == "critical"  # security-severity 9.8 beats level error
    assert finding.tags == ("CWE-89", "CWE-90")  # external/cwe/cwe-089 reads as CWE-89
    assert parsed.db_name == "codeql/python-queries"
    assert parsed.db_version == "codeql/python-queries@9.9.9"
    assert not any("snippet" in n for n in parsed.notes)  # the flagged line came from the context


def test_codeql_flagged_line_hash_ignores_neighbouring_lines(tmp_path: Path) -> None:
    a = codeql_run()
    b = codeql_run()
    b["results"][0]["locations"][0]["physicalLocation"]["contextRegion"]["snippet"]["text"] = (
        "def find2(uid):\n    q = 'SELECT * FROM t WHERE id=' + uid\n    log(q)"
    )
    assert parse(tmp_path, sarif(a)).findings[0].id == parse(tmp_path, sarif(b)).findings[0].id


def test_osv_scanner_shape_relativises_file_uri_with_the_project_root(tmp_path: Path) -> None:
    run = osv_run(uri=f"file://{tmp_path.as_posix()}/app/go.mod")
    parsed = parse(tmp_path, sarif(run), root=tmp_path)
    (finding,) = parsed.findings
    assert finding.path == "app/go.mod"
    assert finding.rule == "GHSA-aaaa-bbbb-cccc" and finding.severity == "medium"  # default level
    assert finding.id.startswith("GHSA-aaaa-bbbb-cccc:app/go.mod:m")
    assert parsed.tool_name == "osv-scanner"


def test_absolute_path_outside_the_root_is_kept_and_noted(tmp_path: Path) -> None:
    parsed = parse(tmp_path, sarif(osv_run()), root=tmp_path / "elsewhere")
    assert parsed.findings[0].path == "/ci/work/app/go.mod"
    assert any("absolute paths outside the project root" in n for n in parsed.notes)


def test_original_uri_base_ids_relativise_absolute_paths(tmp_path: Path) -> None:
    run = osv_run(uri="file:///ci/work/app/go.mod")
    run["originalUriBaseIds"] = {"SRCROOT": {"uri": "file:///ci/work/"}}
    assert parse(tmp_path, sarif(run)).findings[0].path == "app/go.mod"


# ---------------------------------------------------------------------------- ids


def test_id_survives_a_line_shift_and_unrelated_edits(tmp_path: Path) -> None:
    before = parse(tmp_path, sarif(semgrep_run([semgrep_result(line=42)])))
    after = parse(tmp_path, sarif(semgrep_run([semgrep_result(line=77)])))
    assert before.findings[0].id == after.findings[0].id
    changed = parse(tmp_path, sarif(semgrep_run([semgrep_result(snippet="    q = other(uid)")])))
    assert changed.findings[0].id != before.findings[0].id  # the flagged code itself changed


def test_numbered_snippet_lines_are_removed_before_hashing(tmp_path: Path) -> None:
    plain = parse(tmp_path, sarif(semgrep_run([semgrep_result(snippet="x = f(a)\ny = g(b)")])))
    numbered = parse(tmp_path, sarif(semgrep_run(
        [semgrep_result(snippet="41 x = f(a)\n42 y = g(b)")]
    )))
    assert plain.findings[0].id == numbered.findings[0].id


def test_duplicate_results_are_numbered_not_merged(tmp_path: Path) -> None:
    twin = semgrep_result(line=10)
    parsed = parse(tmp_path, sarif(semgrep_run([twin, semgrep_result(line=90)])))
    ids = sorted(f.id for f in parsed.findings)
    assert len(ids) == 2 and ids[1] == f"{ids[0]}#2"
    assert any("numbered #2, #3" in n for n in parsed.notes)


def test_partial_fingerprints_break_a_tie_and_never_form_the_id(tmp_path: Path) -> None:
    def pair(first: str, second: str) -> ParsedReport:
        a = semgrep_result(line=10, partialFingerprints={"k": first})
        b = semgrep_result(line=90, partialFingerprints={"k": second})
        return parse(tmp_path, sarif(semgrep_run([a, b])))

    one, reordered = pair("aaa", "bbb"), pair("bbb", "aaa")
    assert {f.id for f in one.findings} == {f.id for f in reordered.findings}
    base = one.findings[0].id.split("#")[0]
    assert all(f.id.startswith(base + "#") for f in one.findings)
    assert all(not f.id.endswith(("#2", "#3")) for f in one.findings)
    single = parse(tmp_path, sarif(semgrep_run([semgrep_result(partialFingerprints={"k": "z"})])))
    assert "#" not in single.findings[0].id  # a fingerprint alone does not change an id


def test_result_without_snippet_falls_back_to_the_message(tmp_path: Path) -> None:
    parsed = parse(tmp_path, sarif(semgrep_run([semgrep_result(snippet=None)])))
    (finding,) = parsed.findings
    anchor = finding.id.rsplit(":", 1)[1]
    assert anchor.startswith("m") and len(anchor) == 12
    assert any("no code snippet" in n and "message text" in n for n in parsed.notes)
    again = parse(tmp_path, sarif(semgrep_run([semgrep_result(snippet=None, line=3)])))
    assert again.findings[0].id == finding.id


def test_uri_forms_all_give_one_path(tmp_path: Path) -> None:
    ids = set()
    for uri in ("server/src/app/db.py", "./server/src/app/db.py", "server\\src\\app\\db.py",
                f"file://{tmp_path.as_posix()}/server/src/app/db.py"):
        parsed = parse(tmp_path, sarif(semgrep_run([semgrep_result(uri=uri)])), root=tmp_path)
        ids.add(parsed.findings[0].id)
        assert parsed.findings[0].path == "server/src/app/db.py"
    assert len(ids) == 1


def test_percent_encoded_and_windows_drive_uris(tmp_path: Path) -> None:
    spaced = parse(tmp_path, sarif(semgrep_run([semgrep_result(uri="src/my%20file.py")])))
    assert spaced.findings[0].path == "src/my file.py"
    drive = parse(tmp_path, sarif(semgrep_run([semgrep_result(uri="file:///C:/work/app/x.py")])),
                  root=Path("C:/work"))
    assert drive.findings[0].path == "app/x.py"


# ---------------------------------------------------------------------------- semantics


def test_multiple_runs_are_merged(tmp_path: Path) -> None:
    second = semgrep_run([semgrep_result(uri="server/src/app/other.py")])
    parsed = parse(tmp_path, sarif(semgrep_run(), second))
    assert len(parsed.findings) == 2 and parsed.tool_name == "Semgrep OSS"
    assert parsed.tool_version == "1.99.0"


def test_runs_of_different_tools_record_no_single_version(tmp_path: Path) -> None:
    parsed = parse(tmp_path, sarif(semgrep_run(), gosec_run()))
    assert parsed.tool_name == "Semgrep OSS + gosec" and parsed.tool_version is None
    assert any("2 tools" in n for n in parsed.notes)


def test_suppressed_and_baselined_results_are_counted_not_listed(tmp_path: Path) -> None:
    accepted = semgrep_result(line=1, suppressions=[{"kind": "inSource", "status": "accepted"}])
    no_status = semgrep_result(line=2, snippet="a()", suppressions=[{"kind": "external"}])
    review = semgrep_result(line=3, snippet="b()", suppressions=[
        {"kind": "external", "status": "underReview"}])
    rejected = semgrep_result(line=4, snippet="c()", suppressions=[
        {"kind": "external", "status": "rejected"}])
    unchanged = semgrep_result(line=5, snippet="d()", baselineState="unchanged")
    absent = semgrep_result(line=6, snippet="e()", baselineState="absent")
    new = semgrep_result(line=7, snippet="f()", baselineState="new")
    passed = semgrep_result(line=8, snippet="g()", kind="pass")
    parsed = parse(tmp_path, sarif(semgrep_run(
        [accepted, no_status, review, rejected, unchanged, absent, new, passed]
    )))
    assert parsed.ignored == 2 and parsed.baselined == 1
    assert sorted(f.title.count("Detected") for f in parsed.findings) == [1, 1, 1]
    assert len(parsed.findings) == 3  # underReview, rejected and new stay findings


def test_execution_failure_and_error_notifications_count_as_errors(tmp_path: Path) -> None:
    run = semgrep_run(invocations=[{
        "executionSuccessful": False,
        "toolExecutionNotifications": [
            {"level": "error", "message": {"text": "could not parse a.py"}},
            {"level": "warning", "message": {"text": "slow rule"}},
        ],
        "endTimeUtc": "2026-11-01T10:00:00.123456Z",
    }])
    parsed = parse(tmp_path, sarif(run))
    assert parsed.errors == 2
    assert any("could not parse a.py" in n for n in parsed.notes)
    assert parsed.ran_at is not None and parsed.ran_at.isoformat().startswith("2026-11-01T10:00")


def test_levels_and_security_severity_mapping(tmp_path: Path) -> None:
    def severity(**extra: Any) -> str:
        result = semgrep_result(snippet=None, **extra)
        return parse(tmp_path, sarif(semgrep_run([result]))).findings[0].severity

    assert severity(level="error") == "high"
    assert severity(level="warning") == "medium"
    assert severity(level="note") == "low"
    assert severity(level="none") == "info"
    assert severity(level="bogus") == "unknown"
    for score, expected in ((9.0, "critical"), (7.0, "high"), (6.9, "medium"), (4.0, "medium"),
                            (3.9, "low"), (0.1, "low"), (0, "info"), ("8.1", "high")):
        assert severity(properties={"security-severity": score}) == expected
    assert severity(level="note", properties={"security-severity": "abc"}) == "low"
    assert severity(level="note", properties={"security-severity": 11}) == "low"
    # the default level of a result with neither level nor rule default is `warning`
    bare = semgrep_run([{k: v for k, v in semgrep_result().items() if k != "ruleIndex"}])
    del bare["tool"]["driver"]["rules"][0]["defaultConfiguration"]
    assert parse(tmp_path, sarif(bare)).findings[0].severity == "medium"


def test_rule_found_through_rule_index_when_the_result_has_no_rule_id(tmp_path: Path) -> None:
    result = semgrep_result()
    del result["ruleId"]
    parsed = parse(tmp_path, sarif(semgrep_run([result])))
    assert parsed.findings[0].rule == "python.lang.security.audit.sqli"


def test_cwe_tags_from_result_properties_and_taxa(tmp_path: Path) -> None:
    result = semgrep_result(properties={"tags": ["CWE-79"]},
                            taxa=[{"id": "22", "toolComponent": {"name": "CWE"}},
                                  {"id": "7", "toolComponent": {"name": "OWASP"}}])
    parsed = parse(tmp_path, sarif(semgrep_run([result])))
    assert parsed.findings[0].tags == ("CWE-22", "CWE-79", "CWE-89")


def test_no_results_is_a_clean_scan(tmp_path: Path) -> None:
    parsed = parse(tmp_path, sarif(semgrep_run([])))
    assert parsed.findings == () and parsed.errors == 0
    assert not parse(tmp_path, sarif(semgrep_run(results=[]))).notes
    missing = semgrep_run()
    del missing["results"]
    assert any("no `results` array" in n for n in parse(tmp_path, sarif(missing)).notes)


def test_result_without_location_is_unlocated(tmp_path: Path) -> None:
    result = semgrep_result()
    del result["locations"]
    (finding,) = parse(tmp_path, sarif(semgrep_run([result]))).findings
    assert finding.id.startswith("python.lang.security.audit.sqli:unlocated:")
    assert finding.path is None


def test_extra_keys_and_missing_optionals_are_tolerated(tmp_path: Path) -> None:
    run = {"tool": {"driver": {"name": "tiny"}}, "results": [
        {"ruleId": "R1", "message": {"text": "m"}, "futureKey": {"x": 1}}], "x-extra": [1, 2]}
    parsed = parse(tmp_path, {**sarif(run), "extra": True})
    assert parsed.findings[0].id.startswith("R1:unlocated:m")
    assert parsed.tool_version is None and parsed.ran_at is None


# ---------------------------------------------------------------------------- hostile input


def test_result_without_a_rule_id_names_file_and_place(tmp_path: Path) -> None:
    run = semgrep_run([{"message": {"text": "m"}, "locations": [location("a.py")]}])
    path = write_json(tmp_path / "bad.sarif", sarif(run))
    with pytest.raises(ScanError) as exc:
        parse_report(path, load_json(path)[0], FORMAT_SARIF)
    text = str(exc.value)
    assert "bad.sarif" in text and "runs[0].results[0]" in text and "ruleId" in text


@pytest.mark.parametrize("bad", [
    [], "text", {"runs": []}, {"version": "2.0.0", "runs": []}, {"version": "2.1.0"},
    {"version": "2.1.0", "runs": {}}, {"version": "2.1.0", "runs": []},
    {"version": "2.1.0", "runs": [7]}, {"version": "2.1.0", "runs": [{}]},
    {"version": "2.1.0", "runs": [{"tool": {"driver": {}}}]},
    {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "t"}}, "results": 5}]},
    {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "t"}}, "results": [3]}]},
])
def test_malformed_sarif_is_a_scan_error_naming_the_file(tmp_path: Path, bad: object) -> None:
    path = write_json(tmp_path / "x.sarif", bad)
    with pytest.raises(ScanError) as exc:
        parse_report(path, load_json(path)[0], FORMAT_SARIF)
    assert "x.sarif" in str(exc.value)


def test_a_non_sarif_json_file_is_refused_with_how_to_get_sarif(tmp_path: Path) -> None:
    with pytest.raises(ScanError, match=r"not a SARIF file.*version.*2\.1\.0"):
        parse(tmp_path, {"results": []})


def test_hostile_rule_ids_and_uris_are_refused(tmp_path: Path) -> None:
    for run in (
        semgrep_run([semgrep_result(rule_id="r" * 300)]),
        semgrep_run([semgrep_result(rule_id="bad\nid")]),
        semgrep_run([semgrep_result(uri="a/" + "b" * 2000)]),
        semgrep_run([semgrep_result(uri="a\x00b.py")]),
    ):
        with pytest.raises(ScanError):
            parse(tmp_path, sarif(run))


def test_result_and_run_caps(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(parsers, "MAX_RESULTS", 3)
    many = [semgrep_result(line=n, snippet=f"s{n}()") for n in range(4)]
    with pytest.raises(ScanError, match="more than 3 results"):
        parse(tmp_path, sarif(semgrep_run(many)))
    monkeypatch.setattr(parsers, "MAX_RUNS", 1)
    with pytest.raises(ScanError, match="2 runs"):
        parse(tmp_path, sarif(semgrep_run(), semgrep_run()))


def test_findings_cap_applies_after_merging(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(parsers, "MAX_FINDINGS", 2)
    many = [semgrep_result(line=n, snippet=f"s{n}()") for n in range(3)]
    with pytest.raises(ScanError, match="limit 2"):
        parse(tmp_path, sarif(semgrep_run(many)))


def test_oversized_report_and_deep_nesting_are_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    big = write_json(tmp_path / "big.sarif", sarif(semgrep_run()))
    monkeypatch.setattr(parsers, "MAX_REPORT_BYTES", 100)
    with pytest.raises(ScanError, match="larger than 100 bytes"):
        load_json(big)
    monkeypatch.undo()
    deep = tmp_path / "deep.sarif"
    deep.write_text("[" * 200_000 + "]" * 200_000, encoding="utf-8")
    with pytest.raises(ScanError, match="nested too deeply"):
        load_json(deep)


def test_empty_tool_name_is_refused(tmp_path: Path) -> None:
    run = semgrep_run()
    run["tool"]["driver"]["name"] = " "
    with pytest.raises(ScanError, match=r"runs\[0\]: missing tool.driver.name"):
        parse(tmp_path, sarif(run))


def test_looks_like_sarif() -> None:
    assert looks_like_sarif(sarif(semgrep_run()))
    assert looks_like_sarif({"$schema": "https://x/sarif-schema-2.1.0.json", "runs": []})
    assert not looks_like_sarif({"runs": []})
    assert not looks_like_sarif({"version": "2.1.0"})
    assert not looks_like_sarif([])


# ---------------------------------------------------------------------------- end to end


@pytest.fixture
def env(tmp_path: Path) -> Env:
    from .helpers import sec_row

    return Env(tmp_path, '\n[scans]\nfail_on_severity = "high"\n', [sec_row("semgrep")])


def record(env: Env, data: object, *extra: str) -> int:
    report = write_json(env.reports / "semgrep.sarif", data)
    return env.rr("record", "--name", "semgrep", "--kind", "sast", "--report", str(report),
                  "--tool-version", "1.99.0", "--db-version", "rules-2026-11", *extra)


def test_sarif_is_detected_by_content_and_survives_a_round_trip(
    env: Env, capsys: pytest.CaptureFixture[str]
) -> None:
    assert record(env, sarif(semgrep_run())) == EXIT_OK  # no --tool, no --format
    out = capsys.readouterr()
    assert "Recorded scan 'semgrep' (sast, Semgrep OSS 1.99.0): 1 finding(s) [1 high]" in out.out
    saved = json.loads(env.record_file("semgrep").read_text())
    assert saved["report"]["format"] == "sarif"
    assert saved["schema_version"] == 1
    entry = saved["findings"][0]
    assert entry["rule"] == "python.lang.security.audit.sqli"
    assert entry["path"] == "server/src/app/db.py" and entry["tags"] == ["CWE-89"]
    loaded = load_record(env.record_file("semgrep"))
    assert loaded.findings[0].tags == ("CWE-89",)


def test_format_flag_and_a_tool_name_that_selects_another_parser(env: Env) -> None:
    assert record(env, sarif(semgrep_run()), "--format", "sarif", "--tool", "semgrep") == EXIT_OK
    # a bandit-named scan whose file is SARIF is read as SARIF, not refused as bad bandit JSON
    report = write_json(env.reports / "b.sarif", sarif(semgrep_run()))
    assert env.rr("record", "--name", "bandit", "--kind", "sast", "--tool", "bandit",
                  "--report", str(report)) == EXIT_OK
    assert json.loads(env.record_file("bandit").read_text())["report"]["format"] == "sarif"


def test_tool_name_that_differs_from_the_file_is_noted_not_refused(
    env: Env, capsys: pytest.CaptureFixture[str]
) -> None:
    assert record(env, sarif(semgrep_run()), "--tool", "opengrep") == EXIT_OK
    assert "SARIF file names 'Semgrep OSS'" in capsys.readouterr().err


def test_baseline_keeps_matching_after_an_unrelated_edit(env: Env) -> None:
    assert record(env, sarif(semgrep_run([semgrep_result(line=42)]))) == EXIT_OK
    assert env.rr("check") == EXIT_GATE_FAILURE
    assert env.rr("baseline", "--name", "semgrep", "--reason", "tracked", "--accepted-by", "T"
                  ) == EXIT_OK
    assert record(env, sarif(semgrep_run([semgrep_result(line=88)]))) == EXIT_OK  # lines moved
    assert env.rr("check") == EXIT_OK
    edited = semgrep_run([semgrep_result(snippet="    q = other(uid)")])
    assert record(env, sarif(edited)) == EXIT_OK
    assert env.rr("check") == EXIT_GATE_FAILURE  # the flagged code changed: a new finding


def test_execution_failure_is_reported_as_an_incomplete_scan(
    env: Env, capsys: pytest.CaptureFixture[str]
) -> None:
    failed = semgrep_run([], invocations=[{"executionSuccessful": False}])
    assert record(env, sarif(failed)) == EXIT_OK
    assert env.rr("check") == EXIT_GATE_FAILURE
    assert "scan-incomplete" in capsys.readouterr().out


def test_a_record_made_before_finding_details_existed_still_loads(env: Env) -> None:
    assert record(env, sarif(semgrep_run())) == EXIT_OK
    path = env.record_file("semgrep")
    data = json.loads(path.read_text())
    for entry in data["findings"]:
        for key in ("rule", "path", "tags"):
            entry.pop(key, None)
    path.write_text(json.dumps(data))
    assert load_record(path).findings[0].tags == ()
    assert env.rr("check") == EXIT_GATE_FAILURE  # same finding, same verdict


def test_bad_finding_details_in_a_record_are_refused(env: Env) -> None:
    assert record(env, sarif(semgrep_run())) == EXIT_OK
    path = env.record_file("semgrep")
    data = json.loads(path.read_text())
    data["findings"][0]["tags"] = "CWE-89"
    path.write_text(json.dumps(data))
    with pytest.raises(ScanError, match="tags"):
        load_record(path)
