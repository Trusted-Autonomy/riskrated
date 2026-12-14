"""Regression tests for the independent review of `rr vv` (blockers 1-5, should-fix items)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from riskrated.decisions import analyzer_python as ap
from riskrated.decisions.engine import Config, analyze_decision
from riskrated.decisions.lockfile import build_lock, dumps
from riskrated.vvtags import exchange as ex
from riskrated.vvtags import grammar as gm
from riskrated.vvtags.catalogue import harness_scan_tags, parse_lines
from riskrated.vvtags.cli import main as vv_main
from tests.vvtags.conftest import Build

S = "// " + "vv:"
H = "# " + "vv:"


def rust(text: str) -> gm.ScanResult:
    return gm.scan_text(text, "x.rs", gm.RUST)


def ts(text: str) -> gm.ScanResult:
    return gm.scan_text(text, "x.test.ts", gm.TYPESCRIPT)


def py(text: str) -> gm.ScanResult:
    return gm.scan_text(text, "test_x.py", gm.PYTHON)


def problems(res: gm.ScanResult) -> list[tuple[str, str]]:
    return [(p.code, p.severity) for p in res.problems]


# ---- B3: ignored-marker is an error (the reviewer's four cases) ------------------------------

TEST_FN = "#[test]\nfn t() {}\n"


@pytest.mark.parametrize(
    "src",
    [
        f'let s = "{S} P1\\";";\n{TEST_FN}',  # string marker, escaped quote after it
        f"/* {S} P1 */\n{TEST_FN}",  # block comment
        f'let s = r#"\n{S} P1\n"#;\n{TEST_FN}',  # raw string
        f"/*\n{S} P1 */\n{TEST_FN}",  # block-comment line followed by */
    ],
)
def test_marker_that_the_harness_would_read_but_rustc_does_not_is_an_error(src: str) -> None:
    res = rust(src)
    assert res.tags == []
    assert problems(res) == [(gm.IGNORED_MARKER, "error")]


def test_ignored_marker_fails_scan_and_check(
    project: Build, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = project(f'def test_a():\n    s = "{H} row:FIN-01"\n')
    assert vv_main(["scan", "--config", str(cfg)]) == 1
    assert vv_main(["check", "--config", str(cfg)]) == 1
    assert "ignored-marker" in capsys.readouterr().out


# ---- B4: an explicit --config that does not exist exits 2 -----------------------------------


@pytest.mark.parametrize("cmd", ["scan", "check"])
def test_missing_explicit_config_exits_2(
    cmd: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert vv_main([cmd, "--config", str(tmp_path / "nope.toml"), "--root", str(tmp_path)]) == 2
    assert "no such file" in capsys.readouterr().err


def test_missing_explicit_config_exits_2_for_compare(tmp_path: Path) -> None:
    rc = vv_main(["compare", "h.json", "--config", str(tmp_path / "nope.toml"), "--lock", "l"])
    assert rc == 2


# ---- B5: trace parity -------------------------------------------------------------------------


def test_catalogue_lines_split_like_rust_lines() -> None:
    assert parse_lines("D1.T1\u2028D9.T1\nP2.read\x0cP2.write\r\n\x1cP2\n") == {
        "D1.T1\u2028D9.T1",
        "P2.read\x0cP2.write",
        "\x1cP2",
    }


def _trace_inputs(tmp_path: Path, plan: str) -> list[str]:
    (tmp_path / "vv").mkdir()
    (tmp_path / "src").mkdir()
    (tmp_path / "spec.md").write_text("## x\n- **P1** one\n- **P2** two\n**D1** dec\n")
    (tmp_path / "vv" / "plan-ids.txt").write_text(plan, encoding="utf-8")
    (tmp_path / "vv" / "trace-scope.txt").write_text("P1\n")
    (tmp_path / "src" / "a.rs").write_text(f"{S} P1\n#[test]\nfn t() {{}}\n")
    return [
        "trace",
        "--spec", str(tmp_path / "spec.md"),
        "--plan-ids", str(tmp_path / "vv" / "plan-ids.txt"),
        "--scope", str(tmp_path / "vv" / "trace-scope.txt"),
        "--root", str(tmp_path / "src"),
    ]  # fmt: skip


def test_trace_reports_unknown_parent_on_stdout_with_the_harness_text(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    args = _trace_inputs(tmp_path, "D1.T1\u2028D9.T1\nP2.read\x0cP2.write\n\x1cP2.a\nD1.ok\n")
    plan = tmp_path / "vv" / "plan-ids.txt"
    assert vv_main(args) == 1
    cap = capsys.readouterr()
    tail = f": listed in {plan} but its parent id is not defined"
    assert cap.out.split("\n")[:-1] == [
        f"UNKNOWN-PARENT \x1cP2.a{tail}",
        f"UNKNOWN-PARENT D1.T1\u2028D9.T1{tail}",
        f"UNKNOWN-PARENT P2.read\x0cP2.write{tail}",
    ]
    assert cap.err == ""


def test_trace_non_utf8_plan_file_is_an_empty_one_and_a_bad_spec_exits_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    args = _trace_inputs(tmp_path, "")
    (tmp_path / "vv" / "plan-ids.txt").write_bytes(b"\xff\xfe")
    assert vv_main(args) == 0  # unreadable plan file = no plan ids, as in the harness
    capsys.readouterr()
    (tmp_path / "spec.md").write_bytes(b"\xff\xfe")
    assert vv_main(args) == 2


def test_trace_ids_are_trimmed_like_rust_trim() -> None:
    ids, _ = harness_scan_tags(f"{S} \x1cP2\n#[test]\nfn t() {{}}\n")
    assert ids == {"\x1cP2"}  # Rust's trim keeps U+001C; Python's strip() would not


# ---- B1: the caveats are in every output format of check and compare -------------------------

CAVEATS = (
    "counts as independent only if the harness tables were written by someone other than the "
    "author",
    "Analyzer extraction errors are invisible to this comparison",
)


def _lock_and_harness(tmp_path: Path, conds: list[str], bits: str, rows: list[tuple[Any, bool]]):
    src = "def d(p, q):\n    if p and not q:\n        return 1\n    return 0\n"
    (decision,) = ap.extract(src, "m.py")
    lock = tmp_path / "lock.json"
    lock.write_text(dumps(build_lock([analyze_decision(decision)], Config(), [])), "utf-8")
    doc = {
        "format": ex.FORMAT,
        "emitter": {"name": "hand-emitted"},
        "decisions": [
            {
                "id": "h1",
                "conditions": conds,
                "truth_table": bits,
                "rows": [
                    {"label": f"R{i}", "values": list(v), "expected": e}
                    for i, (v, e) in enumerate(rows)
                ],
                "riskrated": {"decision": "m.py::d::1"},
            }
        ],
    }
    harness = tmp_path / "h.json"
    harness.write_text(json.dumps(doc), "utf-8")
    return lock, harness


RIGHT = [((True, False), True), ((False, False), False), ((True, True), False)]  # p and not q
WRONG = [((True, True), True), ((False, True), False), ((True, False), False)]  # p and q


def _compare(tmp_path: Path, harness: Path, lock: Path, fmt: str) -> str:
    out = tmp_path / f"out.{fmt}"
    args = ["compare", str(harness), "--lock", str(lock), "--root", str(tmp_path)]
    vv_main([*args, "--format", fmt, "--out", str(out)])
    return out.read_text()


@pytest.mark.parametrize("fmt", ["text", "json", "md"])
def test_compare_carries_the_caveats_in_every_format(tmp_path: Path, fmt: str) -> None:
    lock, harness = _lock_and_harness(tmp_path, ["p", "q"], "0100", RIGHT)
    text = _compare(tmp_path, harness, lock, fmt)
    for caveat in CAVEATS:
        assert caveat in text
    if fmt == "json":
        assert json.loads(text)["notice"]
        assert "hand-emitted" in text
    elif fmt == "text":
        assert "hand-emitted" in text


@pytest.mark.parametrize("fmt", ["text", "json", "md"])
def test_check_carries_the_caveats_in_every_format(
    project: Build, tmp_path: Path, fmt: str
) -> None:
    cfg = project()
    out = tmp_path / f"c.{fmt}"
    assert vv_main(["check", "--config", str(cfg), "--format", fmt, "--out", str(out)]) == 0
    text = out.read_text()
    for caveat in CAVEATS:
        assert caveat in text


# ---- B2: polarity ------------------------------------------------------------------------------


def _by_code(report: dict[str, Any]) -> dict[str, str]:
    (d,) = report["decisions"]
    return {f["code"]: f["severity"] for f in d["findings"]}


def test_polarity_verified_by_name_agrees_without_a_warning(tmp_path: Path) -> None:
    lock, harness = _lock_and_harness(tmp_path, ["p", "q"], "0100", RIGHT)
    report = json.loads(_compare(tmp_path, harness, lock, "json"))
    assert report["decisions"][0]["status"] == "agree-with-notes"
    codes = _by_code(report)
    assert codes["polarity-verified"] == "info"
    assert not {c for c in codes if c.startswith("polarity-") and codes[c] != "info"}


def test_wrong_polarity_table_with_the_atom_named_is_a_disagreement(tmp_path: Path) -> None:
    """`p and not q` in the lock, `p && q` in the harness: the tables agree only if the harness's
    `q` is read as `not q`. That must not come back as an agreement."""
    lock, harness = _lock_and_harness(tmp_path, ["p", "q"], "0001", WRONG)
    report = json.loads(_compare(tmp_path, harness, lock, "json"))
    assert report["decisions"][0]["status"] == "disagree"
    assert _by_code(report)["polarity-conflict"] == "error"
    assert vv_main(["compare", str(harness), "--lock", str(lock), "--root", str(tmp_path)]) == 1


@pytest.mark.parametrize(("bits", "rows"), [("0100", RIGHT), ("0001", WRONG)])
def test_polarity_that_names_cannot_verify_is_a_warning(
    tmp_path: Path, bits: str, rows: list[tuple[Any, bool]]
) -> None:
    lock, harness = _lock_and_harness(tmp_path, ["a", "b"], bits, rows)
    report = json.loads(_compare(tmp_path, harness, lock, "json"))
    assert _by_code(report)["polarity-unverified"] == "warn"


# ---- S1/S2: exchange document validation ------------------------------------------------------


def test_harness_json_rejects_duplicate_keys_and_duplicate_row_labels() -> None:
    doc = f'{{"format": "{ex.FORMAT}", "decisions": [], "decisions": []}}'
    with pytest.raises(ex.ExchangeError, match="duplicate JSON key"):
        ex.loads_harness(doc)
    row = {"label": "R", "values": [True], "expected": True}
    good = {
        "format": ex.FORMAT,
        "decisions": [{"id": "x", "conditions": ["a"], "truth_table": "01", "rows": [row, row]}],
    }
    with pytest.raises(ex.ExchangeError, match="duplicate row label"):
        ex.loads_harness(json.dumps(good))


# ---- S2: harness ids that resolve against nothing ---------------------------------------------


def test_bogus_harness_id_without_a_spec_warns_once(tmp_path: Path) -> None:
    from riskrated.vvtags.check import load_inputs, run_check

    (tmp_path / "a.rs").write_text(f"{S} D99.INVENTED\n#[test]\nfn t() {{}}\n", encoding="utf-8")
    res = run_check(load_inputs(None, tmp_path, {"roots": (".",)}, reach=False))
    assert [(f.code, f.severity) for f in res.findings].count(
        ("harness-ids-unchecked", "warn")
    ) == 1


# ---- S2: Python tags on tests pytest would not collect -----------------------------------------


@pytest.mark.parametrize(
    "src",
    [
        f"class Helper:\n    {H} row:X\n    def test_a(self):\n        pass\n",  # not a Test* class
        f"def test_outer():\n    {H} row:X\n    def test_inner():\n        pass\n",  # nested
    ],
)
def test_python_tag_on_an_uncollected_test_is_an_error(src: str) -> None:
    res = py(src)
    assert res.tags == []
    assert problems(res) == [(gm.UNCOLLECTED, "error")]


def test_python_tag_on_a_skipped_test_is_an_error() -> None:
    res = py(f'{H} row:X\n@pytest.mark.skip(reason="r")\ndef test_a():\n    pass\n')
    assert res.tags == []
    assert problems(res) == [(gm.SKIPPED, "error")]


def test_python_pytest_param_row_must_belong_to_a_collected_test() -> None:
    loose = py(f"CASES = [\n    pytest.param(1),  {H} row:X\n]\n")
    assert loose.tags == [] and problems(loose) == [(gm.DETACHED, "error")]
    tied = py(
        f"CASES = [\n    pytest.param(1),  {H} row:X\n]\n\n\n"
        '@pytest.mark.parametrize("x", CASES)\ndef test_a(x):\n    pass\n'
    )
    assert problems(tied) == []
    assert [t.attached.kind for t in tied.tags] == ["row"]


def test_python_class_level_tag_on_a_unittest_testcase_not_named_test() -> None:
    res = py(f"{H} row:X\nclass Shop(unittest.TestCase):\n    def test_a(self):\n        pass\n")
    assert problems(res) == []
    assert [(t.attached.kind, t.attached.name) for t in res.tags] == [("class", "Shop")]


def test_python_file_with_a_utf8_bom_scans(tmp_path: Path) -> None:
    (tmp_path / "test_a.py").write_bytes(
        b"\xef\xbb\xbf" + f"{H} row:X\ndef test_a():\n    pass\n".encode()
    )
    res = gm.scan_file(tmp_path, "test_a.py", gm.PYTHON)
    assert res.problems == [] and len(res.tags) == 1


# ---- S2: TypeScript regex literals and the Rust-exact trim -------------------------------------


def test_typescript_quote_inside_a_regex_literal_is_not_a_string() -> None:
    res = ts(f"const re = /'/g; {S} row:X\nit('works', () => {{}});\n")
    assert problems(res) == []
    assert len(res.tags) == 1
    res = ts("const half = total / 2; const s = 'a'; // plain comment\n")
    assert res.problems == [] and res.tags == []


def test_id_with_a_leading_control_char_is_malformed_not_stripped() -> None:
    res = rust(f"{S} \x1cP2\n{TEST_FN}")
    assert [p.code for p in res.problems] == [gm.MALFORMED_ID]
