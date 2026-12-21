"""An attribute on a struct-pattern field: the grammar cannot parse it, the analyzer repairs it
after a failed parse and says so (docs/how-it-scans.md, known gaps)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

pytest.importorskip("tree_sitter_rust", reason="install the rust extra: uv sync --extra rust")

from riskrated.cli import main as rr_main  # noqa: E402
from riskrated.decisions import analyzer_rust as ar  # noqa: E402
from riskrated.decisions import parsegaps  # noqa: E402
from riskrated.decisions.scan import scan_path  # noqa: E402
from riskrated.tracing.langs import _rust_rewrite as rw  # noqa: E402
from riskrated.tracing.plan import Untraceable  # noqa: E402

GAP = """\
fn first(a: bool, b: bool) -> bool {
    a || b
}

fn f(ev: Ev) -> bool {
    match ev {
        Ev::Job {
            id,
            #[cfg(windows)]
            handle,
            ..
        } => id > 0 && check(),
        _ => false,
    }
}

fn last(x: bool, y: bool) -> bool {
    if x && !y { true } else { false }
}
"""
# The same program with the attribute already blanked by hand: the parser reads it as it is.
CLEAN = GAP.replace("#[cfg(windows)]", " " * len("#[cfg(windows)]"))


def spans(source: str) -> list[tuple[str, object, str]]:
    return [(d.id, d.span, d.source_hash) for d in ar.extract(source, "ev.rs")]


def test_the_decision_after_the_attribute_is_found_at_its_real_line() -> None:
    with parsegaps.collect() as gaps:
        found = {d.id: d for d in ar.extract(GAP, "ev.rs")}
    job = found["ev.rs::f::1"]
    assert job.span.start_line == 12
    assert [c.text for c in job.conditions] == ["id > 0", "check()"]
    assert [(g.path, g.line, g.text) for g in gaps] == [("ev.rs", 9, "#[cfg(windows)]")]


def test_every_other_function_of_the_file_survives() -> None:
    ids = {d.id for d in ar.extract(GAP, "ev.rs")}
    assert ids == {"ev.rs::first::1", "ev.rs::f::1", "ev.rs::last::1"}


def test_blanking_keeps_every_offset_line_and_decision_hash() -> None:
    assert spans(GAP) == spans(CLEAN)
    data = GAP.encode()
    parser = ar._parser()
    failed = parser.parse(data).root_node
    line_starts = [0] + [i + 1 for i, b in enumerate(data) if b == 10]
    repaired = ar._repair_field_attributes(parser, data, line_starts, failed)
    assert repaired is not None
    blanked, _tree, attrs = repaired
    assert len(blanked) == len(data)
    newlines = [i for i, b in enumerate(data) if b == 10]
    assert [i for i, b in enumerate(blanked) if b == 10] == newlines
    (attr,) = attrs
    changed = [i for i in range(len(data)) if blanked[i] != data[i]]
    assert changed and all(attr.start <= i < attr.end for i in changed)
    assert data[attr.start : attr.end] == b"#[cfg(windows)]"


def test_a_multi_line_attribute_with_non_ascii_text_keeps_later_lines_in_place() -> None:
    src = (
        "fn f(ev: Ev) -> bool {\n"
        "    match ev {\n"
        '        Ev::Job { id, #[doc = "é€\n'
        'more"] handle, .. } => id > 0 && ok(),\n'
        "        _ => false,\n"
        "    }\n"
        "}\n"
        "fn g(a: bool, b: bool) -> bool { a && b }\n"
    )
    found = {d.id: d for d in ar.extract(src, "ev.rs")}
    assert found["ev.rs::f::1"].span.start_line == 4
    assert found["ev.rs::g::1"].span.start_line == 8


def test_stacked_and_several_attributes_are_all_reported_in_source_order() -> None:
    src = (
        "fn f(e: Ev) -> bool {\n"
        "    let Ev::Job { id, #[cfg(unix)] #[allow(unused)] h, .. } = e else { return false };\n"
        "    id > 0 && ok()\n"
        "}\n"
        "fn g(e: Ev) -> bool {\n"
        "    match e { Ev::A { #[cfg(a)] x, .. } if x && y() => true, _ => false }\n"
        "}\n"
    )
    with parsegaps.collect() as gaps:
        found = ar.extract(src, "ev.rs")
    assert {d.id for d in found} == {"ev.rs::f::1", "ev.rs::g::1"}
    assert [(g.line, g.text) for g in gaps] == [
        (2, "#[cfg(unix)]"),
        (2, "#[allow(unused)]"),
        (6, "#[cfg(a)]"),
    ]


def test_a_real_syntax_error_still_fails_the_file_with_the_original_message() -> None:
    broken = GAP.replace("=> id > 0 && check(),", "=> id > 0 && check(,")
    with pytest.raises(ar.ParseFailure) as err:
        ar.extract(broken, "ev.rs")
    assert "syntax error near line" in str(err.value) and "ev.rs" in str(err.value)
    with parsegaps.collect() as gaps, pytest.raises(ar.ParseFailure):
        ar.extract(broken, "ev.rs")
    assert gaps == []  # a failed file reports nothing: it is a failure, not a repair


def test_attributes_that_are_valid_where_they_stand_are_not_touched() -> None:
    src = (
        "struct S {\n    #[serde(rename = \"a\")] a: i32,\n    #[cfg(x)] b: i32,\n}\n"
        "enum E { #[cfg(y)] V, W }\n"
        'const T: &str = "{ #[cfg(z)] q, }"; // { #[cfg(w)] r, }\n'
        "fn g(a: bool, b: bool) -> bool { a && b }\n"
    )
    with parsegaps.collect() as gaps:
        assert [d.id for d in ar.extract(src, "ev.rs")] == ["ev.rs::g::1"]
    assert gaps == []


def test_look_alikes_do_not_hide_a_real_error_and_are_not_blanked_on_success() -> None:
    # `#[serde(x)] a: i32` looks like a field pattern; it is a struct field. The error is elsewhere.
    src = "struct S {\n    #[serde(x)] a: i32,\n}\nfn f( { }\n"
    with pytest.raises(ar.ParseFailure) as err:
        ar.extract(src, "ev.rs")
    assert "near line 4" in str(err.value)
    # A look-alike next to a real gap stays as written and the file is still read.
    mixed = GAP + "struct S {\n    #[serde(x)] a: i32,\n}\n"
    with parsegaps.collect() as gaps:
        assert "ev.rs::f::1" in {d.id for d in ar.extract(mixed, "ev.rs")}
    assert [g.line for g in gaps] == [9]


def test_the_summary_line_counts_attributes_and_files() -> None:
    gaps = [parsegaps.ParserGap("a.rs", 3, "#[x]"), parsegaps.ParserGap("a.rs", 9, "#[y]")]
    assert parsegaps.summary_line(gaps) == (
        "2 attributes stripped from struct patterns in 1 file (grammar gap)"
    )
    other = [*gaps, parsegaps.ParserGap("b.rs", 1, "#[z]")]
    assert parsegaps.summary_line(other) == (
        "3 attributes stripped from struct patterns in 2 files (grammar gap)"
    )
    assert parsegaps.summary_line(gaps[:1]) == (
        "1 attribute stripped from struct patterns in 1 file (grammar gap)"
    )
    assert parsegaps.summary_line([]) is None


def test_scan_path_collects_the_gaps_and_the_file_is_not_a_failure(tmp_path: Path) -> None:
    (tmp_path / "ev.rs").write_text(GAP, encoding="utf-8")
    (tmp_path / "ok.rs").write_text("fn k(a: bool, b: bool) -> bool { a && b }\n", encoding="utf-8")
    scan = scan_path(tmp_path, tmp_path, languages=["rust"])
    assert scan.failures == []
    assert [(g.path, g.line) for g in scan.parser_gaps] == [("ev.rs", 9)]
    assert len(scan.decisions) == 4


def test_the_scan_output_reports_each_attribute_and_the_total(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "ev.rs").write_text(GAP, encoding="utf-8")
    code = rr_main(["scan", "decisions", str(tmp_path), "--languages", "rust"])
    out = capsys.readouterr().out
    assert code == 0
    assert (
        "ev.rs:9: attribute #[cfg(windows)] removed before parsing (parser gap); "
        "the field is still read as part of the pattern"
    ) in out
    assert "1 attribute stripped from struct patterns in 1 file (grammar gap)" in out
    assert "3 compound decisions in 1 files" in out
    code = rr_main(["scan", "decisions", str(tmp_path), "--languages", "rust", "--summary"])
    summary = json.loads(capsys.readouterr().out)
    assert summary["parser_gaps"]["attributes"][0]["line"] == 9
    assert summary["parse_failures"] == []


def test_update_and_check_print_the_report_too(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "ev.rs").write_text(GAP, encoding="utf-8")
    args = ["--languages", "rust"]
    assert rr_main(["scan", "--update", str(tmp_path), "--reviewer", "tester", *args]) == 0
    assert "attribute #[cfg(windows)] removed before parsing" in capsys.readouterr().out
    assert rr_main(["scan", "--check", str(tmp_path), *args]) == 0
    assert "1 attribute stripped from struct patterns in 1 file" in capsys.readouterr().out


def test_the_tracer_refuses_a_file_it_could_only_read_with_the_attribute_blanked() -> None:
    found = ar.extract(GAP, "src/lib.rs")
    with pytest.raises(Untraceable) as err:
        rw._load(GAP, "src/lib.rs")
    assert "#[cfg(windows)]" in str(err.value) and "cannot be rewritten" in str(err.value)
    assert found  # the scan reads the file; only the rewrite refuses it
