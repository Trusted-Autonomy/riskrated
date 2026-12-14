"""The `// vv:` grammar: harness parity, fail-closed errors with line/column, lexing, Python."""

from __future__ import annotations

from pathlib import Path

from riskrated.vvtags import grammar as gm

# Spelled in pieces so that scanning this very file never sees a marker.
S = "// " + "vv:"
H = "# " + "vv:"


def rust(text: str) -> gm.ScanResult:
    return gm.scan_text(text, "x.rs", gm.RUST)


def ts(text: str) -> gm.ScanResult:
    return gm.scan_text(text, "x.test.ts", gm.TYPESCRIPT)


def py(text: str) -> gm.ScanResult:
    return gm.scan_text(text, "test_x.py", gm.PYTHON)


def ids(res: gm.ScanResult) -> list[str]:
    return [r.raw for t in res.tags for r in t.refs]


def codes(res: gm.ScanResult) -> list[str]:
    return [p.code for p in res.problems]


# ---- Rust: parity with the harness's tag scan --------------------------------------------------


def test_rust_attached_and_detached_match_the_harness_unit_test() -> None:
    src = (
        f"{S} P1\n#[test]\nfn a() {{}}\n{S} D8.S1, D2b\n// note\n#[tokio::test]\n"
        f"async fn b() {{}}\n{S} P12\nfn helper() {{}}\n{S} P19\nlet x = 1;\n"
        f"    s1 => [true, false] => true, {S} D8.S2\n{S} P7\n#[test]\nfn c(x in 0..3u8) {{}}\n"
    )
    res = rust(src)
    assert ids(res) == ["P1", "D8.S1", "D2b", "D8.S2", "P7"]
    detached = [p.line for p in res.problems if p.code == gm.DETACHED]
    assert detached == [8, 10]
    by_line = {t.line: t for t in res.tags}
    assert by_line[1].attached.name == "a"
    assert by_line[4].attached.name == "b"
    assert by_line[12].attached.kind == "row" and by_line[12].attached.name == "s1"
    assert by_line[12].row == gm.RowLiteral("s1", (True, False), True)
    assert by_line[13].attached.name == "c"


def test_rust_test_name_prefix_and_pub_fn_attach_without_attribute() -> None:
    res = rust(f"{S} D1\nfn test_something() {{}}\n{S} D2\npub fn helper() {{}}\n")
    assert ids(res) == ["D1"]
    assert [p.line for p in res.problems if p.code == gm.DETACHED] == [3]


def test_rust_attached_through_blank_lines_comments_and_attributes() -> None:
    src = f"{S} D1\n\n// why\n#[ignore]\n#[test]\n\nfn t() {{}}\n"
    assert ids(rust(src)) == ["D1"]


def test_typescript_attaches_to_it_test_and_each() -> None:
    src = (
        f"{S} P7.read\nit('x', () => {{}});\n{S} D1\ntest('y', () => {{}});\n"
        f"{S} D2\nit.each([1])('z', f);\n"
    )
    res = ts(src)
    assert ids(res) == ["P7.read", "D1", "D2"]
    assert res.tags[0].attached.name == "it"
    assert res.tags[1].attached.name == "test"
    assert res.tags[0].language == gm.TYPESCRIPT


def test_typescript_tag_before_a_describe_is_detached() -> None:
    res = ts(f"{S} D1\ndescribe('x', () => {{}});\n")
    assert res.tags == [] and codes(res) == [gm.DETACHED]


def test_tag_line_and_column_are_one_based_and_point_at_the_marker_and_the_id() -> None:
    res = rust(f"    {S} D8.S1,  D2b\n#[test]\nfn t() {{}}\n")
    (tag,) = res.tags
    assert (tag.line, tag.col) == (1, 5)
    assert [(r.raw, r.col) for r in tag.refs] == [("D8.S1", 12), ("D2b", 20)]


def test_tag_trailing_a_row_line_after_code() -> None:
    res = rust(f"    u_only => [true, false, false] => true, {S} D1.C6.T1\n")
    (tag,) = res.tags
    assert tag.row == gm.RowLiteral("u_only", (True, False, False), True)
    assert tag.col == 45


# ---- fail closed ----------------------------------------------------------------------------


def test_near_miss_markers_are_errors_where_the_harness_is_silent() -> None:
    for bad in ("//vv: D1", "// vv : D1", "// VV: D1", "//  vv: D1"):
        res = rust(f"{bad}\n#[test]\nfn t() {{}}\n")
        assert codes(res) == [gm.NEAR_MISS], bad
        assert res.tags == []
        (p,) = res.problems
        assert (p.line, p.col, p.severity) == (1, 1, "error")


def test_near_miss_column_inside_a_trailing_comment() -> None:
    res = rust("let x = 1; //vv: D1\n")
    (p,) = res.problems
    assert (p.code, p.line, p.col) == (gm.NEAR_MISS, 1, 12)


def test_empty_tag_empty_item_and_malformed_id_carry_columns() -> None:
    res = rust(f"{S}\n#[test]\nfn a() {{}}\n")
    assert [(p.code, p.line, p.col) for p in res.problems] == [(gm.EMPTY_TAG, 1, 7)]
    res = rust(f"{S} D1,,D2\n#[test]\nfn a() {{}}\n")
    assert [(p.code, p.col) for p in res.problems] == [(gm.EMPTY_ITEM, 11)]
    assert ids(res) == ["D1", "D2"]
    res = rust(f"{S} D1, not an id, D2\n#[test]\nfn a() {{}}\n")
    (p,) = res.problems
    assert (p.code, p.line, p.col) == (gm.MALFORMED_ID, 1, 12)
    assert "not an id" in p.message


def test_trailing_comma_is_an_empty_item() -> None:
    res = rust(f"{S} D1,\n#[test]\nfn a() {{}}\n")
    assert codes(res) == [gm.EMPTY_ITEM]


def test_unknown_native_prefix_and_lowercase_ids_are_malformed() -> None:
    res = rust(f"{S} foo:bar, d8, P, D8.1x\n#[test]\nfn a() {{}}\n")
    assert codes(res) == [gm.MALFORMED_ID] * 4
    assert res.tags == []


def test_duplicate_id_in_one_tag() -> None:
    res = rust(f"{S} D1, D1\n#[test]\nfn a() {{}}\n")
    assert codes(res) == [gm.DUPLICATE_IN_TAG]
    assert ids(res) == ["D1"]


def test_native_ids_parse_into_kinds_pins_and_vectors() -> None:
    res = rust(
        f"{S} row:R-001, req:REQ-7, dec:pkg/session.py::validate::1@0123abcd#v3, D8\n"
        "#[test]\nfn a() {}\n"
    )
    assert res.problems == []
    row, req, dec, harness = res.tags[0].refs
    assert (row.kind, row.name) == (gm.KIND_ROW, "R-001")
    assert (req.kind, req.name) == (gm.KIND_REQ, "REQ-7")
    assert dec.kind == gm.KIND_DEC and dec.pin == "0123abcd" and dec.vector == "v3"
    assert dec.name == "pkg/session.py::validate::1"
    assert harness.kind == gm.KIND_HARNESS


def test_decision_pin_must_be_8_to_64_hex_digits() -> None:
    res = rust(f"{S} dec:X@abc\n#[test]\nfn a() {{}}\n")
    assert codes(res) == [gm.MALFORMED_ID]


# ---- lexing ---------------------------------------------------------------------------------


def test_marker_inside_a_string_is_an_error_not_counted() -> None:
    src = f'let s = "{S} D1";\n#[test]\nfn a() {{}}\n'
    res = rust(src)
    assert res.tags == []
    (p,) = res.problems
    assert (p.code, p.severity, p.line, p.col) == (gm.IGNORED_MARKER, "error", 1, 10)


def test_marker_inside_raw_string_block_comment_and_template_literal() -> None:
    raw = f'let s = r#"\n{S} D1\n"#;\n'
    assert codes(rust(raw)) == [gm.IGNORED_MARKER]
    block = f"/* {S} D1 */\n/* /* nested */ {S} D2 */\n"
    assert codes(rust(block)) == [gm.IGNORED_MARKER, gm.IGNORED_MARKER]
    tmpl = f"const s = `a ${{ f({{x: 1}}) }} {S} D1`;\n"
    assert codes(ts(tmpl)) == [gm.IGNORED_MARKER]


def test_comment_after_a_lifetime_and_a_char_literal_is_still_a_comment() -> None:
    src = f"fn f<'a>(x: &'a str) -> char {{ 'x' }} {S} D1\n"
    res = rust(f"{src}")
    # detached (no test follows) but it *was* read as a comment, i.e. not ignored-marker
    assert gm.IGNORED_MARKER not in codes(res)
    assert codes(res) == [gm.DETACHED]


def test_template_literal_expression_can_contain_a_real_comment() -> None:
    src = f"const s = `${{ x }}`; {S} D1\nit('a', f);\n"
    res = ts(src)
    assert ids(res) == ["D1"]  # the next non-blank line starts with `it(`: attached
    assert res.problems == []


def test_crlf_line_endings() -> None:
    res = rust(f"{S} D1\r\n#[test]\r\nfn a() {{}}\r\n")
    assert ids(res) == ["D1"] and res.problems == []


def test_unicode_before_the_marker_counts_columns_in_characters() -> None:
    res = rust(f"let é = 1; {S} D1\n#[test]\nfn a() {{}}\n")
    (tag,) = res.tags
    assert tag.col == 12


# ---- Python ---------------------------------------------------------------------------------


def test_python_attaches_to_test_functions_decorated_or_not() -> None:
    src = (
        f"{H} D1\ndef test_a():\n    pass\n\n"
        f"{H} D2\n@pytest.mark.slow\ndef test_b():\n    pass\n\n"
        f"{H} D3\n\ndef helper():\n    pass\n"
    )
    res = py(src)
    assert ids(res) == ["D1", "D2"]
    assert [t.attached.qualname for t in res.tags] == ["test_a", "test_b"]
    assert [(p.code, p.line, p.col) for p in res.problems] == [(gm.DETACHED, 10, 1)]


def test_python_class_methods_and_trailing_comment_on_the_def_line() -> None:
    src = f"class TestX:\n    def test_m(self):  {H} D1\n        pass\n"
    res = py(src)
    assert ids(res) == ["D1"]
    assert res.tags[0].attached.qualname == "TestX.test_m"
    assert res.tags[0].col == 24


def test_python_class_level_tag_and_pytest_param_row() -> None:
    src = (
        f"{H} D1\nclass TestY:\n    pass\n\n"
        "@pytest.mark.parametrize('a', [\n"
        f"    pytest.param(1, id='x'),  {H} D2\n"
        "])\ndef test_p(a):\n    pass\n"
    )
    res = py(src)
    assert ids(res) == ["D1", "D2"]
    assert res.tags[0].attached.kind == "class"
    assert res.tags[1].attached.qualname == "test_p"  # inside the decorator of a test


def test_python_marker_in_string_or_docstring_is_an_error() -> None:
    src = f'def test_a():\n    """{H} D1"""\n    s = "{H} D2"\n'
    res = py(src)
    assert res.tags == []
    assert [(p.code, p.severity, p.line) for p in res.problems] == [
        (gm.IGNORED_MARKER, "error", 2),
        (gm.IGNORED_MARKER, "error", 3),
    ]


def test_python_near_miss_and_malformed() -> None:
    res = py(f"#vv: D1\n{H} oops!\ndef test_a():\n    pass\n")
    assert [(p.code, p.line, p.col) for p in res.problems] == [
        (gm.NEAR_MISS, 1, 1),
        (gm.MALFORMED_ID, 2, 7),
    ]


def test_python_that_does_not_parse_is_an_error() -> None:
    res = py(f"{H} D1\ndef test_a(:\n")
    assert res.tags == []
    (p,) = res.problems
    assert p.code == gm.UNPARSEABLE and p.line == 2


def test_slash_marker_in_a_python_file_is_not_a_tag() -> None:
    res = py(f"# {S} D1\ndef test_a():\n    pass\n")
    assert res.tags == []
    assert codes(res) == []


# ---- files ----------------------------------------------------------------------------------


def test_discover_files_skips_build_dirs_and_respects_languages(tmp_path: Path) -> None:
    for rel in ("a/x.rs", "a/target/y.rs", "a/node_modules/z.ts", "b/t.py", "b/u.txt", "w/m.tsx"):
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("", encoding="utf-8")
    found = gm.discover_files(tmp_path, ("a", "b", "w"), gm.LANGUAGES, frozenset())
    assert found == [("a/x.rs", "rust"), ("b/t.py", "python"), ("w/m.tsx", "typescript")]
    only = gm.discover_files(tmp_path, ("a", "b", "w"), (gm.RUST,), frozenset({"w"}))
    assert only == [("a/x.rs", "rust")]


def test_unreadable_file_is_an_error(tmp_path: Path) -> None:
    (tmp_path / "bad.rs").write_bytes(b"\xff\xfe")
    res = gm.scan_file(tmp_path, "bad.rs", gm.RUST)
    assert codes(res) == [gm.UNREADABLE]
