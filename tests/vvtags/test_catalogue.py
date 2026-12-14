"""The catalogue ports the Rust workspace harness's trace module; these are its Rust unit tests."""

from __future__ import annotations

from riskrated.vvtags.catalogue import (
    ancestors,
    check_ids,
    covered,
    defined_ids,
    harness_scan_tags,
    parent,
    parse_lines,
    spec_ids,
)

MARK = "// " + "vv:"  # (kept split so a scanner never reads this file's own marker)

SPEC = """\
### Invariants
- **P1, role at sign time.** text
- **P12, untrusted text inert.** text

### MC/DC requirements
**D1, record intent** = C1 and C2.
Tests: 9 tests. **D2b, apply update** = row exists.
**D1.C6, waiting set** = U or R.
**D8, self-approval permitted** = R and L.
| Test | R | L |
| --- | --- | --- |
| S1 | T | T |
| S2 | T | F |

## Shared QA harness
| X1 | not a row of any decision |
"""


def tag(ids: str) -> str:
    return f"{MARK} {ids}"


def tagged_test(ids: str) -> str:
    return f"{tag(ids)}\n#[test]\nfn t() {{}}\n"


def test_extracts_invariants_decisions_and_rows() -> None:
    assert spec_ids(SPEC) == {"P1", "P12", "D1", "D2b", "D1.C6", "D8", "D8.S1", "D8.S2"}


def test_counts_only_tags_attached_to_tests() -> None:
    src = (
        f"{tag('P1')}\n#[test]\nfn a() {{}}\n{tag('D8.S1, D2b')}\n// note\n#[tokio::test]\n"
        f"async fn b() {{}}\n{tag('P12')}\nfn helper() {{}}\n{tag('P19')}\nlet x = 1;\n"
        f"    s1 => [true, false] => true, {tag('D8.S2')}\n{tag('P7')}\n#[test]\n"
        "fn c(x in 0..3u8) {}\n"
    )
    ids, detached = harness_scan_tags(src)
    assert ids == {"P1", "D8.S1", "D2b", "D8.S2", "P7"}
    assert detached == [8, 10]


def test_plan_ids_need_a_defined_parent_and_tags_cover_ancestors() -> None:
    spec = spec_ids(SPEC)
    plan = parse_lines("D1.T0\nD1.C6.T1\nP1.read\nD99.T0 # no such decision\n")
    _defined, bad = defined_ids(spec, plan)
    assert bad == ["D99.T0"]
    plan = parse_lines("D1.T0\nD1.C6.T1\nP1.read\nP1.sign\n")
    defined, bad = defined_ids(spec, plan)
    assert bad == []
    tagged, _ = harness_scan_tags(tagged_test("D1.C6.T1, P1.read"))
    scope = parse_lines("P1\nP1.read\nP1.sign\nD1.C6\nD1\n")
    report = check_ids(defined, scope, tagged)
    # P1 is covered through P1.read, P1.sign is an open obligation
    assert report.uncovered == {"P1.sign"}
    assert not report.dead and not report.unknown_scope


def test_reports_uncovered_dead_and_unknown_scope() -> None:
    spec = spec_ids(SPEC)
    scope = parse_lines("P1\nD8.S1 # row\nD99\n")
    tagged, _ = harness_scan_tags(tagged_test("P1, P77"))
    report = check_ids(spec, scope, tagged)
    assert report.uncovered == {"D8.S1", "D99"}
    assert report.dead == {"P77"}
    assert report.unknown_scope == {"D99"}
    assert not report.is_clean()


def test_parent_ancestors_covered() -> None:
    assert parent("D1.C6.T1") == "D1.C6"
    assert parent("D1") is None
    assert ancestors("D1.C6.T1") == ["D1.C6", "D1"]
    assert covered({"D1.C6.T1"}) == {"D1.C6.T1", "D1.C6", "D1"}


def test_harness_scan_is_naive_on_purpose() -> None:
    """The harness accepts free text and string-embedded markers; riskrated's strict scanner
    (test_grammar) does not. This is the documented difference."""
    src = f'let s = "{MARK} NOT-AN-ID";\n#[test]\nfn x() {{}}\n'
    ids, detached = harness_scan_tags(src)
    assert ids == {'NOT-AN-ID";'}
    assert detached == []
