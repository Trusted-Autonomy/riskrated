"""The deterministic checks groom runs before any question: callers, test code, docs hits,
snippets and duplicate clusters. Plain code over an invented tree."""

from __future__ import annotations

from pathlib import Path

from riskrated.draft import groom_features as gf

from .groom_fixtures import line_of, proposal, write_tree


def cand(pid: str, quotes: list[tuple[str, str]], **kw: object) -> gf.Candidate:
    return gf.candidates_from({"proposals": [proposal(pid, quotes=quotes, **kw)]})[0]  # type: ignore[arg-type]


def callers(tree: gf.SourceTree, c: gf.Candidate) -> gf.CallerResult:
    defs, unresolved = gf.cited_definitions(tree, c.quotes)
    names = {d.name for d in defs}
    return gf.callers_for(defs, unresolved, gf.CallerIndex(tree, names))


def test_a_function_named_nowhere_else_outside_tests_gets_no_callers(tmp_path: Path) -> None:
    tree = gf.SourceTree(write_tree(tmp_path))
    c = cand("DR-1", [("src/ledger.rs", "book.rows.clear();")])
    res = callers(tree, c)
    assert [d.name for d in res.defs] == ["orphan_rebuild"]
    assert res.flag is True  # its only other mention is inside the test module
    assert res.counts == {"orphan_rebuild": 0}


def test_a_function_called_from_another_file_has_callers(tmp_path: Path) -> None:
    tree = gf.SourceTree(write_tree(tmp_path))
    res = callers(tree, cand("DR-1", [("src/ledger.rs", "book.rows.push(amount);")]))
    assert res.flag is False
    assert res.counts["post_entry"] == 1
    main_line = line_of("src/main.rs", "post_entry")
    assert res.names_checked["post_entry"] == [f"src/main.rs:{main_line}"]


def test_a_python_function_is_found_by_its_def_line(tmp_path: Path) -> None:
    tree = gf.SourceTree(write_tree(tmp_path))
    res = callers(tree, cand("DR-1", [("src/gate.py", 'return value == "x"')]))
    assert [d.name for d in res.defs] == ["check_token"] and res.flag is False


def test_a_line_outside_any_definition_is_not_checked_rather_than_guessed(tmp_path: Path) -> None:
    root = write_tree(tmp_path)
    (root / "src/consts.py").write_text("LIMIT = 5\n\n\ndef f():\n    return 1\n", encoding="utf-8")
    tree = gf.SourceTree(root)
    c = gf.Candidate("DR-9", "SEC", "t", "m", "d", "I3", (gf.Quote("src/consts.py", 1, "LIMIT"),))
    res = callers(tree, c)
    assert res.flag is False and res.unresolved  # never `no_callers` for code we could not place


def test_cited_test_code_is_test_only_and_is_not_flagged_for_callers(tmp_path: Path) -> None:
    tree = gf.SourceTree(write_tree(tmp_path))
    c = cand("DR-1", [("src/ledger.rs", "book.rows.push(1);")])
    only, places = gf.test_only_for(tree, c.quotes)
    assert only is True and places == [f"src/ledger.rs:{line_of('src/ledger.rs', 'push(1)')}"]
    res = callers(tree, c)
    assert res.flag is False and any("test code" in u for u in res.unresolved)


def test_mixed_citations_are_not_test_only(tmp_path: Path) -> None:
    tree = gf.SourceTree(write_tree(tmp_path))
    c = cand("DR-1", [("src/ledger.rs", "book.rows.push(1);"),
                      ("src/ledger.rs", "book.rows.push(amount);")])
    only, places = gf.test_only_for(tree, c.quotes)
    assert only is False and len(places) == 1


def test_an_intent_comment_near_the_cited_code_is_found(tmp_path: Path) -> None:
    root = write_tree(tmp_path)
    tree = gf.SourceTree(root)
    c = cand("DR-1", [("src/ledger.rs", "n * 1000")], symbol="burst_limit")
    defs, _ = gf.cited_definitions(tree, c.quotes)
    hits = gf.intent_for(tree, gf.DocIntentIndex(tree), c.quotes, defs, c.symbols)
    kinds = {(h.kind, h.phrase) for h in hits}
    assert ("comment", "deliberate") in kinds
    assert ("doc", "intentional") in kinds  # docs/design.md names burst_limit


def test_a_generic_word_does_not_tie_a_doc_line_to_a_candidate(tmp_path: Path) -> None:
    root = write_tree(tmp_path)
    (root / "docs/other.md").write_text(
        "The server is deliberate about its config and its ledger.\n", encoding="utf-8")
    tree = gf.SourceTree(root)
    c = cand("DR-1", [("src/ledger.rs", "book.rows.push(amount);")])
    defs, _ = gf.cited_definitions(tree, c.quotes)
    hits = gf.intent_for(tree, gf.DocIntentIndex(tree), c.quotes, defs, ())
    assert [h for h in hits if h.path == "docs/other.md"] == []  # "ledger" is too generic


def test_the_snippet_shrinks_its_window_before_it_cuts_a_cited_line(tmp_path: Path) -> None:
    tree = gf.SourceTree(write_tree(tmp_path))
    c = cand("DR-1", [("src/ledger.rs", "book.rows.push(amount);")])
    roomy = gf.build_snippet(tree, c.quotes, context_lines=6, max_chars=4000)
    tight = gf.build_snippet(tree, c.quotes, context_lines=6, max_chars=200)
    assert not roomy.truncated and roomy.window == 6
    assert "book.rows.push(amount);" in tight.text
    assert tight.window < roomy.window
    assert len(tight.text) < len(roomy.text)


def test_a_cited_line_that_cannot_fit_marks_the_snippet_truncated(tmp_path: Path) -> None:
    tree = gf.SourceTree(write_tree(tmp_path))
    c = cand("DR-1", [("src/ledger.rs", "book.rows.push(amount);"),
                      ("src/gate.py", 'return value == "x"')])
    snip = gf.build_snippet(tree, c.quotes, context_lines=0, max_chars=60)
    assert snip.truncated is True


def test_an_unreadable_citation_is_reported_not_skipped(tmp_path: Path) -> None:
    tree = gf.SourceTree(write_tree(tmp_path))
    c = gf.Candidate("DR-9", "SEC", "t", "m", "d", "I3", (gf.Quote("src/gone.rs", 3, "x"),))
    snip = gf.build_snippet(tree, c.quotes, context_lines=2, max_chars=500)
    assert snip.missing == ["src/gone.rs:3"]


def test_secrets_in_the_snippet_are_scrubbed(tmp_path: Path) -> None:
    root = write_tree(tmp_path)
    (root / "src/keys.py").write_text(
        'def f():\n    token = "AKIAIOSFODNN7EXAMPLE"\n    return token\n', encoding="utf-8")
    tree = gf.SourceTree(root)
    c = gf.Candidate("DR-9", "SEC", "t", "m", "d", "I3", (gf.Quote("src/keys.py", 2, "token"),))
    snip = gf.build_snippet(tree, c.quotes, context_lines=1, max_chars=900)
    assert "AKIAIOSFODNN7EXAMPLE" not in snip.text
    assert snip.redactions >= 1


def test_clusters_join_candidates_that_say_the_same_thing_about_the_same_code() -> None:
    a = gf.Candidate("DR-a", "SEC", "Entries can be posted twice",
                     "The posting function does not check for an existing entry",
                     "ledger total wrong", "I3", (gf.Quote("src/ledger.rs", 2, "x"),), ())
    b = gf.Candidate("DR-b", "SEC", "Posting an entry twice is possible",
                     "post function never checks for an existing entry",
                     "ledger total wrong", "I4", (gf.Quote("src/ledger.rs", 3, "y"),), ())
    c = gf.Candidate("DR-c", "SEC", "Burst limit too generous",
                     "multiplier lets importer exceed any quota", "queue grows", "I3",
                     (gf.Quote("src/ledger.rs", 11, "z"),), ())
    clusters = gf.build_clusters([a, b, c])
    assert clusters.cluster_of["DR-a"] == clusters.cluster_of["DR-b"] == "DR-b"  # higher impact
    assert clusters.cluster_of["DR-c"] == "DR-c"
    assert clusters.size("DR-a") == 2 and clusters.size("DR-c") == 1
    first = clusters.neighbours["DR-a"][0]
    assert first.id == "DR-b" and first.edge and first.shared_ranges
