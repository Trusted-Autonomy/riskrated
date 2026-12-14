"""The personal-data candidate finder: exact candidates on labelled fixtures, the token rule, the
redaction of literal values, ordering, and the skip / include / exclude rules."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from riskrated.errors import RiskratedError
from riskrated.privacy.finder import (
    CATEGORIES,
    KINDS,
    LIMITS,
    Candidate,
    FinderError,
    find_candidates,
    load_name_table,
)
from riskrated.privacy.finder_names import DEFAULT_TABLE_PATH, default_name_table, words

from .finder_fixtures import EXPECTED, FALSE_POSITIVES, NEGATIVE_NAMES, materialize, write


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    return materialize(tmp_path / "fx")


def found(root: Path, **kw: object) -> list[tuple[str, int, str, str]]:
    report = find_candidates(root, **kw)  # type: ignore[arg-type]
    return [(c.path, c.line, c.name, c.kind) for c in report.candidates]


def one(root: Path, rel: str, text: str) -> list[Candidate]:
    """Candidates of a single file, written into a fresh directory under `root`."""
    case = root / f"case{sum(1 for _ in root.iterdir())}"
    write(case, rel, text)
    return list(find_candidates(case).candidates)


# ---- exact candidates on the labelled fixtures ----


def test_fixture_tree_lists_exactly_the_labelled_candidates(tree: Path) -> None:
    report = find_candidates(tree)
    actual: dict[str, list[tuple[int, str, str, str]]] = {}
    for c in report.candidates:
        actual.setdefault(c.path, []).append((c.line, c.name, c.kind, c.category))
    assert actual == EXPECTED
    assert report.files_scanned == 11
    assert report.files_skipped == 1  # python/broken.py does not parse
    assert any("python/broken.py" in item for item in report.limits)


def test_negative_names_are_never_listed(tree: Path) -> None:
    listed = {c.name for c in find_candidates(tree).candidates}
    assert listed.isdisjoint(NEGATIVE_NAMES)
    # and the fixtures really contain them, so the assertion above could have failed
    sources = "".join(p.read_text() for p in tree.rglob("*") if p.is_file() and p.suffix != ".py")
    assert all(name in sources for name in ("emailer", "Emailer"))


def test_known_false_positive_and_known_misses_are_as_documented(tree: Path) -> None:
    listed = {(c.path, c.line, c.name) for c in find_candidates(tree).candidates}
    assert FALSE_POSITIVES <= listed  # a function-ish name is listed: a person discards it
    assert not any(c[2] == "lat" for c in listed)  # `lat` is not a name rule
    # an address written inside a free-text string is never read: no candidate on lines 28-31
    assert not any(p == "python/customer.py" and 28 <= line <= 31 for p, line, _ in listed)


def test_fixture_counts_for_the_report(tree: Path) -> None:
    """63 listed; 1 labelled false positive; labelled items that were not listed: 2 (rust `lat`
    and the address inside the free-text string). Counts on these fixtures, not an accuracy
    claim for real code."""
    listed = find_candidates(tree).candidates
    assert len(listed) == 63
    assert len(listed) - len(FALSE_POSITIVES) == 62


def test_kinds_and_categories_are_from_the_closed_sets(tree: Path) -> None:
    for c in find_candidates(tree).candidates:
        assert c.kind in KINDS
        assert c.category in CATEGORIES
        assert not Path(c.path).is_absolute() and "\\" not in c.path


# ---- the token rule ----


@pytest.mark.parametrize("identifier", [
    "email", "email_address", "emailAddress", "EmailAddress", "user_email", "userEmail",
    "EMAIL", "emails", "Email2", "primary-email", "user.email",
])
def test_names_containing_the_word_email_match(identifier: str) -> None:
    match = default_name_table().match(identifier)
    assert match is not None and match.category == "contact"


@pytest.mark.parametrize("identifier", [
    "emailer", "mailbox", "e_mail", "emailing", "name", "id", "status", "addressable",
    "ipaddr", "zipper", "phonetic", "gpsx",
])
def test_names_without_the_whole_word_do_not_match(identifier: str) -> None:
    assert default_name_table().match(identifier) is None


def test_the_token_rule_is_words_not_meaning() -> None:
    # documented false positives: the word is present, the meaning is not personal data
    table = default_name_table()
    assert table.match("address_of_function") is not None
    assert table.match("zip_file") is not None


def test_longest_name_wins_and_ip_address_is_not_a_postal_address() -> None:
    table = default_name_table()
    ip = table.match("ip_address")
    assert ip is not None and (ip.category, ip.name) == ("online-id", "ip_address")
    assert table.match("IPAddress") == ip  # camel-case humps cut as IP + Address
    mac = table.match("mac_address")
    assert mac is not None and mac.category == "online-id"
    street = table.match("street_address")
    assert street is not None and street.category == "contact"


def test_multi_word_names_need_adjacent_words_in_order() -> None:
    table = default_name_table()
    assert table.match("first_name") is not None
    assert table.match("firstName") is not None
    assert table.match("name_first") is None
    assert table.match("first_user_name") is None


def test_words_cut_at_separators_digits_and_humps() -> None:
    assert words("emailAddress2") == ("email", "address")
    assert words("IPAddress") == ("ip", "address")
    assert words("user_ID-card.number") == ("user", "id", "card", "number")


def test_shipped_table_covers_the_required_default_names() -> None:
    table = default_name_table()
    required = {
        "identity": ["first_name", "last_name", "full_name", "surname", "username"],
        "contact": ["email", "phone", "mobile", "address", "street", "postcode", "zip"],
        "government-id": ["ssn", "passport", "national_id", "driver_licence", "tax_id"],
        "financial": ["iban", "card_number", "account_number", "salary"],
        "health": ["diagnosis", "medication", "patient", "medical"],
        "biometric": ["fingerprint", "face_id", "voiceprint"],
        "location": ["latitude", "longitude", "geolocation", "gps"],
        "online-id": ["ip_address", "device_id", "cookie_id", "advertising_id"],
        "date-of-birth": ["dob", "birth_date", "date_of_birth"],
    }
    for category, names in required.items():
        for name in names:
            match = table.match(name)
            assert match is not None and match.category == category, name


# ---- extending and validating the name table ----


def table_file(tmp_path: Path, body: str, name: str = "extra.yaml") -> Path:
    path = tmp_path / name
    path.write_text(body)
    return path


HEADER = "schema: rr-privacy-candidates\nschema_version: 1\n"


def test_an_extra_table_adds_names_to_the_shipped_ones(tmp_path: Path) -> None:
    extra = table_file(tmp_path, HEADER + "categories:\n  other:\n    - loyalty_number\n")
    table = load_name_table([extra])
    match = table.match("loyaltyNumber")
    assert match is not None and match.category == "other"
    assert table.match("email") is not None  # shipped names still there
    write(tmp_path, "src/m.py", "loyalty_number = 1\n")
    assert [c.name for c in find_candidates(tmp_path / "src").candidates] == []
    report = find_candidates(tmp_path / "src", name_table=table)
    assert [(c.name, c.category) for c in report.candidates] == [("loyalty_number", "other")]


@pytest.mark.parametrize(("body", "message"), [
    (HEADER + "categories:\n  other: [x_y]\nextra: 1\n", "unknown key"),
    (HEADER + "categories:\n  nonsense: [abc]\n", "unknown category"),
    (HEADER + "categories:\n  other: [Not_Snake]\n", "snake_case"),
    (HEADER + "categories:\n  other: [two__under]\n", "snake_case"),
    (HEADER + "categories:\n  other: []\n", "non-empty list"),
    (HEADER + "categories:\n  other: [email]\n", "under both"),
    (HEADER + "categories:\n  other: [abc, abc]\n", "twice"),
    ("schema: rr-privacy-candidates\nschema_version: 2\ncategories:\n  other: [abc]\n",
     "schema_version"),
    ("schema: something-else\nschema_version: 1\ncategories:\n  other: [abc]\n", "schema must be"),
    (HEADER + "categories:\n  other: [abc]\ncategories:\n  other: [abd]\n", "duplicate"),
    ("- not a mapping\n", "mapping"),
])
def test_a_malformed_extra_table_is_a_loud_error(
    tmp_path: Path, body: str, message: str
) -> None:
    with pytest.raises(RiskratedError, match=message):
        load_name_table([table_file(tmp_path, body)])


def test_missing_extra_table_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(FinderError, match="not found"):
        load_name_table([tmp_path / "nope.yaml"])


def test_the_shipped_table_file_parses_strictly() -> None:
    assert DEFAULT_TABLE_PATH.is_file()
    assert load_name_table() is not None


# ---- literal values never appear in `context` ----


def test_no_synthetic_value_from_the_fixtures_appears_in_any_context(tree: Path) -> None:
    contexts = " ".join(c.context for c in find_candidates(tree).candidates)
    for leaked in ("jane.doe", "example.com", "555", "Test Road", "GB00TEST", "AB1 2CD",
                   "000-00-0000", "reach", "1990-01-01"):
        assert leaked not in contexts


def test_literal_of_six_or_more_characters_is_replaced_but_short_ones_stay(tmp_path: Path) -> None:
    [c] = one(tmp_path, "a.py", 'email = "abcdef"; other = "abcde"\n')
    assert c.context == "email = <value>; other = \"abcde\""
    [c] = one(tmp_path, "b.py", "phone = 'x@y.example'\n")
    assert c.context == "phone = <value>"


def test_key_literal_that_is_the_matched_name_stays_readable(tmp_path: Path) -> None:
    [c] = one(tmp_path, "a.py", 'row = {"date_of_birth": "1990-01-01"}\n')
    assert c.name == "date_of_birth" and c.kind == "key"
    assert c.context == 'row = {"date_of_birth": <value>}'


def test_multi_line_string_is_shown_once_and_never_leaks_on_later_lines(tmp_path: Path) -> None:
    text = 'note = """\nreach jane.doe@example.com\n"""; email = note\n'
    [c] = one(tmp_path, "a.py", text)
    assert (c.line, c.name) == (3, "email")
    assert "jane" not in c.context and "reach" not in c.context


def test_comments_are_dropped_from_context_in_every_language(tmp_path: Path) -> None:
    cases = {
        "a.py": "email = 1  # was jane.doe@example.com\n",
        "b.ts": "const email = 1; // jane.doe@example.com\n",
        "c.rs": "let email = 1; /* jane.doe@example.com */\n",
        "d.sql": "CREATE TABLE t (email text -- jane.doe@example.com\n);\n",
    }
    for rel, text in cases.items():
        write(tmp_path, rel, text)
    for c in find_candidates(tmp_path).candidates:
        assert "jane" not in c.context, c.path
        assert "email" in c.context


def test_long_context_is_cut_to_160_characters_after_redaction(tmp_path: Path) -> None:
    pad = ", ".join(f"v{i}={i}" for i in range(60))
    [c] = one(tmp_path, "a.py", f"email = dict({pad})\n")
    assert len(c.context) == 160 and c.context.endswith("...")
    secret = "jane.doe@example.com"
    [c] = one(tmp_path, "b.py", f'email = "{secret}"' + " " * 20 + "# x\n")
    assert secret not in c.context


# ---- Python specifics ----


def test_python_kinds(tmp_path: Path) -> None:
    text = (
        "import logging\n"
        "log = logging.getLogger('x')\n"
        "class C:\n"
        "    email: str\n"                       # 4 field
        "    def __init__(self, phone):\n"       # 5 field (parameter)
        "        self.surname = phone\n"         # 6 field (attribute)
        "d = {'iban': 1}\n"                      # 7 key
        "x = d['postcode']\n"                    # 8 key (subscript)
        "f(username=1)\n"                        # 9 key (keyword argument)
        "log.warning('seen', dob)\n"             # 10 log-call
        "print(row.salary)\n"                    # 11 log-call
        "send(email)\n"                          # 12 nothing: not a logging call
    )
    got = [(c.line, c.name, c.kind) for c in one(tmp_path, "m.py", text)]
    assert got == [
        (4, "email", "field"), (5, "phone", "field"), (6, "surname", "field"),
        (7, "iban", "key"), (8, "postcode", "key"), (9, "username", "key"),
        (10, "dob", "log-call"), (11, "salary", "log-call"),
    ]


def test_a_log_call_hides_the_plain_hit_on_the_same_name_and_line(tmp_path: Path) -> None:
    text = "import logging\nlogger = logging.getLogger()\nlogger.info('x', email=email)\n"
    assert [(c.line, c.name, c.kind) for c in one(tmp_path, "m.py", text)] == [
        (3, "email", "log-call")
    ]


def test_log_call_text_in_a_string_is_not_a_name(tmp_path: Path) -> None:
    text = "import logging\nlogger = logging.getLogger()\nlogger.info('email is %s', 3)\n"
    assert one(tmp_path, "m.py", text) == []


def test_dict_key_that_is_not_identifier_like_is_ignored(tmp_path: Path) -> None:
    text = 'x = {"please send the email to the office before the weekend, thanks": 1}\n'
    assert one(tmp_path, "m.py", text) == []


# ---- line-pattern languages: negatives that must hold ----


def test_names_inside_strings_and_comments_are_not_declarations(tmp_path: Path) -> None:
    write(
        tmp_path, "a.ts",
        'const s = "const email = 5;";\n/* email: string;\n   phone: string; */\n',
    )
    write(tmp_path, "b.java", 'String s = "String email = null;";\n// private String phone;\n')
    write(tmp_path, "c.go", "// Email string\nvar x = `\nPhone string\n`\n")
    assert find_candidates(tmp_path).candidates == ()


def test_statements_that_look_like_declarations_are_not_declarations(tmp_path: Path) -> None:
    write(tmp_path, "A.java", "class A { int f() { return email; } void g() { throw email; } }\n")
    write(tmp_path, "b.ts", "const pick = cond ? email : other;\nx = a ? phone : b;\n")
    write(tmp_path, "c.rs", "match x { Foo::email => 1, _ => 2 }\nfn f<'a>(x: &'a str) {}\n")
    assert find_candidates(tmp_path).candidates == ()


def test_rust_lifetimes_do_not_swallow_the_line(tmp_path: Path) -> None:
    text = "fn pick<'a>(x: &'a str, email: &'a str, c: char) -> &'a str { let ch = 'x'; x }\n"
    assert [(c.name, c.kind) for c in one(tmp_path, "m.rs", text)] == [("email", "field")]


def test_sql_columns_survive_commas_and_parentheses_in_defaults(tmp_path: Path) -> None:
    text = (
        "CREATE TABLE t (\n"
        "  note text DEFAULT 'a, (b), email text',\n"
        "  price numeric(10, 2),\n"
        "  email text,\n"
        "  PRIMARY KEY (id, email)\n"
        ");\n"
    )
    assert [(c.line, c.name) for c in one(tmp_path, "m.sql", text)] == [(4, "email")]


def test_sql_add_column_forms(tmp_path: Path) -> None:
    text = (
        "ALTER TABLE t ADD email text;\n"
        "ALTER TABLE t ADD COLUMN IF NOT EXISTS phone text, ADD COLUMN age int;\n"
        "ALTER TABLE t ADD CONSTRAINT passport UNIQUE (x);\n"
    )
    assert [(c.line, c.name) for c in one(tmp_path, "m.sql", text)] == [(1, "email"), (2, "phone")]


def test_js_template_literal_interpolation_counts_as_a_log_argument(tmp_path: Path) -> None:
    text = "console.log(`hello ${user.email} and email`);\nconsole.log('email');\n"
    assert [(c.line, c.name, c.kind) for c in one(tmp_path, "m.js", text)] == [
        (1, "email", "log-call")
    ]


def test_log_call_arguments_follow_the_closing_parenthesis_across_lines(tmp_path: Path) -> None:
    text = 'log.Printf("x %s",\n    fmt.Sprint(a),\n    email)\nlater(email)\n'
    [c] = one(tmp_path, "m.go", text)
    assert (c.line, c.name, c.kind) == (3, "email", "log-call")


# ---- ordering and determinism ----


def test_output_is_sorted_and_identical_across_runs(tree: Path) -> None:
    first = find_candidates(tree)
    second = find_candidates(tree)
    assert first == second
    keys = [(c.path, c.line, c.name, c.kind) for c in first.candidates]
    assert keys == sorted(keys)
    assert len(keys) == len(set(keys))


# ---- skip, include and exclude rules ----


def test_never_entered_directories_and_unreadable_files(tmp_path: Path) -> None:
    keep = "email = 1\n"
    for rel in ("src/a.py",):
        write(tmp_path, rel, keep)
    for skipped_dir in (".git", "node_modules", ".venv", "target", "dist", "build", "vendor",
                        "third_party", "site-packages", "pkg/node_modules"):
        write(tmp_path, f"{skipped_dir}/x.py", keep)
    write(tmp_path, "bin.py", b"\x00\x01email = 1\n")
    write(tmp_path, "big.py", keep + "# pad\n" * 200_000)
    write(tmp_path, "latin.py", b"email = '\xe9'\n")
    write(tmp_path, "app.min.js", "var email = 1;\n")
    write(tmp_path, "notes.txt", "email\n")
    (tmp_path / "link.py").symlink_to(tmp_path / "src" / "a.py")
    assert (tmp_path / "big.py").stat().st_size > 1024 * 1024
    report = find_candidates(tmp_path)
    assert [c.path for c in report.candidates] == ["src/a.py"]
    assert report.files_scanned == 1
    assert report.files_skipped == 4  # NUL byte, over 1 MiB, not UTF-8, symbolic link


def test_file_of_exactly_one_mebibyte_is_still_scanned(tmp_path: Path) -> None:
    head = "email = 1\n"
    write(tmp_path, "edge.py", head + "#" * (1024 * 1024 - len(head) - 1) + "\n")
    assert (tmp_path / "edge.py").stat().st_size == 1024 * 1024
    assert [c.name for c in find_candidates(tmp_path).candidates] == ["email"]
    with (tmp_path / "edge.py").open("a") as handle:
        handle.write("#")
    assert find_candidates(tmp_path).candidates == ()


def test_include_and_exclude_globs(tmp_path: Path) -> None:
    for rel in ("src/a/x.py", "src/b/y.py", "tests/t.py", "top.py"):
        write(tmp_path, rel, "email = 1\n")
    assert [p for p, *_ in found(tmp_path)] == ["src/a/x.py", "src/b/y.py", "tests/t.py", "top.py"]
    assert [p for p, *_ in found(tmp_path, include=["src/**"])] == ["src/a/x.py", "src/b/y.py"]
    assert [p for p, *_ in found(tmp_path, include=["src/**"], exclude=["src/b/**"])] == [
        "src/a/x.py"
    ]
    assert [p for p, *_ in found(tmp_path, exclude=["**/t.py", "top.py"])] == [
        "src/a/x.py", "src/b/y.py"
    ]
    assert [p for p, *_ in found(tmp_path, include=["src/a/*.py", "top.py"])] == [
        "src/a/x.py", "top.py"
    ]
    assert found(tmp_path, include=["nothing/**"]) == []


def test_excluded_files_are_not_counted_as_skipped(tmp_path: Path) -> None:
    write(tmp_path, "a.py", "email = 1\n")
    write(tmp_path, "b.py", "email = 1\n")
    report = find_candidates(tmp_path, exclude=["b.py"])
    assert (report.files_scanned, report.files_skipped) == (1, 0)


def test_bad_root_and_bad_glob_are_errors(tmp_path: Path) -> None:
    with pytest.raises(FinderError, match="not a directory"):
        find_candidates(tmp_path / "missing")
    write(tmp_path, "a.py", "x = 1\n")
    with pytest.raises(FinderError, match="not a directory"):
        find_candidates(tmp_path / "a.py")
    with pytest.raises(FinderError, match="invalid include glob"):
        find_candidates(tmp_path, include=["   "])
    with pytest.raises(FinderError, match="invalid exclude glob"):
        find_candidates(tmp_path, exclude=[""])


def test_limits_always_state_the_boundaries_and_never_claim_absence(tmp_path: Path) -> None:
    report = find_candidates(tmp_path)  # empty tree
    assert report.candidates == ()
    text = " ".join(report.limits).lower()
    for phrase in ("candidates only", "names", "json blobs", "free text", "run time",
                   "a person classifies", "zero were listed"):
        assert phrase in text
    assert "no personal data" not in text
    assert report.limits[: len(LIMITS)] == LIMITS


def test_scan_does_not_follow_symlinked_directories(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    write(outside, "leak.py", "email = 1\n")
    root = tmp_path / "root"
    write(root, "a.py", "x = 1\n")
    os.symlink(outside, root / "linked")
    assert find_candidates(root).candidates == ()


def test_a_commented_out_json_style_key_is_not_a_key(tmp_path: Path) -> None:
    text = '// "email": 1,\nconst o = {\n  // "phone": 2,\n  "surname": 3,\n};\n/*\n"dob": 4\n*/\n'
    assert [(c.line, c.name, c.kind) for c in one(tmp_path, "m.ts", text)] == [
        (4, "surname", "key")
    ]


def test_sql_constraint_keywords_are_not_columns_even_if_a_table_names_them(
    tmp_path: Path,
) -> None:
    extra = table_file(
        tmp_path, HEADER + "categories:\n  other:\n    - primary\n    - constraint\n    - unique\n"
    )
    table = load_name_table([extra])
    case = tmp_path / "case"
    write(
        case, "m.sql",
        "CREATE TABLE t (\n  primary_flag int,\n  PRIMARY KEY (id),\n"
        "  CONSTRAINT c UNIQUE (x)\n);\nALTER TABLE t ADD CONSTRAINT k UNIQUE (y);\n",
    )
    report = find_candidates(case, name_table=table)
    assert [(c.line, c.name) for c in report.candidates] == [(2, "primary_flag")]
