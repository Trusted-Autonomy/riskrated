"""Tier 1: deterministic facts read from Python test bodies with `ast`."""

from __future__ import annotations

from pathlib import Path

import pytest

from riskrated.review.facts import Located, Unreviewable, compute_facts, locate_test

NO_MAP = {"checked": False}
IMPL = ("src/pkg/ledger.py::transfer",)


def located(tmp_path: Path, source: str, *parts: str) -> Located:
    path = tmp_path / "test_sample.py"
    path.write_text(source)
    found = locate_test(path, list(parts))
    assert isinstance(found, Located), found
    return found


def facts(tmp_path: Path, source: str, name: str = "test_t", impl: tuple[str, ...] = IMPL):
    return compute_facts(located(tmp_path, source, name), impl, NO_MAP)


def test_a_test_with_no_assertion_is_flagged(tmp_path: Path) -> None:
    f = facts(tmp_path, "def test_t():\n    transfer(1, 2)\n")
    assert f["assertion_count"] == 0 and f["has_no_assertion"] is True


def test_plain_asserts_are_counted_and_trivial_ones_marked(tmp_path: Path) -> None:
    src = (
        "def test_t():\n"
        "    assert True\n"
        "    assert x is not None\n"
        "    assert transfer(1, 2) == 3\n"
    )
    f = facts(tmp_path, src)
    assert f["assert_statements"] == 3
    assert f["trivial_assertions"] == 2
    assert f["has_no_assertion"] is False


def test_pytest_raises_and_unittest_assertions_count_as_assertions(tmp_path: Path) -> None:
    src = (
        "import pytest\n"
        "class TestK:\n"
        "    def test_t(self):\n"
        "        with pytest.raises(ValueError):\n"
        "            f()\n"
        "        self.assertEqual(1, 1)\n"
        "        self.assertTrue(True)\n"
    )
    f = compute_facts(located(tmp_path, src, "TestK", "test_t"), IMPL, NO_MAP)
    assert (f["raises_blocks"], f["unittest_assertions"], f["assertion_count"]) == (1, 2, 3)


def test_an_assertion_in_a_nested_helper_function_is_not_credited_to_the_test(
    tmp_path: Path,
) -> None:
    src = "def check(x):\n    assert x\n\ndef test_t():\n    check(1)\n"
    f = facts(tmp_path, src)
    assert f["has_no_assertion"] is True  # name-level: helpers are not followed


@pytest.mark.parametrize(
    ("source", "file_ref", "symbol_ref"),
    [
        ("from pkg.ledger import transfer\n\ndef test_t():\n    transfer(1)\n", True, True),
        ("import pkg.ledger\n\ndef test_t():\n    pkg.ledger.transfer(1)\n", True, True),
        ("from pkg import ledger\n\ndef test_t():\n    ledger.transfer(1)\n", True, True),
        ("from pkg.ledger import other\n\ndef test_t():\n    other()\n", True, False),
        ("def test_t():\n    assert 1\n", False, False),
        ("import os\n\ndef test_t():\n    os.getcwd()\n", False, False),
    ],
)
def test_name_level_reference_to_the_row_implementation(
    tmp_path: Path, source: str, file_ref: bool, symbol_ref: bool
) -> None:
    f = facts(tmp_path, source)
    assert f["references_implementation_file"] is file_ref
    assert f["references_implementation_symbol"] is symbol_ref
    assert "name-level only" in f["reference_level"]


def test_a_row_without_implementation_entries_gives_no_reference_answer(tmp_path: Path) -> None:
    f = facts(tmp_path, "def test_t():\n    assert 1\n", impl=())
    assert f["references_implementation_file"] is None
    assert f["references_implementation_symbol"] is None


def test_the_digest_covers_only_the_test_and_follows_its_text(tmp_path: Path) -> None:
    a = located(tmp_path, "X = 1\n\ndef test_t():\n    assert 1\n", "test_t")
    b = located(tmp_path, "X = 2\n\ndef test_t():\n    assert 1\n", "test_t")
    c = located(tmp_path, "X = 1\n\ndef test_t():\n    assert 2\n", "test_t")
    assert a.digest == b.digest != c.digest


def test_decorators_are_part_of_the_reviewed_text(tmp_path: Path) -> None:
    src = "import pytest\n\n@pytest.mark.parametrize('n', [1, 2])\ndef test_t(n):\n    assert n\n"
    assert "parametrize" in located(tmp_path, src, "test_t").text


def test_missing_function_or_class_and_bad_syntax_are_unreviewable(tmp_path: Path) -> None:
    path = tmp_path / "t.py"
    path.write_text("def test_a():\n    pass\n")
    missing = locate_test(path, ["test_b"])
    assert isinstance(missing, Unreviewable) and "not found" in missing.reason
    no_class = locate_test(path, ["Nope", "test_a"])
    assert isinstance(no_class, Unreviewable) and "class 'Nope'" in no_class.reason
    path.write_text("def test_a(:\n")
    broken = locate_test(path, ["test_a"])
    assert isinstance(broken, Unreviewable) and "does not parse" in broken.reason


def test_a_language_other_than_python_is_unreviewable_with_the_reason(tmp_path: Path) -> None:
    path = tmp_path / "widget.test.js"
    path.write_text("test('x', () => { expect(1).toBe(1) })\n")
    result = locate_test(path, ["x"])
    assert isinstance(result, Unreviewable)
    assert "language not supported" in result.reason and ".js" in result.reason
