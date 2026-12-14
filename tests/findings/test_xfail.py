"""Which tests count as known-open evidence: only what a static read can prove."""

from __future__ import annotations

import pytest

from riskrated.findings.xfail import scan_source

STRICT = '@pytest.mark.xfail(strict=True, reason="F-01: open")'


def _open(source: str, *parts: str) -> bool:
    found, marks, partial = scan_source(source).lookup(parts)
    return found and not partial and any(m.known_open for m in marks)


def test_strict_function_marker_counts_and_keeps_its_reason() -> None:
    src = f"import pytest\n\n{STRICT}\ndef test_a():\n    assert False\n"
    found, marks, _ = scan_source(src).lookup(("test_a",))
    assert found and marks[0].known_open and marks[0].reason == "F-01: open"


def test_unmarked_test_is_not_evidence() -> None:
    assert not _open("def test_a():\n    pass\n", "test_a")


@pytest.mark.parametrize(
    ("marker", "why"),
    [
        ("@pytest.mark.xfail", "strict=True"),
        ('@pytest.mark.xfail(reason="F-01")', "strict=True"),
        ("@pytest.mark.xfail(strict=False)", "strict=True"),
        ("@pytest.mark.xfail(strict=FLAG)", "strict=True"),
        ("@pytest.mark.xfail(sys.platform == 'win32', strict=True)", "condition"),
        ("@pytest.mark.xfail(strict=True, run=False)", "run=False"),
    ],
)
def test_markers_that_do_not_prove_a_known_open_failure_are_refused(
    marker: str, why: str
) -> None:
    src = f"import pytest\n\n{marker}\ndef test_a():\n    pass\n"
    found, marks, _ = scan_source(src).lookup(("test_a",))
    assert found and marks and not marks[0].known_open
    assert why in marks[0].why_not()


def test_literal_true_condition_counts() -> None:
    src = "import pytest\n\n@pytest.mark.xfail(True, strict=True)\ndef test_a():\n    pass\n"
    assert _open(src, "test_a")


def test_class_marker_covers_its_methods_only() -> None:
    src = (
        f"import pytest\n\n{STRICT}\nclass TestGaps:\n    def test_a(self):\n        pass\n\n\n"
        "class TestOk:\n    def test_b(self):\n        pass\n"
    )
    assert _open(src, "TestGaps", "test_a")
    assert _open(src, "TestGaps")
    assert not _open(src, "TestOk", "test_b")


def test_module_pytestmark_single_and_list() -> None:
    one = f"import pytest\n\npytestmark = {STRICT[1:]}\n\n\ndef test_a():\n    pass\n"
    many = (
        f"import pytest\n\npytestmark = [pytest.mark.slow, {STRICT[1:]}]\n\n\n"
        "def test_a():\n    pass\n"
    )
    assert _open(one, "test_a") and _open(many, "test_a")


def test_alias_used_as_decorator() -> None:
    src = f"import pytest\n\nKNOWN = {STRICT[1:]}\n\n\n@KNOWN\ndef test_a():\n    pass\n"
    assert _open(src, "test_a")


def test_xfail_on_some_parameters_only_is_partial_and_not_counted() -> None:
    src = (
        "import pytest\n\n@pytest.mark.parametrize('n', [1, pytest.param(2, "
        "marks=pytest.mark.xfail(strict=True))])\ndef test_a(n):\n    pass\n"
    )
    found, marks, partial = scan_source(src).lookup(("test_a",))
    assert found and partial and not any(m.known_open for m in marks)


def test_unknown_test_name_is_not_found() -> None:
    found, _, _ = scan_source(f"import pytest\n\n{STRICT}\ndef test_a():\n    pass\n").lookup(
        ("test_b",)
    )
    assert not found


def test_a_file_that_does_not_parse_raises_syntax_error() -> None:
    with pytest.raises(SyntaxError):
        scan_source("def test_a(:\n")
