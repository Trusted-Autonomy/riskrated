"""Every registered monitor rule against invented fixture trees (`monitor_cases/<theme>.py`).

The same generic checks run for every rule, so a rule added by dropping in a module and a case file
is covered without editing this file: at least three violating and three clean trees, one tree of
an unsupported language, and one tree whose marker sits in a comment or a string.
"""

from __future__ import annotations

import importlib
import pkgutil
from pathlib import Path

import pytest

from riskrated.standards import monitors
from riskrated.standards.monitorkit import Rule
from riskrated.standards.monitorkit.run import (
    EVIDENCE,
    FINDING,
    UNAVAILABLE,
    Outcome,
    scan_rule,
)

from . import monitor_cases
from .monitor_cases import MIN_CLEAN, MIN_VIOLATING, Case, Tree


def _cases() -> dict[str, Case]:
    found: dict[str, Case] = {}
    for info in pkgutil.iter_modules(monitor_cases.__path__):
        module = importlib.import_module(f"{monitor_cases.__name__}.{info.name}")
        for rule_id, case in module.CASES.items():
            assert rule_id not in found, f"case for {rule_id} is defined twice"
            assert rule_id.split(".")[0] == info.name, f"{rule_id} is in the wrong case module"
            found[rule_id] = case
    return found


CASES = _cases()
RULES = dict(monitors.rules())


def run(rule: Rule, tree: Tree, root: Path, args: dict[str, object]) -> Outcome:
    for rel, text in tree.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    paths = sorted(tree)
    return scan_rule(rule, args, root, paths)


def _params() -> list[object]:
    out: list[object] = []
    for rule_id, case in sorted(CASES.items()):
        for i, (tree, text) in enumerate(case.violating):
            out.append(pytest.param(rule_id, tree, text, id=f"{rule_id}-violating-{i}"))
    return out


def test_every_rule_has_a_case_and_every_case_a_rule() -> None:
    assert set(CASES) == set(RULES)


@pytest.mark.parametrize("rule_id", sorted(RULES))
def test_a_case_has_enough_fixtures(rule_id: str) -> None:
    case = CASES[rule_id]
    assert len(case.violating) >= MIN_VIOLATING
    assert len(case.clean) >= MIN_CLEAN
    assert case.unsupported
    assert case.masked
    rule = RULES[rule_id]
    required = {a.name for a in rule.args if a.required}
    assert required <= set(case.args), "the case must give the rule's required arguments"


@pytest.mark.parametrize(("rule_id", "tree", "text"), _params())
def test_a_violating_tree_is_a_finding(rule_id: str, tree: Tree, text: str, tmp_path: Path) -> None:
    out = run(RULES[rule_id], tree, tmp_path, CASES[rule_id].args)
    assert out.result == FINDING, (out.reason, [f.text() for f in out.findings])
    assert out.findings
    assert any(text in f.text() for f in out.findings), [f.text() for f in out.findings]


@pytest.mark.parametrize("rule_id", sorted(RULES))
def test_a_clean_tree_is_evidence(rule_id: str, tmp_path: Path) -> None:
    case = CASES[rule_id]
    for i, tree in enumerate(case.clean):
        root = tmp_path / f"clean{i}"
        root.mkdir()
        out = run(RULES[rule_id], tree, root, case.args)
        assert out.result == EVIDENCE, (i, out.reason, [f.text() for f in out.findings])
        assert out.files_read or RULES[rule_id].presence
        assert not out.findings


@pytest.mark.parametrize("rule_id", sorted(RULES))
def test_a_tree_of_an_unsupported_language_is_unavailable_never_evidence(
    rule_id: str, tmp_path: Path
) -> None:
    case = CASES[rule_id]
    out = run(RULES[rule_id], case.unsupported, tmp_path, case.args)
    assert out.result == UNAVAILABLE, [f.text() for f in out.findings]
    assert out.reason


@pytest.mark.parametrize("rule_id", sorted(RULES))
def test_a_marker_in_a_comment_or_string_does_not_count(rule_id: str, tmp_path: Path) -> None:
    case = CASES[rule_id]
    for i, (tree, expected) in enumerate(case.masked):
        root = tmp_path / f"masked{i}"
        root.mkdir()
        out = run(RULES[rule_id], tree, root, case.args)
        assert out.result == expected, (i, out.reason, [f.text() for f in out.findings])


@pytest.mark.parametrize("rule_id", sorted(RULES))
def test_the_outcome_is_deterministic_and_names_what_it_read(rule_id: str, tmp_path: Path) -> None:
    case = CASES[rule_id]
    tree = case.clean[0]
    a = run(RULES[rule_id], tree, tmp_path, case.args)
    b = scan_rule(RULES[rule_id], case.args, tmp_path, sorted(tree))
    assert (a.result, a.files_read, a.read, a.findings) == (
        b.result,
        b.files_read,
        b.read,
        b.findings,
    )
    assert set(a.files_read) <= set(tree)
    assert {lang for lang, _ in a.read} <= set(RULES[rule_id].languages)
