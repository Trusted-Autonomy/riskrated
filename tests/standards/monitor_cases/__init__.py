"""Fixture cases for the monitor rules: one module per theme, one `Case` per rule.

A case module is `<theme>.py` and exports `CASES: dict[rule id, Case]`. `test_monitor_rules.py`
finds every module here, runs each rule over each fixture tree in a temporary directory, and fails
if a registered rule has no case or too few fixtures. The fixtures are invented; nothing here
comes from a real project.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

Tree = dict[str, str]  # repository-relative path -> file text

MIN_VIOLATING = 3
MIN_CLEAN = 3


@dataclass(frozen=True)
class Case:
    """What a rule must do on invented trees.

    violating: each tree is a `finding`, and the finding text contains the given text.
    clean: each tree is `evidence`.
    unsupported: a tree with only files the rule cannot read: `unavailable`, never `evidence`.
    masked: the rule's own marker sits in a comment or a string and must not count. The expected
        result is what the tree gets once the marker is ignored (`evidence` for a rule that looks
        for a violating construct, `finding` for a rule that looks for a required artefact).
    args: the pack arguments the rule is run with.
    """

    violating: tuple[tuple[Tree, str], ...]
    clean: tuple[Tree, ...]
    unsupported: Tree
    masked: tuple[tuple[Tree, str], ...]
    args: dict[str, Any] = field(default_factory=dict)
