"""`rr map --suggest`: proposed `covering_tests` additions as a reviewable unified diff.

Hard rules (tested):

* the register file is never written; the patch is a separate file a human may apply;
* a proposal is not evidence: the coverage and traceability gates read the register, which this
  module does not touch, so a proposal changes no gate result until a human accepts it;
* the patch is verified by re-parsing: every row other than the ones named is unchanged, and each
  named row's `covering_tests` is exactly its old list plus the proposed entries.
"""

from __future__ import annotations

import difflib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from riskrated.config import Layer
from riskrated.errors import RiskratedError
from riskrated.mapping.inventory import join_root
from riskrated.mapping.model import STRENGTH_RANK, TestCase
from riskrated.mapping.rowmap import Proposal


@dataclass(frozen=True, slots=True)
class Suggestion:
    row_id: str
    entry: str
    layer: str
    evidence: tuple[str, ...]
    rank: tuple[int, int, str]


def _entry(layer: Layer, case: TestCase) -> str:
    ident = case.base_id() if case.kind == "pytest" else case.id
    return layer.prefix + (join_root(layer, ident) if case.kind == "pytest" else ident)


def select_suggestions(
    proposals: list[Proposal],
    cases: dict[tuple[str, str], TestCase],
    layers: tuple[Layer, ...],
    limit: int,
) -> list[Suggestion]:
    layer_by_name = {ly.name: ly for ly in layers}
    by_row: dict[str, dict[str, Suggestion]] = {}
    for p in proposals:
        case = cases[(p.layer, p.test_id)]
        entry = _entry(layer_by_name[p.layer], case)
        dyn = p.dynamic_lines
        rank = (0 if dyn else 1, -STRENGTH_RANK.get(p.static_strength or "heuristic", 0), entry)
        sugg = Suggestion(p.row_id, entry, p.layer, tuple(p.evidence), rank)
        cur = by_row.setdefault(p.row_id, {}).get(entry)
        if cur is None or sugg.rank < cur.rank:
            by_row[p.row_id][entry] = sugg
    out: list[Suggestion] = []
    for row_id in sorted(by_row):
        per_file: dict[str, int] = {}
        picked = 0
        for sugg in sorted(by_row[row_id].values(), key=lambda s: s.rank):
            fkey = sugg.entry.split("::", 1)[0]
            if per_file.get(fkey, 0) >= 3:
                continue
            per_file[fkey] = per_file.get(fkey, 0) + 1
            out.append(sugg)
            picked += 1
            if picked >= limit:
                break
    return out


def _comment(s: Suggestion) -> str:
    text = "; ".join(s.evidence) or "discovered"
    return f"  # rr-map PROPOSED, not evidence until accepted: {text}"


def build_patch(
    register_path: Path, label: str, suggestions: list[Suggestion]
) -> tuple[str, list[str]]:
    """Return (unified diff or "", notes about rows that could not be patched)."""
    text = register_path.read_text(encoding="utf-8")
    lines = text.splitlines(keepends=True)
    root = yaml.compose(text)
    if not isinstance(root, yaml.SequenceNode):
        raise RiskratedError(f"{register_path}: register is not a list; cannot build a patch")
    by_row: dict[str, list[Suggestion]] = {}
    for s in suggestions:
        by_row.setdefault(s.row_id, []).append(s)
    notes: list[str] = []
    insert_after: dict[int, list[str]] = {}
    replace_line: dict[int, list[str]] = {}
    applied: dict[str, list[str]] = {}

    for item in root.value:
        if not isinstance(item, yaml.MappingNode):
            continue
        keys = {k.value: (k, v) for k, v in item.value if isinstance(k, yaml.ScalarNode)}
        id_node = keys.get("id", (None, None))[1]
        if not isinstance(id_node, yaml.ScalarNode) or id_node.value not in by_row:
            continue
        row_id = id_node.value
        mine = by_row[row_id]
        existing: set[str] = set()
        if "covering_tests" in keys and isinstance(keys["covering_tests"][1], yaml.SequenceNode):
            existing = {
                n.value for n in keys["covering_tests"][1].value if isinstance(n, yaml.ScalarNode)
            }
        mine = [s for s in mine if s.entry not in existing]
        if not mine:
            continue
        key_col = item.start_mark.column
        if "covering_tests" in keys:
            knode, vnode = keys["covering_tests"]
            if isinstance(vnode, yaml.SequenceNode) and vnode.value and not vnode.flow_style:
                first = lines[vnode.value[0].start_mark.line]
                m = re.match(r"^(\s*-\s+)", first)
                prefix = m.group(1) if m else " " * (key_col + 2) + "- "
                last = vnode.value[-1].end_mark.line
                insert_after[last] = [f'{prefix}"{s.entry}"{_comment(s)}\n' for s in mine]
            elif isinstance(vnode, yaml.SequenceNode) and not vnode.value:
                line_no = knode.start_mark.line
                indent = " " * knode.start_mark.column
                replace_line[line_no] = [f"{indent}covering_tests:\n"] + [
                    f'{indent}  - "{s.entry}"{_comment(s)}\n' for s in mine
                ]
            elif isinstance(vnode, yaml.ScalarNode) and vnode.tag.endswith("null"):
                line_no = knode.start_mark.line
                indent = " " * knode.start_mark.column
                insert_after[line_no] = [f'{indent}  - "{s.entry}"{_comment(s)}\n' for s in mine]
            else:
                notes.append(f"{row_id}: covering_tests is written in flow style; add by hand")
                continue
        else:
            end = item.end_mark.line - 1
            while end > 0 and (not lines[end].strip() or lines[end].lstrip().startswith("#")):
                end -= 1
            indent = " " * key_col
            insert_after.setdefault(end, []).extend(
                [f"{indent}covering_tests:\n"]
                + [f'{indent}  - "{s.entry}"{_comment(s)}\n' for s in mine]
            )
        applied[row_id] = [s.entry for s in mine]

    out: list[str] = []
    for i, line in enumerate(lines):
        out.extend(replace_line.get(i, [line]))
        out.extend(insert_after.get(i, []))
    new_text = "".join(out)
    if new_text == text:
        return "", notes
    _verify(text, new_text, applied)
    diff = difflib.unified_diff(
        text.splitlines(keepends=True),
        new_text.splitlines(keepends=True),
        fromfile=f"a/{label}",
        tofile=f"b/{label}",
        n=2,
    )
    return "".join(diff), notes


def _verify(old: str, new: str, applied: dict[str, list[str]]) -> None:
    try:
        old_rows: Any = yaml.safe_load(old)
        new_rows: Any = yaml.safe_load(new)
    except yaml.YAMLError as exc:
        raise RiskratedError(f"the generated patch does not parse as YAML: {exc}") from exc
    if not (isinstance(old_rows, list) and isinstance(new_rows, list)) or len(old_rows) != len(
        new_rows
    ):
        raise RiskratedError("the generated patch changed the shape of the register; refusing")
    for a, b in zip(old_rows, new_rows, strict=True):
        rid = a.get("id")
        if rid in applied:
            expected = [*(a.get("covering_tests") or []), *applied[rid]]
            rest_a = {k: v for k, v in a.items() if k != "covering_tests"}
            rest_b = {k: v for k, v in b.items() if k != "covering_tests"}
            if b.get("covering_tests") != expected or rest_a != rest_b:
                raise RiskratedError(
                    f"the generated patch for {rid} is not a pure addition; refusing"
                )
        elif a != b:
            raise RiskratedError(f"the generated patch touched row {rid}; refusing")
