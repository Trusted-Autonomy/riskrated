"""Invented fixtures for the groom tests: a small made-up source tree, proposals about it, and a
fake backend that answers from a script. Nothing here is real code or a real finding."""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from riskrated.review.backend import Answer, BackendProtocolError, BackendUnavailable
from riskrated.review.questions import Schema

FILES = {
    "src/ledger.rs": """\
pub fn post_entry(book: &mut Book, amount: i64) {
    book.rows.push(amount);
}

fn orphan_rebuild(book: &mut Book) {
    book.rows.clear();
}

pub fn burst_limit(n: u32) -> u32 {
    // deliberately generous: the batch importer needs it
    n * 1000
}

#[cfg(test)]
mod tests {
    use super::*;

    fn only_in_tests(book: &mut Book) {
        book.rows.push(1);
    }

    #[test]
    fn posts() {
        let mut b = Book::default();
        post_entry(&mut b, 5);
        orphan_rebuild(&mut b);
    }
}
""",
    "src/main.rs": """\
fn main() {
    let mut book = Book::default();
    post_entry(&mut book, 7);
    burst_limit(3);
}
""",
    "src/gate.py": """\
def check_token(value):
    return value == "x"


def other():
    return check_token("y")
""",
    # public or exported code that nothing calls yet, and private code that nothing calls
    "src/plugin_api.rs": """\
pub fn export_snapshot(book: &Book) -> Vec<i64> {
    book.rows.clone()
}

pub(crate) fn warm_cache_entries(cache: &mut Cache) {
    cache.entries.reserve(64);
}

impl Visitor for Book {
    fn visit_rows(&self, out: &mut Vec<i64>) {
        out.extend(self.rows.iter());
    }
}
""",
    "src/plugin.ts": """\
export function registerPlugin(host: Host): void {
  host.plugins.push("audit");
}

function unusedTsHelper(host: Host): void {
  host.plugins.length = 0;
}
""",
    "src/tools.py": """\
def publish_report(rows):
    return list(rows)


def _scratch_cleanup(rows):
    rows.clear()
""",
    "src/legacy.swift": """\
func legacy_total(values: [Int]) -> Int {
    return values.reduce(0, +)
}
""",
    "docs/design.md": """\
# Design

The burst_limit function is intentional: imports run in bursts.
Nothing else here.
""",
}


def write_tree(root: Path) -> Path:
    for rel, text in FILES.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def line_of(rel: str, needle: str) -> int:
    for n, text in enumerate(FILES[rel].splitlines(), 1):
        if needle in text:
            return n
    raise AssertionError(f"{needle!r} not in {rel}")


def proposal(
    pid: str, *, domain: str = "SEC", title: str = "Entries can be posted twice",
    mechanism: str = "The posting function does not check for an existing entry.",
    damage: str = "A ledger total is wrong.", quotes: Sequence[tuple[str, str]] = (),
    impact: str = "I3", symbol: str | None = None,
) -> dict[str, Any]:
    return {
        "id": pid, "domain": domain, "secondary_domain": None, "mechanism": mechanism,
        "damage": damage, "outcome": "wrong totals",
        "quotes": [
            {"path": rel, "line": line_of(rel, needle), "text": needle} for rel, needle in quotes
        ],
        "draft_row": {
            "description": f"{title}. Harm: {damage}",
            "implementation": [f"{quotes[0][0]}::{symbol}"] if quotes and symbol else [],
        },
        "suggested_rating": {"impact_class": impact}, "confidence": "medium", "warnings": [],
    }


def write_drafts(path: Path, proposals: Sequence[dict[str, Any]]) -> Path:
    doc = {
        "schema": "rr-draft-proposals", "schema_version": 1, "notice": "invented", "run": {},
        "domains": [], "proposals": list(proposals), "rejected": [], "failures": [],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc), encoding="utf-8")  # JSON is YAML
    return path


Rule = Callable[[str, str], "bool | float | Exception | None"]


class FakeBackend:
    """Answers each yes/no question from `rule(question_text, context)`. A float is the
    probability of yes; True/False mean 1.0/0.0; an exception is raised for the whole request
    (BackendUnavailable) or returned for that question (BackendProtocolError)."""

    def __init__(self, rule: Rule | None = None) -> None:
        self.rule: Rule = rule or (lambda q, c: 0.5)
        self.calls: list[tuple[str, list[str]]] = []

    def ask(self, context: str, text: str, schema: Schema) -> Answer:  # pragma: no cover
        raise AssertionError("groom asks in batches")

    def ask_many(
        self, context: str, items: Sequence[tuple[str, Schema]]
    ) -> list[Answer | BackendProtocolError]:
        self.calls.append((context, [t for t, _ in items]))
        out: list[Answer | BackendProtocolError] = []
        for text, _schema in items:
            verdict = self.rule(text, context)
            if isinstance(verdict, BackendUnavailable):
                raise verdict
            if isinstance(verdict, Exception):
                assert isinstance(verdict, BackendProtocolError)
                out.append(verdict)
                continue
            p = float(verdict) if verdict is not None else 0.5
            result = p >= 0.5
            out.append(Answer(
                result, p if result else 1 - p, "fake", 1, {"yes": p, "no": round(1 - p, 6)}
            ))
        return out


def yes(fragment: str) -> Rule:
    """Say yes (1.0) to questions containing `fragment`, no to the rest."""
    return lambda q, c: 1.0 if fragment in q else 0.0
