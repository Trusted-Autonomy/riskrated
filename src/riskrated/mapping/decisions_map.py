"""Decisions of the riskrated.decisions lockfile, located in the current source.

The lock deliberately stores no line numbers. To say "this test executed the statement that
holds decision D" the decision is re-derived from the current source with the same analyzer and
matched by id **and** `source_hash`; a decision whose current source differs from the lock is
reported as stale and not mapped (fail closed), never guessed.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from riskrated.decisions import languages as langs
from riskrated.decisions.lockfile import LockError, loads
from riskrated.errors import RiskratedError


@dataclass(frozen=True, slots=True)
class DecisionRef:
    id: str
    file: str  # project-relative
    function: str
    stmt_line: int  # first line of the statement containing the decision
    start_line: int
    end_line: int
    form: str
    requirement_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class DecisionProblem:
    id: str
    reason: str


def _enclosing_stmt_line(tree: ast.Module, start: int, end: int) -> int:
    best: tuple[int, int] | None = None
    for node in ast.walk(tree):
        if not isinstance(node, ast.stmt):
            continue
        n_end = node.end_lineno or node.lineno
        if node.lineno <= start and end <= n_end:
            if best is None or (node.lineno, -n_end) > (best[0], -best[1]):
                best = (node.lineno, n_end)
    return best[0] if best else start


def load_decisions(
    project_root: Path, lock_path: Path, lock_root_rel: str, condition_cap: int | None = None
) -> tuple[list[DecisionRef], list[DecisionProblem], str]:
    """Return (mappable decisions, problems, lock sha256). Raises RiskratedError if unusable."""
    import hashlib

    try:
        raw = lock_path.read_bytes()
        lock = loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, LockError) as exc:
        raise RiskratedError(f"decisions lock {lock_path}: {exc}") from exc
    cap = condition_cap or int(lock.config.get("condition_cap", 12))
    by_file: dict[str, list[dict[str, object]]] = {}
    for entry in lock.decisions:
        by_file.setdefault(str(entry["path"]), []).append(entry)
    refs: list[DecisionRef] = []
    problems: list[DecisionProblem] = []
    for rel in sorted(by_file):
        project_rel = (
            str(PurePosixPath(lock_root_rel) / rel) if lock_root_rel not in ("", ".") else rel
        )
        path = project_root / project_rel
        support = langs.get_by_path(rel)
        try:
            if support is None:
                raise ValueError(f"no registered language owns the suffix of {rel}")
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source) if support.language == "python" else None
            try:
                current = {d.id: d for d in support.extract(source, rel, condition_cap=cap)}
            except support.parse_failure as exc:
                raise ValueError(str(exc)) from exc
        except (OSError, UnicodeDecodeError, SyntaxError, ValueError, RecursionError) as exc:
            for entry in by_file[rel]:
                problems.append(
                    DecisionProblem(str(entry["id"]), f"{project_rel}: cannot analyse: {exc}")
                )
            continue
        for entry in by_file[rel]:
            d = current.get(str(entry["id"]))
            if d is None:
                problems.append(
                    DecisionProblem(
                        str(entry["id"]), "no longer present in the source (stale lock)"
                    )
                )
            elif d.source_hash != entry["source_hash"]:
                problems.append(
                    DecisionProblem(
                        str(entry["id"]), "source changed since the lock (hash differs)"
                    )
                )
            else:
                reqs = entry.get("requirement_ids") or []
                refs.append(
                    DecisionRef(
                        d.id,
                        project_rel,
                        d.function,
                        _enclosing_stmt_line(tree, d.span.start_line, d.span.end_line)
                        if tree is not None
                        else d.span.start_line,
                        d.span.start_line,
                        d.span.end_line,
                        d.form,
                        tuple(str(r) for r in reqs) if isinstance(reqs, list) else (),
                    )
                )
    return (
        sorted(refs, key=lambda r: r.id),
        sorted(problems, key=lambda p: p.id),
        hashlib.sha256(raw).hexdigest(),
    )
