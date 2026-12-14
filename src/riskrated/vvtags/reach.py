"""Static reach for tagged Python tests: does the test (statically) reach what its tag claims?

Reuses the `rr map` static machinery (`ProjectIndex`, `StaticMapper`, `resolve_impls`,
`static_precision`, `decision_precision`) but NOT its pytest collection: tests are found by `ast`
alone, so nothing is executed or imported. Same limits as `rr map` (docs/how-it-maps-tests.md):
syntactic, Python only, dynamic dispatch / autouse fixtures / mocks are not followed, and a link
says "reaches", never "asserts".
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from riskrated.mapping.decisions_map import DecisionRef
from riskrated.mapping.model import STRENGTHS, Link, strength_at_least
from riskrated.mapping.pyindex import ProjectIndex
from riskrated.mapping.routes import build_routes
from riskrated.mapping.rowmap import (
    ImplRef,
    decision_precision,
    effective_strength,
    resolve_impls,
    static_precision,
)
from riskrated.mapping.static import StaticMapper
from riskrated.register import Row

NONE = "none"
CANNOT_ASSESS = "cannot-assess"


def source_roots_for(root: Path, rel_files: list[str]) -> tuple[str, ...]:
    """Import roots of files: climb while `__init__.py` exists (same rule as `rr map`)."""
    roots: set[str] = set()
    for rel in rel_files:
        if not rel.endswith(".py") or not (root / rel).is_file():
            continue
        parent = PurePosixPath(rel).parent
        while str(parent) != "." and (root / parent / "__init__.py").is_file():
            parent = parent.parent
        roots.add("" if str(parent) == "." else str(parent))
    return tuple(sorted(r or "." for r in roots))


def _is_fixture(node: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[bool, bool]:
    """(is a pytest fixture, is autouse)."""
    for dec in node.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        name = target.attr if isinstance(target, ast.Attribute) else getattr(target, "id", "")
        if name != "fixture":
            continue
        autouse = False
        if isinstance(dec, ast.Call):
            for kw in dec.keywords:
                if kw.arg == "autouse" and isinstance(kw.value, ast.Constant):
                    autouse = bool(kw.value.value)
        return True, autouse
    return False, False


@dataclass(slots=True)
class Reacher:
    index: ProjectIndex
    mapper: StaticMapper
    failures: list[tuple[str, str]]

    @classmethod
    def build(
        cls,
        root: Path,
        source_roots: tuple[str, ...],
        source_files: list[str],
        test_files: list[str],
        test_roots: tuple[str, ...] = (),
    ) -> Reacher:
        index = ProjectIndex(root)
        for sr in source_roots:
            index.add_tree(sr, is_source=True)
        for rel in source_files:
            if rel.endswith(".py") and (root / rel).is_file():
                index.add_file(rel, is_source=True)
        for tr in test_roots:
            index.add_tree(tr, is_source=False)
        for rel in test_files:
            index.add_file(rel, is_source=False)
            parent = PurePosixPath(rel).parent
            while True:
                conftest = (parent / "conftest.py").as_posix()
                if (root / conftest).is_file():
                    index.add_file(conftest, is_source=False)
                if str(parent) in (".", ""):
                    break
                parent = parent.parent
        index.finalize(tuple(sr for sr in source_roots if sr != "."))
        src = sorted(p for p, i in index.files.items() if i.is_source)
        mapper = StaticMapper(index, build_routes(index, src))
        return cls(index, mapper, sorted(set(index.failures)))

    def impls(self, rows: tuple[Row, ...]) -> dict[str, list[ImplRef]]:
        return resolve_impls(rows, self.index)

    def _fixtures(self, file: str, qual: str) -> list[tuple[tuple[str, str], str]]:
        info = self.index.files.get(file)
        if info is None or qual not in info.defs:
            return []
        node = info.defs[qual].node
        if isinstance(node, ast.ClassDef):
            return []
        args = [a.arg for a in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs)]
        out: list[tuple[tuple[str, str], str]] = []
        dirs = [PurePosixPath(file).parent]
        while str(dirs[-1]) not in (".", ""):
            dirs.append(dirs[-1].parent)
        homes = [file] + [(d / "conftest.py").as_posix() for d in dirs]
        for name in args:
            if name in ("self", "cls"):
                continue
            for home in homes:
                hinfo = self.index.files.get(home)
                if hinfo is None or name not in hinfo.defs:
                    continue
                dnode = hinfo.defs[name].node
                if isinstance(dnode, ast.ClassDef):
                    continue
                is_fx, autouse = _is_fixture(dnode)
                if is_fx and not autouse:
                    out.append(((home, name), "fixture"))
                break
        return out

    def links(self, file: str, qualnames: list[str]) -> list[Link] | None:
        """Static links of one test (or every test of a class). None = no analysis possible."""
        info = self.index.files.get(file)
        if info is None:
            return None
        roots: list[tuple[tuple[str, str], str]] = []
        for qual in qualnames:
            if qual not in info.defs:
                continue
            roots.append(((file, qual), "body"))
            roots.extend(self._fixtures(file, qual))
        if not roots:
            return None
        return self.mapper.links_for(roots, file)


def class_tests(index: ProjectIndex, file: str, cls_qual: str) -> list[str]:
    info = index.files.get(file)
    if info is None:
        return []
    prefix = cls_qual + "."
    return sorted(
        q
        for q, d in info.defs.items()
        if q.startswith(prefix) and d.kind == "function" and q.rsplit(".", 1)[-1].startswith("test")
    )


def best_for_impls(links: list[Link], impls: list[ImplRef]) -> str:
    """Best effective static strength of `links` against any of `impls`, or NONE."""
    best = NONE
    for impl in impls:
        for lk in links:
            prec = static_precision(lk, impl)
            if prec is None:
                continue
            eff = effective_strength(lk.strength, prec)
            if eff in STRENGTHS[:3] and (best == NONE or strength_at_least(eff, best)):
                best = eff
    return best


def best_for_decision(links: list[Link], ref: DecisionRef) -> str:
    best = NONE
    for lk in links:
        prec = decision_precision(lk, ref)
        if prec is None:
            continue
        eff = effective_strength(lk.strength, prec)
        if eff in STRENGTHS[:3] and (best == NONE or strength_at_least(eff, best)):
            best = eff
    return best
