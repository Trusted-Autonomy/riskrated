"""The id catalogue of the Rust workspace harness: which ids exist, what a tag covers.

A literal port, so that `rr vv check` and the Rust workspace's `vv-trace` agree on defined /
uncovered / dead ids for the same inputs (tests/vvtags/test_catalogue.py ports the Rust unit tests):

* spec ids come from the spec markdown: ``- **P<n>`` invariants, ``**D<n>[b][.C<n>]`` decisions and
  ``| X<n> |`` table rows qualified by the current decision (``D8.S1``);
* plan ids (``vv/plan-ids.txt``) are valid only when their parent (text before the last ``.``) is
  defined;
* a tag covers its id and every ancestor (``D1.C6.T1`` covers ``D1.C6`` and ``D1``);
* the scope file lists ids that must be covered (``#`` starts a comment).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from riskrated.vvtags.grammar import rs_lstrip, rs_strip

_DIGITS = "0123456789"


def _leading_digits(s: str) -> str:
    n = 0
    while n < len(s) and s[n] in _DIGITS:
        n += 1
    return s[:n]


def _decision_id(rest: str) -> str | None:
    num = _leading_digits(rest)
    if not num:
        return None
    tail = rest[len(num) :]
    ident = f"D{num}"
    if tail.startswith("b"):
        ident += "b"
        tail = tail[1:]
    if tail.startswith(".C"):
        tail = tail[2:]
        c = _leading_digits(tail)
        if not c:
            return None
        ident += f".C{c}"
        tail = tail[len(c) :]
    if tail.startswith((",", "**", " ")):
        return ident
    return None


def _is_row_label(s: str) -> bool:
    return len(s) >= 2 and "A" <= s[0] <= "Z" and all(ch in _DIGITS for ch in s[1:])


def spec_ids(spec: str) -> set[str]:
    ids: set[str] = set()
    current: str | None = None
    parts = spec.split("\n")
    if parts and parts[-1] == "":
        parts.pop()
    for raw in parts:
        line = raw[:-1] if raw.endswith("\r") else raw
        trimmed = rs_lstrip(line)
        if trimmed.startswith(("## ", "### ")):
            current = None
        if trimmed.startswith("- **P"):
            num = _leading_digits(trimmed[5:])
            if num:
                ids.add(f"P{num}")
        pos = 0
        while True:
            idx = line.find("**D", pos)
            if idx < 0:
                break
            ident = _decision_id(line[idx + 3 :])
            if ident is not None:
                ids.add(ident)
                current = ident
            pos = idx + 3
        if current is not None and trimmed.startswith("| "):
            label = rs_strip(trimmed[2:].split("|", 1)[0])
            if _is_row_label(label):
                ids.add(f"{current}.{label}")
    return ids


def rust_lines(text: str) -> list[str]:
    """Rust `str::lines`: split on `\\n` only, drop one trailing `\\r` per line, no final empty
    line. (Python's `str.splitlines` also splits on U+2028, form feed, U+001C... and must not be
    used where the harness's behaviour is the reference.)"""
    parts = text.split("\n")
    if parts and parts[-1] == "":
        parts.pop()
    return [p[:-1] if p.endswith("\r") else p for p in parts]


def parse_lines(text: str) -> set[str]:
    """`vv/plan-ids.txt` and `vv/trace-scope.txt`: one id per line, `#` starts a comment."""
    out: set[str] = set()
    for line in rust_lines(text):
        item = rs_strip(line.split("#", 1)[0])
        if item:
            out.add(item)
    return out


def parent(ident: str) -> str | None:
    i = ident.rfind(".")
    return ident[:i] if i >= 0 else None


def ancestors(ident: str) -> list[str]:
    out: list[str] = []
    cur = parent(ident)
    while cur is not None:
        out.append(cur)
        cur = parent(cur)
    return out


def defined_ids(spec: set[str], plan: set[str]) -> tuple[set[str], list[str]]:
    """(defined ids, plan ids whose parent is not defined)."""
    defined = set(spec)
    bad: list[str] = []
    for ident in sorted(plan):  # parents sort before children
        p = parent(ident)
        if p is not None and p in defined:
            defined.add(ident)
        else:
            bad.append(ident)
    return defined, bad


def covered(tagged: set[str]) -> set[str]:
    out: set[str] = set()
    for ident in tagged:
        out.add(ident)
        out.update(ancestors(ident))
    return out


@dataclass(slots=True)
class TraceReport:
    uncovered: set[str] = field(default_factory=set)
    dead: set[str] = field(default_factory=set)
    unknown_scope: set[str] = field(default_factory=set)

    def is_clean(self) -> bool:
        return not (self.uncovered or self.dead or self.unknown_scope)


def check_ids(defined: set[str], scope: set[str], tagged: set[str]) -> TraceReport:
    cov = covered(tagged)
    return TraceReport(
        uncovered={i for i in scope if i not in cov},
        dead={i for i in tagged if i not in defined},
        unknown_scope={i for i in scope if i not in defined},
    )


@dataclass(frozen=True, slots=True)
class Catalogue:
    """The defined ids of a project (from the spec and plan files), when configured."""

    defined: frozenset[str]
    scope: frozenset[str]
    bad_plan_ids: tuple[str, ...]

    def knows(self, ident: str) -> bool:
        return ident in self.defined


def build_catalogue(
    spec_text: str | None, plan_text: str | None, scope_text: str | None
) -> Catalogue:
    spec = spec_ids(spec_text) if spec_text is not None else set()
    plan = parse_lines(plan_text) if plan_text is not None else set()
    defined, bad = defined_ids(spec, plan)
    scope = parse_lines(scope_text) if scope_text is not None else set()
    return Catalogue(frozenset(defined), frozenset(scope), tuple(bad))


# ---- the harness's own tag scan, verbatim (parity mode only) ------------------------------------

_HARNESS_TAG = "// " + "vv:"


def _harness_attached(rest: list[str]) -> bool:
    test_attr = False
    for line in rest:
        t = rs_strip(line)
        if not t or t.startswith("//"):
            continue
        if t.startswith("#["):
            test_attr = test_attr or "test" in t
            continue
        if t.startswith(("it(", "test(", "it.each")):
            return True
        if not t.startswith(("fn ", "async fn ", "pub fn ")):
            return False
        name = t.split("fn ")[1] if "fn " in t else ""
        return test_attr or name.startswith("test_") or " in " in t
    return False


def harness_scan_tags(source: str) -> tuple[set[str], list[int]]:
    """Port of the harness's tag scan: (attached ids, 1-based lines of detached tags).

    Naive on purpose (the marker is searched anywhere on a line, strings included, and free text is
    accepted as an id): this is what the Rust workspace's `vv-trace` computes, kept only so
    `rr vv trace` can be compared with it. `rr vv check` uses the stricter scanner in `grammar.py`.
    """
    lines = source.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    lines = [ln[:-1] if ln.endswith("\r") else ln for ln in lines]
    ids: set[str] = set()
    detached: list[int] = []
    for i, line in enumerate(lines):
        idx = line.find(_HARNESS_TAG)
        if idx < 0:
            continue
        if not ("=> [" in line[:idx] or _harness_attached(lines[i + 1 :])):
            detached.append(i + 1)
            continue
        for part in line[idx + len(_HARNESS_TAG) :].split(","):
            ident = rs_strip(part)
            if ident:
                ids.add(ident)
    return ids, detached
