"""The names of the tests a layer's run failed, read from the runner's own output.

`rr run` keeps these in the run record so a failed layer says which tests failed, not only
"3 failed, 3390 passed". Names are read only from output formats that are known and checked
against what the runner itself reports; anything else is stored as unknown, never guessed:

- `names` is a tuple when the names are known (an empty tuple means no test failed) and None
  when they are not. `reason` then says why: `names_not_parseable` (the runner is not one of
  those below, or its output does not add up) or `not_run` (the layer was not run).
- Known runners, found from the layer's command: pytest (the `short test summary info` lines
  `FAILED id - message` / `ERROR id`), `cargo test` (`test a::b ... FAILED` and the `failures:`
  list) and `go test` (`--- FAIL: TestX`). Not parsed: jest and vitest (no verified sample of
  their output), and JUnit XML (a layer has no setting that names a report file).
- A passing run (exit 0) has no failed tests whatever the runner. A failed run with no names it
  can account for is unknown, not empty.
- At most MAX_NAMES names are kept (`truncated` counts the rest) and each name is cut at
  MAX_NAME_LENGTH characters. Names only: no messages, no output.
"""

from __future__ import annotations

import os
import re
from collections.abc import Sequence
from dataclasses import dataclass

MAX_NAMES = 200
MAX_NAME_LENGTH = 300
SHOWN = 20  # names `rr run` and the gate messages list before "and N more"

NAMES_NOT_PARSEABLE = "names_not_parseable"
NOT_RUN = "not_run"
REASONS = (NAMES_NOT_PARSEABLE, NOT_RUN)

# `rr check` problems and `rr ci` findings carry the names after this marker; `rr ci` splits on it
# so a finding's identity (its fingerprint) does not change when the failing tests do
FAILING_MARKER = "; failing tests: "


@dataclass(frozen=True)
class FailedTests:
    names: tuple[str, ...] | None
    truncated: int = 0
    reason: str | None = None

    @property
    def known(self) -> bool:
        return self.names is not None

    @property
    def total(self) -> int:
        return len(self.names or ()) + self.truncated


UNKNOWN = FailedTests(None, 0, NAMES_NOT_PARSEABLE)
LAYER_NOT_RUN = FailedTests(None, 0, NOT_RUN)
NONE_FAILED = FailedTests(())

_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def _clean(name: str) -> str:
    name = _CONTROL.sub("", name).strip()
    if len(name) > MAX_NAME_LENGTH:
        name = name[: MAX_NAME_LENGTH - 1] + "…"
    return name


def _bounded(found: Sequence[str]) -> FailedTests:
    """Distinct names in order of appearance, capped."""
    seen: dict[str, None] = {}
    for raw in found:
        name = _clean(raw)
        if name:
            seen.setdefault(name)
    unique = list(seen)
    return FailedTests(tuple(unique[:MAX_NAMES]), max(0, len(unique) - MAX_NAMES))


def runner_of(command: Sequence[str]) -> str | None:
    """`pytest`, `cargo` or `go` when the layer's command is plainly that runner, else None.
    Read from the command, never from the output, so a wrapper script is simply unknown."""
    tokens = [os.path.basename(t).lower() for t in command]
    for i, token in enumerate(tokens):
        if token in ("pytest", "py.test"):
            return "pytest"
        if token == "-m" and tokens[i + 1 : i + 2] in (["pytest"], ["py.test"]):
            return "pytest"
        if token in ("cargo", "go") and "test" in tokens[i + 1 :]:
            return "cargo" if token == "cargo" else "go"
    return None


# ----------------------------------------------------------------------------------- pytest

_PYTEST_SUMMARY_HEADER = "short test summary info"
_PYTEST_LINE = re.compile(r"^(FAILED|ERROR) (.+)$")
_PYTEST_COUNT = re.compile(r"(\d+) (failed|errors?)\b")
_PYTEST_FINAL = re.compile(r"^\d+ \w[\w ,]* in [\d.]+s|^no tests ran\b")


def _pytest_node(rest: str) -> str:
    """`path::name[a - b] - message` -> `path::name[a - b]`: the message starts at the first
    ` - ` that is not inside square brackets (a test id may hold ` - ` in its parameters)."""
    depth = 0
    for i, ch in enumerate(rest):
        if ch == "[":
            depth += 1
        elif ch == "]" and depth:
            depth -= 1
        elif depth == 0 and rest.startswith(" - ", i):
            return rest[:i]
    return rest


def _parse_pytest(output: str, exit_code: int | None) -> FailedTests:
    if exit_code in (0, 5):  # 5: no tests were collected, so none failed
        return NONE_FAILED
    if exit_code not in (1, 2):  # 3 internal error, 4 usage error, anything else
        return UNKNOWN
    entries: list[str] = []
    in_section = False
    expected: int | None = None
    for raw in output.splitlines():
        line = _ANSI.sub("", raw).rstrip()
        stripped = line.strip().strip("= ").strip()
        if stripped == _PYTEST_SUMMARY_HEADER:
            # the last section is the runner's own; an earlier one is captured test output
            in_section, entries = True, []
        elif in_section:
            if match := _PYTEST_LINE.match(line):
                entries.append(_pytest_node(match.group(2)))
            elif line.startswith(("!", "=")) or _PYTEST_FINAL.match(stripped):
                in_section = False  # other lines are the rest of a multi-line message
        if _PYTEST_FINAL.match(stripped):
            expected = sum(int(n) for n, _ in _PYTEST_COUNT.findall(stripped))
    # the runner says how many tests failed or errored; names that do not add up are not names
    if not entries or len(entries) != expected:
        return UNKNOWN
    return _bounded(entries)


# ------------------------------------------------------------------------------------ cargo

_CARGO_LINE = re.compile(r"^test (.+?) \.\.\. FAILED$")
_CARGO_RESULT = re.compile(r"^test result: (?:ok|FAILED)\. \d+ passed; (\d+) failed;")


def _parse_cargo(output: str, exit_code: int | None) -> FailedTests:
    if exit_code == 0:
        return NONE_FAILED
    lines = output.splitlines()
    found: list[str] = []
    failed_total = 0
    results = 0
    for i, line in enumerate(lines):
        line = line.rstrip()
        if match := _CARGO_LINE.match(line):
            found.append(match.group(1))
        elif match := _CARGO_RESULT.match(line):
            results += 1
            failed_total += int(match.group(1))
        elif line == "failures:" and i + 1 < len(lines) and lines[i + 1].startswith("    "):
            for entry in lines[i + 1 :]:
                if not entry.startswith("    ") or not entry.strip():
                    break
                found.append(entry.strip())
    if results == 0 or failed_total == 0 or not found:
        return UNKNOWN  # no `test result:` line (a build error?), or a failure with no name
    return _bounded(found)


_CARGO_COUNTS = re.compile(
    r"^test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;"
)


def cargo_summary(output: str) -> str | None:
    """`1298 passed, 4 failed, 0 ignored` summed over every `test result:` line of `cargo test`
    output (one per test binary and for the doc tests), or None when there is no such line (a
    build error)."""
    totals = [0, 0, 0]
    seen = False
    for raw in output.splitlines():
        if match := _CARGO_COUNTS.match(raw.rstrip()):
            seen = True
            for i in range(3):
                totals[i] += int(match.group(i + 1))
    if not seen:
        return None
    return f"{totals[0]} passed, {totals[1]} failed, {totals[2]} ignored"


# -------------------------------------------------------------------------------------- go

_GO_FAIL = re.compile(r"^\s*--- FAIL: (\S+)")
_GO_PACKAGE = re.compile(r"^FAIL\t(\S+)\t")


def _parse_go(output: str, exit_code: int | None) -> FailedTests:
    if exit_code == 0:
        return NONE_FAILED
    found: list[str] = []
    pending: list[str] = []
    for line in output.splitlines():
        if match := _GO_FAIL.match(line):
            pending.append(match.group(1))
        elif match := _GO_PACKAGE.match(line):
            found += [f"{match.group(1)}::{name}" for name in pending]
            pending = []
    found += pending  # a failure not followed by its package line keeps the bare name
    return _bounded(found) if found else UNKNOWN


_PARSERS = {"pytest": _parse_pytest, "cargo": _parse_cargo, "go": _parse_go}


def parse_failed_tests(
    command: Sequence[str], output: str, status: str, exit_code: int | None
) -> FailedTests:
    """The failed tests of one layer run. `status` is the run status ("passed", "failed",
    "not-run")."""
    if status == "not-run":
        return LAYER_NOT_RUN
    if status == "passed":
        return NONE_FAILED
    runner = runner_of(command)
    if runner is None:
        return UNKNOWN
    return _PARSERS[runner](output, exit_code)


# ------------------------------------------------------------------------------- showing it


def describe(names: Sequence[str], total: int, limit: int = SHOWN) -> list[str]:
    """The names to show (at most `limit`) and, when more exist, an `and N more` line."""
    shown = list(names[:limit])
    if total > len(shown):
        shown.append(f"and {total - len(shown)} more")
    return shown


RUN_LINE_PREFIX = "  failed test: "
RUN_UNKNOWN_PREFIX = "  failing test names are not recorded"
RUN_MORE = re.compile(r"^  and (\d+) more failed tests?$")


def run_lines(failed: FailedTests, limit: int = SHOWN) -> list[str]:
    """The lines `rr run` prints under a failed layer: up to `limit` names, then `and N more`;
    or one line saying the names are not known. Nothing when the run is known to have no names."""
    if failed.names is None:
        return [f"{RUN_UNKNOWN_PREFIX} ({failed.reason})"]
    shown = failed.names[:limit]
    lines = [f"{RUN_LINE_PREFIX}{name}" for name in shown]
    rest = failed.total - len(shown)
    if rest:
        lines.append(f"  and {rest} more failed test{'s' if rest != 1 else ''}")
    return lines


def failing_suffix(names: Sequence[str] | None, truncated: int, limit: int = SHOWN) -> str:
    """` ; failing tests: a, b and 3 more` for a gate message, or "" when none are known."""
    if not names:
        return ""
    return FAILING_MARKER + ", ".join(describe(names, len(names) + truncated, limit))
