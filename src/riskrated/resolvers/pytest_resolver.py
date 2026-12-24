"""The `pytest` resolver: real collection via `pytest --collect-only -q`.

Behavior is the old `vv.check_traceability` behavior, on purpose (plan 01, phase 1a):

- the inventory is whatever `pytest --collect-only -q` prints as `path.py::name` lines, so a
  renamed, deleted or unimportable test is missing here exactly as it would be in a real run;
- a citation `pytest:server/tests/test_x.py::test_y` has the layer root (`server/`) stripped,
  then matches a collected node id, or the base name of a parametrized node `test_y[...]`;
- a citation with no `::` matches if the file collected at least one test.

New over the old code: the collection exit code is kept. Collection errors (pytest exit 2)
do not abort the gate (the old gate did not either, and a file that failed to import is
simply absent, so every citation of it is reported dead), but they are surfaced as a warning
so the unscoped list is not mistaken for the whole suite.
"""

from __future__ import annotations

import re
import time
from collections.abc import Iterable, Sequence

from ..config import Config, Layer
from ..errors import ResolverError
from ..failed_tests import cargo_summary, parse_failed_tests, runner_of
from .base import Dead, Resolved, RunResult, run_command

_NODE_ID_RE = re.compile(r"^\S+\.py::\S+$")
_SUMMARY_RE = re.compile(r"^\d+ (passed|failed|error)")


def pytest_summary(output: str) -> str:
    """pytest's final summary line, tolerant of the '=' padding being absent (no TTY)."""
    for line in reversed(output.splitlines()):
        stripped = line.strip().strip("= ").strip()
        if _SUMMARY_RE.match(stripped):
            return stripped
    return "(summary line not found -- see raw output)"


def layer_summary(command: Sequence[str], output: str) -> str:
    """The run's summary line: `cargo test`'s totals when the command is `cargo test` (a layer of
    kind `pytest` runs whatever command it names), else pytest's own line."""
    if runner_of(command) == "cargo":
        found = cargo_summary(output)
        if found is not None:
            return found
    return pytest_summary(output)


class PytestResolver:
    layer_kind = "pytest"

    def __init__(self, config: Config, layer: Layer) -> None:
        self.config = config
        self.layer = layer
        self.warnings: list[str] = []
        self._node_ids: set[str] | None = None
        self._files: set[str] = set()

    def _strip_root(self, path: str) -> str:
        root = self.layer.root.rstrip("/")
        if root in ("", "."):
            return path
        prefix = root + "/"
        return path[len(prefix):] if path.startswith(prefix) else path

    def prepare(self) -> None:
        if self._node_ids is not None:
            return
        command = (*self.layer.command, "--collect-only", "-q")
        result = run_command(
            command, self.config.layer_cwd(self.layer), what=f"layer {self.layer.name!r}"
        )
        node_ids = {
            line.strip() for line in result.stdout.splitlines() if _NODE_ID_RE.match(line.strip())
        }
        if result.returncode not in (0, 2) or (result.returncode != 0 and not node_ids):
            tail = (result.stderr or result.stdout).strip().splitlines()[-3:]
            raise ResolverError(
                f"layer {self.layer.name!r}: `{' '.join(command)}` exited {result.returncode} "
                f"and collected nothing usable: {' | '.join(tail)}"
            )
        if result.returncode != 0:
            self.warnings.append(
                f"layer {self.layer.name!r}: pytest collection exited {result.returncode} "
                f"(collection errors); files that failed to import are treated as having no tests"
            )
        self._node_ids = node_ids
        self._files = {node_id.split("::", 1)[0] for node_id in node_ids}

    def _inventory(self) -> set[str]:
        if self._node_ids is None:
            raise ResolverError(f"layer {self.layer.name!r}: resolver used before prepare()")
        return self._node_ids

    def resolve(self, entry: str) -> Resolved | Dead:
        node_ids = self._inventory()
        ref = self._strip_root(entry[len(self.layer.prefix):])
        word = self.layer.word
        if "::" in ref:
            # A parametrized test collects only as name[param]; its base name is live too.
            parametrized = any(n.startswith(ref + "[") for n in node_ids)
            if ref in node_ids or parametrized:
                return Resolved(entry)
            return Dead(
                f"dead {word} reference {entry!r} -- no such test is currently collectible "
                f"(renamed, deleted, or never existed)"
            )
        if ref in self._files:
            return Resolved(entry)
        return Dead(
            f"dead {word} reference {entry!r} -- that file has no currently-collectible tests "
            f"(or doesn't exist)"
        )

    def known_count(self) -> int:
        return len(self._inventory())

    def unscoped(self, cited: Iterable[str]) -> list[str]:
        self._inventory()
        referenced = {
            self._strip_root(entry[len(self.layer.prefix):]).split("::", 1)[0] for entry in cited
        }
        return sorted(self._files - referenced)

    def run(self, refs: Sequence[str]) -> RunResult:
        """Run the whole suite (as the old report generator did); `refs` is recorded only."""
        command = (*self.layer.command, "-q")
        start = time.monotonic()
        result = run_command(
            command, self.config.layer_cwd(self.layer), what=f"layer {self.layer.name!r}"
        )
        elapsed = time.monotonic() - start
        output = result.stdout + result.stderr
        status = "passed" if result.returncode == 0 else "failed"
        return RunResult(
            layer=self.layer.name,
            kind=self.layer_kind,
            command=command,
            status=status,
            exit_code=result.returncode,
            summary=layer_summary(command, output),
            elapsed_s=elapsed,
            output=output,
            failed_tests=parse_failed_tests(command, output, status, result.returncode),
        )
