"""The `manifest` resolver: scenario names from a command's output, no module import.

The layer's `command` prints one scenario name per line. The target's code runs in that
command's own process; riskrated only reads text. This replaces the old gate's
a direct import of the scenario list.

Manifest layers are not run by the gate (end-to-end scenarios usually need infrastructure such
as Docker); `run` reports `not-run` so no report can read as if they had been.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence

from ..config import Config, Layer
from ..errors import ResolverError
from ..failed_tests import LAYER_NOT_RUN
from .base import Dead, Resolved, RunResult, run_command


class ManifestResolver:
    layer_kind = "manifest"

    def __init__(self, config: Config, layer: Layer) -> None:
        self.config = config
        self.layer = layer
        self.warnings: list[str] = []
        self._names: set[str] | None = None

    def prepare(self) -> None:
        if self._names is not None:
            return
        result = run_command(
            self.layer.command, self.config.layer_cwd(self.layer),
            what=f"layer {self.layer.name!r}",
        )
        if result.returncode != 0:
            tail = (result.stderr or result.stdout).strip().splitlines()[-3:]
            raise ResolverError(
                f"layer {self.layer.name!r}: manifest command {list(self.layer.command)!r} "
                f"exited {result.returncode}: {' | '.join(tail)}"
            )
        self._names = {line.strip() for line in result.stdout.splitlines() if line.strip()}
        if not self._names:
            raise ResolverError(
                f"layer {self.layer.name!r}: manifest command printed no scenario names"
            )

    def _inventory(self) -> set[str]:
        if self._names is None:
            raise ResolverError(f"layer {self.layer.name!r}: resolver used before prepare()")
        return self._names

    def resolve(self, entry: str) -> Resolved | Dead:
        name = entry[len(self.layer.prefix):]
        if name in self._inventory():
            return Resolved(entry)
        return Dead(
            f"dead {self.layer.word} reference {entry!r} -- no scenario named {name!r} is "
            f"registered in {self.layer.source}"
        )

    def known_count(self) -> int:
        return len(self._inventory())

    def unscoped(self, cited: Iterable[str]) -> list[str]:
        return []

    def run(self, refs: Sequence[str]) -> RunResult:
        return RunResult(
            layer=self.layer.name,
            kind=self.layer_kind,
            command=self.layer.command,
            status="not-run",
            exit_code=None,
            summary="manifest layer: scenarios are listed, not executed, by the gate",
            elapsed_s=0.0,
            output="",
            failed_tests=LAYER_NOT_RUN,
        )
