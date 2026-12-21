"""Resolver for `scan:<name>` citations (only built when `[scans]` is configured).

A scan citation resolves when `<[scans].dir>/<name>.json` exists and parses. It answers the same
question the other resolvers do (does the cited thing exist right now?) and nothing more:
whether the scan is expired, stale or clean is `rr check scans`.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence

from ..config import Config, Layer
from ..errors import ConfigError
from ..failed_tests import LAYER_NOT_RUN
from ..scans.model import load_records, record_file
from ..scans.settings import SCAN_PREFIX, valid_scan_name
from .base import Dead, Resolved, RunResult

# The key under which the scan resolver sits next to the layer resolvers. Layer names are free
# text, so the key ends in the citation prefix, which no layer may use (config.py enforces it).
SCAN_RESOLVER_KEY = SCAN_PREFIX


class ScanResolver:
    layer_kind = "scan"

    def __init__(self, config: Config) -> None:
        if config.scans is None:
            raise ConfigError("scan resolver built without a [scans] table")
        self.config = config
        self.directory = config.resolve(config.scans.dir)
        self.layer = Layer(
            name="scan", prefix=SCAN_PREFIX, kind="scan", root=".", command=(),
            source=f"the scan records in {config.scans.dir}", results_dir=None,
            description="scan evidence",
        )
        self.warnings: list[str] = []
        self._names: set[str] | None = None

    def prepare(self) -> None:
        if self._names is None:
            self._names = set(load_records(self.directory))  # strict: a bad record is exit 2

    def _inventory(self) -> set[str]:
        if self._names is None:
            raise ConfigError("scan resolver used before prepare()")
        return self._names

    def resolve(self, entry: str) -> Resolved | Dead:
        name = entry[len(SCAN_PREFIX):]
        if not valid_scan_name(name):
            return Dead(
                f"dead scan reference {entry!r} -- not a valid scan name (letters, digits, "
                f"'.', '_', '-')"
            )
        if name in self._inventory():
            return Resolved(entry)
        scans = self.config.scans
        assert scans is not None
        shown = record_file(self.directory, name).relative_to(self.config.root)
        return Dead(
            f"dead scan reference {entry!r} -- no scan record at {shown} "
            f"(run the scanner, then `rr scans record --name {name} ...`)"
        )

    def known_count(self) -> int:
        return len(self._inventory())

    def unscoped(self, cited: Iterable[str]) -> list[str]:
        return []

    def run(self, refs: Sequence[str]) -> RunResult:
        return RunResult(
            layer=self.layer.name, kind=self.layer_kind, command=(), status="not-run",
            exit_code=None,
            summary="scan evidence is produced by the scanner and imported with "
                    "`rr scans record`; riskrated never runs a scanner",
            elapsed_s=0.0, output="", failed_tests=LAYER_NOT_RUN,
        )
