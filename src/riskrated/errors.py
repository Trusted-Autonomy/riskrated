"""Exception types. Everything derived from RiskratedError maps to exit code 2.

Exit code 2 means "the tool is broken or misconfigured", never "the gate is red". A gate
that is red (a real finding about the target) exits 1 and never raises these.
"""

from __future__ import annotations

from pathlib import Path


class RiskratedError(Exception):
    """Configuration, schema or resolver failure: the gate could not give a verdict."""


class ConfigError(RiskratedError):
    """riskrated.toml is missing, malformed, has unknown keys or unsafe paths."""


class RegisterError(RiskratedError):
    """The risk register cannot be loaded. Carries a path and, where known, a line number."""

    def __init__(self, path: Path, line: int | None, message: str) -> None:
        self.path = path
        self.line = line
        self.message = message
        where = f"{path}:{line}" if line is not None else f"{path}"
        super().__init__(f"{where}: {message}")


class ResolverError(RiskratedError):
    """An evidence resolver could not produce an inventory (command missing, crashed)."""


class GrammarMissingError(RiskratedError):
    """A language's optional grammar extra is not installed, so its files cannot be read.

    Raised instead of skipping the file: a scan that silently drops a language is not a pass.
    """
