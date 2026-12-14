"""Built-in evidence resolvers and their factory."""

from __future__ import annotations

from ..config import Config, Layer
from ..errors import ConfigError
from .base import Dead, EvidenceResolver, Resolved, RunResult
from .manifest import ManifestResolver
from .pytest_resolver import PytestResolver, pytest_summary
from .scan_resolver import SCAN_RESOLVER_KEY, ScanResolver

__all__ = [
    "Dead",
    "EvidenceResolver",
    "ManifestResolver",
    "PytestResolver",
    "Resolved",
    "SCAN_RESOLVER_KEY",
    "RunResult",
    "ScanResolver",
    "build_resolver",
    "build_resolvers",
    "pytest_summary",
]


def build_resolver(config: Config, layer: Layer) -> EvidenceResolver:
    if layer.kind == "pytest":
        return PytestResolver(config, layer)
    if layer.kind == "manifest":
        return ManifestResolver(config, layer)
    raise ConfigError(f"layer {layer.name!r}: no resolver for kind {layer.kind!r}")


def build_resolvers(config: Config) -> dict[str, EvidenceResolver]:
    """One resolver per layer, plus (only when `[scans]` is configured) the scan resolver under
    `SCAN_RESOLVER_KEY`; `check_trace` uses it for `scan:` citations."""
    resolvers = {layer.name: build_resolver(config, layer) for layer in config.layers}
    if config.scans is not None:
        resolvers[SCAN_RESOLVER_KEY] = ScanResolver(config)
    return resolvers
