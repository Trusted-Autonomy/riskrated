"""Shared loading for the findings commands: config, register, settings, imported reports."""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass
from pathlib import Path

from ..config import Config, load_config
from ..provisional import load_register_noticed
from ..register import Register
from .model import FindingsData
from .parse import merge, parse_report
from .settings import FindingsSettings, load_settings

EXIT_OK = 0
EXIT_GATE_FAILURE = 1
EXIT_ERROR = 2
DEFAULT_CONFIG = "riskrated.toml"


@dataclass(frozen=True)
class Context:
    config: Config
    register: Register
    settings: FindingsSettings
    data: FindingsData


def add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--config", default=DEFAULT_CONFIG, help="path to riskrated.toml")
    parser.add_argument(
        "--root", default=None,
        help="project root config paths are relative to (default: the config file's directory)",
    )


def label_for(root: Path, path: Path) -> str:
    """How a report is named as `source_report`: project-relative posix, else as given."""
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def load_data(config: Config, settings: FindingsSettings) -> FindingsData:
    parts = [
        parse_report(config.resolve(rel), label_for(config.root, config.resolve(rel)))
        for rel in settings.reports
    ]
    return merge(parts)


def load_context(args: argparse.Namespace) -> Context:
    config = load_config(Path(args.config), Path(args.root) if args.root else None)
    register = load_register_noticed(config.resolve(config.register_path), config.register_format)
    settings = load_settings(config)
    return Context(config, register, settings, load_data(config, settings))


def has_findings_data(ctx: Context) -> bool:
    return ctx.settings.configured or any(row.findings for row in ctx.register.rows)


def emit_warnings(warnings: tuple[str, ...] | list[str]) -> None:
    for warning in warnings:
        print(f"rr: warning: {warning}", file=sys.stderr)

