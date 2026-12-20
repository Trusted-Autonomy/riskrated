"""`rr init`: write a minimal working `riskrated.toml` and register in one command.

    rr init [--config FILE] [--force]

Writes the config and, next to it, `risk_register.yaml` with one placeholder row (below the gate's
threshold, so it passes until you replace it). Never overwrites a file unless `--force`.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .errors import ConfigError, RiskratedError
from .starter import MINIMAL_REGISTER, MINIMAL_TOML

REGISTER_NAME = "risk_register.yaml"


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="rr init", allow_abbrev=False, description=__doc__)
    parser.add_argument("--config", default="riskrated.toml", help="config file to write")
    parser.add_argument("--force", action="store_true", help="overwrite existing files")
    try:
        ns = parser.parse_args(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 2
    config = Path(ns.config)
    register = config.parent / REGISTER_NAME
    try:
        existing = [p for p in (config, register) if p.exists()]
        if existing and not ns.force:
            raise ConfigError(
                f"{', '.join(str(p) for p in existing)} already exists; nothing written "
                "(use --force to overwrite)"
            )
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text(MINIMAL_TOML, encoding="utf-8")
        register.write_text(MINIMAL_REGISTER, encoding="utf-8")
    except RiskratedError as exc:
        print(f"rr init: error: {exc}", file=sys.stderr)
        return 2
    print(f"Wrote {config} and {register}.")
    print("Next: replace the placeholder row with a real risk, then `rr run` and `rr check all`; "
          "for CI, `rr ci template github --out .github/workflows/riskrated.yml`.")
    return 0
