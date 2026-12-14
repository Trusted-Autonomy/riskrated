"""The `[mutation]` table of riskrated.toml, parsed here (the core loader only reserves the key).

.. code-block:: toml

    [mutation]
    source_root = "src/app"        # decision ids are relative to this; must be the lock root of
                                   # the `rr trace run` evidence (default: [authz].source_root)
    security = true                # the decisions `[authz]` identifies are mutation-required
    decisions = ["session.py::issue_token::1"]   # more exact decision ids
    kill_ratio = 1.0               # killed / (killed + survived - equivalent) must reach this
    dispositions = "riskrated.dispositions.json"

    [mutation.ratios]              # per-decision kill ratio, overriding kill_ratio
    "session.py::issue_token::1" = 0.8

The evidence directory is `[tracing].evidence_dir` (default `.riskrated/evidence`); the mutants
are run by the existing `rr trace mutate` machinery on a stored `rr trace run`. Unknown keys are
errors.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from riskrated.authz.settings import (
    parse_authz,
    rel_path,
    stage_of,
    str_list,
    table,
)
from riskrated.errors import ConfigError

_KEYS = {"source_root", "security", "decisions", "kill_ratio", "ratios", "dispositions"}


@dataclass(frozen=True)
class MutationSettings:
    source_root: str = "."
    security: bool = True
    decisions: tuple[str, ...] = ()
    kill_ratio: float = 1.0
    ratios: tuple[tuple[str, float], ...] = ()
    dispositions: str | None = None
    stage: str = "enforce"
    has_authz: bool = False

    def ratio_for(self, decision_id: str) -> float:
        return dict(self.ratios).get(decision_id, self.kill_ratio)


def _ratio(value: object, where: str, config_path: Path) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float) or not 0.0 <= value <= 1.0:
        raise ConfigError(f"{config_path}: {where} must be a number between 0 and 1, got {value!r}")
    return float(value)


def parse_mutation(raw: dict[str, Any], config_path: Path) -> MutationSettings | None:
    """The `[mutation]` settings, or None when the table is absent (the gate is then off)."""
    t = table(raw, "mutation", _KEYS, config_path)
    if t is None:
        return None
    authz = parse_authz(raw, config_path)
    ratios_raw = t.get("ratios", {})
    if not isinstance(ratios_raw, dict):
        raise ConfigError(f"{config_path}: [mutation.ratios] must be a table of id = ratio")
    security = t.get("security", True)
    if not isinstance(security, bool):
        raise ConfigError(f"{config_path}: [mutation].security must be true or false")
    default_root = authz.source_root if authz is not None else "."
    return MutationSettings(
        source_root=rel_path(
            t.get("source_root", default_root), "[mutation].source_root", config_path
        ),
        security=security,
        decisions=str_list(t.get("decisions", []), "[mutation].decisions", config_path),
        kill_ratio=_ratio(t.get("kill_ratio", 1.0), "[mutation].kill_ratio", config_path),
        ratios=tuple(
            sorted(
                (str(k), _ratio(v, f"[mutation.ratios].{k}", config_path))
                for k, v in ratios_raw.items()
            )
        ),
        dispositions=(
            rel_path(t["dispositions"], "[mutation].dispositions", config_path)
            if "dispositions" in t
            else None
        ),
        stage=stage_of(raw, config_path),
        has_authz=authz is not None,
    )
