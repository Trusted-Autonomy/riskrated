"""The gate keys of the pull request's base config, and the stricter of base and head.

A pull request can edit `riskrated.toml`. Read from the head only, that lets its author switch the
check off (`[mode] stage = "report-only"`), raise `[gate] min_score` so fewer rows are gated, or set
`[ci.pr] fail_on = "none"`. In pull-request mode `rr ci` therefore reads the same keys from the base
ref (`git show BASE:riskrated.toml`) and uses the stricter value of each. A head value that is
looser than the base is also reported as a blocking `[ci-config-loosened]` finding.

Plain code, no model. A base ref with no config file (an adoption pull request) leaves the head
values in force.
"""

from __future__ import annotations

import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..assurance.settings import STAGES
from ..config import DEFAULT_MIN_SCORE

DEFAULT_PR_FAIL_ON = "touched"
TAG = "[ci-config-loosened]"
# Position in each list: later is stricter.
_STAGE_ORDER = ("report-only", "enforce")
_FAIL_ON_ORDER = ("none", "touched", "any")


@dataclass(frozen=True)
class GateKeys:
    stage: str = "enforce"
    min_score: int = DEFAULT_MIN_SCORE
    pr_fail_on: str = DEFAULT_PR_FAIL_ON


@dataclass(frozen=True)
class Loosened:
    key: str
    base: str
    head: str

    def line(self) -> str:
        return f"{TAG} {self.key}: base {self.base}, head {self.head}"


def _table(raw: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    value = raw.get(key)
    return value if isinstance(value, dict) else {}


def keys_from_raw(raw: Mapping[str, Any], fallback: GateKeys) -> GateKeys:
    """The three keys from parsed TOML. A missing key takes its default; a value of the wrong
    type is ignored here (the head config is validated by `load_config`, which runs first) and
    falls back to `fallback`."""
    mode = _table(raw, "mode")
    gate = _table(raw, "gate")
    pr = _table(_table(raw, "ci"), "pr")
    stage = mode.get("stage", "enforce")
    min_score = gate.get("min_score", DEFAULT_MIN_SCORE)
    fail_on = pr.get("fail_on", DEFAULT_PR_FAIL_ON)
    return GateKeys(
        stage=stage if stage in STAGES else fallback.stage,
        min_score=(min_score if isinstance(min_score, int) and not isinstance(min_score, bool)
                   else fallback.min_score),
        pr_fail_on=fail_on if fail_on in _FAIL_ON_ORDER else fallback.pr_fail_on,
    )


def parse_base_keys(text: str, fallback: GateKeys) -> GateKeys | None:
    """None when the base file is not valid TOML (the caller then keeps the head values)."""
    try:
        raw = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return None
    return keys_from_raw(raw, fallback)


def stricter(base: GateKeys, head: GateKeys) -> tuple[GateKeys, list[Loosened]]:
    """The effective keys (the stricter of each) and what the head loosened against the base."""
    loosened: list[Loosened] = []
    stage = head.stage
    if _STAGE_ORDER.index(head.stage) < _STAGE_ORDER.index(base.stage):
        loosened.append(Loosened("[mode] stage", base.stage, head.stage))
        stage = base.stage
    elif _STAGE_ORDER.index(head.stage) > _STAGE_ORDER.index(base.stage):
        stage = head.stage
    # A lower min_score gates more rows, so lower is stricter.
    min_score = min(base.min_score, head.min_score)
    if head.min_score > base.min_score:
        loosened.append(Loosened("[gate] min_score", str(base.min_score), str(head.min_score)))
    fail_on = head.pr_fail_on
    if _FAIL_ON_ORDER.index(head.pr_fail_on) < _FAIL_ON_ORDER.index(base.pr_fail_on):
        loosened.append(Loosened("[ci.pr] fail_on", base.pr_fail_on, head.pr_fail_on))
        fail_on = base.pr_fail_on
    return GateKeys(stage, min_score, fail_on), loosened


def head_keys(config_path: Path) -> GateKeys:
    return keys_from_raw(tomllib.loads(config_path.read_text(encoding="utf-8")), GateKeys())
