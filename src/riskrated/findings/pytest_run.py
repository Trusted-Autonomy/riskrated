"""Run chosen pytest node ids of a layer in a child process and read pytest's own report.

Same mechanics as the pytest resolver: the layer's configured `command` and `root`, a child
process, nothing imported into riskrated. The per-test outcome comes from pytest's `-rA` short
summary (`PASSED|FAILED|ERROR|XFAIL|XPASS <nodeid> [- detail]`); a strict xfail that passed is
printed by pytest as `FAILED <nodeid> - [XPASS(strict)] ...` and is told apart here.
"""

from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass
from pathlib import PurePosixPath

from ..config import Config, Layer
from ..resolvers.base import run_command

PASSED = "passed"
FAILED = "failed"
ERROR = "error"
XFAILED = "xfailed"
XPASSED = "xpassed"
XPASS_STRICT = "xpass-strict"
NOT_RUN = "not-run"
_SEVERITY = (PASSED, XFAILED, XPASSED, XPASS_STRICT, FAILED, ERROR, NOT_RUN)

_LINE_RE = re.compile(r"^(PASSED|FAILED|ERROR|XFAIL|XPASS) (\S.*?)(?: - (.*))?$")
_STATUS = {
    "PASSED": PASSED, "FAILED": FAILED, "ERROR": ERROR, "XFAIL": XFAILED, "XPASS": XPASSED,
}


@dataclass(frozen=True)
class NodeResult:
    status: str
    detail: str = ""


@dataclass(frozen=True)
class PytestRun:
    command: tuple[str, ...]
    exit_code: int
    nodes: dict[str, NodeResult]
    tail: str  # last lines of output, for messages


def entry_ref(config: Config, layer: Layer, entry: str) -> str:
    """The pytest argument for a register citation: layer prefix and layer root removed."""
    ref = entry[len(layer.prefix):]
    root = layer.root.rstrip("/")
    if root not in ("", "."):
        prefix = root + "/"
        if ref.startswith(prefix):
            ref = ref[len(prefix):]
    return ref


def entry_file(config: Config, layer: Layer, entry: str) -> str:
    """Project-relative posix path of the test file a citation names."""
    file_part = entry_ref(config, layer, entry).split("::", 1)[0]
    absolute = config.layer_cwd(layer) / file_part
    return PurePosixPath(os.path.relpath(absolute, config.root)).as_posix()


def parse_summary(output: str) -> dict[str, NodeResult]:
    nodes: dict[str, NodeResult] = {}
    for raw in output.splitlines():
        m = _LINE_RE.match(raw.rstrip())
        if not m:
            continue
        status, node, detail = _STATUS[m.group(1)], m.group(2).strip(), m.group(3) or ""
        if status == FAILED and "XPASS(strict)" in detail:
            status = XPASS_STRICT
        known = nodes.get(node)
        if known is None or _SEVERITY.index(status) > _SEVERITY.index(known.status):
            nodes[node] = NodeResult(status, detail)
    return nodes


def run_refs(config: Config, layer: Layer, refs: list[str]) -> PytestRun:
    """Run `refs` (node ids as pytest takes them, relative to the layer root) once."""
    command = (*layer.command, "-q", "-rA", *refs)
    done = run_command(command, config.layer_cwd(layer), what=f"layer {layer.name!r}")
    output = done.stdout + done.stderr
    tail = "\n".join(output.strip().splitlines()[-6:])
    return PytestRun(command, done.returncode, parse_summary(output), tail)


def describe_command(run: PytestRun, limit: int = 6) -> str:
    """The command as a person would re-run it, bounded when many node ids are listed."""
    parts = list(run.command)
    if len(parts) > limit + 4:
        parts = [*parts[: limit + 4], "..."]
    return " ".join(shlex.quote(p) for p in parts)


def outcome_for(ref: str, nodes: dict[str, NodeResult]) -> tuple[str, str, int]:
    """(worst status, its detail, matched node count) of the nodes a citation names.

    A node matches when it is the ref, a parametrized instance `ref[...]`, or lives under it
    (`ref::...`, a whole file or class). A module that failed to import shows as a bare file."""
    file_part = ref.split("::", 1)[0]
    matched = [
        r for node, r in nodes.items()
        if node == ref or node.startswith(ref + "[") or node.startswith(ref + "::")
        or (node == file_part and node != ref)
    ]
    if not matched:
        return NOT_RUN, "", 0
    worst = max(matched, key=lambda r: _SEVERITY.index(r.status))
    return worst.status, worst.detail, len(matched)
