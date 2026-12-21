"""Run the configured checks as `rr` subprocesses, parse their text, classify the findings.

Every step is an ordinary `rr` command, so a project can run any of them by hand and get the same
answer. A step that exits 2 (tool or configuration error) is never turned into a pass.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import time
import tomllib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from .. import __version__
from ..assurance.ratchet import finding_key  # noqa: F401  (documents the key format used below)
from ..ci import git_info
from ..config import MIN_SCORE_CAP_ENV, Config
from ..errors import ConfigError
from ..failed_tests import FAILING_MARKER, RUN_LINE_PREFIX, RUN_MORE, RUN_UNKNOWN_PREFIX
from ..register import Register, Row
from . import baseconfig
from .model import CiReport, Finding, StepResult
from .settings import STEP_NAMES, CiSettings

# CI systems name the pull request's target branch in different variables.
_BASE_ENV = (
    "RR_CI_BASE_REF",
    "GITHUB_BASE_REF",
    "CI_MERGE_REQUEST_TARGET_BRANCH_NAME",
    "BITBUCKET_PR_DESTINATION_BRANCH",
    "CHANGE_TARGET",
    "BUILDKITE_PULL_REQUEST_BASE_BRANCH",
    "SYSTEM_PULLREQUEST_TARGETBRANCH",
    "CODEBUILD_WEBHOOK_BASE_REF",
)
_ROW_ID = re.compile(r"\b[A-Z][A-Z0-9]{1,9}-\d{1,5}\b")
_PATH = re.compile(r"[\w./\\-]+\.[A-Za-z0-9]{1,5}(?::(\d+))?")
_ACCEPTED_TAG = " [accepted by ratchet]"


@dataclass(frozen=True)
class Step:
    name: str
    argv: tuple[str, ...]
    parser: str = "generic"  # "gates" | "run" | "generic"


# ---------------------------------------------------------------------------------- planning


def _tables(config: Config) -> set[str]:
    with config.config_path.open("rb") as fh:
        return set(tomllib.load(fh))


def plan_steps(
    config: Config,
    settings: CiSettings,
    mode: str,
    base: str | None,
    out_dir: Path,
    *,
    run_suites: bool,
    only: tuple[str, ...] = (),
) -> list[Step]:
    """The steps to run, in order. `run` first and `drift` after the gates: the scope log the drift
    check writes lives in the output directory so it cannot make the run record stale."""
    cfg = str(config.config_path)
    tables = _tables(config)
    gates = Step("gates", ("check", "all", "--config", cfg, "--ci"), "gates")
    available: dict[str, Step] = {"gates": gates}
    if "routes" in tables:
        # A pull request is judged on the route files it adds; the publish gate checks them all.
        routes_argv: tuple[str, ...] = ("check", "routes", "--config", cfg)
        if mode == "pr" and base:
            routes_argv += ("--base-ref", base)
        available["routes"] = Step("routes", routes_argv)
    if "authz" in tables:
        available["authz"] = Step("authz", ("check", "authz", "--config", cfg))
    if "mutation" in tables:
        available["mutation"] = Step("mutation", ("check", "mutation", "--config", cfg))
    if "data" in tables:
        available["data-map"] = Step("data-map", ("check", "data-map", "--config", cfg))
    if settings.drift is not None:
        d = settings.drift
        argv = ["scan", "--check", str(config.resolve(d.root)), "--config", cfg,
                "--register", str(config.resolve(d.register or config.register_path)),
                "--repo-root", str(config.root),
                "--exclusion-log", str(out_dir / "scope-exclusions.md")]
        for t in d.tests:
            argv += ["--tests", str(config.resolve(t))]
        if d.dispositions:
            argv += ["--dispositions", str(config.resolve(d.dispositions))]
        available["drift"] = Step("drift", tuple(argv))
    baseline_file = config.resolve(config.assurance.baseline_path)
    if mode == "pr" and base and baseline_file.is_file():
        available["baseline"] = Step(
            "baseline", ("check", "baseline", "--base-ref", base, "--config", cfg)
        )
    if "vv" in tables:
        available["vv"] = Step("vv", ("check", "vv", "--config", cfg))

    wanted = list(only or settings.steps or [n for n in STEP_NAMES if n in available])
    steps: list[Step] = []
    if run_suites and settings.run_suites:
        steps.append(Step("run", ("run", "--config", cfg, "--ci"), "run"))
    for name in wanted:
        if name not in available:
            needs = {
                "routes": "a [routes] table", "authz": "an [authz] table",
                "mutation": "a [mutation] table", "data-map": "a [data] table",
                "drift": "a [ci.scan] table", "vv": "a [vv] table",
                "baseline": "pr mode, a base ref and an existing baseline file",
            }
            raise ConfigError(
                f"[ci] step {name!r} is selected but cannot run here: it needs "
                f"{needs.get(name, 'more setup')}"
            )
        steps.append(available[name])
    steps += [Step(" ".join(w[:2]), w) for w in settings.extra_steps]
    return steps


# ------------------------------------------------------------------------------------- git


def _git(root: Path, *args: str) -> tuple[int, str]:
    try:
        done = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True,
                              check=False)
    except OSError:
        return 127, ""
    return done.returncode, done.stdout


def resolve_base(root: Path, explicit: str | None, settings: CiSettings,
                 env: Mapping[str, str] | None = None) -> str | None:
    """The pull request's base ref: --base, then the pipeline's variable, then `[ci].base_ref`,
    then `origin/main`. Returns a ref git can resolve, or None when none can."""
    source = os.environ if env is None else env
    names = [explicit] if explicit else []
    names += [source.get(v, "") for v in _BASE_ENV]
    names += [settings.base_ref or "", "origin/main"]
    for raw in names:
        if not raw:
            continue
        name = raw.removeprefix("refs/heads/")
        if name.startswith("-"):
            raise ConfigError(f"base ref {name!r} is not a git ref")
        for candidate in (name, f"origin/{name}"):
            if _git(root, "rev-parse", "--verify", "--quiet", f"{candidate}^{{commit}}")[0] == 0:
                return candidate
        if explicit:
            raise ConfigError(f"--base {explicit!r} is not a ref in this checkout "
                              "(a shallow clone needs `fetch-depth: 0` or an explicit fetch)")
    return None


@dataclass(frozen=True)
class Diff:
    files: frozenset[str]
    # file -> changed line ranges on the new side (only recorded for files asked for)
    ranges: Mapping[str, tuple[tuple[int, int], ...]]


def diff_against(root: Path, base: str, hunk_files: tuple[str, ...] = ()) -> Diff:
    code, out = _git(root, "diff", "--name-only", "--relative", f"{base}...HEAD")
    if code != 0:
        raise ConfigError(f"cannot diff against {base!r}: no merge base with HEAD "
                          "(a shallow clone needs `fetch-depth: 0`)")
    files = frozenset(line.strip() for line in out.splitlines() if line.strip())
    ranges: dict[str, tuple[tuple[int, int], ...]] = {}
    for f in hunk_files:
        if f not in files:
            continue
        _, patch = _git(root, "diff", "-U0", "--relative", f"{base}...HEAD", "--", f)
        spans = []
        for m in re.finditer(r"^@@ -\S+ \+(\d+)(?:,(\d+))? @@", patch, re.MULTILINE):
            start, count = int(m.group(1)), int(m.group(2) or 1)
            spans.append((start, start + max(count, 1) - 1))
        ranges[f] = tuple(spans)
    return Diff(files, ranges)


# ---------------------------------------------------------------------------------- parsing

_GATE_HEADER = re.compile(r"^rr check (\S+): (PASS|FAIL)(?: \(.*\))?\s*$")
_ITEM = re.compile(r"^\s*[-*] (.+?)\s*$")


def parse_gates(step: str, stdout: str) -> tuple[list[Finding], list[str]]:
    """`rr check all` text: `rr check NAME: PASS|FAIL`, then `  - problem` lines."""
    findings: list[Finding] = []
    notes: list[str] = []
    gate = step
    for line in stdout.splitlines():
        header = _GATE_HEADER.match(line)
        if header:
            gate = header.group(1)
            continue
        if line.startswith("ratchet:"):
            gate = "ratchet"
            notes.append(line.strip())
            continue
        if line.startswith("rr check all:") or line.startswith("stage "):
            notes.append(line.strip())
            continue
        if line.strip().startswith("note:"):
            notes.append(line.strip())
            continue
        item = _ITEM.match(line)
        if not item:
            continue
        text = item.group(1)
        accepted = text.endswith(_ACCEPTED_TAG)
        text = text.removesuffix(_ACCEPTED_TAG)
        f_gate = "run-record" if text.startswith("run record:") else gate
        text = text.replace("run record: run record: ", "run record: ", 1)
        text, _, names = text.partition(FAILING_MARKER)
        findings.append(Finding(
            step, f_gate, text, accepted=accepted,
            detail=[n.strip() for n in names.split(", ")] if names else [],
        ))
    return findings, notes


def parse_run(step: str, stdout: str, exit_code: int) -> tuple[list[Finding], list[str]]:
    """`rr run`: a layer line `name: failed -- detail` is a finding; exit 1 with none is too."""
    findings: list[Finding] = []
    for line in stdout.splitlines():
        if re.match(r"^\S+: (failed|error)\b", line):
            findings.append(Finding(step, "suite", line.strip()))
        elif findings and line.startswith(RUN_LINE_PREFIX):
            findings[-1].detail.append(line[len(RUN_LINE_PREFIX):].strip())
        elif findings and (RUN_MORE.match(line) or line.startswith(RUN_UNKNOWN_PREFIX)):
            findings[-1].detail.append(line.strip())
    return findings, []


def parse_generic(
    step: str, stdout: str, stderr: str, exit_code: int
) -> tuple[list[Finding], list[str]]:
    """Any other command: each `- item` line is a finding; the rest is kept as notes."""
    findings = [
        Finding(step, step, m.group(1))
        for line in stdout.splitlines()
        if (m := _ITEM.match(line))
    ]
    if not findings:
        # `rr scan --check` prints `[kind] decision: message` lines
        findings = [
            Finding(step, step, line.strip())
            for line in stdout.splitlines()
            if re.match(r"^\[[a-z0-9-]+\] \S", line)
        ]
    return findings, []


# ------------------------------------------------------------------------------ classifying


def _paths_in(text: str) -> list[tuple[str, int | None]]:
    out = []
    for m in _PATH.finditer(text):
        token = m.group(0)
        line = int(m.group(1)) if m.group(1) else None
        if line is not None:
            token = token[: token.rindex(":")]
        out.append((token.lstrip("./"), line))
    return out


def _row_paths(row: Row) -> set[str]:
    found: set[str] = set()
    for entry in (*row.implementation, *row.covering_tests):
        found.update(p for p, _ in _paths_in(entry))
    return found


def classify(
    findings: list[Finding],
    register: Register,
    register_rel: str,
    root: Path,
    mode: str,
    fail_on: str,
    diff: Diff | None,
) -> None:
    """Set row, file, line, touched and blocking on each finding, in place."""
    rows = {r.id: r for r in register.rows}
    ordered = sorted(register.rows, key=lambda r: r.line)
    spans: dict[str, tuple[int, int]] = {}
    for i, row in enumerate(ordered):
        end = ordered[i + 1].line - 1 if i + 1 < len(ordered) else 10**9
        spans[row.id] = (row.line, end)
    register_ranges = diff.ranges.get(register_rel, ()) if diff else ()

    for f in findings:
        m = next((x for x in _ROW_ID.findall(f.message) if x in rows), None)
        hit_row = rows.get(m) if m else None
        f.row = hit_row.id if hit_row else None
        tokens = _paths_in(f.message)
        for token, line in tokens:
            if (root / token).is_file():
                f.file, f.line = token, line
                break
        if f.file is None and hit_row is not None:
            f.file, f.line = register_rel, hit_row.line
        if diff is not None:
            touched: bool | None = None
            if hit_row is not None:
                span = spans[hit_row.id]
                in_register = any(a <= span[1] and b >= span[0] for a, b in register_ranges)
                touched = in_register or bool(_row_paths(hit_row) & diff.files)
            if tokens and (touched is not True):
                hit = any(t in diff.files for t, _ in tokens)
                touched = True if hit else (touched if touched is not None else False)
            f.touched = touched
        f.blocking = _is_blocking(f, mode, fail_on)


def _is_blocking(f: Finding, mode: str, fail_on: str) -> bool:
    if f.accepted or fail_on == "none":
        return False
    if mode == "gate" or fail_on == "any":
        return True
    return f.touched is not False  # pr, "touched": unknown counts as touched (fail closed)


# ------------------------------------------------------------------------------- execution


_PROVISIONAL_NOTICE = re.compile(r"^rr: \d+ provisional risk row\(s\) in ")


def _tool_error_line(err: str, out: str) -> str:
    """The line that says why a step died: the first `error` line, else the first line that is
    not the provisional-rows notice every `rr` command prints first, else the first line."""
    lines = [x.strip() for x in (err + "\n" + out).splitlines() if x.strip()]
    if not lines:
        return "no output"
    for line in lines:
        if re.match(r"^rr[^:]*: error\b", line):
            return line
    return next((x for x in lines if not _PROVISIONAL_NOTICE.match(x)), lines[0])


def run_step(
    step: Step, config: Config, out_dir: Path, extra_env: Mapping[str, str] | None = None
) -> tuple[StepResult, str, str]:
    cmd = [sys.executable, "-m", "riskrated.cli", *step.argv]
    started = time.monotonic()
    try:
        env = {**os.environ, "PYTHONUNBUFFERED": "1", **(extra_env or {})}
        done = subprocess.run(cmd, cwd=config.config_dir, capture_output=True, text=True,
                              check=False, env=env)
        code, out, err = done.returncode, done.stdout, done.stderr
    except OSError as exc:
        code, out, err = 2, "", f"cannot start rr: {exc}"
    seconds = round(time.monotonic() - started, 2)
    logs = out_dir / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    log_name = re.sub(r"[^A-Za-z0-9_.-]+", "-", step.name).strip("-") + ".log"
    (logs / log_name).write_text(
        f"$ rr {' '.join(step.argv)}\n[exit {code}]\n--- stdout\n{out}\n--- stderr\n{err}\n",
        encoding="utf-8",
    )
    if step.parser == "gates":
        findings, notes = parse_gates(step.name, out)
    elif step.parser == "run":
        findings, notes = parse_run(step.name, out, code)
    else:
        findings, notes = parse_generic(step.name, out, err, code)
    result = StepResult(step.name, ["rr", *step.argv], code, seconds, findings, notes,
                        log=f"logs/{log_name}")
    if code not in (0, 1):
        result.notes.append(f"tool error (exit {code}): {_tool_error_line(err, out)}")
    elif code == 1 and not any(not f.accepted for f in findings):
        result.findings.append(Finding(
            step.name, step.name,
            f"`rr {' '.join(step.argv[:2])}` failed (exit 1) without itemised findings; see "
            f"{result.log}",
        ))
    return result, out, err


Progress = Callable[[str], None]


@dataclass(frozen=True)
class PrPolicy:
    """The gate keys in force for a pull request, and what its config loosened."""

    keys: baseconfig.GateKeys
    loosened: tuple[baseconfig.Loosened, ...] = ()
    note: str = ""


def pr_policy(config: Config, settings: CiSettings, base: str) -> PrPolicy:
    """The stricter of the base ref's and the head's `[mode] stage`, `[gate] min_score` and
    `[ci.pr] fail_on`. The base config is `git show BASE:<config file>`; a base without one (an
    adoption pull request) or with invalid TOML leaves the head values in force."""
    head = baseconfig.GateKeys(config.assurance.stage, config.min_score, settings.pr_fail_on)
    name = config.config_path.name
    code, text = _git(config.config_dir, "show", f"{base}:./{name}")
    if code != 0:
        return PrPolicy(head, note=f"base ref {base} has no {name}: head config used")
    parsed = baseconfig.parse_base_keys(text, head)
    if parsed is None:
        return PrPolicy(head, note=f"{name} at {base} is not valid TOML: head config used")
    keys, loosened = baseconfig.stricter(parsed, head)
    return PrPolicy(keys, tuple(loosened))


def execute(
    config: Config,
    register: Register,
    settings: CiSettings,
    mode: str,
    out_dir: Path,
    *,
    base: str | None,
    run_suites: bool,
    only: tuple[str, ...] = (),
    progress: Progress = lambda _m: None,
) -> CiReport:
    out_dir.mkdir(parents=True, exist_ok=True)
    fail_on = settings.pr_fail_on if mode == "pr" else settings.gate_fail_on
    stage = config.assurance.stage
    policy: PrPolicy | None = None
    if mode == "pr" and base is not None:
        policy = pr_policy(config, settings, base)
        fail_on, stage = policy.keys.pr_fail_on, policy.keys.stage
    git = git_info(config.root)
    report = CiReport(
        mode=mode, project=config.project_name, sha=git.sha, stage=stage,
        base=base, changed_files=None, fail_on=fail_on,
        enforced=stage != "report-only", version=__version__,
    )
    diff: Diff | None = None
    if mode == "pr":
        if base is None:
            raise ConfigError(
                "rr ci pr cannot find the pull request's base ref; pass --base REF or set "
                "[ci].base_ref (a shallow clone needs `fetch-depth: 0`)"
            )
        diff = diff_against(config.root, base, (config.register_path,))
        report.changed_files = len(diff.files)
    steps = plan_steps(config, settings, mode, base, out_dir, run_suites=run_suites, only=only)
    if policy is not None:
        report.steps.append(_config_step(config, base or "", policy, progress))
    for step in steps:
        progress(f"rr ci: running {step.name} ...")
        # The baseline step compares the live policy with the base baseline, so it sees the
        # head's own min_score; every other step gets the stricter one.
        env = None
        if policy is not None and step.name != "baseline":
            env = {MIN_SCORE_CAP_ENV: str(policy.keys.min_score)}
        result, _out, _err = run_step(step, config, out_dir, env)
        classify(result.findings, register, config.register_path, config.root, mode, fail_on, diff)
        report.steps.append(result)
        progress(f"rr ci: {step.name}: exit {result.exit_code}, "
                 f"{len(result.findings)} finding(s)")
    return report


def _config_step(config: Config, base: str, policy: PrPolicy, progress: Progress) -> StepResult:
    """A step that records the base-config comparison: one blocking finding per loosened key."""
    name = config.config_path.name
    result = StepResult("config", ["git", "show", f"{base}:./{name}"], 0, 0.0)
    if policy.note:
        result.notes.append(policy.note)
    for item in policy.loosened:
        line = (f"{item.line()}. This pull request loosens {name} against {base}; the stricter "
                f"base value is used.")
        progress(f"rr ci: {line}")
        result.notes.append(line)
        finding = Finding("config", "ci-config-loosened", item.line(), file=name, touched=True,
                          blocking=True)
        result.findings.append(finding)
    return result
