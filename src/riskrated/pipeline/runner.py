"""Run the configured checks as `rr` subprocesses, parse their text, classify the findings.

Every step is an ordinary `rr` command, so a project can run any of them by hand and get the same
answer. A step that exits 2 (tool or configuration error) is never turned into a pass.
"""

from __future__ import annotations

import os
import posixpath
import re
import subprocess
import sys
import time
import tomllib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from .. import __version__
from ..assurance import baseline as assurance_baseline
from ..assurance.ratchet import finding_key  # noqa: F401  (documents the key format used below)
from ..ci import git_info
from ..config import MIN_SCORE_CAP_ENV, Config
from ..decisions.lockfile import LOCK_FILENAME
from ..decisions.reviews import REVIEWS_DIRNAME
from ..errors import ConfigError
from ..failed_tests import FAILING_MARKER, RUN_LINE_PREFIX, RUN_MORE, RUN_UNKNOWN_PREFIX
from ..register import Register, Row
from . import baseconfig, cipolicy, waivers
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
    policy: PrPolicy | None = None,
) -> list[Step]:
    """The steps to run, in order. `run` first and `drift` after the gates: the scope log the drift
    check writes lives in the output directory so it cannot make the run record stale.

    With a pull-request `policy`, a step the base ref runs is planned even when the head's `[ci]`
    table dropped it, unless a change record approves dropping it."""
    required = policy if policy is not None and not only else None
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
    if mode == "pr" and base and (
        baseline_file.is_file() or (required is not None and required.baseline_required)
    ):
        available["baseline"] = Step(
            "baseline", ("check", "baseline", "--base-ref", base, "--config", cfg)
        )
    if "vv" in tables:
        available["vv"] = Step("vv", ("check", "vv", "--config", cfg))

    wanted = list(only or settings.steps or [n for n in STEP_NAMES if n in available])
    forced_extra: tuple[tuple[str, ...], ...] = ()
    force_run = False
    if required is not None:
        wanted += [n for n in required.required_steps if n in available and n not in wanted]
        if "baseline" in available and "baseline" not in wanted and required.baseline_required:
            wanted.append("baseline")
        forced_extra = tuple(w for w in required.required_extra if w not in settings.extra_steps)
        force_run = required.force_run
    steps: list[Step] = []
    if run_suites and (settings.run_suites or force_run):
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
    steps += [Step(" ".join(w[:2]), w) for w in (*settings.extra_steps, *forced_extra)]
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
    # every changed file of the repository, relative to its top level (CI files may live above
    # the project root), and the project root's own prefix inside that tree ("" or "sub/dir/")
    repo_files: frozenset[str] = frozenset()
    prefix: str = ""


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
    _, top = _git(root, "-c", "diff.relative=false", "diff", "--name-only", f"{base}...HEAD")
    _, prefix = _git(root, "rev-parse", "--show-prefix")
    return Diff(files, ranges, frozenset(x.strip() for x in top.splitlines() if x.strip()),
                prefix.strip())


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
    gate_control_changed: bool = False,
) -> None:
    """Set row, file, line, touched and blocking on each finding, in place.

    A finding is never reported as "not touched by this change" when the change edits the gate's
    own configuration (`gate_control_changed`), or when it comes from the baseline comparison or
    reports a changed scope: those findings are caused by the pull request itself, whatever
    path their message names."""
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
            if touched is False and (gate_control_changed or _caused_by_policy_change(f)):
                touched = True
            f.touched = touched
        f.blocking = _is_blocking(f, mode, fail_on)


_POLICY_KIND = re.compile(r"^\[(config-changed|removed-decision|loosening)\]")


def _caused_by_policy_change(f: Finding) -> bool:
    return (f.step in ("baseline", "config") or f.gate == "ci-config-loosened"
            or bool(_POLICY_KIND.match(f.message)) or "[loosening]" in f.message)


# Files that decide what the gate requires, besides the project's own `riskrated.toml`, baseline,
# ratchet, decision lock and dispositions (named by the config).
_CI_DIRS = (".github/", ".circleci/", ".buildkite/", ".gitlab/")
_CI_FILES = frozenset({
    ".gitlab-ci.yml", "Jenkinsfile", "azure-pipelines.yml", "bitbucket-pipelines.yml",
    "buildspec.yml", ".travis.yml", "cloudbuild.yaml", "cloudbuild.yml",
})


def gate_control_files(config: Config, settings: CiSettings) -> frozenset[str]:
    """Project-relative paths of the files that configure the gate. The register is not one of
    them: a row edit is already judged row by row (a finding is touched when its row's lines in
    the register changed), and a removed or downgraded row is a baseline finding."""
    paths = [config.assurance.baseline_path, config.assurance.ratchet_path,
             config.assurance.lock_path, LOCK_FILENAME]
    if config.assurance.requirements_path:
        paths.append(config.assurance.requirements_path)
    if settings.drift is not None:
        d = settings.drift
        paths += [f"{d.root}/{LOCK_FILENAME}", *(x for x in (d.register, d.dispositions) if x)]
    # Every dispositions file a gate reads decides what passes (a `waived` record turns a failing
    # decision into a non-failing one), whichever table names it.
    paths += waivers.disposition_files(config.config_path, None)
    out = {posixpath.normpath(p) for p in paths}
    try:
        out.add(config.config_path.resolve().relative_to(config.root).as_posix())
    except ValueError:
        out.add(config.config_path.name)
    return frozenset(out)


def gate_control_changed(diff: Diff, config: Config, settings: CiSettings) -> list[str]:
    """The changed files that configure the gate: its config, baseline, lock (and review
    records), ratchet, dispositions, requirements file, and the repository's CI files."""
    control = gate_control_files(config, settings)
    hits = {
        f for f in diff.files
        if f in control or f.startswith(f"{REVIEWS_DIRNAME}/") or f.endswith(f"/{LOCK_FILENAME}")
    }
    for f in diff.repo_files:
        for rel in {f, f.removeprefix(diff.prefix)}:
            if rel.startswith(_CI_DIRS) or rel in _CI_FILES:
                hits.add(f)
    return sorted(hits)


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
    # What the head drops or narrows against the base's `[ci]` table and check sections. When a
    # change record approves it (`ci_approved`) nothing is reported or forced.
    ci_loosened: tuple[baseconfig.Loosened, ...] = ()
    ci_approved: bool = False
    required_steps: tuple[str, ...] = ()
    required_extra: tuple[tuple[str, ...], ...] = ()
    force_run: bool = False
    baseline_required: bool = False  # the base ref has a baseline file: the head must keep it


def _ci_approved(
    config: Config, base: str, base_baseline: str, head_value: dict[str, object]
) -> bool:
    """Does the head baseline carry a change record, new in this change, that approves the head's
    pull-request policy? The same records `rr check baseline` reads."""
    head_file = config.resolve(config.assurance.baseline_path)
    if not head_file.is_file():
        return False
    try:
        head = assurance_baseline.read_baseline(head_file)
        records, _ = assurance_baseline.validate_records(head.records)
        code, text = _git(config.root, "show", f"{base}:./{base_baseline}")
        base_records = (
            assurance_baseline.parse_baseline(Path(base_baseline), text.encode()).records
            if code == 0
            else ()
        )
    except ConfigError:
        return False
    wanted = cipolicy.sha256_of_value(head_value)
    return any(
        r.component == assurance_baseline.CI_COMPONENT and r.to_sha256 == wanted
        for r in assurance_baseline.new_records(base_records, records)
    )


def pr_policy(config: Config, settings: CiSettings, base: str) -> PrPolicy:
    """The stricter of the base ref's and the head's `[mode] stage`, `[gate] min_score` and
    `[ci.pr] fail_on`, and the base ref's `[ci]` steps and check sections that the head dropped.
    The base config is `git show BASE:<config file>`; a base without one (an adoption pull
    request) or with invalid TOML leaves the head values in force."""
    head = baseconfig.GateKeys(config.assurance.stage, config.min_score, settings.pr_fail_on)
    name = config.config_path.name
    code, text = _git(config.config_dir, "show", f"{base}:./{name}")
    if code != 0:
        return PrPolicy(head, note=f"base ref {base} has no {name}: head config used")
    try:
        raw = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return PrPolicy(head, note=f"{name} at {base} is not valid TOML: head config used")
    keys, loosened = baseconfig.stricter(baseconfig.keys_from_raw(raw, head), head)
    try:
        base_value = cipolicy.policy_value(raw)
    except ConfigError as exc:
        return PrPolicy(keys, tuple(loosened),
                        note=f"{name} at {base} has an invalid [ci] table ({exc}): head used")
    head_value = cipolicy.policy_value(cipolicy.head_raw(config.config_path))
    baseline_required = _git(
        config.root, "cat-file", "-e", f"{base}:./{base_value['baseline_path']}"
    )[0] == 0
    items = cipolicy.loosened(base_value, head_value)
    if not items:
        return PrPolicy(keys, tuple(loosened), baseline_required=baseline_required)
    if _ci_approved(config, base, str(base_value["baseline_path"]), head_value):
        return PrPolicy(
            keys, tuple(loosened), ci_loosened=tuple(items), ci_approved=True,
            baseline_required=baseline_required,
            note="the pull-request policy was loosened with an approved change record "
                 "(component ci)",
        )
    return PrPolicy(
        keys, tuple(loosened), ci_loosened=tuple(items),
        required_steps=cipolicy.removed_steps(base_value, head_value),
        required_extra=cipolicy.removed_extra(base_value, head_value),
        force_run=bool(base_value["run_suites"]) and not head_value["run_suites"],
        baseline_required=baseline_required,
    )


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
    steps = plan_steps(config, settings, mode, base, out_dir, run_suites=run_suites, only=only,
                       policy=policy)
    control = gate_control_changed(diff, config, settings) if diff is not None else []
    if diff is not None and base is not None:
        report.new_waivers = [w.to_dict() for w in _new_waivers(config, settings, base)]
    if policy is not None:
        report.steps.append(_config_step(config, base or "", policy, control, progress))
    for step in steps:
        progress(f"rr ci: running {step.name} ...")
        # The baseline step compares the live policy with the base baseline, so it sees the
        # head's own min_score; every other step gets the stricter one.
        env = None
        if policy is not None and step.name != "baseline":
            env = {MIN_SCORE_CAP_ENV: str(policy.keys.min_score)}
        result, _out, _err = run_step(step, config, out_dir, env)
        classify(result.findings, register, config.register_path, config.root, mode, fail_on, diff,
                 bool(control))
        report.steps.append(result)
        progress(f"rr ci: {step.name}: exit {result.exit_code}, "
                 f"{len(result.findings)} finding(s)")
    return report


def _new_waivers(config: Config, settings: CiSettings, base: str) -> list[waivers.Waiver]:
    """The `waived` records this pull request adds or extends in any dispositions file."""
    scan = settings.drift.dispositions if settings.drift is not None else None
    files = waivers.disposition_files(config.config_path, scan)

    def base_text(rel: str) -> str | None:
        code, out = _git(config.root, "show", f"{base}:./{rel}")
        return out if code == 0 else None

    return waivers.new_waivers(config.root, files, base_text)


def _config_step(config: Config, base: str, policy: PrPolicy, control: list[str],
                 progress: Progress) -> StepResult:
    """A step that records the base-config comparison: one blocking finding per loosened key and
    per step or section the pull request removed or narrowed without an approving record."""
    name = config.config_path.name
    result = StepResult("config", ["git", "show", f"{base}:./{name}"], 0, 0.0)
    if policy.note:
        result.notes.append(policy.note)
    if control:
        more = f" and {len(control) - 5} more" if len(control) > 5 else ""
        shown = ", ".join(control[:5]) + more
        result.notes.append(
            f"this pull request changes files that configure the gate ({shown}): no finding is "
            "treated as not touched by it"
        )
    for item in policy.loosened:
        line = (f"{item.line()}. This pull request loosens {name} against {base}; the stricter "
                f"base value is used.")
        progress(f"rr ci: {line}")
        result.notes.append(line)
        finding = Finding("config", "ci-config-loosened", item.line(), file=name, touched=True,
                          blocking=True)
        result.findings.append(finding)
    for item in () if policy.ci_approved else policy.ci_loosened:
        line = (f"{item.line()}. This pull request removes or narrows a check that {base} runs; "
                f"it is still run, and a change record for component ci approves it "
                f"(`rr baseline update --base-ref {base} --approver NAME --reason TEXT`).")
        progress(f"rr ci: {line}")
        result.notes.append(line)
        result.findings.append(Finding("config", "ci-config-loosened", item.line(), file=name,
                                       touched=True, blocking=True))
    return result
