"""Rules about which security tools a CI configuration runs and whether their reports are kept.

Languages: CI YAML (GitHub Actions workflows, GitLab CI, CircleCI, Azure Pipelines, Bitbucket
Pipelines, Buildkite, Travis). Both rules read the commands in those files as text; they never run
a tool and never check that a tool's exit status is honoured beyond the visible `|| true`,
`continue-on-error: true` and `allow_failure: true` forms.

A CI command that runs a repository shell script (`./scripts/scan.sh`, `bash ci/audit.sh`) is
followed one level: the script is read as text and a tool it runs counts as run by that CI step
(its job and step, its advisory flag). A literal `NAME=value` assignment is expanded into later
command lines of the script (one pass, no command substitution). A tool named only in a script
comment, string or heredoc does not count. A script the CI step names but that cannot be read
(missing, too large, a symlink) is listed in the finding, never silently counted.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace

from ..monitorkit import (
    Arg,
    CiCommand,
    Finding,
    Rule,
    Scan,
    SourceFile,
    ci_commands,
    script_refs,
    script_statements,
    tool_pattern,
)
from ..monitorkit.files import Unreadable
from ..monitorkit.model import KIND_CONFIG

CATEGORIES = ("sast", "dependency-vulnerability", "dependency-licence", "secrets", "lint")
_CATEGORY_NAMES = {
    "sast": "static analysis (SAST)",
    "dependency-vulnerability": "dependency vulnerability scan",
    "dependency-licence": "dependency licence check",
    "secrets": "secret scan",
    "lint": "linter",
}
_ALL = frozenset(CATEGORIES)
_VULN = frozenset({"dependency-vulnerability"})
_LIC = frozenset({"dependency-licence"})
_SAST = frozenset({"sast"})
_SECRETS = frozenset({"secrets"})
_LINT = frozenset({"lint"})


@dataclass(frozen=True)
class Tool:
    name: str
    categories: frozenset[str]
    cmd: re.Pattern[str] | None = None
    uses: tuple[str, ...] = ()  # lower-case prefixes of a `uses:`, image or template value
    narrow: Callable[[str], frozenset[str]] | None = None  # categories this exact command covers
    retains: bool = False  # the tool itself publishes its report (no upload step needed)


def _cargo_deny(stmt: str) -> frozenset[str]:
    rest = stmt.lower().split("check", 1)[-1]
    got: set[str] = set()
    if "advisories" in rest:
        got |= _VULN
    if "licenses" in rest:
        got |= _LIC
    return frozenset(got) or (_VULN | _LIC)


def _trivy(stmt: str) -> frozenset[str]:
    m = re.search(r"--scanners?[= ]+(\S+)", stmt)
    if not m:
        return _VULN
    got: set[str] = set()
    if "vuln" in m.group(1):
        got |= _VULN
    if "license" in m.group(1):
        got |= _LIC
    if "secret" in m.group(1):
        got |= _SECRETS
    return frozenset(got)


TOOLS: tuple[Tool, ...] = (
    Tool("bandit", _SAST, tool_pattern("bandit")),
    Tool("semgrep", _SAST, tool_pattern("semgrep"), ("semgrep/", "returntocorp/semgrep")),
    Tool("CodeQL", _SAST, None, ("github/codeql-action/analyze",), retains=True),
    Tool("gosec", _SAST, tool_pattern("gosec"), ("securego/gosec",)),
    Tool("brakeman", _SAST, tool_pattern("brakeman")),
    Tool("njsscan", _SAST, tool_pattern("njsscan")),
    Tool("SpotBugs", _SAST, tool_pattern("spotbugs", "spotbugs:check", "spotbugsMain")),
    Tool("SonarQube", _SAST, tool_pattern("sonar-scanner", "sonar-scanner-cli"), ("sonarsource/",)),
    Tool("Snyk Code", _SAST, tool_pattern("snyk code")),
    Tool("GitLab SAST", _SAST, None, ("security/sast", "jobs/sast"), retains=True),
    Tool("ruff", _LINT, tool_pattern("ruff check"), ("astral-sh/ruff-action",)),
    Tool("ESLint", _LINT, tool_pattern("eslint"), ("reviewdog/action-eslint",)),
    Tool(
        "pylint",
        _LINT,
        tool_pattern("pylint", "flake8", "golangci-lint", "rubocop", "cargo clippy"),
    ),
    Tool("pip-audit", _VULN, tool_pattern("pip-audit", "pipaudit")),
    Tool("safety", _VULN, tool_pattern("safety check", "safety scan")),
    Tool(
        "npm audit", _VULN, tool_pattern("npm audit", "yarn audit", "pnpm audit", "yarn npm audit")
    ),
    Tool("osv-scanner", _VULN, tool_pattern("osv-scanner"), ("google/osv-scanner-action",)),
    Tool("trivy", _VULN, tool_pattern("trivy"), ("aquasecurity/trivy-action",), _trivy),
    Tool("grype", _VULN, tool_pattern("grype"), ("anchore/scan-action",)),
    Tool("Snyk", _VULN, tool_pattern("snyk test", "snyk monitor"), ("snyk/actions/",)),
    Tool(
        "OWASP Dependency-Check",
        _VULN,
        tool_pattern("dependency-check", "dependency-check.sh"),
        ("dependency-check/dependency-check_action",),
    ),
    Tool("cargo audit", _VULN, tool_pattern("cargo audit", "cargo-audit")),
    Tool(
        "cargo deny",
        _VULN | _LIC,
        tool_pattern("cargo deny", "cargo-deny"),
        ("embarkstudios/cargo-deny-action",),
        _cargo_deny,
    ),
    Tool("govulncheck", _VULN, tool_pattern("govulncheck")),
    Tool("bundler-audit", _VULN, tool_pattern("bundle audit", "bundler-audit", "bundle-audit")),
    Tool("composer audit", _VULN, tool_pattern("composer audit")),
    Tool("dependency-review", _VULN | _LIC, None, ("actions/dependency-review-action",)),
    Tool(
        "GitLab dependency scanning",
        _VULN,
        None,
        ("security/dependency-scanning", "jobs/dependency-scanning"),
        retains=True,
    ),
    Tool("pip-licenses", _LIC, tool_pattern("pip-licenses", "liccheck", "licensecheck")),
    Tool(
        "license-checker",
        _LIC,
        tool_pattern(
            "license-checker", "license-checker-rseidelsohn", "license_finder", "license-report"
        ),
    ),
    Tool("go-licenses", _LIC, tool_pattern("go-licenses")),
    Tool(
        "FOSSA", _LIC | _VULN, tool_pattern("fossa analyze", "fossa test"), ("fossas/fossa-action",)
    ),
    Tool("ScanCode", _LIC, tool_pattern("scancode", "licensee")),
    Tool("gitleaks", _SECRETS, tool_pattern("gitleaks"), ("gitleaks/gitleaks-action",)),
    Tool("trufflehog", _SECRETS, tool_pattern("trufflehog"), ("trufflesecurity/trufflehog",)),
    Tool("detect-secrets", _SECRETS, tool_pattern("detect-secrets")),
    Tool(
        "GitLab secret detection",
        _SECRETS,
        None,
        ("security/secret-detection", "jobs/secret-detection"),
        retains=True,
    ),
)


@dataclass(frozen=True)
class ToolUse:
    tool: Tool
    categories: frozenset[str]
    cmd: CiCommand  # the CI command; for a tool found in a script, the command that calls it
    script: str = ""  # the script it was found in, "path:line"; "" for a tool in the CI file
    script_errexit: bool = True  # False: the script never sets `-e`
    script_args: bool = False  # the calling step passes arguments to the script

    @property
    def where(self) -> str:
        return f"{self.tool.name} (in script {self.script})" if self.script else self.tool.name


@dataclass(frozen=True)
class UnreadScript:
    path: str
    reason: str
    cmd: CiCommand

    def text(self) -> str:
        return f"{self.path} ({self.reason}) called from {_caller(self.cmd)}"


def _job_name(cmd: CiCommand) -> str:
    names = [p for p in cmd.job if isinstance(p, str)]
    return names[-1] if names else "(whole file)"


def _caller(cmd: CiCommand) -> str:
    """`job X step Y`: the step that runs a command."""
    job = f"job {_job_name(cmd)}"
    return f"{job} {cmd.step}" if cmd.step else job


def _matches(stmt: str) -> Iterable[tuple[Tool, frozenset[str]]]:
    for tool in TOOLS:
        if tool.cmd is not None and tool.cmd.search(stmt):
            cats = tool.narrow(stmt) if tool.narrow else tool.categories
            if cats:
                yield tool, cats


def file_tools(f: SourceFile, scan: Scan) -> tuple[list[ToolUse], list[UnreadScript]]:
    """The tools the CI file runs, directly or through a repository script (one level), and the
    scripts it names that could not be read."""
    out: list[ToolUse] = []
    unread: list[UnreadScript] = []
    for cmd in ci_commands(f):
        if cmd.is_uses:
            value = cmd.text.strip().lower().split("@", 1)[0]
            for tool in TOOLS:
                if any(value.startswith(p) for p in tool.uses):
                    out.append(ToolUse(tool, tool.categories, cmd))
            continue
        for stmt in cmd.statements():
            out.extend(ToolUse(t, cats, cmd) for t, cats in _matches(stmt))
        if scan.store is None:
            continue
        for ref in script_refs(cmd, scan.paths):
            if ref.path not in scan.paths:
                if ref.explicit:
                    unread.append(UnreadScript(ref.path, "not among the project files read", cmd))
                continue
            try:
                statements, errexit, unresolved = script_statements(scan.store.script(ref.path))
            except Unreadable as exc:
                if ref.explicit:
                    unread.append(UnreadScript(ref.path, exc.reason, cmd))
                continue
            unread.extend(
                UnreadScript(
                    ref.path,
                    f"${name} is set from a command or an expression and was not resolved",
                    cmd,
                )
                for name in unresolved
            )
            for s in statements:
                caller = replace(cmd, advisory=True) if s.advisory else cmd
                for tool, cats in _matches(s.text):
                    out.append(
                        ToolUse(tool, cats, caller, f"{ref.path}:{s.line}", errexit, ref.has_args)
                    )
    return out, unread


def _all_tools(scan: Scan) -> tuple[list[ToolUse], list[UnreadScript]]:
    uses: list[ToolUse] = []
    unread: list[UnreadScript] = []
    for f in scan.files:
        got, bad = file_tools(f, scan)
        uses.extend(got)
        unread.extend(bad)
    return uses, unread


def _unread_text(unread: list[UnreadScript]) -> str:
    if not unread:
        return ""
    listed = "; ".join(sorted({u.text() for u in unread})[:3])
    return f" (scripts a CI step calls that could not be fully read: {listed})"


def _explain(scan: Scan) -> Iterable[str]:
    """Where a tool was found in a script rather than in the CI file itself."""
    uses, _ = _all_tools(scan)
    seen: set[str] = set()
    for u in uses:
        if not u.script:
            continue
        note = (
            f"{u.tool.name} found in script {u.script} called from {_caller(u.cmd)} ({u.cmd.file})"
        )
        if u.script_args:
            note += "; the script runs the tool, which subcommand reaches it is not analysed"
        if not u.script_errexit:
            note += "; the script never sets -e, so whether a failing tool stops it is not checked"
        if note not in seen:
            seen.add(note)
            yield note


def _tools_run(scan: Scan) -> Iterable[Finding]:
    wanted = [c for c in CATEGORIES if c in scan.list_arg("categories")]
    enforced = bool(scan.arg("enforced", False))
    any_of = bool(scan.arg("any_of", False))
    uses, unread = _all_tools(scan)
    groups = [wanted] if any_of else [[c] for c in wanted]
    for group in groups:
        label = " or ".join(_CATEGORY_NAMES[c] for c in group)
        hits = [u for u in uses if u.categories & set(group)]
        if not hits:
            yield Finding("", 0, f"no CI step runs a {label}{_unread_text(unread)}")
        elif enforced and all(u.cmd.advisory for u in hits):
            first = hits[0].cmd
            yield Finding(
                first.file,
                first.line,
                f"the only CI steps running a {label} cannot fail the build "
                f"(`|| true`, continue-on-error or allow_failure); {hits[0].where}",
            )


_RETAIN_USES = (
    "actions/upload-artifact",
    "github/codeql-action/upload-sarif",
    "github/codeql-action/analyze",
    "actions/attest",
    "actions/upload-pages-artifact",
    "codacy/codacy-analysis-cli-action",
)


def _retained(f: SourceFile, job: tuple[str | int, ...], uses: ToolUse) -> bool:
    if uses.tool.retains:
        return True
    assert f.config is not None
    for e in f.config.entries:
        if e.path[: len(job)] != job:
            continue
        rest = e.path[len(job) :]
        if "artifacts" in rest or "store_artifacts" in e.path or "artifact_paths" in e.path:
            return True
        if isinstance(e.value, str):
            value = e.value.strip().lower().split("@", 1)[0]
            if e.key == "uses" and value.startswith(_RETAIN_USES):
                return True
            if e.key in ("task", "publish") and value.startswith(
                ("publishbuildartifacts", "publishpipelineartifact", "publishsecurityanalysislogs")
            ):
                return True
    return False


def _reports_retained(scan: Scan) -> Iterable[Finding]:
    wanted = set(scan.list_arg("categories", [c for c in CATEGORIES if c != "lint"]))
    seen_any = False
    seen: set[tuple[str, tuple[str | int, ...], str]] = set()
    unread: list[UnreadScript] = []
    for f in scan.files:
        uses, bad = file_tools(f, scan)
        unread.extend(bad)
        for use in uses:
            if not (use.categories & wanted):
                continue
            seen_any = True
            key = (f.path, use.cmd.job, use.tool.name)
            if key in seen:
                continue
            seen.add(key)
            if not _retained(f, use.cmd.job, use):
                yield Finding(
                    f.path,
                    use.cmd.line,
                    f"job {_job_name(use.cmd)} runs {use.where} but no step keeps its "
                    "report (upload-artifact, upload-sarif, GitLab artifacts, store_artifacts)",
                )
    if not seen_any:
        yield Finding(
            "",
            0,
            "no CI job runs a security tool, so there is no report to keep" + _unread_text(unread),
        )


# CI systems whose configuration is not YAML this kit reads (or is a script)
UNREADABLE_CI = (
    "**/Jenkinsfile*",
    "**/.drone.yml",
    "**/.woodpecker.yml",
    "**/bitrise.yml",
    "**/appveyor.yml",
    "**/cloudbuild.yaml",
    "**/Earthfile",
)


_CATEGORY_ARG = Arg(
    "categories",
    "which kinds of security tool to look for: " + ", ".join(CATEGORIES),
    required=True,
    choices=CATEGORIES,
)

RULES: tuple[Rule, ...] = (
    Rule(
        id="ci.tools-run",
        title="CI runs the named kinds of security tool",
        kind=KIND_CONFIG,
        languages=("ci-yaml",),
        presence=True,
        unreadable=UNREADABLE_CI,
        detect=_tools_run,
        args=(
            _CATEGORY_ARG,
            Arg("enforced", "true: a tool step that cannot fail the build does not count"),
            Arg("any_of", "true: one tool of any listed kind is enough (default: one of each)"),
        ),
        explain=_explain,
        blind_spots=(
            "Reads CI YAML, and a repository shell script a CI step calls, one level deep. A "
            "script a script calls, a Makefile target, a command a script builds at run time, a "
            "reusable workflow elsewhere and working-directory are not followed, nor is the "
            "tool's configuration, its exit-status handling beyond `|| true`, continue-on-error "
            "and allow_failure, or whether it passes. In a script a literal `NAME=value` is "
            "expanded into later command lines (one pass, one level); a variable set from "
            "`$(...)` or another expression is not. Which subcommand of a script reaches a tool "
            '(`case "$1"`) is not analysed.'
        ),
        remedy="Add a CI step that runs the missing tool and fails the build on its findings.",
    ),
    Rule(
        id="ci.tool-reports-retained",
        title="Every CI job that runs a security tool keeps its report",
        kind=KIND_CONFIG,
        languages=("ci-yaml",),
        presence=True,
        unreadable=UNREADABLE_CI,
        detect=_reports_retained,
        args=(
            Arg(
                "categories",
                "kinds of tool whose jobs must keep a report (default: all but lint)",
                choices=CATEGORIES,
            ),
        ),
        explain=_explain,
        blind_spots=(
            "Reads CI YAML, and a repository shell script a CI step calls, one level deep. It "
            "sees an upload step or an artifacts key in the same job, not that the uploaded file "
            "is the tool's report, that it is non-empty, or how long the CI service retains it. "
            "An upload made inside a script, or a report posted to an external service, is not "
            "seen."
        ),
        remedy="Upload each security tool's report as a CI artifact or SARIF result.",
    ),
)
