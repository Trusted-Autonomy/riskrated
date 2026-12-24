"""`ci.tools-run` and `ci.tool-reports-retained` follow a repository script a CI step calls (one
level) and say what they could not read. Fixtures are invented."""

from __future__ import annotations

import os
from pathlib import Path

from riskrated.standards import monitors
from riskrated.standards.monitorkit.ci import mask_shell, script_refs, script_statements
from riskrated.standards.monitorkit.files import MAX_SCRIPT_BYTES
from riskrated.standards.monitorkit.run import EVIDENCE, FINDING, Outcome, scan_rule

from .monitor_cases.ci import WF, wf

TOOLS_RUN = monitors.get("ci.tools-run")
RETAINED = monitors.get("ci.tool-reports-retained")
SAST = {"categories": ["sast"], "enforced": True}


def run(rule_id: str, tree: dict[str, str], root: Path, args: dict[str, object]) -> Outcome:
    rule = monitors.get(rule_id)
    assert rule is not None
    for rel, text in tree.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return scan_rule(rule, args, root, sorted(tree))


def texts(out: Outcome) -> list[str]:
    return [f.text() for f in out.findings]


def test_a_tool_in_a_called_script_counts_and_the_outcome_says_where_it_was_found(
    tmp_path: Path,
) -> None:
    tree = {WF: wf("run: ./scripts/scan.sh all"), "scripts/scan.sh": "#!/bin/sh\n\nbandit -r src\n"}
    out = run("ci.tools-run", tree, tmp_path, SAST)
    assert out.result == EVIDENCE
    assert out.notes == (
        f"bandit found in script scripts/scan.sh:3 called from job check step 2 ({WF}); "
        "the script runs the tool, which subcommand reaches it is not analysed; "
        "the script never sets -e, so whether a failing tool stops it is not checked",
    )


def test_a_script_that_sets_errexit_has_no_caveat_note(tmp_path: Path) -> None:
    tree = {WF: wf("run: bash scan.sh"), "scan.sh": "set -eu\nbandit -r src\n"}
    out = run("ci.tools-run", tree, tmp_path, SAST)
    assert out.result == EVIDENCE
    assert out.notes == (f"bandit found in script scan.sh:2 called from job check step 2 ({WF})",)


def test_a_tool_a_script_runs_with_true_after_it_cannot_fail_the_build(tmp_path: Path) -> None:
    tree = {WF: wf("run: ./scan.sh"), "scan.sh": "set -e\nbandit -r src || true\n"}
    out = run("ci.tools-run", tree, tmp_path, SAST)
    assert out.result == FINDING
    assert "cannot fail the build" in texts(out)[0]
    # the same script without `|| true` is enough
    (tmp_path / "scan.sh").write_text("set -e\nbandit -r src\n", encoding="utf-8")
    assert scan_rule(TOOLS_RUN, SAST, tmp_path, sorted(tree)).result == EVIDENCE


def test_the_scripts_the_script_calls_are_not_followed(tmp_path: Path) -> None:
    tree = {WF: wf("run: ./a.sh"), "a.sh": "./b.sh\n", "b.sh": "bandit -r src\n"}
    out = run("ci.tools-run", tree, tmp_path, SAST)
    assert out.result == FINDING


def test_a_script_too_large_to_read_is_named_not_counted(tmp_path: Path) -> None:
    big = "bandit -r src\n" + "# pad\n" * (MAX_SCRIPT_BYTES // 6 + 10)
    out = run("ci.tools-run", {WF: wf("run: ./big.sh"), "big.sh": big}, tmp_path, SAST)
    assert out.result == FINDING
    assert "big.sh (larger than 200 KB) called from job check" in texts(out)[0]


def test_a_symlink_out_of_the_project_is_not_read(tmp_path: Path) -> None:
    outside = tmp_path / "outside.sh"
    outside.write_text("bandit -r src\n", encoding="utf-8")
    root = tmp_path / "project"
    root.mkdir()
    (root / ".github/workflows").mkdir(parents=True)
    (root / WF).write_text(wf("run: ./scan.sh"), encoding="utf-8")
    os.symlink(outside, root / "scan.sh")
    out = scan_rule(TOOLS_RUN, SAST, root, [WF, "scan.sh"])
    assert out.result == FINDING
    assert "scan.sh (outside the project) called from job check" in texts(out)[0]


def test_a_path_above_the_project_or_built_at_run_time_is_ignored(tmp_path: Path) -> None:
    commands = ("bash ../outside.sh", 'bash "$DIR/scan.sh"', "bash /opt/scan.sh", "bash -c ./x.sh")
    for command in commands:
        root = tmp_path / str(abs(hash(command)))
        root.mkdir()
        out = run("ci.tools-run", {WF: wf(f"run: {command}")}, root, SAST)
        assert out.result == FINDING
        assert texts(out) == ["no CI step runs a static analysis (SAST)"]


def test_a_script_named_only_in_a_comment_or_string_is_not_followed(tmp_path: Path) -> None:
    tree = {WF: wf("run: make test  # ./scan.sh"), "scan.sh": "bandit -r src\n"}
    assert run("ci.tools-run", tree, tmp_path, SAST).result == FINDING


def test_the_retained_rule_follows_the_job_of_the_calling_step(tmp_path: Path) -> None:
    tree = {WF: wf("run: ./scan.sh"), "scan.sh": "pip-audit\n"}
    out = run("ci.tool-reports-retained", tree, tmp_path, {})
    assert out.result == FINDING
    assert "job check runs pip-audit (in script scan.sh:1) but no step keeps" in texts(out)[0]


def test_masking_keeps_positions_and_blanks_what_is_not_a_command() -> None:
    text = (
        "# bandit\n"
        'echo \'pip-audit\' "semgrep" "$(trivy fs .)"\n'
        "cat <<'EOF'\n"
        "grype\nEOF\n"
        "gitleaks detect # trufflehog\n"
    )
    masked = mask_shell(text)
    assert len(masked) == len(text)
    assert masked.count("\n") == text.count("\n")
    for gone in ("bandit", "pip-audit", "semgrep", "grype", "trufflehog"):
        assert gone not in masked
    for kept in ("trivy fs .", "gitleaks detect"):
        assert kept in masked


def test_continuation_lines_join_and_report_the_first_line() -> None:
    found, errexit, _ = script_statements("bandit -r src \\\n  -ll\nsemgrep .\n")
    assert [(s.text.split()[0], s.line) for s in found] == [("bandit", 1), ("semgrep", 3)]
    assert errexit is False


def test_script_refs_name_only_scripts_the_project_holds_or_that_look_like_scripts() -> None:
    from riskrated.standards.monitorkit.ci import CiCommand

    def refs(command: str, paths: frozenset[str] = frozenset()) -> list[tuple[str, bool]]:
        cmd = CiCommand(WF, 1, "run", command, (), False)
        return [(r.path, r.explicit) for r in script_refs(cmd, paths)]

    assert refs("sudo -E bash -x ci/a.sh arg") == [("ci/a.sh", True)]
    assert refs("FOO=1 ./ci/b.sh") == [("ci/b.sh", True)]
    assert refs("bash -o pipefail ci/c.sh") == [("ci/c.sh", True)]
    assert refs("./tools/run", frozenset({"tools/run"})) == [("tools/run", False)]
    assert refs("./tools/run") == []
    assert refs("python scripts/scan.py") == []
    assert refs("bash -c 'bandit'") == []
    assert refs("pip install ./scripts/x.sh") == []


def multi_job_wf(a: str, b: str) -> str:
    return (
        "name: ci\non: [push]\njobs:\n"
        "  bandit:\n    runs-on: ubuntu-latest\n    steps:\n"
        f"      - name: Run static analysis\n        run: {a}\n"
        "  audit:\n    runs-on: ubuntu-latest\n    steps:\n"
        f"      - uses: actions/checkout@v4\n      - run: {b}\n"
    )


VULN = {"categories": ["dependency-vulnerability"], "enforced": True}


def test_a_tool_run_through_a_variable_in_a_called_script_counts(tmp_path: Path) -> None:
    script = (
        '#!/usr/bin/env bash\nset -eu\nSCAN_SPEC="pip-audit==9.9.9"\nexport OTHER_SPEC=bandit\n'
        'uvx "$SCAN_SPEC" --strict\nuvx ${OTHER_SPEC} -r src\n'
    )
    tree = {WF: wf("run: scripts/scan.sh all"), "scripts/scan.sh": script}
    out = run("ci.tools-run", tree, tmp_path, {"categories": ["dependency-vulnerability", "sast"]})
    assert out.result == EVIDENCE
    assert out.notes == (
        f"pip-audit found in script scripts/scan.sh:5 called from job check step 2 ({WF}); "
        "the script runs the tool, which subcommand reaches it is not analysed",
        f"bandit found in script scripts/scan.sh:6 called from job check step 2 ({WF}); "
        "the script runs the tool, which subcommand reaches it is not analysed",
    )


def test_a_variable_holding_an_unrelated_word_or_unused_is_not_a_tool_run(tmp_path: Path) -> None:
    script = 'set -e\nSPEC=lint-helper\nTOOL=pip-audit\nrun_thing "$SPEC"\n'
    tree = {WF: wf("run: ./scan.sh"), "scan.sh": script}
    # TOOL is assigned but never run
    assert run("ci.tools-run", tree, tmp_path, VULN).result == FINDING


def test_an_assignment_in_a_comment_or_heredoc_or_quotes_is_not_a_variable(tmp_path: Path) -> None:
    script = (
        "set -e\n# SPEC=pip-audit\ncat <<'EOF'\nSPEC=pip-audit\nEOF\n"
        "echo 'SPEC=pip-audit'\nuvx \"$SPEC\"\n"
    )
    tree = {WF: wf("run: ./scan.sh"), "scan.sh": script}
    assert run("ci.tools-run", tree, tmp_path, VULN).result == FINDING


def test_a_variable_set_from_a_command_is_not_resolved_and_the_finding_says_so(
    tmp_path: Path,
) -> None:
    script = 'set -e\nSPEC=$(cat spec.txt)\nPATCHED="$(echo pip-audit)"\nuvx "$SPEC" --strict\n'
    tree = {WF: wf("run: ./scan.sh"), "scan.sh": script}
    out = run("ci.tools-run", tree, tmp_path, VULN)
    assert out.result == FINDING
    assert (
        "scan.sh ($SPEC is set from a command or an expression and was not resolved)"
        in (texts(out)[0])
    )


def test_a_reassigned_variable_uses_the_value_in_effect_at_that_line(tmp_path: Path) -> None:
    script = 'set -e\nT=pip-audit\nT=other\nuvx "$T"\n'
    tree = {WF: wf("run: ./scan.sh"), "scan.sh": script}
    assert run("ci.tools-run", tree, tmp_path, VULN).result == FINDING
    tree["scan.sh"] = 'set -e\nT=other\nT=pip-audit\nuvx "$T"\n'
    assert run("ci.tools-run", tree, tmp_path, VULN).result == EVIDENCE


def test_each_tool_is_attributed_to_the_step_that_called_the_script(tmp_path: Path) -> None:
    tree = {
        WF: multi_job_wf("./scan.sh bandit", "./scan.sh audit"),
        "scan.sh": "set -e\nbandit -r src\n",
    }
    out = run("ci.tools-run", tree, tmp_path, SAST)
    assert out.notes == (
        f"bandit found in script scan.sh:2 called from job bandit "
        f'step "Run static analysis" ({WF}); '
        "the script runs the tool, which subcommand reaches it is not analysed",
        f"bandit found in script scan.sh:2 called from job audit step 2 ({WF}); "
        "the script runs the tool, which subcommand reaches it is not analysed",
    )
