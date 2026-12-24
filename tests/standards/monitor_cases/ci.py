"""Cases for `ci.tools-run` and `ci.tool-reports-retained`."""

from __future__ import annotations

from . import Case

WF = ".github/workflows/ci.yml"


def wf(*steps: str, extra: str = "") -> str:
    body = "".join(f"      - {s}\n" for s in steps)
    return (
        "name: ci\non: [push]\njobs:\n  check:\n    runs-on: ubuntu-latest\n"
        f"{extra}    steps:\n      - uses: actions/checkout@v4\n{body}"
    )


SCAN_SH = "#!/usr/bin/env bash\nset -euo pipefail\nbandit -r src\npip-audit\n"

JENKINS = {"Jenkinsfile": "pipeline { stages { stage('s') { steps { sh 'bandit -r src' } } } }\n"}

TOOLS_RUN = Case(
    args={"categories": ["sast", "dependency-vulnerability"], "enforced": True},
    violating=(
        ({"README.md": "# demo\n"}, "no CI step runs a static analysis"),
        (
            {WF: wf("run: pip install bandit", "run: bandit -r src")},
            "no CI step runs a dependency vulnerability scan",
        ),
        (
            {WF: wf("run: bandit -r src", "run: pip-audit || true")},
            "cannot fail the build",
        ),
        (
            {WF: wf("run: echo bandit pip-audit", "run: pip install bandit pip-audit")},
            "no CI step runs a static analysis",
        ),
        (
            {WF: wf("run: bandit -r src", "run: npm audit", extra="    continue-on-error: true\n")},
            "cannot fail the build",
        ),
        (
            {
                WF: wf("run: ./scripts/scan.sh"),
                "scripts/scan.sh": "#!/bin/sh\n# bandit -r src\necho pip-audit\n",
            },
            "no CI step runs a static analysis",
        ),
        (
            {WF: wf("run: bash ci/missing.sh")},
            "ci/missing.sh (not among the project files read) called from job check",
        ),
        (
            {WF: wf("run: ./scan.sh"), "scan.sh": "bandit -r src || true\npip-audit || true\n"},
            "cannot fail the build (`|| true`, continue-on-error or allow_failure); "
            "bandit (in script scan.sh:1)",
        ),
        (
            {
                WF: wf("run: ./scan.sh"),
                "scan.sh": "bandit -r src\nbash other.sh\n",
                "other.sh": "pip-audit\n",
            },
            "no CI step runs a dependency vulnerability scan",
        ),
    ),
    clean=(
        {WF: wf("run: pip install bandit pip-audit", "run: bandit -r src", "run: pip-audit")},
        {
            WF: wf(
                "uses: github/codeql-action/analyze@v3",
                "uses: aquasecurity/trivy-action@0.20.0",
            )
        },
        {
            ".gitlab-ci.yml": (
                "scan:\n  script:\n    - semgrep --config auto .\n    - osv-scanner -r .\n"
            )
        },
        {WF: wf("run: |\n          npm ci\n          npx semgrep scan\n          npm audit")},
        {WF: wf("run: ./scripts/security_scan.sh all"), "scripts/security_scan.sh": SCAN_SH},
        {WF: wf("run: bash -e ci/sast.sh", "run: source ci/deps.sh"),
         "ci/sast.sh": "semgrep --config auto .\n", "ci/deps.sh": "osv-scanner -r .\n"},
    ),
    unsupported=JENKINS,
    masked=(
        (
            {
                WF: wf(
                    "run: make test  # bandit -r src and pip-audit would go here",
                    "name: bandit pip-audit",
                )
                + "# - run: bandit -r src\n# - run: pip-audit\n"
            },
            "finding",
        ),
        (
            {
                WF: wf("run: ./scan.sh"),
                "scan.sh": (
                    "# bandit -r src\n"
                    "echo 'bandit pip-audit'\n"
                    "log \"pip-audit next\"\n"
                    "cat <<EOF\nbandit -r src\npip-audit\nEOF\n"
                ),
            },
            "finding",
        ),
    ),
)

RETAINED = Case(
    args={},
    violating=(
        (
            {WF: wf("run: bandit -r src -f json -o bandit.json")},
            "runs bandit but no step keeps its report",
        ),
        (
            {
                ".github/workflows/a.yml": wf("run: pip-audit", "uses: actions/upload-artifact@v4"),
                ".github/workflows/b.yml": wf("run: semgrep --config auto ."),
            },
            "b.yml",
        ),
        ({WF: wf("run: make test")}, "no CI job runs a security tool"),
        (
            {".gitlab-ci.yml": "sast_job:\n  script:\n    - bandit -r src\n"},
            "runs bandit",
        ),
        (
            {WF: wf("run: ./scan.sh"), "scan.sh": "bandit -r src -f json -o b.json\n"},
            "runs bandit (in script scan.sh:1) but no step keeps its report",
        ),
    ),
    clean=(
        {WF: wf("run: bandit -r src -f json -o b.json", "uses: actions/upload-artifact@v4")},
        {WF: wf("uses: github/codeql-action/analyze@v3")},
        {
            ".gitlab-ci.yml": (
                "sast_job:\n  script:\n    - semgrep --config auto --json -o r.json .\n"
                "  artifacts:\n    paths: [r.json]\n"
            )
        },
        {WF: wf("uses: aquasecurity/trivy-action@0.20.0", "uses: actions/upload-artifact@v4")},
        {
            WF: wf("run: ./scan.sh", "uses: actions/upload-artifact@v4"),
            "scan.sh": "bandit -r src -f json -o b.json\n",
        },
        {
            ".circleci/config.yml": (
                "version: 2.1\njobs:\n  scan:\n    steps:\n      - run: pip-audit\n"
                "      - store_artifacts:\n          path: out\n"
            )
        },
    ),
    unsupported=JENKINS,
    masked=(
        (
            {WF: wf("run: bandit -r src") + "      # - uses: actions/upload-artifact@v4\n"},
            "finding",
        ),
        ({WF: wf("run: ./scan.sh"), "scan.sh": "# bandit -r src\necho pip-audit\n"}, "finding"),
    ),
)

CASES = {"ci.tools-run": TOOLS_RUN, "ci.tool-reports-retained": RETAINED}
