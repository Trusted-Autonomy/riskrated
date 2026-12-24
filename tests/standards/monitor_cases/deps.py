"""Cases for `deps.versions-locked` and `deps.update-automation`."""

from __future__ import annotations

from . import Case

GO = {"go.mod": "module example.test/app\n\ngo 1.22\n", "main.go": "package main\n"}

LOCKED = Case(
    violating=(
        ({"requirements.txt": "requests>=2.0\nflask==3.0.0\n"}, "requests is not pinned"),
        (
            {"pyproject.toml": '[project]\nname = "app"\ndependencies = ["flask>=2"]\n'},
            "no lock file",
        ),
        (
            {"package.json": '{"name": "app", "dependencies": {"left-pad": "^1.3.0"}}'},
            "not exact versions",
        ),
        (
            {"requirements.txt": "tool @ https://files.example.test/tool-1.0.tar.gz\n"},
            "not fixed to a commit or hash",
        ),
    ),
    clean=(
        {"requirements.txt": "requests==2.31.0\nflask==3.0.0  # web\n"},
        {
            "pyproject.toml": '[project]\nname = "app"\ndependencies = ["flask>=2"]\n',
            "uv.lock": "version = 1\n",
        },
        {
            "package.json": '{"name": "app", "dependencies": {"left-pad": "^1.3.0"}}',
            "package-lock.json": "{}",
        },
        {"package.json": '{"name": "app", "dependencies": {"left-pad": "1.3.0"}}'},
        {"requirements.txt": "-r base.txt\nrequests==2.31.0 --hash=sha256:abc\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {"requirements.txt": "# flask>=2 would be unpinned\nflask==3.0.0\n"},
            "evidence",
        ),
    ),
)

AUTOMATION = Case(
    violating=(
        ({"requirements.txt": "flask==3.0.0\n"}, "no Dependabot or Renovate"),
        (
            {
                "requirements.txt": "flask==3.0.0\n",
                ".github/dependabot.yml": (
                    "version: 2\nupdates:\n  - package-ecosystem: npm\n    directory: /\n"
                    "    schedule: {interval: weekly}\n"
                ),
            },
            "none covers python",
        ),
        (
            {
                "package.json": '{"name": "app"}',
                "renovate.json": '{"enabled": false}',
            },
            "no Dependabot or Renovate",
        ),
        (
            {
                "package.json": '{"name": "app"}',
                ".github/dependabot.yml": (
                    "version: 2\nupdates:\n  - package-ecosystem: github-actions\n"
                    "    directory: /\n    schedule: {interval: weekly}\n"
                ),
            },
            "none covers npm",
        ),
    ),
    clean=(
        {
            "requirements.txt": "flask==3.0.0\n",
            ".github/dependabot.yml": (
                "version: 2\nupdates:\n  - package-ecosystem: pip\n    directory: /\n"
                "    schedule: {interval: weekly}\n"
            ),
        },
        {"package.json": '{"name": "app"}', "renovate.json": '{"extends": ["config:base"]}'},
        {
            "pyproject.toml": '[project]\nname = "app"\n',
            "package.json": '{"name": "app"}',
            ".github/dependabot.yml": (
                "version: 2\nupdates:\n  - package-ecosystem: uv\n    directory: /\n"
                "    schedule: {interval: weekly}\n  - package-ecosystem: npm\n    directory: /\n"
                "    schedule: {interval: weekly}\n"
            ),
        },
        {"package.json": '{"name": "app", "renovate": {"extends": ["config:base"]}}'},
    ),
    unsupported={
        **GO,
        ".github/dependabot.yml": (
            "version: 2\nupdates:\n  - package-ecosystem: gomod\n    directory: /\n"
            "    schedule: {interval: weekly}\n"
        ),
    },
    masked=(
        (
            {
                "requirements.txt": "flask==3.0.0\n",
                ".github/dependabot.yml": (
                    "version: 2\nupdates:\n  - package-ecosystem: npm\n    directory: /\n"
                    "    schedule: {interval: weekly}\n"
                    '  # - package-ecosystem: "pip"\n'
                ),
            },
            "finding",
        ),
    ),
)

CASES = {"deps.versions-locked": LOCKED, "deps.update-automation": AUTOMATION}
