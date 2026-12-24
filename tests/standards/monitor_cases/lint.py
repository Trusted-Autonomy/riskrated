"""Cases for `lint.security-rules`."""

from __future__ import annotations

from . import Case

PY = {"src/app.py": "print('hi')\n"}
JS = {"src/app.js": "console.log('hi');\n"}


def pyproject(body: str) -> dict[str, str]:
    return {**PY, "pyproject.toml": f'[project]\nname = "app"\n{body}'}


SECURITY = Case(
    violating=(
        (
            pyproject('[tool.ruff.lint]\nselect = ["E", "F"]\n'),
            "ruff is configured in pyproject.toml but selects no security (S) rules",
        ),
        (
            {
                "server/app.py": "x = 1\n",
                "server/pyproject.toml": '[tool.ruff.lint]\nselect = ["E", "F"]\n',
            },
            "ruff is configured in server/pyproject.toml but selects no security (S) rules",
        ),
        (PY, "no security rule set is configured"),
        (
            {**JS, "eslint.config.js": "export default [{ rules: { semi: 'error' } }];\n"},
            "no ESLint security plugin",
        ),
        (
            pyproject('[tool.ruff.lint]\nselect = ["ALL"]\nignore = ["S"]\n'),
            "but ignores the security (S) rules",
        ),
        (
            pyproject('[tool.ruff.lint]\nselect = ["S101"]\n'),
            "selects only some security (S) rules",
        ),
    ),
    clean=(
        pyproject('[tool.ruff.lint]\nselect = ["E", "S"]\n'),
        {**PY, ".bandit": "[bandit]\nskips: B101\n"},
        {
            **JS,
            "package.json": (
                '{"name": "app", "devDependencies": {"eslint-plugin-security": "3.0.0"}}'
            ),
        },
        {**PY, ".semgrep.yml": "rules: []\n"},
        {**PY, "ruff.toml": '[lint]\nextend-select = ["S"]\n'},
    ),
    unsupported={"main.go": "package main\n", "go.mod": "module example.test/app\n"},
    masked=(
        (
            pyproject('[tool.ruff.lint]\n# select = ["S"]  (not yet)\nselect = ["E"]\n'),
            "finding",
        ),
        (
            {
                **JS,
                "eslint.config.js": (
                    "// plugin: eslint-plugin-security would go here\nexport default [];\n"
                ),
            },
            "finding",
        ),
    ),
)

LINTER = Case(
    violating=(
        ({"app.py": "x = 1\n"}, "no linter or hook configuration found at any depth"),
        (pyproject("[tool.black]\nline-length = 100\n"), "no linter or hook configuration"),
        ({"README.md": "# demo\n", "web/index.js": "x\n"}, "no linter or hook configuration"),
    ),
    clean=(
        {"server/pyproject.toml": '[tool.ruff.lint]\nselect = ["E", "F"]\n'},
        {"services/api/ruff.toml": "line-length = 100\n"},
        {"api/.pre-commit-config.yaml": "repos: []\n"},
        {"web/.eslintrc.json": "{}\n"},
    ),
    unsupported={"setup.cfg": "[flake8]\nmax-line-length = 100\n"},
    masked=(
        (pyproject('# [tool.ruff]\nname2 = "x"\n'), "finding"),
        ({"notes/ruff.toml.txt": "x\n", "app.py": "x = 1\n"}, "finding"),
        ({"README.md": "ruff.toml\n", "app.py": "x = 1\n"}, "finding"),
    ),
)

CASES = {"lint.security-rules": SECURITY, "lint.linter-config": LINTER}
