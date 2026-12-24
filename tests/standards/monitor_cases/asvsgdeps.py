"""Cases for the `asvsgdeps.*` rules."""

from __future__ import annotations

import json

from . import Case

WF = ".github/workflows/ci.yml"


def wf(*steps: str) -> str:
    body = "".join(f"      - {s}\n" for s in steps)
    return (
        "name: ci\non: [push]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n"
        f"      - uses: actions/checkout@v4\n{body}"
    )


SBOM = Case(
    violating=(
        ({WF: wf("run: pytest")}, "no CI step generates a software bill of materials"),
        ({WF: wf("run: pip-audit")}, "no CI step generates"),
        ({WF: wf("run: echo syft")}, "no CI step generates"),
        ({}, "no CI step generates"),
    ),
    clean=(
        {WF: wf("run: syft dir:. -o cyclonedx-json > sbom.json")},
        {WF: wf("uses: anchore/sbom-action@v0")},
        {WF: wf("run: cyclonedx-py environment -o bom.json")},
        {WF: wf("run: docker buildx build --sbom=true -t app .")},
    ),
    unsupported={"Jenkinsfile": "pipeline { stages { stage('s') { steps { sh 'syft .' } } } }\n"},
    masked=(
        (
            {
                WF: "name: ci\non: [push]\njobs:\n  b:\n    steps:\n"
                "      # - run: syft dir:. -o cyclonedx-json\n"
                '      - run: echo "cyclonedx-py environment"\n'
            },
            "finding",
        ),
    ),
)


def lock(resolved: str, integrity: str | None = "sha512-abc") -> str:
    entry: dict[str, str] = {"version": "1.0.0", "resolved": resolved}
    if integrity:
        entry["integrity"] = integrity
    return json.dumps(
        {"lockfileVersion": 3, "packages": {"": {"name": "app"}, "node_modules/left": entry}}
    )


PKG = json.dumps({"name": "app", "dependencies": {"left": "1.0.0"}})

INDEX = Case(
    violating=(
        (
            {
                "requirements.txt": "--extra-index-url https://pkgs.example.test/simple\nflask==3.0.0\n"
            },
            "--extra-index-url adds a second package index",
        ),
        (
            {
                "package.json": PKG,
                "package-lock.json": lock("http://registry.example.test/left.tgz"),
            },
            "unencrypted URL",
        ),
        (
            {
                "package.json": PKG,
                "package-lock.json": lock("https://r.example.test/left.tgz", None),
            },
            "no integrity hash",
        ),
        (
            {"pyproject.toml": '[tool.uv]\nindex-strategy = "unsafe-best-match"\n'},
            "index-strategy unsafe-best-match",
        ),
        (
            {"package.json": json.dumps({"dependencies": {"x": "git://host.test/x.git"}})},
            "dependencies.x is fetched over an unencrypted URL",
        ),
        (
            {"requirements.txt": "--index-url http://mirror.example.test/simple\nflask==3.0.0\n"},
            "plain http",
        ),
    ),
    clean=(
        {"requirements.txt": "--index-url https://pkgs.example.test/simple\nflask==3.0.0\n"},
        {"package.json": PKG, "package-lock.json": lock("https://r.example.test/left.tgz")},
        {"pyproject.toml": '[project]\nname = "a"\ndependencies = ["flask==3.0.0"]\n'},
        {
            "requirements.txt": "flask==3.0.0\n",
            "pyproject.toml": '[tool.uv]\nindex-strategy = "first-index"\n',
        },
    ),
    unsupported={
        "go.mod": "module example.test/app\n\ngo 1.22\n",
        "Gemfile": "source 'https://x.test'\n",
    },
    masked=(
        (
            {
                "requirements.txt": "# --extra-index-url https://pkgs.example.test/simple\nflask==3.0.0\n",
                "package.json": json.dumps(
                    {"description": "see git://host.test/x and http://a.test"}
                ),
            },
            "evidence",
        ),
        (
            {
                "pyproject.toml": '# index-strategy = "unsafe-best-match"\n[project]\nname = "a"\ndescription = "uses --extra-index-url"\ndependencies = ["flask==3.0"]\n'  # noqa: E501
            },
            "evidence",
        ),
    ),
)

DOCKER_OK = "FROM python:3.12-slim\nWORKDIR /app\nCOPY src/ /app/src/\nRUN pip install -r requirements.txt\n"  # noqa: E501

PACKAGING = Case(
    violating=(
        (
            {"Dockerfile": "FROM python:3.12\nCOPY src/ /app/\nCOPY tests/ /app/tests/\n"},
            "copies tests/",
        ),
        (
            {"Dockerfile": "FROM node:20\nCOPY . /app\nRUN npm install\n"},
            "`npm install` without omitting",
        ),
        (
            {"Dockerfile": "FROM python:3.12\nRUN pip install -r requirements-dev.txt\n"},
            "development or test dependency set",
        ),
        ({"package.json": json.dumps({"files": ["dist", "test"]})}, "ships test"),
        (
            {"pyproject.toml": '[tool.setuptools]\npackages = ["app", "tests"]\n'},
            "includes tests",
        ),
        (
            {"pyproject.toml": '[project]\nname = "a"\ndependencies = ["flask>=3", "pytest>=8"]\n'},
            "pytest is a test or development tool",
        ),
        (
            {"Dockerfile": "FROM python:3.12\nRUN uv sync --frozen\n"},
            "without --no-dev",
        ),
    ),
    clean=(
        {"Dockerfile": DOCKER_OK},
        {
            "Dockerfile": "FROM node:20 AS build\nCOPY . .\nRUN npm ci\nRUN npm run build\n"
            "FROM node:20-slim\nCOPY --from=build /app/dist /app/dist\nCOPY package.json .\n"
            "RUN npm ci --omit=dev\n"
        },
        {"package.json": json.dumps({"files": ["dist"], "devDependencies": {"jest": "^29"}})},
        {
            "pyproject.toml": '[project]\nname = "a"\ndependencies = ["flask>=3"]\n[tool.setuptools.packages.find]\ninclude = ["app*"]\nexclude = ["tests*"]\n'  # noqa: E501
        },
        {"Dockerfile": "FROM node:20\nENV NODE_ENV=production\nCOPY . .\nRUN npm install\n"},
    ),
    unsupported={"pom.xml": "<project><modelVersion>4.0.0</modelVersion></project>\n"},
    masked=(
        (
            {
                "Dockerfile": "FROM python:3.12\n# COPY tests/ /app/tests/\n"
                'RUN echo "pip install -r requirements-dev.txt"\nCOPY src/ /app/\n'
            },
            "evidence",
        ),
        (
            {
                "package.json": json.dumps(
                    {"description": "files: test, examples", "files": ["lib"]}
                )
            },
            "evidence",
        ),
    ),
)

CASES = {
    "asvsgdeps.sbom-generated": SBOM,
    "asvsgdeps.index-confusion-exposure": INDEX,
    "asvsgdeps.packaging-excludes-dev": PACKAGING,
}
