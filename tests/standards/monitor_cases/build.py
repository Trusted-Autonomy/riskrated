"""Cases for `build.toolchain-pinned` and `build.hardening-options`."""

from __future__ import annotations

from . import Case

WF = ".github/workflows/ci.yml"


def setup_wf(**versions: str) -> str:
    inputs = "".join(f"          {k.replace('_', '-')}: {v}\n" for k, v in versions.items())
    return (
        "name: ci\non: [push]\njobs:\n  t:\n    steps:\n      - uses: actions/setup-python@v5\n"
        f"        with:\n{inputs}"
    )


TOOLCHAIN = Case(
    violating=(
        ({"Dockerfile": "FROM python:latest\nRUN true\n"}, "moving tag"),
        ({"Dockerfile": "FROM ubuntu\nRUN true\n"}, "has no tag"),
        ({WF: setup_wf(python_version='"3.x"')}, "not a fixed version"),
        ({"README.md": "# app\n"}, "no toolchain version is pinned"),
        ({"Dockerfile": "ARG BASE\nFROM ${BASE}\n"}, "set by an argument with no default"),
    ),
    clean=(
        {"Dockerfile": "FROM python:3.12-slim\nRUN true\n"},
        {".python-version": "3.12.4\n"},
        {WF: setup_wf(python_version='"3.12"')},
        {"Dockerfile": "FROM python@sha256:" + "a" * 64 + "\n"},
        {".tool-versions": "nodejs 20.11.0\n"},
        {"Dockerfile": "ARG PY=3.12\nFROM python:${PY} AS build\nFROM build AS final\n"},
    ),
    unsupported={"pom.xml": "<project/>\n"},
    masked=(
        (
            {"Dockerfile": "# FROM python:latest\nFROM python:3.12-slim\n"},
            "evidence",
        ),
        (
            {WF: setup_wf(python_version="3.12") + "      # python-version: latest\n"},
            "evidence",
        ),
    ),
)

STRICT_TS = '{"compilerOptions": {"strict": true}}'
CMAKE_ALL = (
    "project(app C)\n"
    "add_compile_options(-fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE)\n"
    "add_link_options(-Wl,-z,relro,-z,now -pie)\n"
)

HARDENING = Case(
    args={"require": ["ts-strict", "py-strict-types", "c-hardening"]},
    violating=(
        ({"tsconfig.json": '{"compilerOptions": {"target": "es2022"}}'}, "TypeScript strict mode"),
        (
            {"src/a.py": "x = 1\n", "pyproject.toml": '[project]\nname = "a"\n'},
            "no strict type-checking",
        ),
        (
            {"src/a.c": "int main(void){return 0;}\n", "CMakeLists.txt": "project(app C)\n"},
            "do not enable",
        ),
        ({"src/a.c": "int main(void){return 0;}\n"}, "no CMakeLists.txt, Makefile or meson.build"),
        (
            {
                "src/a.c": "int main(void){return 0;}\n",
                "CMakeLists.txt": CMAKE_ALL.replace("-fstack-protector-strong", ""),
            },
            "stack protector",
        ),
    ),
    clean=(
        {"tsconfig.json": STRICT_TS},
        {
            "src/a.py": "x = 1\n",
            "pyproject.toml": '[project]\nname = "a"\n[tool.mypy]\nstrict = true\n',
        },
        {"src/a.c": "int main(void){return 0;}\n", "CMakeLists.txt": CMAKE_ALL},
        {
            "packages/web/tsconfig.json": '{"extends": "./tsconfig.base.json"}',
            "packages/web/tsconfig.base.json": STRICT_TS,
        },
        {"src/a.py": "x = 1\n", "mypy.ini": "[mypy]\nstrict = True\n"},
    ),
    unsupported={"main.go": "package main\n", "go.mod": "module example.test/app\n"},
    masked=(
        (
            {
                "tsconfig.json": (
                    '{\n  // "strict": true,\n  "compilerOptions": {"target": "es2022"}\n}'
                )
            },
            "finding",
        ),
        (
            {
                "src/a.c": "int main(void){return 0;}\n",
                "CMakeLists.txt": "# " + CMAKE_ALL.replace("\n", "\n# ") + "\nproject(app C)\n",
            },
            "finding",
        ),
    ),
)

CASES = {"build.toolchain-pinned": TOOLCHAIN, "build.hardening-options": HARDENING}
