"""Tiny C and C++ target projects for the end-to-end tracing tests (real compiler, real gate)."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest

from riskrated.decisions.engine import Config, analyze_decision
from riskrated.decisions.lockfile import LOCK_FILENAME, build_lock, dumps
from riskrated.decisions.scan import scan_path
from riskrated.tracing.config import TraceSettings
from riskrated.tracing.gate import DecisionResult, GateResult
from riskrated.tracing.runner import trace_run

NO_COMPILER = shutil.which("cc") is None or shutil.which("c++") is None
NO_COMPILER_REASON = (
    "no C/C++ compiler (cc and c++ on PATH): the C/C++ tracing tests build real code"
)


def need_toolchain() -> None:
    """Skip the calling test or module, visibly, when the toolchain is missing."""
    if NO_COMPILER:
        pytest.skip(NO_COMPILER_REASON, allow_module_level=True)
    pytest.importorskip("tree_sitter", reason="tree-sitter is not installed")
    pytest.importorskip("tree_sitter_c", reason="the tree-sitter C grammar is not installed")
    pytest.importorskip("tree_sitter_cpp", reason="the tree-sitter C++ grammar is not installed")


HARNESS = """\
#include <stdio.h>
#include "riskrated_trace.h"
{includes}

static int failed;

#define CHECK(name, expr)                          \\
    do {{                                           \\
        if (RR_TRACE_TEST_BEGIN(name)) {{           \\
            int ok = (expr) ? 1 : 0;               \\
            rr_trace_test_tag("REQ-1");            \\
            rr_trace_test_end(ok);                 \\
            printf("%s %s\\n", name, ok ? "ok" : "FAIL"); \\
            if (!ok) failed = 1;                   \\
        }}                                          \\
    }} while (0)

{extra}
int main(void) {{
{body}
    return failed;
}}
"""

# ------------------------------------------------------------------ C

C_HEADER = """\
#ifndef RULES_H
#define RULES_H
int allow(int active, int admin);
int pick(int a, int b, int c);
#endif
"""

C_RULES = """\
#include "rules.h"

int allow(int active, int admin) {
    if (active && admin) {
        return 1;
    }
    return 0;
}

int pick(int a, int b, int c) {
    if (a || (b && c)) {
        return 1;
    }
    return 0;
}
"""

C_TESTS_BODY = """\
    CHECK("allow_both", allow(1, 1) == 1);
    CHECK("allow_inactive", allow(0, 1) == 0);
    CHECK("allow_not_admin", allow(1, 0) == 0);
    CHECK("pick_a", pick(1, 0, 0) == 1);
    CHECK("pick_bc", pick(0, 1, 1) == 1);
    CHECK("pick_b", pick(0, 1, 0) == 0);
    CHECK("pick_none", pick(0, 0, 0) == 0);
"""

C_BUILD = [
    "cc",
    "-pthread",
    "-I",
    "{runtime}",
    "-o",
    "build_t",
    "tests/test_rules.c",
    "src/rules.c",
    "{runtime}/riskrated_trace.c",
]
C_OPTIONS: dict[str, Any] = {"build": C_BUILD, "test": ["./build_t"]}

# ------------------------------------------------------------------ C++

CPP_HEADER = """\
#ifndef RULES_HPP
#define RULES_HPP
bool allow(bool active, bool admin);
bool guarded(bool a, int v);
template <typename T>
bool both_positive(T a, T b) {
    if (a > 0 && b > 0) {
        return true;
    }
    return false;
}
#endif
"""

CPP_RULES = """\
#include "rules.hpp"

#include <stdexcept>

bool allow(bool active, bool admin) {
    if (active && admin) {
        return true;
    }
    return false;
}

static bool thrower(int v) {
    if (v < 0) {
        throw std::runtime_error("negative");
    }
    return v > 5;
}

bool guarded(bool a, int v) {
    if (a && thrower(v)) {
        return true;
    }
    return false;
}
"""

CPP_TESTS_EXTRA = """\
static int throws(void) {
    try {
        return guarded(true, -1) ? 0 : 0;
    } catch (const std::exception &) {
        return 1;
    }
}
"""

CPP_TESTS_BODY = """\
    CHECK("allow_both", allow(true, true));
    CHECK("allow_inactive", !allow(false, true));
    CHECK("allow_not_admin", !allow(true, false));
    CHECK("guarded_both", guarded(true, 10));
    CHECK("guarded_small", !guarded(true, 1));
    CHECK("guarded_off", !guarded(false, 10));
    CHECK("guarded_throws", throws() == 1);
    CHECK("positive_int_both", both_positive<int>(1, 2));
    CHECK("positive_double_first", !both_positive<double>(-1.0, 2.0));
    CHECK("positive_int_second", !both_positive<int>(1, -2));
"""

CPP_BUILD = [
    ["cc", "-c", "-I", "{runtime}", "{runtime}/riskrated_trace.c", "-o", "rt.o"],
    [
        "c++",
        "-std=c++17",
        "-pthread",
        "-I",
        "{runtime}",
        "-o",
        "build_t",
        "tests/test_rules.cpp",
        "src/rules.cpp",
        "rt.o",
    ],
]
CPP_OPTIONS: dict[str, Any] = {"build": CPP_BUILD, "test": ["./build_t"]}


def write_files(root: Path, files: dict[str, str]) -> None:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def harness(body: str, *, includes: str = '#include "../src/rules.h"', extra: str = "") -> str:
    return HARNESS.format(includes=includes, extra=extra, body=body)


def c_project(
    root: Path, *, rules: str = C_RULES, body: str = C_TESTS_BODY, header: str = C_HEADER
) -> None:
    write_files(
        root,
        {
            "src/rules.h": header,
            "src/rules.c": rules,
            "tests/test_rules.c": harness(body),
        },
    )


def cpp_project(
    root: Path, *, rules: str = CPP_RULES, body: str = CPP_TESTS_BODY, header: str = CPP_HEADER
) -> None:
    write_files(
        root,
        {
            "src/rules.hpp": header,
            "src/rules.cpp": rules,
            "tests/test_rules.cpp": harness(
                body,
                includes='#include <exception>\n#include "../src/rules.hpp"',
                extra=CPP_TESTS_EXTRA,
            ),
        },
    )


def write_lock(root: Path, language: str) -> Path:
    src = root / "src"
    scan = scan_path(src, src, languages=[language])
    analyses = [analyze_decision(d, Config()) for d in scan.decisions]
    req_map = {a.decision.id: ["REQ-1"] for a in analyses}
    lock = build_lock(analyses, Config(), scope=[], requirement_ids=req_map)
    path = src / LOCK_FILENAME
    path.write_text(dumps(lock), encoding="utf-8")
    return path


def trace(
    root: Path, language: str, options: dict[str, Any], **overrides: object
) -> tuple[Path, GateResult]:
    lock = write_lock(root, language)
    settings = TraceSettings(
        language=language, test_args=(), options={language: options}, flake_reruns=1
    ).with_overrides(**overrides)
    return trace_run(
        root,
        settings,
        lock_path=lock,
        tool_version="test",
        config_path=None,
        log=lambda _m: None,
    )


def by_id(gate: GateResult, decision_id: str) -> DecisionResult:
    return next(d for d in gate.decisions if d.decision_id == decision_id)
