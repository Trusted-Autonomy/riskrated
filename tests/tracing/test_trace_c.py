"""The C and C++ tracers end to end: real compiler builds, real probes, the real gate."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from riskrated.tracing import evidence as ev
from riskrated.tracing import tracers
from riskrated.tracing.gate import GateResult

from .c_fixture import (
    C_HEADER,
    C_OPTIONS,
    C_RULES,
    C_TESTS_BODY,
    CPP_HEADER,
    CPP_OPTIONS,
    CPP_RULES,
    CPP_TESTS_BODY,
    by_id,
    c_project,
    cpp_project,
    need_toolchain,
    trace,
    write_files,
)

need_toolchain()

ALLOW = "rules.c::allow::1"
PICK = "rules.c::pick::1"
Green = tuple[Path, Path, GateResult]


def load_runs(run_dir: Path, language: str) -> tuple[ev.RunData, ev.RunData]:
    """The plain and the traced run as the gate reads them (through the tracer's `collect`)."""
    record = ev.load_record(run_dir)
    tracer = tracers.get(language)
    assert tracer is not None
    plain, p1 = tracer.collect(run_dir, record, "plain")
    traced, p2 = tracer.collect(run_dir, record, "traced")
    assert plain is not None and traced is not None, (p1, p2)
    assert not p1 and not p2
    return plain, traced


def witnesses(gate: GateResult, decision_id: str) -> set[str]:
    d = by_id(gate, decision_id)
    assert d.trace is not None
    return {t for c in d.trace.conditions for t in c.true_tests + c.false_tests}


def test_both_languages_have_a_tracer() -> None:
    c, cpp = tracers.get("c"), tracers.get("cpp")
    assert c is not None and cpp is not None
    assert c.tracer_id != cpp.tracer_id
    assert c.runtime.pinned_digest == cpp.runtime.pinned_digest


# --------------------------------------------------------------------------------------------
# C
# --------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def c_green(tmp_path_factory: pytest.TempPathFactory) -> Green:
    root = tmp_path_factory.mktemp("c_green")
    c_project(root)
    run_dir, gate = trace(root, "c", C_OPTIONS)
    return root, run_dir, gate


def test_c_green_run_covers_every_pair(c_green: Green) -> None:
    _, _, gate = c_green
    assert gate.findings == []
    assert [d.status for d in gate.decisions] == ["PASS", "PASS"]
    assert gate.passed
    allow = by_id(gate, ALLOW)
    assert allow.trace is not None
    assert all(c.status == "PAIR" for c in allow.trace.conditions)
    assert witnesses(gate, ALLOW) == {"allow_both", "allow_inactive", "allow_not_admin"}


def test_c_instrumented_run_behaves_like_the_plain_run(c_green: Green) -> None:
    root, run_dir, _ = c_green
    logs = run_dir / ev.LOGS_DIR
    assert (logs / "plain.log").read_bytes() == (logs / "traced.log").read_bytes()
    assert b"allow_both ok" in (logs / "traced.log").read_bytes()
    plain, traced = load_runs(run_dir, "c")
    assert {n: r.phases for n, r in plain.results.items()} == {
        n: r.phases for n, r in traced.results.items()
    }
    assert len(plain.results) == 7
    assert plain.trace == {}  # the plain run recorded no probe data
    assert "RRP_" not in (root / "src" / "rules.c").read_text(encoding="utf-8")  # original intact


def test_c_record_names_the_tracer_and_holds_no_local_path(c_green: Green) -> None:
    root, run_dir, _ = c_green
    record = ev.load_record(run_dir)
    tracer = tracers.get("c")
    assert tracer is not None
    assert record["tracer"] == {"language": "c", "id": "c-probe-v1"}
    assert record["hook_version"] == tracer.runtime.pinned_digest
    assert str(root) not in (run_dir / ev.RECORD_FILE).read_text(encoding="utf-8")
    assert record["environment"]["tools"]["cc"]


def test_c_instrumented_file_shape(c_green: Green) -> None:
    _, run_dir, _ = c_green
    text = next((run_dir / "instrumented").rglob("rules.c")).read_text(encoding="utf-8")
    assert text.startswith("#include <riskrated_probe.h>\n")
    assert "#line 1\n" in text
    assert "RRP_C(0, 0, 4, (active)) && RRP_C(0, 1, 4, (admin))" in text


def test_c_missing_pair_is_reported(tmp_path: Path) -> None:
    body = C_TESTS_BODY.replace('    CHECK("allow_not_admin", allow(1, 0) == 0);\n', "")
    c_project(tmp_path, body=body)
    _, gate = trace(tmp_path, "c", C_OPTIONS, flake_reruns=0)
    assert not gate.passed
    allow = by_id(gate, ALLOW)
    assert allow.status != "PASS"
    assert allow.trace is not None
    status = {c.condition: c.status for c in allow.trace.conditions}
    assert status["A"] == "PAIR" and status["B"] != "PAIR"
    assert by_id(gate, PICK).status == "PASS"


def test_c_failing_test_supplies_no_evidence(tmp_path: Path) -> None:
    body = C_TESTS_BODY.replace(
        'CHECK("pick_bc", pick(0, 1, 1) == 1)', 'CHECK("pick_bc", pick(0, 1, 1) == 0)'
    )
    c_project(tmp_path, body=body)
    run_dir, gate = trace(tmp_path, "c", C_OPTIONS, flake_reruns=0)
    assert not gate.passed
    assert by_id(gate, PICK).status != "PASS"
    assert "pick_bc" not in witnesses(gate, PICK)
    assert (run_dir / ev.LOGS_DIR / "traced.log").read_text().count("pick_bc FAIL") == 1


def test_c_side_effecting_condition_is_tainted(tmp_path: Path) -> None:
    rules = C_RULES + (
        "\nint bump(int a, int *n) {\n"
        "    if (a && (*n)++ > 0) {\n        return 1;\n    }\n    return 0;\n}\n"
    )
    header = C_HEADER.replace("#endif", "int bump(int a, int *n);\n#endif")
    body = (
        "    int n = 1;\n"
        '    CHECK("bump_both", bump(1, &n) == 1);\n'
        '    CHECK("bump_off", bump(0, &n) == 0);\n'
        '    CHECK("bump_zero", bump(1, &n) == 1);\n'
    )
    c_project(tmp_path, rules=rules, body=body, header=header)
    run_dir, gate = trace(tmp_path, "c", C_OPTIONS, flake_reruns=0)
    bump = by_id(gate, "rules.c::bump::1")
    assert bump.status != "PASS"
    assert any("tainted" in r for r in bump.reasons), bump.reasons
    text = next((run_dir / "instrumented").rglob("rules.c")).read_text(encoding="utf-8")
    assert "RRP_T(" in text


def test_c_macro_condition_fails_closed(tmp_path: Path) -> None:
    rules = C_RULES + (
        "\n#define BOTH(x, y) ((x) && (y))\n"
        "int viamacro(int a, int b) {\n    if (BOTH(a, b)) {\n        return 1;\n    }\n"
        "    return 0;\n}\n"
    )
    header = C_HEADER.replace("#endif", "int viamacro(int a, int b);\n#endif")
    body = C_TESTS_BODY + '    CHECK("viamacro", viamacro(1, 1) == 1);\n'
    c_project(tmp_path, rules=rules, body=body, header=header)
    run_dir, gate = trace(tmp_path, "c", C_OPTIONS, flake_reruns=0)
    macro = next(d for d in gate.decisions if any("#define BOTH" in r for r in d.reasons))
    assert macro.status != "PASS"
    assert not gate.passed
    text = next((run_dir / "instrumented").rglob("rules.c")).read_text(encoding="utf-8")
    assert "#define BOTH(x, y) ((x) && (y))" in text  # the macro body is left untouched


def test_c_build_failure_fails_closed(tmp_path: Path) -> None:
    c_project(tmp_path)
    options = {**C_OPTIONS, "build": ["cc", "-o", "build_t", "src/does_not_exist.c"]}
    _, gate = trace(tmp_path, "c", options, flake_reruns=0)
    assert not gate.passed
    assert all(d.status != "PASS" for d in gate.decisions)


def test_c_mutation_kills_asserting_tests_and_not_empty_ones(tmp_path: Path) -> None:
    c_project(tmp_path / "asserted")
    _, ok = trace(
        tmp_path / "asserted",
        "c",
        C_OPTIONS,
        flake_reruns=0,
        mutation="listed",
        mutation_decisions=(ALLOW,),
    )
    assert ok.passed, ok.findings
    mutation = by_id(ok, ALLOW).mutation
    assert mutation is not None
    assert {v["status"] for v in mutation["conditions"].values()} == {"killed"}

    unchecked = C_TESTS_BODY.replace(" == 1)", " >= 0)").replace(" == 0)", " >= 0)")
    c_project(tmp_path / "unchecked", body=unchecked)
    _, bad = trace(
        tmp_path / "unchecked",
        "c",
        C_OPTIONS,
        flake_reruns=0,
        mutation="listed",
        mutation_decisions=(ALLOW,),
    )
    assert not bad.passed
    assert any("not asserted" in r for r in by_id(bad, ALLOW).reasons)


def test_c_forked_child_evidence_counts(tmp_path: Path) -> None:
    extra = (
        "#include <sys/wait.h>\n#include <unistd.h>\n"
        "static int forked_not_admin(void) {\n"
        "    pid_t pid = fork();\n"
        "    if (pid == 0) {\n"
        "        int r = allow(1, 0);\n"
        "        rr_trace_finish();\n"
        "        _exit(r);\n"
        "    }\n"
        "    int status = 0;\n"
        "    waitpid(pid, &status, 0);\n"
        "    return WIFEXITED(status) && WEXITSTATUS(status) == 0;\n"
        "}\n"
    )
    body = (
        '    CHECK("allow_both", allow(1, 1) == 1);\n'
        '    CHECK("allow_inactive", allow(0, 1) == 0);\n'
        '    CHECK("allow_forked", forked_not_admin());\n'
    )
    write_files(
        tmp_path,
        {
            "src/rules.h": C_HEADER,
            "src/rules.c": C_RULES.split("\nint pick")[0],
        },
    )
    from .c_fixture import harness

    write_files(tmp_path, {"tests/test_rules.c": harness(body, extra=extra)})
    _, gate = trace(tmp_path, "c", C_OPTIONS, flake_reruns=0)
    assert gate.passed, [d.reasons for d in gate.decisions]
    assert "allow_forked" in witnesses(gate, ALLOW)


# --------------------------------------------------------------------------------------------
# C, adapter mode: tag a whole test executable by its name
# --------------------------------------------------------------------------------------------

ADAPTER_RULES = C_RULES.split("\nint pick")[0]


def adapter_main(call: str) -> str:
    return f'#include "../src/rules.h"\nint main(void) {{ return !({call}); }}\n'


def adapter_options(*names: str, requirements: bool = True) -> dict[str, Any]:
    steps: list[list[str]] = [["mkdir", "-p", "build"]]
    for name in names:
        steps.append(
            [
                "cc",
                "-pthread",
                "-I",
                "{runtime}",
                "-o",
                f"build/{name}",
                f"tests/{name}.c",
                "src/rules.c",
                "{runtime}/riskrated_trace.c",
            ]
        )
    options: dict[str, Any] = {"build": steps, "executables": [f"build/{n}" for n in names]}
    if requirements:
        options["requirements"] = {f"build/{n}": ["REQ-1"] for n in names}
    return options


def adapter_project(root: Path, mains: dict[str, str]) -> None:
    files = {"src/rules.h": C_HEADER, "src/rules.c": ADAPTER_RULES}
    files.update({f"tests/{name}.c": adapter_main(call) for name, call in mains.items()})
    write_files(root, files)


ADAPTER_MAINS = {
    "t_both": "allow(1, 1) == 1",
    "t_inactive": "allow(0, 1) == 0",
    "t_not_admin": "allow(1, 0) == 0",
}


def test_c_adapter_mode_tags_executables_by_name(tmp_path: Path) -> None:
    adapter_project(tmp_path, ADAPTER_MAINS)
    _, gate = trace(tmp_path, "c", adapter_options(*ADAPTER_MAINS), flake_reruns=0)
    assert gate.passed, [d.reasons for d in gate.decisions]
    assert witnesses(gate, ALLOW) == {f"build/{n}" for n in ADAPTER_MAINS}


def test_c_adapter_mode_failing_executable_supplies_no_evidence(tmp_path: Path) -> None:
    mains = {**ADAPTER_MAINS, "t_not_admin": "allow(1, 0) == 1"}  # asserts the wrong thing
    adapter_project(tmp_path, mains)
    _, gate = trace(tmp_path, "c", adapter_options(*mains), flake_reruns=0)
    assert not gate.passed
    assert "build/t_not_admin" not in witnesses(gate, ALLOW)


def test_c_adapter_mode_needs_a_requirement_tag(tmp_path: Path) -> None:
    adapter_project(tmp_path, ADAPTER_MAINS)
    _, gate = trace(
        tmp_path, "c", adapter_options(*ADAPTER_MAINS, requirements=False), flake_reruns=0
    )
    assert not gate.passed  # the gate requires a requirement tag on a witness test


def test_c_adapter_mode_mutation(tmp_path: Path) -> None:
    adapter_project(tmp_path, ADAPTER_MAINS)
    _, gate = trace(
        tmp_path,
        "c",
        adapter_options(*ADAPTER_MAINS),
        flake_reruns=0,
        mutation="listed",
        mutation_decisions=(ALLOW,),
    )
    assert gate.passed, [d.reasons for d in gate.decisions]
    mutation = by_id(gate, ALLOW).mutation
    assert mutation is not None
    assert {v["status"] for v in mutation["conditions"].values()} == {"killed"}


# --------------------------------------------------------------------------------------------
# C++
# --------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def cpp_green(tmp_path_factory: pytest.TempPathFactory) -> Green:
    root = tmp_path_factory.mktemp("cpp_green")
    cpp_project(root)
    run_dir, gate = trace(root, "cpp", CPP_OPTIONS)
    return root, run_dir, gate


def test_cpp_green_run_with_template_and_exception(cpp_green: Green) -> None:
    _, run_dir, gate = cpp_green
    assert gate.findings == []
    statuses = {d.decision_id: d.status for d in gate.decisions}
    assert set(statuses.values()) == {"PASS"}, statuses
    assert len(statuses) == 3  # allow, guarded, and the template: one decision, two instantiations
    logs = run_dir / ev.LOGS_DIR
    assert (logs / "plain.log").read_bytes() == (logs / "traced.log").read_bytes()
    assert b"guarded_throws ok" in (logs / "traced.log").read_bytes()
    _, traced = load_runs(run_dir, "cpp")
    # the throw left one evaluation open; the destructor closed it and the runtime counted it
    assert traced.anomalies.get("interrupted-evaluation", 0) >= 1


def test_cpp_tainted_condition(tmp_path: Path) -> None:
    rules = CPP_RULES + (
        "\nbool bump(bool a, int &n) {\n    if (a && ++n > 1) {\n        return true;\n    }\n"
        "    return false;\n}\n"
    )
    header = CPP_HEADER.replace("#endif", "bool bump(bool a, int &n);\n#endif")
    body = CPP_TESTS_BODY + (
        "    int n = 1;\n"
        '    CHECK("bump_true", bump(true, n));\n'
        '    CHECK("bump_off", !bump(false, n));\n'
    )
    cpp_project(tmp_path, rules=rules, body=body, header=header)
    _, gate = trace(tmp_path, "cpp", CPP_OPTIONS, flake_reruns=0)
    bump = by_id(gate, "rules.cpp::bump::1")
    assert bump.status != "PASS"
    assert any("tainted" in r for r in bump.reasons), bump.reasons


def test_cpp_operator_overload_file_fails_closed(tmp_path: Path) -> None:
    rules = CPP_RULES + (
        "\nstruct Flag { bool v; };\n"
        "bool operator&&(const Flag &a, const Flag &b) { return a.v && b.v; }\n"
    )
    cpp_project(tmp_path, rules=rules)
    _, gate = trace(tmp_path, "cpp", CPP_OPTIONS, flake_reruns=0)
    assert not gate.passed
    cpp_decisions = [d for d in gate.decisions if d.decision_id.startswith("rules.cpp::")]
    assert cpp_decisions
    assert all(
        d.status != "PASS" and any("operator&&" in r for r in d.reasons) for d in cpp_decisions
    )


def test_cpp_probes_leave_a_class_with_explicit_bool_alone(tmp_path: Path) -> None:
    header = CPP_HEADER.replace(
        "#endif",
        "struct Handle { int fd; explicit operator bool() const { return fd >= 0; } };\n"
        "bool open_ok(const Handle &h, const Handle &g);\n#endif",
    )
    rules = CPP_RULES + (
        "\nbool open_ok(const Handle &h, const Handle &g) {\n"
        "    if (h && g) {\n        return true;\n    }\n    return false;\n}\n"
    )
    body = CPP_TESTS_BODY + (
        '    CHECK("open_both", open_ok(Handle{1}, Handle{2}));\n'
        '    CHECK("open_first_closed", !open_ok(Handle{-1}, Handle{2}));\n'
        '    CHECK("open_second_closed", !open_ok(Handle{1}, Handle{-2}));\n'
    )
    cpp_project(tmp_path, rules=rules, body=body, header=header)
    _, gate = trace(tmp_path, "cpp", CPP_OPTIONS, flake_reruns=0)
    assert by_id(gate, "rules.cpp::open_ok::1").status == "PASS", [
        d.reasons for d in gate.decisions
    ]


# --------------------------------------------------------------------------------------------
# Conversions, threads, headers
# --------------------------------------------------------------------------------------------

CONVERSIONS_RULES = """\
#include "rules.h"

int sel(const char *p, double f, long long big, int x) {
    if (p && f && big && !x) {
        return 1;
    }
    return 0;
}
"""

CONVERSIONS_HEADER = "int sel(const char *p, double f, long long big, int x);\n"


def test_c_probes_do_not_change_pointer_float_wide_integer_or_negation_truth(
    tmp_path: Path,
) -> None:
    body = (
        '    CHECK("all_true", sel("s", 0.25, 1LL << 40, 0) == 1);\n'
        '    CHECK("null_pointer", sel(0, 0.25, 1LL << 40, 0) == 0);\n'
        '    CHECK("zero_float", sel("s", 0.0, 1LL << 40, 0) == 0);\n'
        '    CHECK("small_float", sel("s", 1e-300, 1LL << 40, 0) == 1);\n'
        '    CHECK("wide_zero_low_bits", sel("s", 1.0, 1LL << 32, 0) == 1);\n'
        '    CHECK("zero_wide", sel("s", 1.0, 0, 0) == 0);\n'
        '    CHECK("negated", sel("s", 1.0, 1, 5) == 0);\n'
    )
    write_files(
        tmp_path,
        {
            "src/rules.h": "#ifndef R_H\n#define R_H\n" + CONVERSIONS_HEADER + "#endif\n",
            "src/rules.c": CONVERSIONS_RULES,
        },
    )
    from .c_fixture import harness

    write_files(tmp_path, {"tests/test_rules.c": harness(body)})
    run_dir, gate = trace(tmp_path, "c", C_OPTIONS, flake_reruns=0)
    logs = run_dir / ev.LOGS_DIR
    assert (logs / "plain.log").read_bytes() == (logs / "traced.log").read_bytes()
    assert (logs / "traced.log").read_text().count(" ok\n") == 7
    assert by_id(gate, "rules.c::sel::1").status == "PASS", [d.reasons for d in gate.decisions]


def test_c_threads_share_one_evidence_stream(tmp_path: Path) -> None:
    extra = (
        "#include <pthread.h>\n"
        "static void *worker(void *arg) {\n"
        "    int *r = (int *)arg;\n"
        "    for (int i = 0; i < 2000; i++) {\n"
        "        *r += allow(i & 1, 1) + allow(1, i & 1);\n"
        "    }\n"
        "    return 0;\n"
        "}\n"
        "static int threaded(void) {\n"
        "    pthread_t t[4];\n"
        "    int r[4] = {0, 0, 0, 0};\n"
        "    for (int i = 0; i < 4; i++) pthread_create(&t[i], 0, worker, &r[i]);\n"
        "    for (int i = 0; i < 4; i++) pthread_join(t[i], 0);\n"
        "    return r[0] == 2000 && r[1] == 2000 && r[2] == 2000 && r[3] == 2000;\n"
        "}\n"
    )
    body = '    CHECK("allow_threads", threaded());\n'
    write_files(
        tmp_path,
        {"src/rules.h": C_HEADER, "src/rules.c": C_RULES.split("\nint pick")[0]},
    )
    from .c_fixture import harness

    write_files(tmp_path, {"tests/test_rules.c": harness(body, extra=extra)})
    run_dir, gate = trace(tmp_path, "c", C_OPTIONS, flake_reruns=0)
    assert (run_dir / ev.LOGS_DIR / "traced.log").read_text() == "allow_threads ok\n"
    _, traced = load_runs(run_dir, "c")
    assert not traced.anomalies
    assert gate.passed, [d.reasons for d in gate.decisions]


def test_c_decision_in_a_header_included_by_two_files(tmp_path: Path) -> None:
    header = (
        "#ifndef BOTH_H\n#define BOTH_H\n"
        "static inline int both(int a, int b) {\n    if (a && b) {\n        return 1;\n    }\n"
        "    return 0;\n}\n#endif\n"
    )
    other = '#include "both.h"\nint other(int a, int b) { return both(a, b); }\n'
    main = (
        '#include <stdio.h>\n#include "riskrated_trace.h"\n#include "../src/both.h"\n'
        "int other(int a, int b);\nstatic int failed;\n"
        '#define CHECK(n, e) do { if (rr_trace_test_begin(n)) { rr_trace_test_tag("REQ-1"); \\\n'
        "    int ok = (e); rr_trace_test_end(ok); if (!ok) failed = 1; } } while (0)\n"
        "int main(void) {\n"
        '    CHECK("both", both(1, 1) == 1);\n'
        '    CHECK("first_only", other(1, 0) == 0);\n'
        '    CHECK("second_only", other(0, 1) == 0);\n'
        "    return failed;\n}\n"
    )
    write_files(
        tmp_path,
        {"src/both.h": header, "src/other.c": other, "tests/main.c": main},
    )
    options = {
        "build": [
            "cc",
            "-pthread",
            "-I",
            "{runtime}",
            "-o",
            "build_t",
            "tests/main.c",
            "src/other.c",
            "{runtime}/riskrated_trace.c",
        ],
        "test": ["./build_t"],
    }
    _, gate = trace(tmp_path, "c", options, flake_reruns=0)
    assert gate.passed, [d.reasons for d in gate.decisions]
    assert [d.decision_id for d in gate.decisions] == ["both.h::both::1"]


def test_c_cli_run_then_check_and_a_changed_source_is_caught(tmp_path: Path) -> None:
    from riskrated.cli import main

    from .c_fixture import write_lock

    c_project(tmp_path)
    write_lock(tmp_path, "c")
    build = ", ".join(f'"{a}"' for a in C_OPTIONS["build"])
    (tmp_path / "riskrated.toml").write_text(
        '[tracing]\nlanguage = "c"\nlock = "src/riskrated.decisions.lock.json"\n'
        "flake_reruns = 0\n\n[tracing.options.c]\n"
        f'build = [{build}]\ntest = ["./build_t"]\n',
        encoding="utf-8",
    )
    assert main(["trace", "run", "--project", str(tmp_path)]) == 0
    assert main(["trace", "check", "--project", str(tmp_path)]) == 0
    rules = tmp_path / "src" / "rules.c"
    rules.write_text(rules.read_text(encoding="utf-8") + "\n/* edited after the run */\n")
    assert main(["trace", "check", "--project", str(tmp_path)]) != 0
