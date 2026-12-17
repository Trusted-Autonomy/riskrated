"""A tiny invented Go module with known decisions, built in a temp dir, for the end-to-end tests of
the Go tracer (real `go test` binaries; no dependencies, so no network).

`Allow`, `Pick`, `Classify` and `Gate` are traceable; the others are one of each shape the tracer
refuses with a specific reason.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from riskrated.decisions.engine import Config, analyze_decision
from riskrated.decisions.lockfile import LOCK_FILENAME, build_lock, dumps
from riskrated.decisions.scan import scan_path
from riskrated.tracing.config import TraceSettings
from riskrated.tracing.gate import GateResult
from riskrated.tracing.runner import trace_run


def go_skip_reason() -> str | None:
    """None when `go test` can run here, else why not."""
    go = shutil.which("go")
    if go is None:
        return "go is not on PATH: the Go tracer cannot run here"
    done = subprocess.run([go, "version"], capture_output=True, text=True, check=False)
    if done.returncode != 0:
        return f"`go version` fails here: {done.stderr.strip()[:200]}"
    return None


requires_go = pytest.mark.skipif(go_skip_reason() is not None, reason=go_skip_reason() or "")

GO_MOD = "module example.com/fx\n\ngo 1.22\n"

FX = """\
package fx

import "sync/atomic"

var envOn, other = true, false

// Ready is a package-level initialiser: it runs before any test, so no test can be named for it.
var Ready = envOn && other

var started bool

func init() {
	if Ready || envOn {
		started = true
	}
}

func Allow(active, admin bool) string {
	if active && admin {
		return "yes"
	}
	return "no"
}

func Pick(a, b, c bool) int {
	if a || (b && c) {
		return 1
	}
	return 0
}

// Counted has a side effect in its second condition: only a short-circuiting probe keeps it exact.
func Counted(hits *atomic.Int64, flag bool) bool {
	return flag && hits.Add(1) < 100
}

func Classify(n int) string {
	switch {
	case n < 0, n > 100:
		return "out"
	case n == 0 || n == 1:
		return "tiny"
	}
	return "ok"
}

func Gate(a, b bool) bool {
	ok := a && b
	if !ok {
		return false
	}
	return true
}

func Combined(a, b, c bool) bool {
	ok := a && b
	return ok && c
}

func Warm(a, b bool) bool {
	return a && b
}

// Warmed runs Warm at program start, before any test: that evaluation belongs to no test.
var Warmed = Warm(true, false)

func Guarded(f func(), flag bool) {
	defer func() {
		if recover() != nil && flag {
			return
		}
	}()
	f()
}
"""

FX_TEST = """\
package fx

import (
	"os"
	"sync/atomic"
	"testing"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 99 && started {
		println("many arguments")
	}
	os.Exit(m.Run())
}

// vv: req:REQ-1
func TestAllowBoth(t *testing.T) {
	if Allow(true, true) != "yes" {
		t.Fatal("both")
	}
}

// vv: req:REQ-1
func TestAllowInactive(t *testing.T) {
	if Allow(false, true) != "no" {
		t.Fatal("inactive")
	}
}

// vv: req:REQ-1
func TestAllowNotAdmin(t *testing.T) {
	if Allow(true, false) != "no" {
		t.Fatal("not admin")
	}
}

// vv: req:REQ-1
func TestPick(t *testing.T) {
	cases := []struct {
		name    string
		a, b, c bool
		want    int
	}{
		{"a only", true, false, false, 1},
		{"none", false, false, false, 0},
		{"b and c", false, true, true, 1},
		{"b off", false, false, true, 0},
		{"c off", false, true, false, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := Pick(tc.a, tc.b, tc.c); got != tc.want {
				t.Fatalf("Pick(%v,%v,%v) = %d", tc.a, tc.b, tc.c, got)
			}
		})
	}
}

// vv: req:REQ-1
func TestCountedShortCircuits(t *testing.T) {
	var hits atomic.Int64
	if Counted(&hits, false) {
		t.Fatal("false flag")
	}
	if hits.Load() != 0 {
		t.Fatal("the second condition ran although the first was false")
	}
	if !Counted(&hits, true) {
		t.Fatal("true flag")
	}
	if hits.Load() != 1 {
		t.Fatal("the second condition did not run once")
	}
}

// vv: req:REQ-1
func TestClassify(t *testing.T) {
	for n, want := range map[int]string{-1: "out", 101: "out", 0: "tiny", 1: "tiny", 5: "ok"} {
		if got := Classify(n); got != want {
			t.Fatalf("Classify(%d) = %s", n, got)
		}
	}
}

// vv: req:REQ-1
func TestGateAllWays(t *testing.T) {
	if !Gate(true, true) {
		t.Fatal("both")
	}
	if Gate(false, true) {
		t.Fatal("first off")
	}
	if Gate(true, false) {
		t.Fatal("second off")
	}
}

// vv: req:REQ-1
func TestWarm(t *testing.T) {
	if !Warm(true, true) {
		t.Fatal("Warm")
	}
}

// vv: req:REQ-1
func TestCombinedAndGuarded(t *testing.T) {
	if !Combined(true, true, true) {
		t.Fatal("Combined")
	}
	Guarded(func() { panic("boom") }, true)
}

func TestUntaggedGivesNoEvidence(t *testing.T) {
	if Allow(true, true) != "yes" {
		t.Fatal("untagged")
	}
}

func TestSkippedIsNotAPass(t *testing.T) {
	t.Skip("never run")
}
"""

# A test whose result depends on whether the source it reads carries probes.
PROBE_SENSING_TEST = """package fx

import (
	"os"
	"strings"
	"testing"
)

func TestFileHasNoProbes(t *testing.T) {
	src, err := os.ReadFile("fx.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(src), "rr_trace"+"_rt") {
		t.Fatal("the source under test carries probes")
	}
}
"""

ALLOW_ID = "fx.go::Allow::1"
PICK_ID = "fx.go::Pick::1"
COUNTED_ID = "fx.go::Counted::1"
CLASSIFY_LIST_ID = "fx.go::Classify::1"
CLASSIFY_OR_ID = "fx.go::Classify::2"
GATE_ID = "fx.go::Gate::1"
COMBINED_ID = "fx.go::Combined::1"
READY_ID = "fx.go::<module>::1"
INIT_ID = "fx.go::init::1"
WARM_ID = "fx.go::Warm::1"
GUARDED_ID = "fx.go::Guarded::closure1"
MAIN_ID = "fx_test.go::TestMain::1"


def write_files(
    mod: Path,
    *,
    fx: str = FX,
    tests: str = FX_TEST,
    go_mod: str = GO_MOD,
    extra: dict[str, str] | None = None,
) -> None:
    """The fixture module's files in `mod`."""
    mod.mkdir(parents=True, exist_ok=True)
    (mod / "go.mod").write_text(go_mod, encoding="utf-8")
    (mod / "fx.go").write_text(fx, encoding="utf-8")
    (mod / "fx_test.go").write_text(tests, encoding="utf-8")
    for name, text in (extra or {}).items():
        (mod / name).parent.mkdir(parents=True, exist_ok=True)
        (mod / name).write_text(text, encoding="utf-8")


def write_lock(root: Path, scanned: Path | None = None) -> Path:
    """Lock every decision found under `scanned` (default: the whole project) into `root`."""
    scan = scan_path(scanned or root, root, languages=["go"])
    assert not scan.failures, scan.failures
    analyses = [analyze_decision(d, Config()) for d in scan.decisions]
    reqs = {a.decision.id: ["REQ-1"] for a in analyses}
    lock = build_lock(analyses, Config(), scope=[], requirement_ids=reqs, languages=["go"])
    path = root / LOCK_FILENAME
    path.write_text(dumps(lock), encoding="utf-8")
    return path


def write_module(root: Path, *, sub: str = "", **files: Any) -> Path:
    """The fixture module at `root/sub`; the lock always sits in `root` (the project root)."""
    mod = root / sub
    write_files(mod, **files)
    return write_lock(root, mod)


def go_trace(root: Path, lock: Path, **overrides: object) -> tuple[Path, GateResult]:
    settings = TraceSettings(language="go", flake_reruns=1).with_overrides(**overrides)
    return trace_run(
        root,
        settings,
        lock_path=lock,
        tool_version="test",
        config_path=None,
        log=lambda _m: None,
    )


def status(gate: GateResult) -> dict[str, str]:
    return {d.decision_id: d.status for d in gate.decisions}


def reasons(gate: GateResult, decision_id: str) -> list[str]:
    return next(d for d in gate.decisions if d.decision_id == decision_id).reasons


def conditions(gate: GateResult, decision_id: str) -> dict[str, str]:
    """Condition letter -> PAIR or MISSING, as the shared gap analysis decided."""
    d = next(x for x in gate.decisions if x.decision_id == decision_id)
    assert d.trace is not None, d.reasons
    return {c.condition: c.status for c in d.trace.conditions}
