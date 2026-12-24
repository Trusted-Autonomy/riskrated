"""A Rust crate whose build script stamps `git rev-parse` into the build (invented crate).

The trace sandbox has no `.git` by default, so the stamp is `unknown`, a test that wants a real
commit fails in the plain pass, and the tracer refuses. The finding names the failing test and the
fix; `[tracing] copy_git = true` makes the same suite pass.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from riskrated.tracing import evidence as ev

from .test_rust_tracer import IT, needs_cargo, rust_trace, write_crate

BUILD_RS = """\
use std::process::Command;

fn main() {
    // Stop git looking above the crate, so the stamp reads only the copy's own `.git`.
    let ceiling = std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
        .parent()
        .unwrap()
        .to_path_buf();
    let out = Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .env("GIT_CEILING_DIRECTORIES", ceiling)
        .output();
    let sha = match out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        _ => "unknown".to_string(),
    };
    println!("cargo:rustc-env=FX_GIT_SHA={sha}");
}
"""

STAMP_TEST = """\

#[test]
fn it_is_stamped_with_a_commit() {
    assert_ne!(env!("FX_GIT_SHA"), "unknown");
}
"""

GIT_ENV = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.com",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.com",
    "PATH": os.environ["PATH"],
    "HOME": "/nonexistent",
}


def _stamped_crate(root: Path) -> Path:
    lock = write_crate(root, it=IT + STAMP_TEST)
    (root / "build.rs").write_text(BUILD_RS, encoding="utf-8")
    for args in (["init", "-q", "-b", "main"], ["add", "."], ["commit", "-qm", "one"]):
        subprocess.run(["git", *args], cwd=root, env=GIT_ENV, check=True, capture_output=True)
    return lock


@needs_cargo
def test_a_plain_failure_names_the_test_and_the_copy_git_fix(tmp_path: Path) -> None:
    lock = _stamped_crate(tmp_path)
    run_dir, gate = rust_trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed
    assert ev.load_record(run_dir)["runs"]["plain"]["exit_code"] == 101
    (finding,) = [f for f in gate.findings if "does not pass uninstrumented" in f]
    assert "cargo test exit status 101" in finding
    assert "it::it_is_stamped_with_a_commit" in finding
    assert "set `[tracing] copy_git = true`" in finding


@needs_cargo
def test_copy_git_lets_the_stamped_suite_pass_the_plain_run(tmp_path: Path) -> None:
    lock = _stamped_crate(tmp_path)
    run_dir, gate = rust_trace(tmp_path, lock, flake_reruns=0, copy_git=True)
    record = ev.load_record(run_dir)
    assert record["runs"]["plain"]["exit_code"] == 0
    assert record["runs"]["traced"]["exit_code"] == 0
    assert not [f for f in gate.findings if "does not pass uninstrumented" in f], gate.findings
