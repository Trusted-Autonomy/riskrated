"""The tracer runtime is a privileged position in every test run, so the runner refuses to use one
that is not byte-identical to the version its tracer pins (plan 04 section 3, "trace integrity";
threat L2).

`RuntimeArtifact` is the language-neutral mechanism: a source directory, the file names in it and a
pinned SHA-256. `install` copies the files into the run's runtime directory after checking the
digest, and `digest` recomputes it for any directory (the evidence check, and the Python plugin's
own copy of the same algorithm). Every tracer declares one `RuntimeArtifact` (see
`docs/tracing-a-new-language.md`).

The Python tracer's runtime is two standard-library-only files (`hook/riskrated_trace_runtime.py`,
`hook/riskrated_trace_plugin.py`), declared at the bottom of this module as `PYTHON_RUNTIME`.
`tests/tracing/test_cli_config_hook.py` fails when a hook file changes without this pin being
updated; the failure message prints the new value.
"""

from __future__ import annotations

import hashlib
import shutil
from dataclasses import dataclass, replace
from pathlib import Path


class HookPinError(Exception):
    pass


@dataclass(frozen=True, slots=True)
class RuntimeArtifact:
    """The runtime files a tracer ships, and the SHA-256 they must have.

    The digest is taken over, for each file in `files` (in the order given): name, NUL, bytes, NUL.
    """

    source_dir: Path
    files: tuple[str, ...]
    pinned_digest: str

    def digest(self, directory: Path) -> str:
        h = hashlib.sha256()
        for name in self.files:
            h.update(name.encode() + b"\0" + (directory / name).read_bytes() + b"\0")
        return h.hexdigest()

    def install(self, destination: Path) -> str:
        """Copy the pinned runtime into `destination`; return its digest. Refuses a modified one."""
        actual = self.digest(self.source_dir)
        if actual != self.pinned_digest:
            raise HookPinError(
                "the tracer hook shipped with this installation does not match its pinned digest "
                f"(expected {self.pinned_digest}, found {actual}); refusing to run it"
            )
        destination.mkdir(parents=True, exist_ok=True)
        for name in self.files:
            shutil.copyfile(self.source_dir / name, destination / name)
        copied = self.digest(destination)
        if copied != self.pinned_digest:
            raise HookPinError("the hook copy does not match the pin after copying")
        return copied


HOOK_SOURCE_DIR = Path(__file__).resolve().parent / "hook"
HOOK_FILES = ("riskrated_trace_runtime.py", "riskrated_trace_plugin.py")
PLUGIN_MODULE = "riskrated_trace_plugin"

# SHA-256 over, for each file in HOOK_FILES: name, NUL, bytes, NUL (same algorithm as the plugin).
PINNED_HOOK_DIGEST = "f7c0aaa0be241bd8a272bd285c2b8e1756ac05013a06d023ee10b76afc5a9958"

PYTHON_RUNTIME = RuntimeArtifact(HOOK_SOURCE_DIR, HOOK_FILES, PINNED_HOOK_DIGEST)


def hook_digest(directory: Path) -> str:
    return PYTHON_RUNTIME.digest(directory)


def install_hook(destination: Path) -> str:
    """Copy the pinned Python hook into `destination`; return its digest. Reads `HOOK_SOURCE_DIR`
    at call time, so a test can point it at a modified copy and see the refusal."""
    return replace(PYTHON_RUNTIME, source_dir=HOOK_SOURCE_DIR).install(destination)
