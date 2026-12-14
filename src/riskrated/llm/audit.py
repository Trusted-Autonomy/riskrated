"""An append-only record of every model request and response, kept under the project root."""

from __future__ import annotations

import json
import re
import secrets
import subprocess
import threading
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

from riskrated.errors import ConfigError


def _slug(value: object) -> str:
    text = re.sub(r"[^A-Za-z0-9]+", "-", str(value)).strip("-").lower()[:48]
    return text or "request"


class AuditLog:
    def __init__(self, root: Path, log_dir: str, run_id: str | None = None) -> None:
        posix = PurePosixPath(log_dir.replace("\\", "/"))
        if not log_dir.strip() or posix.is_absolute() or ".." in posix.parts:
            raise ConfigError(
                f"llm log dir must be relative and inside the project, got {log_dir!r}"
            )
        self.root = root
        self.log_dir = log_dir
        self.run_id = run_id or (
            datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(3)
        )
        if not re.fullmatch(r"[A-Za-z0-9._-]+", self.run_id) or self.run_id in (".", ".."):
            raise ConfigError(f"invalid audit run id {self.run_id!r}")
        self.dir = root / posix / self.run_id
        self._lock = threading.Lock()  # a run may log from several threads
        if not self.dir.resolve().is_relative_to(root.resolve()):
            raise ConfigError(f"llm log dir {log_dir!r} resolves outside {root} through a symlink")

    def record(self, entry: dict[str, Any]) -> Path:
        """Write `NNN-<slug>.json` (next free sequence number); never overwrites. Safe to call
        from several threads."""
        slug = _slug(entry.get("label", "request"))
        body = json.dumps(entry, sort_keys=True, indent=2, ensure_ascii=False, default=str) + "\n"
        with self._lock:
            self.dir.mkdir(parents=True, exist_ok=True)
            seq = len(list(self.dir.glob("[0-9][0-9][0-9]*-*.json"))) + 1
            while True:
                path = self.dir / f"{seq:03d}-{slug}.json"
                try:
                    with path.open("x", encoding="utf-8") as handle:
                        handle.write(body)
                except FileExistsError:
                    seq += 1
                    continue
                return path

    def is_git_ignored(self) -> bool | None:
        """Is the log dir git-ignored? None when the root is not a git checkout or git is absent."""
        target = self.root / PurePosixPath(self.log_dir.replace("\\", "/")) / ".probe"
        try:
            proc = subprocess.run(
                ["git", "check-ignore", "-q", str(target)],
                cwd=self.root, capture_output=True, timeout=10, check=False,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            return None
        if proc.returncode == 0:
            return True
        if proc.returncode == 1:
            return False
        return None
