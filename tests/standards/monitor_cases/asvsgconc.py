"""Cases for the `asvsgconc.*` rules."""

from __future__ import annotations

from . import Case

GO = {"main.go": "package main\n\nvar m = map[string]int{}\n"}


def py(*lines: str, path: str = "app/mod.py") -> dict[str, str]:
    return {path: "\n".join(lines) + "\n"}


def js(*lines: str, path: str = "lib/mod.js") -> dict[str, str]:
    return {path: "\n".join(lines) + "\n"}


SHARED = Case(
    violating=(
        (
            py("import threading", "CACHE = {}", "def put(k, v):", "    CACHE[k] = v"),
            "module-level CACHE",
        ),
        (
            py("import threading", "ITEMS = []", "def add(x):", "    ITEMS.append(x)"),
            "module-level ITEMS",
        ),
        (
            py(
                "from concurrent.futures import ThreadPoolExecutor",
                "SEEN = set()",
                "def mark(x):",
                "    SEEN.add(x)",
            ),
            "module-level SEEN",
        ),
        (
            py(
                "import threading",
                "from collections import defaultdict",
                "COUNTS = defaultdict(int)",
                "def hit(k):",
                "    COUNTS[k] += 1",
            ),
            "module-level COUNTS",
        ),
    ),
    clean=(
        py(
            "import threading",
            "CACHE = {}",
            "LOCK = threading.Lock()",
            "def put(k, v):",
            "    with LOCK:",
            "        CACHE[k] = v",
        ),
        py(
            "import threading",
            "CACHE = {}",
            "def put(k, v):",
            "    lock.acquire()",
            "    CACHE[k] = v",
            "    lock.release()",
        ),
        py("CACHE = {}", "def put(k, v):", "    CACHE[k] = v"),  # no threads in this file
        py("import threading", "CACHE = {}", "def get(k):", "    return CACHE.get(k)"),
        py("import threading", "CACHE = {}", "def put(CACHE, k):", "    CACHE[k] = 1"),
    ),
    unsupported={**GO, "a.js": "const c = {};\nfunction put(k) { c[k] = 1; }\n"},
    masked=(
        (
            py(
                "import threading",
                "CACHE = {}",
                "def f():",
                "    # CACHE['k'] = 1",
                '    s = "CACHE.append(1)"',
                "    return s",
            ),
            "evidence",
        ),
    ),
)

TOCTOU = Case(
    violating=(
        (
            py(
                "import os",
                "def read(p):",
                "    if os.path.exists(p):",
                "        return open(p).read()",
            ),
            "tested for existence",
        ),
        (
            py("import os", "def rm(p):", "    if os.access(p, os.W_OK):", "        os.remove(p)"),
            "tested for existence",
        ),
        (
            py(
                "from pathlib import Path",
                "def read(name):",
                "    p = Path(name)",
                "    if p.exists():",
                "        return p.read_text()",
            ),
            "tested for existence",
        ),
        (
            js(
                "const fs = require('fs');",
                "function read(p) {",
                "  if (fs.existsSync(p)) { return fs.readFileSync(p, 'utf8'); }",
                "}",
            ),
            "tested for existence",
        ),
    ),
    clean=(
        py(
            "def read(p):",
            "    try:",
            "        return open(p).read()",
            "    except FileNotFoundError:",
            "        return None",
        ),
        py(
            "import os",
            "def f(p, q):",
            "    if os.path.exists(p):",
            "        return open(q).read()",
        ),
        py("import os", "def mk(d):", "    if not os.path.exists(d):", "        os.makedirs(d)"),
        py("import os", "def f(p):", "    return os.path.exists(p)"),
        py(
            "import os",
            "def read(p):",
            "    if os.path.exists(p):",
            "        try:",
            "            return open(p).read()",
            "        except OSError:",
            "            return None",
        ),
        js(
            "const fs = require('fs');",
            "function read(p) {",
            "  if (fs.existsSync(p)) {",
            "    try { return fs.readFileSync(p, 'utf8'); } catch (e) { return null; }",
            "  }",
            "}",
        ),
        js(
            "const fs = require('fs');",
            "function f(p, q) { if (fs.existsSync(p)) { return fs.readFileSync(q); } }",
        ),
    ),
    unsupported=GO,
    masked=(
        (
            py(
                "def f(p):",
                "    # if os.path.exists(p): open(p)",
                "    return 'os.path.exists(p); open(p)'",
            ),
            "evidence",
        ),
        (
            js(
                "function f(p) {", "  // fs.existsSync(p); fs.readFileSync(p)", "  return 'x';", "}"
            ),
            "evidence",
        ),
    ),
)

LOCKS = Case(
    violating=(
        (
            py(
                "import threading",
                "def a():",
                "    with lock_a:",
                "        with lock_b:",
                "            pass",
                "def b():",
                "    with lock_b:",
                "        with lock_a:",
                "            pass",
            ),
            "opposite orders",
        ),
        (
            py(
                "import threading",
                "def a():",
                "    with self.read_lock, self.write_lock:",
                "        pass",
                "def b():",
                "    with self.write_lock:",
                "        with self.read_lock:",
                "            pass",
            ),
            "opposite orders",
        ),
        (
            py(
                "import threading",
                "def f():",
                "    lock.acquire()",
                "    work()",
                "    lock.release()",
            ),
            "no release() in a finally",
        ),
        (
            py(
                "import threading",
                "def g(self):",
                "    self._mutex.acquire()",
                "    return self.value",
            ),
            "no release() in a finally",
        ),
    ),
    clean=(
        py(
            "import threading",
            "def a():",
            "    with lock_a:",
            "        with lock_b:",
            "            pass",
            "def b():",
            "    with lock_a:",
            "        with lock_b:",
            "            pass",
        ),
        py(
            "import threading",
            "def f():",
            "    lock.acquire()",
            "    try:",
            "        work()",
            "    finally:",
            "        lock.release()",
        ),
        py("import threading", "def f():", "    with lock:", "        work()"),
        py("def f():", "    lock.acquire()", "    work()"),  # no threading module in this file
    ),
    unsupported={**GO, "a.js": "lock.acquire();\n"},
    masked=(
        (
            py(
                "import threading",
                "def f():",
                "    # lock.acquire()",
                "    s = 'lock.acquire()'",
                "    return s",
            ),
            "evidence",
        ),
    ),
)

CASES = {
    "asvsgconc.shared-state-locked": SHARED,
    "asvsgconc.no-check-then-open": TOCTOU,
    "asvsgconc.locks-ordered-and-released": LOCKS,
}
