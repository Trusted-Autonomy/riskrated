"""Rules about shared state, check-then-use sequences and locks in threaded code.

Languages: Python (syntax tree); the check-then-open rule also reads JavaScript/TypeScript (lexed).
These are pattern checks: nothing is run, no thread is started, and whether a function really
runs on several threads is not known.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable, Iterator

from ..monitorkit import Finding, Rule, Scan, SourceFile
from ..monitorkit.model import KIND_SOURCE
from ..monitorkit.x_g import Blocks, calls, dotted, functions, last_name, split_args

_LOCKISH = re.compile(r"(lock|mutex|semaphore|sem$|_sem\b|cond|condition|rlock|guard)", re.I)
_THREAD_MODULES = frozenset({"threading", "concurrent", "multiprocessing", "_thread"})

# ---------------------------------------------------------------- shared module state

_CONTAINER_CALLS = frozenset(
    {"dict", "list", "set", "defaultdict", "OrderedDict", "deque", "Counter", "bytearray"}
)
_MUTATORS = frozenset(
    {
        "append",
        "add",
        "update",
        "pop",
        "popitem",
        "setdefault",
        "clear",
        "extend",
        "remove",
        "insert",
        "discard",
        "appendleft",
        "popleft",
        "sort",
        "reverse",
    }
)


def _imports(tree: ast.Module) -> set[str]:
    out: set[str] = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            out.update(a.name.split(".")[0] for a in n.names)
        elif isinstance(n, ast.ImportFrom) and n.module:
            out.add(n.module.split(".")[0])
    return out


def _module_containers(tree: ast.Module) -> set[str]:
    names: set[str] = set()
    for stmt in tree.body:
        targets: list[ast.expr] = []
        value: ast.expr | None = None
        if isinstance(stmt, ast.Assign):
            targets, value = list(stmt.targets), stmt.value
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            targets, value = [stmt.target], stmt.value
        if value is None:
            continue
        mutable = isinstance(value, (ast.Dict, ast.List, ast.Set, ast.DictComp, ast.ListComp)) or (
            isinstance(value, ast.Call) and last_name(value.func) in _CONTAINER_CALLS
        )
        if mutable:
            names.update(t.id for t in targets if isinstance(t, ast.Name))
    return names


def _mutated_name(node: ast.AST, names: set[str]) -> str | None:
    """The module-level name a statement or call mutates in place, else None."""
    if isinstance(node, (ast.Assign, ast.AugAssign, ast.Delete)):
        targets = node.targets if isinstance(node, (ast.Assign, ast.Delete)) else [node.target]
        for t in targets:
            while isinstance(t, ast.Subscript):
                if isinstance(t.value, ast.Name) and t.value.id in names:
                    return t.value.id
                t = t.value
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr in _MUTATORS and isinstance(node.func.value, ast.Name):
            if node.func.value.id in names:
                return node.func.value.id
    return None


def _visit(node: ast.AST, names: set[str], locked: bool) -> Iterator[tuple[int, str]]:
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
            has_acquire = any(
                isinstance(n, ast.Call) and last_name(n.func) == "acquire" for n in ast.walk(child)
            )
            shadowed = {
                a.arg for a in (*child.args.args, *child.args.kwonlyargs, *child.args.posonlyargs)
            }
            yield from _visit(child, names - shadowed, has_acquire)
            continue
        if isinstance(child, ast.ClassDef):
            yield from _visit(child, names, locked)
            continue
        inner = locked
        if isinstance(child, (ast.With, ast.AsyncWith)):
            inner = locked or any(
                _LOCKISH.search(_unparse(item.context_expr)) for item in child.items
            )
        if not locked:
            hit = _mutated_name(child, names)
            if hit:
                yield getattr(child, "lineno", 0), hit
        yield from _visit(child, names, inner)


def _unparse(node: ast.AST) -> str:
    try:
        return ast.unparse(node)
    except Exception:  # noqa: BLE001 - an unparsable node is just not lock-like
        return ""


def _shared_state(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        assert f.tree is not None
        if not (_imports(f.tree) & _THREAD_MODULES):
            continue
        names = _module_containers(f.tree)
        if not names:
            continue
        seen: set[tuple[int, str]] = set()
        for line, name in _visit(f.tree, names, False):
            if (line, name) not in seen:
                seen.add((line, name))
                yield Finding(
                    f.path,
                    line,
                    f"module-level {name} is changed in a function with no lock held, in a file "
                    "that uses threads",
                )


# ---------------------------------------------------------------- check then open

_PY_CHECKS = frozenset(
    {
        "os.path.exists",
        "os.path.isfile",
        "os.path.isdir",
        "os.path.islink",
        "os.path.lexists",
        "os.access",
        "path.exists",
        "path.isfile",
        "path.isdir",
        "exists",
        "isfile",
        "isdir",
    }
)
_PY_USES = frozenset(
    {
        "open",
        "os.remove",
        "os.unlink",
        "os.rename",
        "os.replace",
        "os.rmdir",
        "os.chmod",
        "os.chown",
        "os.stat",
        "os.listdir",
        "shutil.copy",
        "shutil.copyfile",
        "shutil.move",
        "shutil.rmtree",
        "io.open",
        "codecs.open",
        "send_file",
        "send_from_directory",
    }
)
_PY_PATH_CHECK = frozenset({"exists", "is_file", "is_dir", "is_symlink"})
_PY_PATH_USE = frozenset(
    {"open", "read_text", "read_bytes", "write_text", "write_bytes", "unlink", "rename", "replace"}
)


def _py_checks(fn: ast.AST) -> Iterator[tuple[ast.Call, str]]:
    for n in ast.walk(fn):
        if not isinstance(n, ast.Call):
            continue
        name = dotted(n.func)
        if name in _PY_CHECKS and n.args:
            yield n, _unparse(n.args[0])
        elif (
            isinstance(n.func, ast.Attribute)
            and n.func.attr in _PY_PATH_CHECK
            and not n.args
            and not name.startswith(("os.", "self.", "np."))
        ):
            recv = n.func.value
            if (
                isinstance(recv, ast.Call)
                and last_name(recv.func) in ("Path", "PurePath")
                and recv.args
            ):
                yield n, _unparse(recv.args[0])
            elif isinstance(recv, ast.Name):
                yield n, recv.id


_OS_ERRORS = frozenset(
    {"OSError", "IOError", "FileNotFoundError", "PermissionError", "Exception", "BaseException"}
)


def _race_handled(fn: ast.AST) -> list[tuple[int, int]]:
    """Line ranges of try bodies whose handlers catch file errors: a use there fails safely."""
    out: list[tuple[int, int]] = []
    for t in ast.walk(fn):
        if not isinstance(t, ast.Try) or not t.body:
            continue
        caught = [name for h in t.handlers for name in _handler_names(h)]
        if "" in caught or _OS_ERRORS & set(caught):
            out.append((t.body[0].lineno, t.body[-1].end_lineno or t.body[-1].lineno))
    return out


def _handler_names(h: ast.ExceptHandler) -> list[str]:
    if h.type is None:
        return [""]
    return [last_name(e) for e in (h.type.elts if isinstance(h.type, ast.Tuple) else [h.type])]


def _py_uses(fn: ast.AST, key: str, after: int) -> int:
    handled = _race_handled(fn)
    for n in ast.walk(fn):
        if not isinstance(n, ast.Call) or n.lineno <= after:
            continue
        if any(a <= n.lineno <= b for a, b in handled):
            continue
        name = dotted(n.func)
        if name in _PY_USES and n.args and _unparse(n.args[0]) == key:
            return n.lineno
        if (
            isinstance(n.func, ast.Attribute)
            and n.func.attr in _PY_PATH_USE
            and isinstance(n.func.value, ast.Name)
            and n.func.value.id == key
        ):
            return n.lineno
    return 0


def _py_toctou(f: SourceFile) -> Iterator[tuple[int, str]]:
    assert f.tree is not None
    for fn in functions(f.tree):
        for call, key in _py_checks(fn):
            use = _py_uses(fn, key, call.lineno)
            if use:
                yield (
                    call.lineno,
                    (
                        f"{key} is tested for existence or access here and used at line {use}: "
                        "the file can change in between"
                    ),
                )


_JS_CHECK = re.compile(
    r"(?<![\w$.])fs\s*\.\s*(?:existsSync|accessSync|access|exists|statSync)\s*\("
)
_JS_USE = re.compile(
    r"(?<![\w$.])fs\s*\.\s*(?:promises\s*\.\s*)?(?:readFileSync|readFile|writeFileSync|writeFile|"
    r"appendFileSync|appendFile|unlinkSync|unlink|renameSync|rename|openSync|open|"
    r"createReadStream|createWriteStream|rmSync|rm|copyFileSync|copyFile)\s*\("
)


def _js_toctou(f: SourceFile) -> Iterator[tuple[int, str]]:
    assert f.lexed is not None
    code = f.lexed.code
    blocks = Blocks(code)
    for m, open_idx, close in calls(code, _JS_CHECK):
        args = split_args(code, open_idx + 1, close)
        if not args:
            continue
        key = code[args[0][0] : args[0][1]].strip()
        if not key or not re.fullmatch(r"[\w$.\[\]]+", key):
            continue
        fn = blocks.function_at(m.start())
        end = fn[1] if fn else len(code)
        for um, uopen, uclose in calls(code[:end], _JS_USE):
            if um.start() <= close:
                continue
            uargs = split_args(code, uopen + 1, uclose)
            if (
                uargs
                and code[uargs[0][0] : uargs[0][1]].strip() == key
                and not blocks.inside_try(um.start())
            ):
                yield (
                    f.lexed.line_of(m.start()),
                    (
                        f"{key} is tested for existence or access here and used at line "
                        f"{f.lexed.line_of(um.start())}: the file can change in between"
                    ),
                )
                break


def _toctou(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        hits = _py_toctou(f) if f.tree is not None else _js_toctou(f)
        for line, why in sorted(set(hits)):
            yield Finding(f.path, line, why)


# ---------------------------------------------------------------- lock discipline


def _lock_exprs(item: ast.withitem) -> str:
    text = _unparse(item.context_expr)
    return text if _LOCKISH.search(text) else ""


def _nested_orders(node: ast.AST, held: tuple[str, ...]) -> Iterator[tuple[str, str, int]]:
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            yield from _nested_orders(child, ())
            continue
        inner = held
        if isinstance(child, (ast.With, ast.AsyncWith)):
            for item in child.items:
                lock = _lock_exprs(item)
                if lock:
                    for outer in inner:
                        if outer != lock:
                            yield outer, lock, child.lineno
                    inner = (*inner, lock)
        yield from _nested_orders(child, inner)


def _unreleased(fn: ast.AST) -> Iterator[ast.Call]:
    finals = [
        n
        for t in ast.walk(fn)
        if isinstance(t, ast.Try)
        for stmt in t.finalbody
        for n in ast.walk(stmt)
        if isinstance(n, ast.Call) and last_name(n.func) == "release"
    ]
    for n in ast.walk(fn):
        if (
            isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and n.func.attr == "acquire"
            and _LOCKISH.search(dotted(n.func.value))
            and not finals
        ):
            yield n


def _locks(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        assert f.tree is not None
        if not (_imports(f.tree) & (_THREAD_MODULES | {"asyncio"})):
            continue
        seen: dict[tuple[str, str], int] = {}
        for outer, inner, line in _nested_orders(f.tree, ()):
            seen.setdefault((outer, inner), line)
        for (outer, inner), line in sorted(seen.items(), key=lambda kv: kv[1]):
            back = seen.get((inner, outer))
            if back and outer < inner:
                yield Finding(
                    f.path,
                    max(line, back),
                    f"{outer} and {inner} are taken in opposite orders (lines {line} and "
                    f"{back}): two threads can wait on each other",
                )
        for fn in functions(f.tree):
            for call in _unreleased(fn):
                yield Finding(
                    f.path,
                    call.lineno,
                    f"{dotted(call.func)}() has no release() in a finally block: an error "
                    "leaves the lock held",
                )


_BLIND = (
    "Python only (the check-then-open rule also reads JavaScript and TypeScript). It knows "
    "which files import a threading module, not which functions run on several threads. "
)

RULES: tuple[Rule, ...] = (
    Rule(
        id="asvsgconc.shared-state-locked",
        title="Module-level containers in threaded code are changed under a lock",
        kind=KIND_SOURCE,
        languages=("python",),
        detect=_shared_state,
        blind_spots=_BLIND
        + "It finds a module-level dict, list, set or deque that a function changes (item "
        "assignment, append, update and similar) with no `with <lock>` around it and no "
        "acquire() in the function. Object attributes, closures, caches from a library, "
        "queue.Queue and other thread-safe types, and a lock held by the caller are not seen.",
        remedy="Hold a lock while changing shared state, or use a thread-safe type.",
    ),
    Rule(
        id="asvsgconc.no-check-then-open",
        title="A file is not tested for existence or access and then used in a separate step",
        kind=KIND_SOURCE,
        languages=("python", "javascript", "typescript"),
        detect=_toctou,
        blind_spots=(
            "Finds exists/isfile/access (Python) or fs.existsSync/access (Node) on a path "
            "expression followed in the same function by open, remove, rename, read or write on "
            "the same expression text, unless the use sits in a try block that catches file "
            "errors. "
            "Existence checks followed by creating a directory, "
            "check-then-act on database rows or permissions, checks on a different spelling of "
            "the same path, and a lock around the pair are not judged."
        ),
        remedy="Open the file and handle the error, or use an atomic call (O_EXCL, rename).",
    ),
    Rule(
        id="asvsgconc.locks-ordered-and-released",
        title="Locks are taken in one order and released in a finally block",
        kind=KIND_SOURCE,
        languages=("python",),
        detect=_locks,
        blind_spots=_BLIND
        + "It finds two nested `with` locks taken in opposite orders in one file, and a lock "
        "acquire() with no release() in a finally block in the function. Lock order across "
        "files, retry loops that never end, locks exposed to other classes, and locks that are "
        "not named like locks (lock, mutex, semaphore, cond) are not seen.",
        remedy="Take locks in one fixed order and use `with lock:` or try/finally.",
    ),
)
