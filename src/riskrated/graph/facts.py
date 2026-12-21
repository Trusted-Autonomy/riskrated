"""What one file says, before any name is looked up outside it.

An extractor (`python_facts`, `typescript_facts`) turns one source file into a `FileFacts`. It
settles everything that is lexical (which scope a bare name belongs to, which class a `self` is
in) and leaves everything that needs other files (imports, base classes in other modules, names
defined elsewhere) to `resolve`.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .model import EntryTag
from .strings import FileStrings, SExpr


@dataclass(frozen=True, slots=True)
class Receiver:
    """The thing before the dot in `recv.name()`.

    kind: `self` (the enclosing class's own instance), `super`, `chain` (dotted plain names, in
    `chain`), or `other` (a call result, a subscript, ... nothing usable).
    """

    kind: str
    chain: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class CallFact:
    caller: str  # qualname of the definition the call sits in, or MODULE_NAME
    line: int
    col: int  # 0-based column of the called name
    name: str
    receiver: Receiver | None  # None: a bare `name()`
    construct: bool = False  # `new Name()`
    # bare calls only: the definition (qualname) a lexically enclosing scope or the module binds
    # the name to, and whether a local variable or parameter hides it
    bound: str | None = None
    shadowed: bool = False
    self_class: str | None = None  # qualname of the class `self`/`this`/`super` refers to


@dataclass(frozen=True, slots=True)
class DynamicFact:
    """A call whose target a name cannot tell (`import_module(x)`, `getattr(o, n)()`, `T[k]()`).

    `arg` is the expression that names the target (the module name, the attribute name, the key);
    `base` the object the name is looked up on (`getattr(base, arg)`, `globals()` -> this module,
    `T` in `T[k]()`); `scope` the string-scope key the expressions are evaluated in
    (`strings.py`). `text` is the call as written, cut to a bounded length.
    """

    line: int
    col: int
    kind: str
    text: str
    scope: str
    arg: SExpr | None = None
    base: SExpr | None = None
    literal: bool = False  # the name is a string literal: an edge, but not an unresolved site


@dataclass(slots=True)
class DefFact:
    qualname: str
    name: str
    kind: str
    start: int
    end: int
    name_line: int
    name_col: int
    class_name: str | None = None  # qualname of the class or object the method belongs to
    parent: str | None = None  # qualname of the enclosing definition
    entry: list[EntryTag] = field(default_factory=list)


@dataclass(slots=True)
class ClassFact:
    qualname: str
    name: str
    bases: list[tuple[str, ...]] = field(default_factory=list)  # dotted names, as written
    methods: dict[str, str] = field(default_factory=dict)  # method name -> definition qualname


@dataclass(frozen=True, slots=True)
class ImportFact:
    """`local` is bound to `module` (and, when `name` is set, to that name inside it).

    `level` counts leading dots of a Python relative import. `star` is `from m import *`
    (`local` is empty). `name` None binds the module itself.
    """

    local: str
    module: str
    name: str | None = None
    level: int = 0
    star: bool = False
    reexport: bool = False  # `export {a} from './m'`: the file offers `local` to its importers


@dataclass(slots=True)
class FileFacts:
    path: str
    language: str
    line_count: int
    defs: list[DefFact] = field(default_factory=list)
    classes: dict[str, ClassFact] = field(default_factory=dict)
    calls: list[CallFact] = field(default_factory=list)
    imports: list[ImportFact] = field(default_factory=list)
    top_level: dict[str, str] = field(default_factory=dict)  # module-level name -> qualname
    exports: dict[str, str] = field(default_factory=dict)  # exported name -> top-level name
    default_export: str | None = None
    entry_refs: list[tuple[CallFact, EntryTag]] = field(default_factory=list)  # handlers named
    has_main_guard: bool = False
    dropped: dict[str, int] = field(default_factory=dict)  # why a call site produced no fact
    dynamic: list[DynamicFact] = field(default_factory=list)
    strings: FileStrings = field(default_factory=FileStrings)
