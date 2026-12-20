# Which folders riskrated reads

`rr scan`, `rr plan`, `rr draft` and `rr graph` read the same folders. Dependency folders, version-control
folders, caches and build output are skipped. Your own source is read. You can narrow the list to a
few folders, or add folders to skip, in `riskrated.toml`.

```toml
[scan]
include = ["src", "crates/*/src"]   # read only these (paths or globs from the project root)
exclude = ["generated", "docs/api"] # skip these as well
```

## Skipped by default

**Always skipped**, wherever they appear:

| Kind | Names |
|---|---|
| version control | `.git`, `.hg`, `.svn` |
| dependencies and environments | `node_modules`, `.venv`, `site-packages`, `__pypackages__` |
| riskrated's own files | `.riskrated` (run records and the instrumented copies `rr trace` makes) |
| tool caches | `__pycache__`, `.tox`, `.nox`, `.eggs`, `.mypy_cache`, `.pytest_cache`, `.ruff_cache`, `.next`, `.gradle` |
| editors | `.idea`, `.vscode` |

**Skipped only when a build file is beside them** (in the same parent folder). A folder with one of
these names and no such file is real source, and is read:

| Folder | Skipped when this is beside it |
|---|---|
| `target` | `Cargo.toml`, `pom.xml` |
| `build` | `build.gradle`, `build.gradle.kts`, `pom.xml`, `CMakeLists.txt`, `package.json`, `setup.py`, `pyproject.toml` |
| `dist` | `package.json`, `pyproject.toml`, `setup.py` |
| `out` | any `build` marker above, or `*.csproj`, `*.fsproj`, `*.vbproj`, `*.sln` |
| `bin` | `pom.xml`, `build.gradle`, `build.gradle.kts`, `CMakeLists.txt`, or a .NET project or solution file |
| `obj` | a .NET project or solution file |
| `vendor` | `go.mod`, `composer.json`, `Gemfile` |
| `Library` | a `ProjectSettings` folder |
| `venv` | `pyvenv.cfg` inside it (a virtual environment) |

The table is in `src/riskrated/skipdirs.py`; it is the only copy.

`rr scan` prints one line when it skipped folders by default, names only:
`skipped by default: target (Cargo.toml beside it), .venv, node_modules`. Folders skipped by your
`exclude` are named in the same line.

## Your own list

* `include` is an allow-list. When it is set, only those paths are read. Each entry is a folder
  or a glob relative to the root (`src`, `crates/*/src`, `**/app`). The skip table still applies
  inside an included folder. A folder you name yourself is read even if its name is in the table:
  `include = ["target/gen"]` reads `target/gen`, and `target` itself is not skipped on the way in.
* `exclude` adds folders. A bare name (`generated`) skips a folder of that name anywhere. An entry
  with a `/` or a glob (`docs/api`, `docs/*`) is matched from the root. `exclude` wins over `include`.
* Both are strict: an unknown key, a non-string, an empty list, an absolute path or `..` is exit 2.
* Both are honoured by `rr scan`, `rr plan` and `rr draft`. Paths are relative to the root that
  command reads (the directory you scan, the project root for `plan` and `draft`).
* `rr scan` finds `riskrated.toml` in the scanned directory, else in the working directory; a
  missing file is fine. `--config FILE` names one. `--languages` beats `[scan] languages`.

## `rr draft` is stricter

`rr draft` decides what is sent to a model, so its deny list ignores the marker files: every name in
both tables above (and `third_party`) is never sent, even in a folder `rr scan` reads because it has
no build file beside it. The list is built from the same table, so the names cannot differ. If
your own source lives in a folder named `build` or `vendor`, `rr draft` will not send it; copy
it to another folder name for drafting. `[scan] include` and `exclude` shape what `rr draft` reads
locally for its facts, and can only narrow what it may send. Details: [how-it-drafts.md](how-it-drafts.md).

## Suggestions

`rr draft languages` lists a folder that looks built or generated and is not skipped already, with
the reason, and prints an `exclude = [...]` line to paste. It never excludes anything itself. A
folder is flagged when:

* its name is build-like (`build`, `dist`, `out`, `target`, `bin`, `obj`, `vendor`, `Library`,
  `_build`, `.build`, `generated`, `__generated__`, `gen`) and it has no marker file beside it (a Cargo
  crate's `src/bin` is source and is never flagged; `rr draft` still never sends it, by name);
* it holds 3 or more `*.min.*` or `*.map` files;
* half or more of its source files have `@generated`, `Code generated` or `DO NOT EDIT` in the
  first five lines;
* one source file of 300,000 bytes or more is 90% or more of the folder's source bytes.

These are heuristics. A hit is a prompt to look, not proof.

## What changed from the earlier lists

* `build` and `dist` were skipped by `rr scan` everywhere. Now only with a marker beside them.
* `target` was read by `rr scan`. Now skipped when `Cargo.toml` or `pom.xml` is beside it.
* `.riskrated` was read by `rr scan` (it re-read the instrumented copies `rr trace` writes). Now skipped.
* `vendor`, `out`, `bin`, `obj`, `Library` were read by `rr scan` and `rr plan`. Now skipped with a marker.
* `.svn`, `.next`, `.gradle`, `.idea`, `.vscode`, `.nox`, `site-packages`, `__pypackages__` are now skipped by all three.
* `venv` is skipped only when it holds `pyvenv.cfg`.
* `rr scan` now reads `riskrated.toml` by itself.
