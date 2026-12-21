# Which folders riskrated reads

`rr scan`, `rr plan`, `rr draft`, `rr graph`, `rr authz` and `rr mutation` read the same folders. Dependency folders, version-control
folders, caches and build output are skipped. Your own source is read. You can narrow the list to a
few folders, or add folders to skip, in `riskrated.toml`.

```toml
[scan]
include = ["src", "crates/*/src"]   # read only these (paths or globs from the project root)
exclude = ["generated", "docs/api", "**/build.rs"] # folders and files to skip as well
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

`rr scan` prints one line when it skipped something: `skipped by default: target (Cargo.toml beside
it), .venv, node_modules; skipped by [scan] exclude: gen (2 files), **/build.rs (3 files)`. The
default part names folders. Each `exclude` entry of yours is followed by the number of files it
kept out of the scan (files below an excluded folder count, files the built-in table already
skips do not).

## Your own list

Why you would use it: some files are in your source tree but are not yours to test. A code
generator writes `gen/`, or a build script (`build.rs`) sits in every crate. Their decisions would
become rows you cannot sensibly cover, and a build script cannot be traced at all. `exclude` leaves
them out of the scan, the plan, the draft and the graph, in one place, and `rr scan` says how many
files each entry removed.

* `include` is an allow-list. When it is set, only those paths are read. Each entry is a folder
  or a glob relative to the root (`src`, `crates/*/src`, `**/app`). The skip table still applies
  inside an included folder. A folder you name yourself is read even if its name is in the table:
  `include = ["target/gen"]` reads `target/gen`, and `target` itself is not skipped on the way in.
* `exclude` leaves folders and files out. Two forms, told apart by the `/`:
  * **No `/`: a folder name** (`generated`, `gen*`). Every folder of that name (a glob over the
    name is allowed) anywhere under the root is skipped, with everything in it. It never names a
    file: `exclude = ["build.rs"]` does not remove `build.rs`.
  * **With a `/`: a path glob** (`docs/api`, `docs/*`, `**/build.rs`, `crates/*/src/gen/*.rs`),
    matched from the root against the full path of every folder and every file. `*` matches inside
    one path segment (it does not cross a `/`); `**` matches any number of segments, including
    none; `?` and `[abc]` work as in a shell. A folder that matches is skipped with everything in
    it; a file that matches is skipped. A trailing `/` (`docs/api/`) is the same as without.
* `exclude` wins over `include`. `include` limits what is read, `exclude` then removes from that.
  An `exclude` entry outside every `include` path removes nothing (and is reported as matching no
  files). An `include` folder that is itself excluded is not read.
* The same rule applies in every reader: `rr scan` (`decisions`, `--check`, `--update`,
  `--scope`, `--sample`, `--census`, `--impact`), `rr plan`, `rr draft`, `rr graph`, `rr authz` and
  `rr mutation`. `--impact` does not report a decision change for a file you excluded. `rr trace`
  runs from the lock file, so after a change to `exclude` run `rr scan --update --reviewer NAME`;
  the excluded files' decisions leave the lock and are no longer traced.
* **The lists are checked against the lock.** `rr scan --update` records `include` and `exclude` in
  `riskrated.decisions.lock.json` (`config.scan`, only when either is set), and `rr scan --check` reports
  `config-changed` when they differ, so a pull request that adds an `exclude` entry (for a new file
  or an old one) is flagged instead of passing with the file unread. A lock from before the lists
  were recorded reads as having none: a project with an `exclude` gets one `config-changed` until
  `rr scan --update --reviewer NAME` records it. The limit: that command re-records the lists and
  the reviewer name is self-declared, so it clears the finding. `rr baseline` is what then catches it:
  an added `exclude` entry, a removed `include` entry, or a new `include` list is a loosening that
  needs a change record. Without a committed, enforced baseline nothing else stops it.
* A typo is caught. An entry that kept no file out of the scan prints
  `note: exclude genrated matched no files (an entry without "/" names folders; to exclude files
  write "**/genrated")` after the summary line (`exclude_notes` in `--summary` and `--format
  json`). It is a note: the exit code does not change.
* Both are strict: an unknown key, a non-string, an empty list, a duplicate entry, an absolute path
  or `..` is exit 2.
* Paths are relative to the root that command reads (the directory you scan, the project root for
  `plan` and `draft`).
* `rr scan` finds `riskrated.toml` in the scanned directory, else in the working directory; a
  missing file is fine. `--config FILE` names one (also on `--sample`, `--census` and `--impact`).
  `--languages` beats `[scan] languages`.

### Examples

```toml
[scan]
exclude = ["gen"]                         # 1. a generated folder, wherever it is
```
Skips `gen/`, `crates/a/gen/` and `web/gen/`. `rr scan` prints `skipped by [scan] exclude: gen (12
files)`. A file named `gen` is not touched (the entry is a folder name).

```toml
[scan]
exclude = ["**/build.rs"]                 # 2. a build script in every crate
```
Removes `build.rs` and `crates/a/build.rs`. It does not remove `build.rs.bak` or `src/rebuild.rs`.
This is the line `rr trace` asks for when it refuses a crate that has a build script.

```toml
[scan]
exclude = ["docs/api", "crates/*/src/generated/*.rs"]   # 3. one folder and a file pattern
```
`docs/api` is skipped with everything in it. `crates/a/src/generated/x.rs` is removed;
`crates/a/src/generated/inner/y.rs` is not (`*` stays inside one segment; write `**/*.rs` to go
deeper).

```toml
[scan]
include = ["crates/*/src"]
exclude = ["crates/*/src/legacy/**"]      # 4. exclude narrows include
```
Only `crates/*/src` is read, minus the `legacy` folders inside it. `exclude = ["tools/**"]` here
would remove nothing, because `tools` is outside `include`; `rr scan` then prints
`note: exclude tools/** matched no files`.

```toml
[scan]
exclude = ["genrated"]                    # 5. a typo
```
Nothing is removed, and the run says so: `note: exclude genrated matched no files (an entry
without "/" names folders; to exclude files write "**/genrated")`.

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
