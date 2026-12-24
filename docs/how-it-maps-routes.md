# How RiskRated maps routes to risks

`rr check routes` checks that every route file (an HTTP handler module) has a security risk row that a human wrote and scored. It catches a commit that adds `routes/payments.py` and no risk row. For software and operations auditors.

```bash
rr check routes --base-ref origin/main
```

- **Reads:** the `[routes]` table, the register, file names (from `git ls-files`), and optionally a git diff against `--base-ref`.
- **Passes** when every route file in scope has a security row at or above the gate score (or a recorded acceptance), and no row cites a route file that is gone.
- **Does not prove** that the row describes the route's real risk. It never opens a route file. It works per route *file*, not per route: one row covers every handler in a file. See [What the gate does NOT prove](#what-the-gate-does-not-prove).

Off unless `riskrated.toml` has a `[routes]` table; without it nothing runs.

riskrated reports evidence against checks you state. It is not a compliance or certification tool.

Technical detail below.

## What is read

- **`[routes]` table** (below): which files are route files, and what a *security row* is.
- **Register:** each row's `id`, `domain`, `score` and `implementation:`. Optional `routes:` (route files covered beyond `implementation:`) and `tags:` are read straight from the register file; both must be lists of non-empty strings, else exit 2 naming the row.
- **File names** from `git ls-files` (tracked plus untracked-not-ignored), or a directory walk outside git. Matched by *name* against the globs; no file is opened or imported.
- **Git**, for `--base-ref`: `git diff --name-status` ref to `HEAD` (child process), plus staged additions and untracked files.
- **Sidecar** `.riskrated/routes.json` (`[routes].baseline`): route files accepted without a security row, and reasons for low-scoring security rows.

## What counts

A route file matches `globs` and not `exclude` (default `**/__init__.py`). Globs allow `*`, `?`, `[a-z]` within a segment and `**` across segments.

A row **covers** a route file when an `implementation:` entry or its `routes:` list names it. A trailing `::symbol` or `:12-40` is dropped, so `routes/x.py::issue_token` covers `routes/x.py`.

A **security row** has a `domain` in `security_domains`, an id matching `security_row_pattern`, or a tag in `security_tags`. Set at least one.

Files **in scope**: with `--base-ref REF`, files *added* since `REF` (committed, staged or untracked; renames count as added); without it, every route file.

- `route-no-security-row`: a file in scope has no security row and is not accepted.
- `route-row-below-gate`: its security rows all score below `[gate] min_score` and no reason is recorded.
- `route-reference-dead`: a row cites a route file that no longer exists (always project-wide, even with `--base-ref`).

Non-security rows covering a file are named but do not satisfy the gate. Baseline entries for deleted files are notes.

**Adopting on an existing project:** `rr routes baseline --reason TEXT --by NAME` accepts every route file with no security row today; after that only a new unmapped route fails. In CI, use `--base-ref` instead (or as well).

`rr routes accept PATH... --reason TEXT --by NAME` records that named files need no security row. With `--low-score` it records that a low-scoring security row is intended. If `[routes].baseline` is set explicitly and the file does not exist, that is exit 2.

`rr routes map` prints each route file with its security rows, scores and status (`mapped`, `UNMAPPED`, `BELOW GATE`), plus dead references. Exit 0.

## What the gate does NOT prove

- That the **row describes the route's real risk**: a row `SEC-99` scored 20 satisfies the gate for any file it lists.
- That the file **defines routes** (or all of them). Matching is by file name. A route in a file the globs miss is invisible. A handler added to an already-mapped file is not new.
- That **each route in a mapped file** has a row, a test or a check. The gate sees files. A file with one security row passes with ten handlers, and a handler added to it later changes nothing. What a single row hides: a route nothing tests, a route with its own risk the row does not name.
- That a **low score is a problem or a high score is safe**. The gate compares the honest score of the row with `[gate] min_score`: a low honest score can make a route file fail while a high score passes. The score is not a reason to change; fix the row, or record why a low score is intended (`rr routes accept --low-score`).
- That the **score is right**, or that the row is covered by tests. That is the coverage and trace gates.
- That an **acceptance reason is good**, only that it exists.
- Compliance with any standard.

To see what the file-level pass hides, without changing the gate's result:

- `rr check routes` prints one `note:` when a passing file's security rows cite no test at all (the note lists the files; it never changes the exit code, and it never lists a file the gate already fails). It cannot say which routes, or whether a test exists that no row cites.
- `rr check coverage` shows rows that lack evidence in a layer; `rr gaps` lists them when a run record exists ([commands](commands.md)).
- `rr scans propose` proposes rows for scan findings no row covers, per file and finding class, which is finer than the route file.
- A route with its own risk gets its own row: name the handler in `implementation:` (`routes/reports.py::delete_all`). The gate still counts the file once; the row is for the person reading the register.

## Worked example

```console
$ rr routes map
route file                        security rows  status
server/src/app/routes/admin.py    -              UNMAPPED
server/src/app/routes/reports.py  SEC-11(20)     mapped
$ rr check routes --base-ref release-1
Route-to-risk check: 1 route file(s) in scope (...): FAIL -- 1 gap(s)
  - route-no-security-row: server/src/app/routes/admin.py: no security row covers this route file. ...
$ rr routes accept server/src/app/routes/admin.py --reason "internal health only" --by "A. Auditor"
$ rr check routes --base-ref release-1
Route-to-risk check: 1 route file(s) in scope (...): PASS -- ...
```

Commands: `rr routes map|baseline|accept`, `rr check routes`.

Exit: **0** pass, **1** gaps, **2** config or tool error (no `[routes]` table, bad `--base-ref`, git unavailable, malformed sidecar or row keys).

- `[mode] stage = "report-only"` prints gaps and exits 0.
- A `--base-ref` starting with `-` is refused.
- In CI, fetch full history (`fetch-depth: 0`) so the merge base exists.
- Commit `.riskrated/routes.json` (or a tracked `baseline` path) so accepted files travel with the code.

## Config

```toml
[routes]
globs = ["server/src/**/routes/*.py"]   # REQUIRED
exclude = ["**/__init__.py"]            # default
security_domains = ["SEC"]
security_row_pattern = "^SEC-"          # re.search on the id
security_tags = ["security"]
baseline = ".riskrated/routes.json"
```

Sidecar schema `rr-routes-baseline` v1 is provisional.
