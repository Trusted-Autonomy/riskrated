# How RiskRated maps existing tests to risk rows and decisions

`rr map` finds which of the tests you **already have** exercise the code behind each risk-register row and each decision in the decisions lock. It shows coverage that hand-written `covering_tests` lists miss. It is for software and operations auditors.

```bash
rr map --config riskrated.toml --suggest
```

- **Reads:** your source and tests (parsed, not imported), the register, `riskrated.toml`, and optionally the decisions lock.
- **Writes:** `test-mapping.json` and `test-mapping.md` (default `docs/audits/`, or `--out-dir`). With `--suggest`, a patch.
- **Pass (exit 0)** means the mapping completed with no fail-closed finding.
- **Does not prove** that a linked test asserts anything about the code, or would fail if the code were wrong. Nothing `rr map` writes is evidence for the coverage or trace gates, and it never edits the register. See [What a link means and does not mean](#5-what-a-link-means-and-does-not-mean).

riskrated reports evidence against checks you state. It is not a compliance or certification tool. Status: output schema `rr-test-mapping` is provisional v1. Run on a non-public backend service code base [raw record withheld: derived from a non-public codebase].

Technical detail below.

## 1. Why it exists

The coverage gate trusts only cited tests. `rr map` reads all of them.

## 2. What is read

Source and tests are parsed with Python's `ast`, never imported. `pytest --collect-only` runs in a **temporary copy** and imports your test modules there. A manifest layer's `command` also runs there (scenario names). Decisions are re-derived from source and matched to the lock by id **and** `source_hash`. `--dynamic` runs the whole suite once in the copy under coverage.py, one context per test.

The original tree is never executed in or written to. The copy is deleted unless `--keep-sandbox`. Output is byte-identical across repeat runs.

**The copy does not isolate your machine.** Tests run with your user, your environment variables (except the Python path variables riskrated scrubs), and your filesystem and network access. Test code that writes absolute paths or calls live services does so for real. Symlinked files become copies; a symlinked directory pointing outside the project is refused. Run `--dynamic` only on suites you would run yourself.

## 3. Static links: what is seen and how strong it is

The tool follows each test body, same-file helpers, named fixtures, and module-level code. Each symbol reached gets an **evidence kind**:

- `direct-call`: calls a function, method or class resolved through imports. Strong in the test body; medium via helper, fixture or module level.
- `route-match`: a request such as `client.post("/v1/orders")` matching a route decorator by method and path (router prefixes apply). Strong if in the test body, unique, and the router is in a visible app; else medium.
- Weak: `transitive-call` (code a strong or medium link calls, up to three levels), `reference` (named, not called), `patched`, `import-only` (file imports the module; a per-row file list, never a link).
- Heuristic: `name-heuristic` (name shares two or more words with a function).

Rules:

- A call to a symbol the same test patches is downgraded to weak.
- A link to a whole class or outer function, when the row cites a method or inner function, is **widened** and capped at weak.
- Order: strong > medium > weak > heuristic.
- A row's "discovered tests" have a static link of at least `--min-strength` (default **medium**) or a dynamic link. Weak links are **never** discovered unless `--min-strength weak`. Heuristic links never are.
- Links reach rows via each row's `implementation[]` entry (`path::symbol`, or a file), and lock decisions via the decision's line range.

## 4. Dynamic links (`--dynamic`, optional)

A test links to a row when it **passed** and ran at least `--min-lines` (default 1) statement lines inside the row's implementation. Only the call phase counts, not fixture setup. A decision is "reached" when its start line ran. This is **line-level execution evidence**, not condition values, not MC/DC. For condition-level evidence use `rr trace`.

Needs `coverage` importable by the target interpreter (`--python`), one pytest layer, no xdist. If the run fails, times out or coverage is missing, `rr map` exits 1. Nothing falls back to static.

If more than half of all passing tests (and at least 20) run a row's implementation lines, the row is flagged `dynamic-ubiquitous`: shared infrastructure says nothing about one test. Its dynamic links are not used for candidates or suggestions.

## 5. What a link means and does not mean

A link means: *this test, as written, reaches this code* (static) or *ran this code once and passed* (dynamic). It does **not** mean:

- the test asserts anything about that code
- the test would fail if the code were wrong (use `rr trace mutate`)
- the row's risk is mitigated or its requirement met
- the test belongs in the register (only a person decides, by editing `covering_tests`)

Citation verdicts: `confirmed-dynamic` (cited, ran the row's code, passed); `plausible-static` (static link); `weak-static` (weak link only); `suspect-static` (no static link); `suspect-dynamic` (ran, never executed the row's code, e.g. a mocked client); `dead` (cited file or test missing); `cannot-assess` (no Python implementation entry); `unanalysed`. "Suspect" is a question for a human, not a finding of wrongness.

## 6. Outputs

```text
rr map --config riskrated.toml [--dynamic] [--suggest] [--lock LOCK --lock-root DIR] [-- pytest args]
```

The output lists cited and discovered tests per row, rows and decisions per test, unmapped tests, dead and suspect citations, a layer view, and **promotion candidates** (tests that exercise HIGH/CRITICAL code but are cited by no row).

Exit 0: no fail-closed finding. Exit 1: parse failure, collection error, manifest failure, dynamic-run failure, or stale or unmatched decision; with `--fail-on-suspect`, also any dead or suspect citation. Exit 2: usage or configuration error.

`--list-cap N` (default 50, 0 = no cap) limits per-row and per-decision test lists in the JSON. `*_total` fields keep the full count.

`--suggest` also writes `test-mapping-suggestions.patch`: a pure-addition diff (checked to still parse) of proposed `covering_tests` entries marked `# rr-map PROPOSED, not evidence until accepted`. The tool **never** edits the register, and suggestions satisfy no gate until a person applies them. Only rows at or above `min_score` get proposals: at most `--suggest-max` per row, three per test file.

## 7. Limits (read before relying on a number)

- **Dynamic dispatch:** `getattr`, registries, callbacks stored in data, hiding decorators and framework magic are invisible to the static side.
- **Fixtures:** only named fixtures are followed, and only to what their own code calls. Autouse fixtures are ignored. Values a fixture returns are not typed.
- **Nested functions:** a call inside a function defined in a test counts as a call of the test, even if it never runs.
- **Mocks, no assertions:** a stub client or patched code can link while running none of it (`--dynamic` shows `suspect-dynamic`). A test that asserts nothing still links.
- **Routes:** only decorator routes on an app or router made with `APIRouter`, `FastAPI`, `Starlette` or `Blueprint`. Programmatic routes, mounted sub-apps and dynamic paths are not read.
- **Scenarios** (manifest layers) are mapped statically only, never run. **Dynamic attribution:** threads or subprocesses may not be attributed to the starting test; parametrized cases are separate tests.
- **Python only.** Other languages are unanalysed. Non-Python entries and missing files are reported per row (`no-mappable-implementation`, `file-missing`).

## 8. Fail-closed behavior

Every exit 1 cause in section 6 is listed under `failures` / `decision_problems` (a lock decision whose `source_hash` no longer matches is one). Nothing is skipped quietly. For the child pytest runs:

- A dynamic run is complete only when pytest exited 0 or 1 **and** every collected test has a recorded outcome. `-x`, `--maxfail` (arguments or `addopts`), an interrupt, a usage error or a crash fail closed (exit 1). Partial data is never shown as a full mapping.
- pytest-xdist (`-n`) is refused: workers are processes the plugin does not see.
- A measured source module imported from outside the copy (for example an installed package) is a failure: coverage would measure the original tree. Use `--pythonpath src` (relative to the project, resolved inside the copy).
- Failure messages are one line: exception type and a sanitized first line. Known roots become `<root>` / `<sandbox>`, other absolute paths `<path>`, environment values of six or more characters `<env>`. Raw log tails are never written. With no output, the report gives the exit code or timeout.
- Redaction is by environment value. A secret hard-coded in a test and printed is not recognised.
