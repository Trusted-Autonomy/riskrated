# How RiskRated generates test patterns, and what the OWASP API pack does

`rr pattern` writes a **scaffold**: test files and fixture stubs for one recurring security weakness, so you do not start from a blank page. It is for developers and auditors.

```bash
rr pattern show cross-tenant-object-auth --example > spec.yaml   # edit it
rr pattern apply cross-tenant-object-auth --spec spec.yaml --out server/tests/security
```

- **Reads:** a spec YAML you write, and a pattern pack (a directory of data and text templates, no Python).
- **Writes:** three files in `--out`: generated tests, a fixture stub, and proposed register rows.
- **Does not prove** that your service is free of the weakness. A scaffold is not evidence. See [What counts, and what it does NOT prove](#5-what-counts-and-what-it-does-not-prove).

riskrated reports evidence against checks you state. It is not a compliance or certification tool. Status: the pack format (`rr-pattern-pack`) and spec format (`rr-pattern-spec`) are provisional v1. Shipped packs are `cross-tenant-object-auth` (section 3), and `data-subject-rights` and `privacy-controls` (see [how-it-tests-data-subject-rights.md](how-it-tests-data-subject-rights.md)). All are `unreviewed-draft`: no practitioner has reviewed what their tests assert. The `owasp-api-top10` standards pack is an `unreviewed-draft` too (every mapping is UNVERIFIED).

Technical detail below.

## 1. What is read

- **A pattern pack** is a directory: `pack.yaml` (id, version, status, `non_claims`, typed spec fields, derived lists, output files) and text templates. Shipped packs live in `src/riskrated/patterns/packs/` and cannot be shadowed. Extra packs: `--pack-dir DIR` (repeatable) or `[patterns] pack_dirs` in `riskrated.toml`.
- **A spec** is a YAML file: service name, object types, routes that take an object id, and the names of your own pytest fixtures. Parsing is strict. Errors name file and field: unknown key, wrong type, duplicate route, a path without exactly one `{id}`, a value outside a field's choices.
- `rr pattern` imports nothing from your project, executes nothing, uses no network. Generated tests run only when you run pytest.
- `rr plan` (section 6) reads the output directory to see whether a pattern was generated, is untouched and is wired.

## 2. The commands

```text
rr pattern list
rr pattern show <id> [--example]
rr pattern apply <id> --spec SPEC --out DIR [--check] [--require-wired]
```

`--pack-dir DIR` and `--config FILE` go before the subcommand (`rr pattern --pack-dir DIR apply ...`).

`apply` writes into `DIR`:

- `test_rr_pattern_cross_tenant_object_auth.py`: the generated parametrized tests. Rewritten by a second `apply` only while untouched.
- `conftest.py`: fixture **stub**, every fixture raises `NotImplementedError`. Never rewritten (you edit it).
- `register-proposals.yaml`: PROPOSED register rows (section 4). Rewritten only while untouched.

Each file starts with a four-line header: pattern id and version, SHA-256 of the spec, SHA-256 of the body, and a `GENERATED` notice. Output is deterministic (sorted, no timestamps, no absolute paths). `apply` refuses to overwrite a hand-edited generated file or an unknown file of the same name. Move your edit into the spec, or delete the file.

Exit codes: 0 success, or `--check` clean. 1 `--check` found the directory stale, edited or missing, or `--require-wired` found the stub unwired. 2 bad spec, unknown pack, unreadable file, or refusal to overwrite.

### 2.1 Wiring: how a scaffold stops being a stub

The stub's first line is `# rr-pattern-stub: unwired`. While it is there, every generated test errors with `NotImplementedError` and carries the `riskrated_scaffold` pytest marker (added by a hook in the stub's conftest, same marker name and sentinel text as riskrated's other scaffolds). The decision-stub finder reads decorators on test functions, so it does not see this marker. The unwired state is tracked by the first line, `--check --require-wired`, and the `pattern_applied` collector (section 6). No gate reads a pattern directory as evidence.

To wire it:

1. Replace each stub fixture with a real one (docstrings say what each returns).
2. Delete the first line.
3. Delete the two marker hooks at the bottom of `conftest.py`.
4. Run `rr pattern apply ... --check --require-wired`, then pytest.

Put `--check --require-wired` in CI so a never-wired stub is exit 1.

## 3. The `cross-tenant-object-auth` pack (OWASP API1, BOLA / IDOR)

The tests need one small **client protocol**. No web framework, no `requests`.

- `tenant_client`: factory `make(name)` returning `send(method, path, json=None)`. `name` is the owner account, the intruder account, or `anonymous`. The response needs `.status_code` and `.text` and/or `.json()`.
- One fixture per resource and side (`owner_fixture`, `intruder_fixture`): the id of a fresh object that account owns (function scope, because write routes may delete it).
- `state_probe` (only when `state_probe: true`): `probe(resource, id)` returns a snapshot that compares equal while the object is unchanged, or `None` when it is gone.

For every route you list, the generated tests assert:

- `test_owner_reaches_own_object`: A gets a success status on its own object.
- `test_foreign_object_is_404_not_403_not_2xx`: B naming A's object gets exactly `expected_status` (default 404).
- `test_foreign_object_looks_like_a_missing_one`: status and id-normalised body match those for a random non-existent id.
- `test_unauthenticated_caller_is_rejected`: anonymous gets `unauthenticated_status` (default 401).
- `test_list_never_shows_the_other_accounts_ids`: with `list_route`, B's listing lacks A's id.
- `test_refused_write_changes_nothing`: with `state_probe: true` on write routes, A's object is unchanged after B's refused write.

riskrated's own suite passes these against a correct fake service and fails each against variants that answer 403, answer 200, differ in the body, leak ids in a list, accept anonymous callers, or change state on a refused write.

### 3.1 Worked example

```text
$ rr pattern apply cross-tenant-object-auth --spec spec.yaml --out server/tests/security
$ rr pattern apply ... --check --require-wired
rr pattern apply --check: STALE (1 problem(s))
  - the fixture stub is still unwired (--require-wired)
```

After wiring and a passing pytest run, `--check` exits 0. After a hand edit, `apply` exits 2 ("refusing to overwrite ... Nothing was written.") and `--check` exits 1 ("edited by hand after it was generated (body hash differs)").

## 4. The proposals file

`register-proposals.yaml` holds one **proposed** register row per resource: `id: null`, a suggested slug, the domain from `register_domain` (default `SEC`), a description, the routes, your `implementation` paths, and `covering_tests` as `pytest:<out>/<file>::<test>` citations (relative to `--out`; adjust to your layer root). `likelihood`, `impact` and `score` are `null`: rating is a human judgment. `status: proposed`, `evidence_status: not-evidence`.

riskrated never edits the register. A person copies a row over, rates it, and cites a test only after the fixtures are wired and the test passes. The state-probe citation appears when `state_probe` is true and any route in the spec is a write route (global, not per resource); drop it for resources without a write route.

## 5. What counts, and what it does NOT prove

What counts: a directory with an untouched generated test file (body hash matches header), a wired stub, and tests you ran and which pass, **is** a set of working tests of the routes you listed, for two accounts on one deployment. It is evidence only after a human has wired the fixtures, run the tests, and cited them from a register row.

What it does NOT prove:

- That the service is free of BOLA or IDOR, or meets OWASP API1. Only routes and resource types in the spec are tested. A missing route is a missing test. riskrated does not discover routes (`rr routes` is a separate check).
- That the fixtures are honest. Both accounts sharing one object, or an `anonymous` client that quietly sends credentials, makes the tests meaningless. riskrated cannot see that.
- Role, group, organisation or property-level rules (API3, API5), shared objects, admin impersonation, cached responses, timing and header side channels. Indistinguishability is compared on status and a normalised body only.
- That the generated assertions match your contract. A design that returns 403 on purpose fails the 404 test. Change `expected_status` in the spec, and say why.
- That the pack is correct beyond what its own tests check (`status: unreviewed-draft`).
- Anything by running: riskrated never runs the generated tests. `rr pattern apply` only writes files. `--check` compares hashes and runs nothing.

## 6. The OWASP API Security Top 10 (2023) standards pack

`owasp-api-top10` uses the same loop as `nist-ssdf`. It comes in a separate package, `riskrated-owasp` (CC BY-SA 4.0, so kept apart from riskrated's Apache-2.0 code): `pip install "riskrated[owasp]"`. riskrated finds it by itself once installed.


```bash
rr plan recommend --standard owasp-api-top10
rr plan check
rr plan apply
rr report --standard owasp-api-top10 --plan FILE
rr check standard owasp-api-top10
```

Source: `editions/2023/en/0x11-t10.md` of the OWASP API-Security repository. The clause ledger holds paraphrases and a letters-only fingerprint of each description, not the text.

- **Ten clauses**, `API1:2023` to `API10:2023`. *Open redirect* and *error leakage* are **not** ids: open redirect sits in the `API7` rubric, error leakage in the `API8` rubric.
- **One clause is compiled: `API5:2023`** (broken function level authorization), only for what riskrated can show: the decision scan ran, guard-shaped decisions are exercised by tests, and they are in register scope. riskrated does not decide which decisions are authorization decisions, nor whether a role check is right.
- **The other nine are judgment clauses:** riskrated shows context facts and asks a rubric question for a person. No verdict. `files_present` shows tests whose file names suggest the topic (for example `*test_*ssrf*`); a name is not coverage. `API1:2023` also has a `pattern_applied` mapping with `suggest: true`.
- **`pattern_applied`** looks for generated files (`test_rr_pattern_*.py`). No file: a gap, and with `suggest: true` a `scaffold_pattern` action. Edited by hand, from another pack, or stub still unwired: a gap. Present, untouched and wired: ok, strength **partial**, never strong, noting the tests were not run here.
- **`rr plan apply`** turns an accepted `scaffold_pattern` action into `scaffolds/patterns/<pack>.spec.yaml`: a starter spec with EXAMPLE VALUES and a banner. It does not run `rr pattern apply`. The summary prints `pattern starter specs: N` separately from `scaffold stubs`.
- All 15 mappings are `unverified`. The pack is `unreviewed-draft`. Its `non_claims` and the report's notices say so. The report never says a project "is compliant".

This pack does NOT prove that an API is secure, that it follows the OWASP list, or that any risk is mitigated. `pattern_applied` cannot prove the tests pass.

The NIST pack's self-run is in `docs/validation/`. A run of this loop on a non-public code base was made [raw record withheld: derived from a non-public codebase].

## 7. Configuration

- `[patterns] pack_dirs` in `riskrated.toml`: directories, each with `pack.yaml` at its root, relative to the file. Unknown `[patterns]` keys are errors.
- `--pack-dir DIR`: the same, once per directory.
- `--config FILE`: the `riskrated.toml` to read. Default: `./riskrated.toml` if present.

Only an explicit `rr pattern apply` generates. A project that does not use patterns or the OWASP pack sees no change in any other command's output.
