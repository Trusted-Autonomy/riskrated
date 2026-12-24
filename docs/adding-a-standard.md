# Adding a standard

For an engineer adding a standard to riskrated. A standard is a pack of two YAML files. No engine code changes unless you need a new collector (section 3) or a new monitor ("Writing a monitor", after section 3).

Copy `src/riskrated/standards/packs/nist-ssdf/`, change the values, run `rr check standard <pack>`. Read [standards-and-choices.md](standards-and-choices.md) first.

It does not make the standard machine-checkable alone. A practitioner of that standard must review every pack before anyone relies on it (section 5).

riskrated reports evidence against checks you state. It is not a compliance or certification tool. Status: schemas are **provisional v1**.

Technical detail below.

Rules for every pack:

* **Paraphrase only**, in your own words, within the 420-character cap. Never copy the standard's text. The pack keeps a letters-only fingerprint instead.
* **Never invent a clause id.** Take the id set from the standard.
* **Mark what you could not verify as UNVERIFIED.** Nothing is "reviewed" until a practitioner signs off.
* **Never claim compliance.** Say *evidence against* a clause. Every pack carries `non_claims`.

## 1. Pack layout

```
src/riskrated/standards/packs/<pack-id>/
  pack.yaml            identity, edition, source, review status, groups/practices, non-claims
  constitution.yaml    the clause ledger
```

A pack outside the repository also works:

| Command | Flag |
|---|---|
| `rr plan recommend`, `rr report` | `--standard <directory>` |
| `rr check standard` | `<directory>` |
| `rr plan check`, `rr plan apply` | `--pack-dir <directory>` |

A plan names its standard only by id, so the last two need the directory again. A shipped pack id wins over a same-named directory.

`pack.yaml` carries at least: `schema: rr-standard-pack`, `schema_version: 1`, `schema_status: provisional`; `id` (a slug of lowercase letters, digits, `.`, `_`, `-`; it names the output directory); `version`, `title`, `short_title`, `status`, `owner`, `authority`, `edition`; `clause_id_pattern` (a regex every clause id must match); `source` (origin, document hash, licence note); `id_verification`, `review`, `default_scoring`; `source_inventory` (the complete clause id list from the standard, and the count); `groups`, `practices`, `non_claims`.

Any change to either file changes the pack sha256, and older plans are refused until regenerated. Bump `version` when a mapping, rubric or disposition changes.

## 2. The clause ledger

`constitution.yaml` has `schema: rr-standard-constitution`, `schema_version: 1`, `pack: <pack-id>` and `clauses:`. Every clause needs `id`, `practice` (an id from `pack.yaml`), `title`, `paraphrase`, `source_sha256`, `id_status`, and **exactly one `disposition`**:

| Disposition | Required | Forbidden |
|---|---|---|
| `compiled` | `automated_scope`, `human_review`, `mappings` (at least one `role: required`) | `rubric`, `reason`, `approver`, `nature` |
| `judgment` | `rubric` (`question`, `look_for`, `gap_signs`, `reviewer_role`), `nature`, `nature_note`; optional `context` mappings | `mappings`, `reason`, `approver` |
| `out_of_scope` | `reason`, `approver`, `nature`, `nature_note` | `mappings`, `rubric` |

* **compiled** only when a collector shows something real. `automated_scope` says what it shows, `human_review` what it does not. If the honest scope is "a file exists" and the file is not the obligation itself, use `judgment` with a `files_present` context mapping. Where the obligation is that a document exists (a written statement of requirements), `files_present` may be the `required` mapping; say "presence only" in `automated_scope`, as `PO.1.1` does.
* **judgment** when a person must assess. riskrated shows facts and asks the question, no verdict.
* **out_of_scope** when software cannot speak to it (training, staffing, contracts). `approver: PENDING` is allowed only when pack `status` is `unreviewed-draft`.

### Choosing a nature

Every `judgment` and `out_of_scope` clause needs `nature` and `nature_note` (one plain sentence of 10 to 30 words in your own words, saying why the clause has that nature). The definitions are in [standards-and-choices.md](standards-and-choices.md#the-nature-of-a-clause). Ask in this order:

1. Is it a definition, scope or applicability statement with no obligation to test? `not-a-requirement`.
2. Could a deterministic check over the repository (source, tests, configuration, CI files, the register, decisions, or a generated test pattern run in the project's own tests) decide it, or give real evidence on its main obligation? `code-checkable`. Add `candidate_monitor`: what the check would look at. If you can name no check, it is not code-checkable.
3. Does it depend on how the running system, its deployment, data or users behave, so that only runtime, operations or penetration-test evidence settles it? `system-behaviour`.
4. Does it depend on how the organisation works: reviews, approvals, incident handling, records, schedules, contracts, legal duties? `process`.
5. Does it depend on who is responsible, trained, competent or accountable? `people`.

When two fit, pick the one that decides the main obligation. A file existing is not evidence of a practice: do not choose `code-checkable` because a file could be found. A `compiled` clause carries no `nature`: it is encoded by definition. `rr standard list` prints the resulting counts, so read them before relying on a new pack.

`rr check standard <pack>` fails on no disposition, two, an unknown one, a field for another disposition, a missing or unknown `nature`, a `nature_note` outside 10 to 30 words, a `nature` on a compiled clause, a `candidate_monitor` on a clause that is not `code-checkable`, an id missing from or invented outside `source_inventory`, or a duplicate.

## 3. Mapping a clause to a compiled rule

A mapping names a collector from `src/riskrated/standards/collector_specs.py`:

```yaml
mappings:
  - {id: PW.8.2.m1, collector: coverage_gate, role: required, suggest: true,
     verification: unverified,
     rationale: "The coverage gate is riskrated's check that testing was scoped to the rated risks."}
```

`id` is `<clause>.m<n>` (`.c<n>` for judgment context). A clause that was `judgment` and becomes `compiled` moves its old `context` mappings into `mappings` as `role: supporting`, `suggest: false`, and drops `nature`, `nature_note`, `candidate_monitor`, `rubric` and `context`. `role` is `required` or `supporting`. `suggest: true` lets plan actions come from the collector's suggestions. `verification` stays `unverified` until a practitioner reviews it.

Collectors: `register_rows`, `gate_configured`, `coverage_gate`, `citations_resolve`, `rows_have_tests`, `guards_tested`, `decision_scan`, `guards_in_register_scope`, `decision_lock_current`, `requirements_file`, `requirement_links`, `baseline_current`, `run_record`, `files_present`, `pattern_applied`, `scan_evidence`, `source_rule`, `config_rule`, `test_rule`.

* `files_present` takes `label` and `any_of` (a list of globs).
* `scan_evidence` takes `kinds` (required: scan kinds from `rr scans`, each of `sast`, `dependency-audit`, `secret-scan`, `api-fuzz`), `match` (`all`, default, or `any`) and `label`. It reads `.riskrated/scans/` and says whether a current, clean record exists for the kinds; it never claims the code is secure. Use it as an alternative route to a CI monitor, in a group (next bullet), or as a `supporting` or context mapping.
* `any_of_group: <name>` on a `required` mapping makes the clause's required mappings with that name one obligation, met when any of them is `ok`. Lower-case name, two or more members, `required` only (the pack check fails otherwise). In the shipped packs a `required` `scan_evidence` mapping sits in a group with a mapping that is not `scan_evidence` (a test checks it), so a scan record is an alternative to a check, never the clause's only one.
* `pattern_applied` takes `pack` (required: a pattern pack id) and optional `label`. It shows whether `rr pattern apply` output for that pack is present, untouched and wired; with `suggest: true` and nothing generated it suggests the apply step. See `docs/how-it-generates-patterns.md`.
* `source_rule`, `config_rule` and `test_rule` run a monitor. They take `rule` (required: a monitor id such as `ci.tools-run`) and optional `args` (a mapping of the settings that monitor declares). The pack check fails on an unknown rule, a rule of another kind (`source_rule` runs only `source` rules), an unknown or missing argument, or an argument value outside a rule's `choices`. See the next section.
* An unknown collector or parameter fails the pack check.

New collector: add it to `collector_specs.py` and implement it in `src/riskrated/plan/collectors.py`; a test asserts the two name sets are equal. A collector returns facts (`ok`, `gap`, `unavailable`) and optional suggested actions. It never reads secrets and never writes.

## Writing a monitor

A monitor is a rule: a deterministic check over project files, written once and parameterised from a pack. A rule does not know which standard uses it. To encode a clause with an existing rule, change the pack only. To write a new rule, **add one file and change nothing else**: `src/riskrated/standards/monitors/<theme>.py` is found by name, so workers writing different rules at the same time do not edit a shared file.

```python
# src/riskrated/standards/monitors/crypto.py   (shortened)
from ..monitorkit import Finding, Rule, Scan
from ..monitorkit.model import KIND_SOURCE

def _reimplemented(scan: Scan):
    for f in scan.files:               # parsed files of the languages the rule declares
        ...
        yield Finding(f.path, line, "what is wrong here")

RULES = (
    Rule(
        id="crypto.no-reimplemented-primitives",   # <module name>.<name-with-dashes>
        title="Source does not contain hand-written hash or cipher implementations",
        kind=KIND_SOURCE,
        languages=("python", "javascript", "typescript"),
        detect=_reimplemented,
        blind_spots="Looks for the published constants of MD5, SHA-2, AES ... It does not see ...",
        remedy="Replace the hand-written primitive with the language's cryptography library.",
    ),
)
```

The module exports `RULES`, a tuple of `Rule`. Its **id** is `<theme>.<name>`: the part before the dot is the module's file name, lower-case letters and digits only, no underscore or dash (the registry rejects anything else, which is what keeps parallel workers from colliding), the name is lower case with dashes.

**Three kinds**, by what the rule reads, each run by its own collector:

| Kind | Collector | Reads | Languages |
|---|---|---|---|
| `source` | `source_rule` | non-test source files | `python` (as a syntax tree, so comments and strings are not code), `javascript`, `typescript` (lexed: comments and string contents are masked) |
| `config` | `config_rule` | configuration and documents | CI YAML (`ci-yaml`, `github-workflow`, `gitlab-ci`), `dockerfile`, `pyproject`, `package-json`, `requirements-txt`, `tsconfig`, `yaml`, `toml`, `json`, `ini`, `dotenv`, `docs`, `cmake`, `makefile`, `meson` and the tool configs listed in `monitorkit/files.py` (`CONFIG_LANGUAGES`) |
| `test` | `test_rule` | test files (under `tests`, `test`, `__tests__`, `spec`, or named `test_*`, `*_test.*`, `*.test.*`, `*.spec.*`) | `python`, `javascript`, `typescript` |

Go, Java, Kotlin, Rust, C and C++ are recognised by extension and reported as "present but not read"; they are not readable yet.

**Result semantics.** The runner (`monitorkit/run.py`) turns `detect`'s findings into one of three results; a rule does not choose its own:

* `evidence`: the required artefact is present, or no violating construct was found, in at least one file of a language the rule reads.
* `finding`: a violating construct was found (`file:line`, at most 50 listed, the total is kept) or a required artefact is missing.
* `unavailable`: no file of a language the rule reads exists, none could be read, or `detect` raised `NotApplicable("why")` because what it read gives no basis to decide.

A rule never reports `evidence` for a language it cannot read. Files that cannot be read (symlink, over 1 MB, not UTF-8, does not parse, contains a NUL) are listed as not read, never skipped silently. The output names the files and languages read, the languages present but not read, and the rule's `blind_spots`. Rules are deterministic, run no project code, use no network, and are bounded (1 MB per file, 64 MB per rule). `[scan] exclude`, `[scan] include` and the skipped folders (`skipdirs.py`) apply.

**Two flags matter for "missing" artefacts.**

* `presence=True`: the obligation is that a file exists (a CI workflow, a SECURITY file, a toolchain pin). With none of the rule's languages found the rule still runs on an empty file list, so the missing artefact is a `finding`, not `unavailable`. If a file the rule cannot read exists (`unreadable=("**/Jenkinsfile*", ...)`, globs), the result is `unavailable` instead: the artefact may live there, and the rule must not claim it is missing.
* `applies_to`: at least one file with one of these tags must be read, else `unavailable` (for example a dependabot file alone says nothing without a manifest).

`include=<function(path, args) -> bool>` limits which paths are opened at all (the defaults rule reads only files that look like shipped defaults, plus docs). `args=(Arg(name, doc, required=, choices=),)` declares the settings a pack may pass; the pack check validates them.

**Deviation from the first design.** `detect` takes a `Scan` (`files`, `paths`, `args`, `store`), not just the file list. `paths` is every project file name the folder policy reads (nothing opened), so a rule can check that a lock file sits beside a manifest; `args` are the pack's settings. A rule must not open files itself. `store.script(path)` is the one exception: it reads a file the rule follows to from a file it was given (the CI rules read a shell script a CI step calls, one level, up to 200 KB, never through a symlink or outside the project) and raises `Unreadable` otherwise. A rule can add plain notes on how it reached its result with `explain=` on the `Rule`; they are shown beside the result.

**Scripts a CI step calls.** `ci.tools-run` and `ci.tool-reports-retained` read a script a CI `run:` step (or GitLab `script:` line) invokes: `./scripts/scan.sh`, `bash ci/audit.sh`, `sh -e x.sh`, `source x.sh`, `sudo ./x.sh`, a variable assignment before it. A tool the script runs counts as run by that step, in that job, with that step's advisory flag; `|| true` on the tool's line inside the script makes it advisory too. The script is read as text with comments, quoted strings and here-documents masked, so a tool named only there does not count (a tool in a quoted `$(...)` does). A script the step names but that cannot be read (not in the project, a symlink, too large, not UTF-8) is listed in the finding; a path built at run time, outside the project or absolute is ignored. Blind spots, stated in the rules: a script a script calls, `make` targets, commands a script builds at run time, `working-directory`, scripts in other languages, and whether the script sets `-e` (when it does not, the note says so).

**Tests are required, with invented fixtures.** Add `tests/standards/monitor_cases/<theme>.py` exporting `CASES: dict[rule id, Case]`. `tests/standards/test_monitor_rules.py` finds it and fails if a registered rule has no case or too few fixtures. Each rule needs at least:

* 3 `violating` trees (each a `finding` whose text contains the string you give);
* 3 `clean` trees (`evidence`);
* 1 `unsupported` tree of a language the rule cannot read (`unavailable`, never `evidence`);
* 1 `masked` tree: the marker sits in a comment or a string and must not count (the expected result is what the tree gets once the marker is ignored: `evidence` for a rule that looks for a violating construct, `finding` for one that looks for a required artefact).

A tree is a dict of path to file text, written to a temporary directory. Never use files, names or text from a real or private project.

**Blind spots are part of the rule.** `blind_spots` (at least eight words) says what the rule cannot see: other languages, constructs built at run time, whether a tool passes, whether the artefact is used. It is printed with every result. Write what is true, not what is hoped; a rule that cannot be made reliable is not encoded, and its clause stays `judgment`.

**Wire it to a clause.** In `constitution.yaml`, change the clause's `disposition` to `compiled` (see section 2 for the fields), and add the mapping:

```yaml
- {id: PW.1.3.m1, collector: source_rule, role: required, suggest: true, verification: unverified,
   rationale: "...", params: {rule: "crypto.no-reimplemented-primitives"}}
```

With arguments: `params: {rule: "ci.tools-run", args: {categories: ["sast"], enforced: true}}`. `automated_scope` must say which part of the clause the rule checks; `human_review` what a person still decides. Bump the pack `version` and run `rr check standard <pack>`.

## 4. The rubric for a judgment clause

```yaml
rubric:
  question: "Is there a list of the security-relevant settings and the secure default chosen for each?"
  look_for: ["a settings reference that marks security-relevant settings"]
  gap_signs: ["defaults chosen for convenience and never reviewed for security"]
  reviewer_role: "security architect"
```

Write the question so a reviewer can answer it from evidence they can open. `look_for` and `gap_signs` are prompts, not criteria riskrated evaluates. The report lists each as a "Judgment item" with no result.

## 5. Review and sign-off

A new pack starts `status: unreviewed-draft`.

1. A practitioner checks every paraphrase, rubric, mapping and `out_of_scope` reason against the source.
2. Record the reviewer in `review` (role and date, not a customer or personal email). Set reviewed mappings to `verification: practitioner-reviewed`, replace each `PENDING` approver, set pack `status: practitioner-reviewed`.
3. Run `rr check standard <pack> --require-approved` in CI. It fails while the status is a draft.

Do not call a pack reviewed before step 2 is recorded.

## 6. Source check

```
rr check standard <pack> --passages <json>     # json is {clause_id: statement}
```

It checks the id set and every `source_sha256` fingerprint, and rejects a paraphrase that reproduces the source. SSDF script: `docs/validation/nist-ssdf-source-check/`. Do not commit extracted text of a licensed standard.

## 7. Tests to write

Copy `tests/standards/test_pack.py` (fixtures in `tests/standards/conftest.py`). Cover: the shipped pack passes with the exact id set and disposition counts; each fail-closed case on a copy (undisposed, duplicate, dropped or invented id, unknown collector or parameter, compiled with no required mapping, judgment with no rubric, `out_of_scope` with no reason or approver, a missing or unknown `nature`, a note of 9 or 31 words, `nature` on a compiled clause, the counts line); every mapping `unverified` until reviewed; a hash stable across reformatting and changed by content. In `tests/plan/`: `rr plan recommend` is byte-identical across two runs and the report never says *compliant*.

## 8. Hash and versioning

The pack sha256 is over canonical JSON of both files (sorted keys, no layout). `rr check standard` prints it. Each plan stores it in `generated.standard.pack_sha256`. `rr plan check` refuses a plan whose pack hash differs from the pack on disk.

## Future candidates

None is built. `future` means no pack exists and no clause content is claimed anywhere in this repository.

| Standard | Status | Prerequisite |
|---|---|---|
| OWASP ASVS | **done as `owasp-asvs`** (5.0.0, tag `v5.0.0_release`, all 345 requirements; 164 `compiled` with a monitor over part of the clause, 181 `judgment`), unreviewed draft, in the `riskrated-owasp` package (CC BY-SA 4.0), never in riskrated itself. Still needed: per-requirement review by an application-security practitioner |
| NIST CSF | future | Decide how organisation-level outcomes map to code-level evidence; most clauses `judgment` or `out_of_scope`; practitioner review |
| SOC 2 trust criteria | **done as `soc2-tsc`** (2017 criteria, 2022 points of focus; all 61 criteria: 3 compiled, 46 judgment, 12 out of scope), unreviewed draft, in riskrated itself. The AICPA text is copyrighted and free to download with an account, so the pack holds paraphrases and fingerprints only; built by `scripts/build_soc2_pack.py` from fragments in `scripts/soc2-source/` (the `nature` fields live in the pack file and a rebuild copies them across). Still needed: an auditor to review which criteria are code-evidenced versus operating records; a way to represent a period of operation (a Type 2 report), which a point-in-time tool does not show |
| PCI DSS | future | Licensed copy; a qualified assessor to review mappings; decide how infrastructure requirements are represented |
| ISO 27001 Annex A | future | Licensed ISO/IEC 27001 and 27002; an information-security auditor; most controls are organisational |
| IEC 62304 + ISO 14971 | future | Licensed copies of both; a medical-device software practitioner; the owner's rule that riskrated is not for FDA submissions and never claims compliance stays in force |
| ISO 26262 | future | Licensed copy; a functional-safety practitioner; a way to represent ASIL levels |
| DO-178C | future | Licensed copy; a DER-level reviewer; a way to represent software levels and structural coverage objectives |
| SOX ITGC | future | An agreed control set (ITGC is not a single standard); a financial-systems auditor to review mappings |

Every pack goes through section 5 before anyone relies on it.

## See also

- [how-it-applies-a-standard.md](how-it-applies-a-standard.md): what happens when a pack is applied to a project.
- [standards-and-choices.md](standards-and-choices.md): the shipped packs.
