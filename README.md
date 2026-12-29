# RiskRated

The package is `riskrated` and the command is `rr`.

RiskRated checks that the risks you say matter are backed by tests that exist and pass, and it finds every compound decision in your code (conditions joined with and/or) and shows which test cases each one needs. You keep a risk register; RiskRated re-checks it against your tests on every change.

It also reads the reports of security scanners you choose, and checks a project against the clauses of a standard. It lists the gaps it can see: risks with no test, scan findings no risk covers, and process evidence a standard asks for. On one real service (2026-12-23), a person reading the code found four real weaknesses, all of them something missing: a rate limit, refusal tests on nine admin routes, tests that one account cannot reach another's data, and a log line when a request is refused. The scanners found none of the four, because they look for bad code that exists. Comparing routes with tests pointed at the right area for three of them, but only per file and sometimes for the wrong reason, so a person had to read the code to confirm each. The standards check pointed straight at the fourth, buried among 56 other findings. No single source found all four without a person. What RiskRated added was a register that keeps each gap visible until a test closes it `[UNVERIFIED beyond that one run]`. A person still decides what is a risk and what is fixed.

**Three ways to find gaps, one register, and draft mode for finding risks** ([how they fit together](docs/how-to-baseline-three-ways.md))

| Path | Asks | Brings |
|---|---|---|
| Tests and trace | Did a test run this risk, and this decision, every way that matters? | Proof a test exists and reached the code |
| Scanners you choose (SARIF, bandit, pip-audit) | Did a tool that knows common bug patterns look, recently, and find nothing new? | Knowledge you did not have to write. RiskRated never runs a scanner and ships no rules |
| Standards and the register | What would an auditor expect to see, and where is it? | A checklist of process and config that people forget, and proposed register rows from what the other two find |
| Draft mode (optional, uses a model: `rr draft`) | What could go wrong in this code that my register does not mention yet? | Draft risk rows, each with a recommended test, for risks nobody has written down. Provisional: a person reviews each one, and no gate counts it as evidence until promoted |

Draft mode is how a project with no register, or a thin one, finds the risks that need tests in the first place. Scanner findings (`rr scans propose`) arrive as the same kind of proposal file as draft mode (read with `rr draft show`, applied with `rr draft apply`, rows added as provisional). Standard gaps (`rr plan apply`) write their own proposed rows, marked `UNRATED`, plus failing test stubs. In every case a person reviews before a row counts. Tests then decide whether each accepted row is backed.

None of these can see what is missing, such as a missing size limit or a missing refusal test. A person reviewing the register has to ask.

Status: pre-release (0.1.0a6). Reviewed by AI only; no human practitioner has reviewed it. What a person has to check: [docs/review-checklist.md](docs/review-checklist.md).

License: Apache-2.0 ([licences of what it installs](docs/third-party-licences.md)). Authorship: [below](#license-and-authorship).

It reports evidence against checks you state. It is not a compliance or certification tool.

## How this helps a team

Most teams already have tests. The usual weakness is the risks that have none. In plain terms:

1. **It names the risks that have no test.** You list what could go wrong (a risk register), such as "a refund is paid twice". RiskRated tells you which of those has no test, or points at a test that was deleted.
2. **It shows the case nobody tried.** For code like `if amount > limit and not approved`, it lists the exact true/false combinations a test must show. Bugs tend to hide in the combination nobody tried.
3. **It brings in outside knowledge.** Security scanners find known bug patterns and vulnerable libraries. RiskRated records whether they ran, whether the results are recent, and which findings nobody has answered.
4. **It finds the boring gaps.** A standard is a checklist of things that are easy to skip, such as a file saying how to report a security hole, or a lock file for dependencies. Many can become a simple test.
5. **It keeps quality from drifting.** It runs on every pull request. A deleted test or a new unanswered finding turns the check red.
6. **People stay in charge.** A person accepts every risk row. Nothing a model writes counts as evidence.

It does not tell you your tests are good or your register is complete, and it cannot see what is missing from the code. Pre-release; see the status line above.

**Words you will meet** ([glossary](docs/glossary.md))
* **decision**: code that joins conditions with `and`/`or`, such as `if a and b:`.
* **vector**: one true/false combination of a decision's conditions that a test must show.
* **register**: your list of risks, each backed by named tests.
* **lock**: `riskrated.decisions.lock.json`, the reviewed list of decisions.
* **ratchet**: a saved list of findings you accept today, so only new ones fail.
* **provisional**: a risk row a model drafted; no gate counts it until a person promotes it.

## Quickstart

Python 3.11+. Install from PyPI: `pip install riskrated`. Python is read by default; other languages need an extra, e.g. `pip install "riskrated[rust]"` (extras: rust, typescript, c, cpp, go, java, kotlin; [languages](docs/languages.md)). The steps below were run against the PyPI release on macOS only (2026-12-19) **[UNVERIFIED on Linux and Windows]**. To work on riskrated itself, install from a checkout of this repo.

```
pip install riskrated                 # installs the `rr` command
cd your-project                       # the commands below run in YOUR project
rr scan decisions src                 # static: list each decision and the vectors it needs
rr scan --update . --include 'src/**/*.py' --reviewer you   # write the lock: the decisions you have reviewed
rr trace run --pythonpath src --allow-untagged-tests        # run your tests and record which vectors they showed
rr trace check                        # exit 0 pass, 1 gate red, 2 error
```

`rr` and pytest must be in the same environment, or pass `--python .venv/bin/python`. If they are not, the run fails and the cause (`No module named pytest`) is only in `.riskrated/evidence/<run>/logs/plain.log`.

A first traced run is often red. That is normal: the report (`.riskrated/.../report.md`, section Required vectors) names the missing test cases. A chained comparison such as `0 <= x <= 100` stays red. `rr scan` does not load `riskrated.toml` by itself (pass `--config riskrated.toml`), and after a traced run, pass `--include` to `rr scan` so it skips the instrumented copies in `.riskrated/`.

## Put it on every pull request

```
rr ci template github --out .github/workflows/riskrated.yml   # also gitlab, circleci, buildkite, azure, bitbucket, jenkins, codebuild, generic
```

Set the repository variable `RISKRATED_INSTALL` to your install command (for example `pip install "riskrated==0.1.0a6"`), commit, open a pull request. `rr ci pr` re-runs the checks, labels each finding touched or not, and fails only on touched ones; `rr ci gate` checks the whole repository before you publish. It runs plain code with no model. Only `rr ci publish github --comment` calls the GitHub API, with your `GITHUB_TOKEN`.

`rr ci` needs a `riskrated.toml` with `schema_version = 1`, a `[register]` with at least one row, and a layer (without these it exits 2, and the message prints the lines to add). `rr init` writes a working minimal `riskrated.toml` and `risk_register.yaml` in one command. Working example: [usage-guide](docs/usage-guide.md) section 1 and 6.1.

```toml
schema_version = 1
[register]
path = "risk_register.yaml"
format = "legacy-v0"
[[layers]]
name = "verification"
prefix = "pytest:"
kind = "pytest"
```

The GitHub template has not yet run on GitHub, and the other platforms are untested **[UNVERIFIED]**. Start with `[mode] stage = "report-only"` or a ratchet so existing gaps do not block you. In a pull request, `rr ci pr` uses the stricter of the base and head `[mode] stage`, `[gate] min_score` and `[ci.pr] fail_on`, so a pull request cannot switch the check off. Still protect `riskrated.toml`, the baseline and the ratchet file with CODEOWNERS and branch protection. Details: [docs/ci/rr-ci.md](docs/ci/rr-ci.md).

## What is plain code and what is a model

Plain code: the same input gives the same output, with no model. That includes every gate and `rr ci`. A model is used in exactly three places, only when you run them, and no gate reads their output: `rr draft` (Claude proposes draft risk rows; sends only the files you allow), the optional `rr draft --domain-check` (asks a TypedAsk Decider server on your own machine, loopback only) and `rr review` (advisory test review by a model service you run yourself, loopback only). Outside those, the only network call is `rr ci publish github --comment`, which posts to the GitHub API with your `GITHUB_TOKEN`.

| Command | Model? | Counts as evidence? |
|---|---|---|
| `rr scan`, `rr trace`, `rr run`, every `rr check`, `rr report`, `rr matrix` | no | yes |
| `rr ci pr`, `rr ci gate` | no | yes |
| `rr ci publish github --comment` | no (calls the GitHub API) | n/a |
| `rr draft` | Claude, only the files you allow | no: provisional rows |
| `rr draft --domain-check` | TypedAsk on your machine, loopback | no |
| `rr review` | a service you run, loopback | no: advisory |

`--provisional` is a deliberate per-run trial that counts drafted rows and marks the output NOT a verdict. TypedAsk: a small local service that answers one closed question with a typed answer and a confidence; riskrated ships no server or model. `pip install "riskrated[decider]"` then `rr review setup` installs typed-ask and the open-source Decider server (PyTorch, a large download), downloads a model from Hugging Face, and proves it answers; `pip install "riskrated[typedask]"` adds only the typed-ask library, which can reach or start a server you run.

## Where to go next

* [docs/start-here.md](docs/start-here.md): pick your language and path.
* [docs/usage-guide.md](docs/usage-guide.md): a 15-minute worked example, day to day, adoption, CI.
* [docs/what-is-riskrated.md](docs/what-is-riskrated.md) ([PDF](docs/what-is-riskrated.pdf)): what it is and what it does not prove.
* [docs/commands.md](docs/commands.md): every command (`rr --help` lists every group). [docs/glossary.md](docs/glossary.md): the words.
* [docs/ci/rr-ci.md](docs/ci/rr-ci.md): pull request and release pipelines. [docs/how-to-baseline-three-ways.md](docs/how-to-baseline-three-ways.md): find gaps with tests, scanners and standards, and which to require. [docs/ci/scanners.md](docs/ci/scanners.md): CI steps for Semgrep, osv-scanner, Bandit, pip-audit, gitleaks, gosec, Trivy.
* [docs/domains.md](docs/domains.md): risk domains and the optional TypedAsk check. [docs/how-it-drafts.md](docs/how-it-drafts.md): how drafting works and what is sent.
* [examples/seatwise](examples/seatwise/README.md): a small invented project wired to every command, with a gate that fails on purpose.

Exit codes: `0` pass, `1` a gate failed, `2` configuration, register or run-record error, `3` reserved.

## Standards

`rr plan recommend --standard nist-ssdf` scans a project and writes an editable coverage plan for
NIST SSDF. Edit it, then `rr plan check` and `rr plan apply` generate failing scaffold stubs and
*proposed* register changes. `rr report --standard nist-ssdf` reports evidence against each clause.
A current, clean scan record you made with `rr scans record` can satisfy the few clauses that ask "is a scan run" ([how](docs/how-it-handles-scans.md)).
`rr scans propose` turns scan findings no register row covers into proposed rows.
Nothing it generates is evidence. The shipped packs (`nist-ssdf`, `soc2-tsc`, `gdpr`) and the separate CC BY-SA `riskrated-owasp` package (`owasp-asvs` and `owasp-api-top10`; `pip install "riskrated[owasp]"`) are unreviewed
drafts (all mappings UNVERIFIED); `gdpr` is also a proof of concept, untested beyond invented examples. How it works, clause by clause: [docs/how-it-applies-a-standard.md](docs/how-it-applies-a-standard.md).
See also [docs/standards-and-choices.md](docs/standards-and-choices.md)
and [docs/adding-a-standard.md](docs/adding-a-standard.md).

## Developing

`uv sync --extra dev`, then `uv run ruff check . && uv run mypy && uv run pytest -q`.
`oracle/` holds the frozen mutation corpus and a standalone, stdlib-only checker the package must
agree with (`tests/test_oracle_corpus.py`).

## License and authorship

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). The license disclaims all warranty.
Contributions are accepted under Apache-2.0 section 5. Third-party licences of what it installs:
[docs/third-party-licences.md](docs/third-party-licences.md).

Most of the code and text was written by AI coding assistants working under the architecture,
product requirements and review of the author, Michael Hunley. [NOTICE](NOTICE) says what that
means for copyright.

Contributing: sign off every commit (`git commit -s`, the Developer Certificate of Origin); see
[CONTRIBUTING.md](CONTRIBUTING.md). Security reports: [SECURITY.md](SECURITY.md).
