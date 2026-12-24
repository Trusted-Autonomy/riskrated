# Running scanners in CI and recording them as evidence

This page shows one CI step per scanner: run the tool, record its report with `rr scans record`, then `rr check scans`. It is for developers who own the CI.

riskrated bundles no scanner and no rule set, runs none, and uses no network. You install and run the tools; riskrated reads their reports. riskrated reports evidence against checks you state. It is not a compliance or certification tool.

- **Runs:** your scanner, then `rr scans record` and `rr check scans`.
- **Passes** when every scan your register cites (or `[[scans.scan]]` declares) has a current record with no findings at or above `fail_on_severity` outside the baseline.
- **Does not prove** that the scanner has rules for your language or framework, that its configuration covers your code, or that a finding is real. A clean run means the tool found nothing it knows how to look for.

Nothing on this page has been run against a real project `[UNVERIFIED]`. The tool commands are from each tool's own documentation (read 2026-12-23), and the versions are the latest releases found that day. Run each step once by hand before you rely on it.

Technical detail below.

## Before you start

1. `riskrated.toml` has a `[scans]` table (see [how-it-handles-scans.md](../how-it-handles-scans.md)).
2. A register row cites the scan as `scan:<name>` in `covering_tests`, or `[[scans.scan]]` declares it. Without that, `rr check scans` has nothing to expect and passes.
3. Commit the records (`dir = "evidence/scans"`), or keep them as CI artifacts. A fresh CI checkout has no record unless it is committed.
4. Pin every tool. The versions below are examples to replace with the ones you have reviewed `[UNVERIFIED]`.
5. SARIF names neither the rule set nor the advisory data. Say them with `--db-version`, so `scan-db-unversioned` does not fire.

The copyable workflow is [`riskrated-scanners.yml`](riskrated-scanners.yml). It covers the three pip-installable tools; the others need a release binary, which is your organisation's choice of source.

## Recipes

Each block is one CI step. The report goes to `scan-reports/` (run `mkdir -p scan-reports` first). Declare that folder in `riskrated.toml`, in each scan's `[[scans.scan]] report` (for example `report = "scan-reports/bandit.json"`, or one glob such as `scan-reports/*`). A report file in an undeclared folder counts as a change to the scanned code, so a commit that only adds it makes the earlier scans `scan-stale-subject`. Where a tool exits non-zero on findings, the step lets it, so riskrated (not the tool's exit code) decides; remove the `|| true` if you want the tool's own gate as well.

### Semgrep Community Edition (SAST, SARIF)

```bash
pip install "semgrep==1.190.0"
semgrep scan --config rules/ --sarif --output scan-reports/semgrep.sarif --metrics=off || true
rr scans record --name semgrep --kind sast --report scan-reports/semgrep.sarif --tool-version 1.190.0 --db-version "rules/ at commit $GITHUB_SHA"
rr check scans
```

- `--config rules/` points at rules you keep in the repository. `--config p/python` (a registry rule pack) needs the network at run time, and the registry's rules are under their own licence: read the Semgrep Rules License before you use them in CI or redistribute them (https://semgrep.dev/legal/rules-license `[UNVERIFIED]`). riskrated copies no rule and no licence text.
- Put what you used in `--db-version`: a registry pack has no version number, so a date or the rules directory's commit is the honest value.

### osv-scanner (dependency audit, SARIF)

```bash
osv-scanner scan source -r --format sarif --output-file scan-reports/osv.sarif . || true
rr scans record --name osv-scanner --kind dependency-audit --report scan-reports/osv.sarif --tool-version 2.8.1 --db-version "osv.dev $(date -u +%Y-%m-%d)"
rr check scans
```

osv-scanner reads lockfiles and queries osv.dev, so this step needs the network. Install release `v2.8.1` from the project's release page and verify its checksum `[UNVERIFIED]`. The flag names are from the v2 documentation; `--output-file` and `--format sarif` are not confirmed on the pinned version.

### Bandit (Python SAST)

```bash
pip install "bandit==1.9.4"
bandit -r src -f json -o scan-reports/bandit.json || true
rr scans record --name bandit --kind sast --tool bandit --report scan-reports/bandit.json --tool-version 1.9.4
rr check scans
```

riskrated reads bandit's own JSON. It needs no SARIF.

### pip-audit (Python dependency audit)

```bash
pip install "pip-audit==2.10.1"
pip-audit -r requirements.txt -f json -o scan-reports/pip-audit.json || true
rr scans record --name pip-audit --kind dependency-audit --tool pip-audit --report scan-reports/pip-audit.json --tool-version 2.10.1
rr check scans
```

pip-audit queries a vulnerability service, so it needs the network. Its report carries no severity: riskrated records `unknown`, which counts at every `fail_on_severity`.

### gitleaks (secret scan, SARIF)

```bash
gitleaks dir --report-format sarif --report-path scan-reports/gitleaks.sarif --exit-code 0 .
rr scans record --name gitleaks --kind secret-scan --report scan-reports/gitleaks.sarif --tool-version 8.30.1 --db-version "gitleaks built-in rules 8.30.1"
rr check scans
```

Use `gitleaks git` instead of `gitleaks dir` to scan history. A gitleaks report can hold the secret itself (in the matched line). riskrated hashes the flagged text and keeps only the hash and a message, but the report file stays on disk: do not upload it as an artifact `[UNVERIFIED]`.

### gosec (Go SAST, SARIF)

```bash
gosec -no-fail -fmt sarif -out scan-reports/gosec.sarif ./...
rr scans record --name gosec --kind sast --report scan-reports/gosec.sarif --tool-version 2.31.0 --db-version "gosec 2.31.0 built-in rules"
rr check scans
```

### Trivy (dependencies, secrets, misconfiguration; SARIF)

```bash
trivy fs --format sarif --output scan-reports/trivy.sarif .
rr scans record --name trivy --kind dependency-audit --report scan-reports/trivy.sarif --tool-version 0.77.0 --db-version "trivy db $(date -u +%Y-%m-%d)"
rr check scans
```

`--kind` is one value per record. If you also enable Trivy's secret or misconfiguration scanners, record them as separate scans (run Trivy once per scanner with `--scanners`) so each has its own name and kind. Trivy downloads its database at run time unless you provide one.

## Per language

What each tool is documented to cover. "None known" means none was found for this page, not that none exists. Nothing in this table was run `[UNVERIFIED]`.

| Language | SAST | Dependency audit | Secrets | Gap to know about |
|---|---|---|---|---|
| Python | Semgrep, Bandit | pip-audit, osv-scanner, Trivy | gitleaks, Trivy | Bandit and Semgrep see patterns, not data flow across your own modules in the community tier |
| JavaScript, TypeScript | Semgrep | osv-scanner or Trivy on the lockfile | gitleaks, Trivy | `npm audit` has its own JSON, which riskrated does not read; use a SARIF tool |
| Go | gosec, Semgrep | osv-scanner, Trivy | gitleaks, Trivy | gosec covers Go only; it does not read your templates or generated code unless you point it there |
| Rust | Semgrep (Rust is supported; it has fewer security rules than for Python or Java) | osv-scanner or Trivy on `Cargo.lock`; `cargo-audit` has its own JSON, not read by riskrated | gitleaks, Trivy | `cargo clippy` is a linter, not a security scanner; its output is not SARIF unless you convert it. `unsafe` blocks need review by a person |
| Java, Kotlin | Semgrep (rule coverage differs by language) | osv-scanner or Trivy on the build's lockfile | gitleaks, Trivy | Build-tool dependency resolution (a missing lockfile) means the dependency scanners see only what is declared |
| C, C++ | Semgrep lists C and C++; rule coverage is thin | osv-scanner for vendored or lockfile-managed packages | gitleaks, Trivy | Memory-safety defects are mostly outside pattern rules; sanitizers, fuzzing and a compiler-based analyser are separate evidence that riskrated reads only as a `scan:` record you write |

Anything else: if a tool writes SARIF 2.1.0, `rr scans record` reads it. If it does not, wrap its output in the `rr-scan-report` envelope ([how-it-handles-scans.md](../how-it-handles-scans.md#report-formats)).

## Next

- Turn findings into register rows: `rr scans propose` ([how-it-handles-scans.md](../how-it-handles-scans.md#from-findings-to-register-rows)).
- Accept findings you have judged: `rr scans baseline --name semgrep --reason "..." --accepted-by NAME`.
- Which of tests, scanners and standards to require: [how-to-baseline-three-ways.md](../how-to-baseline-three-ways.md).
