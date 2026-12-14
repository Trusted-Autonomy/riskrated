# Moving a project's own V&V scripts onto RiskRated

This is for a team with its own risk register, coverage script, traceability script and report generator. It shows how to replace them with `rr` without changing what the gates say.

In short: write `riskrated.toml`, prove `rr` and the old scripts agree, then delete the old scripts.

- **Does not** make a project compliant with anything. It changes tooling, not evidence.
- **Does not hold** the records of a migration (parity run, saved scans, ratings). Keep those in your repository.

riskrated reports evidence against checks you state. It is not a compliance or certification tool.

Technical detail below.

## The steps

1. **Pin a riskrated commit.** Install by full 40-character commit SHA, never a branch or tag. Review the change when you move the pin.
2. **Write `riskrated.toml`.** Set `[register] path` to your register and `format = "legacy-v0"` (the only format today; see [how it checks coverage](how-it-checks-coverage.md)). Add one `[[layers]]` entry per kind of evidence, with your existing citation prefix. Keep your report and matrix wording in templates you own, so output text stays identical.
3. **Prove they agree before deleting anything.** Run the old scripts and `rr` on a pinned checkout and diff the exit code, the full problem list, and the generated report and matrix text. Do it on the real register and on deliberately broken copies (a row with no citation, a citation to a missing test, a duplicate id). Agreement on clean input proves little. Keep this check in your repository.
4. **Make CI produce a run record first.** `rr run` writes `.riskrated/run-record.json`, and the gates fail closed without it. Let `rr run` replace your test step so the suite runs once. Layers that cannot run in CI are recorded as `not-run`, and the report says so.
5. **Delete the old scripts** only after the diff is clean and CI is live. Update every document that names a removed script. Leave dated historical outputs alone.
6. **Record what you did** in your repository: the riskrated commit, the parity result with its command, and what you did not re-run.

## What the parity check does not prove

It shows `rr` and the old scripts agree on the inputs you tried. It does not show either is right. It says nothing about the quality of the tests the register cites.

## After the move

- Scores can come from the impact-led model (`impact_class` and a rater on each row). The register schema freeze needs a second human rater and has not happened. See [scoring and baseline](scoring-and-baseline.md).
- To draft rows you do not have: [how it drafts](how-it-drafts.md).
- A working end-to-end project: [examples/seatwise](../examples/seatwise/README.md).
