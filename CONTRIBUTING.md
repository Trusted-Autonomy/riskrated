# Contributing to RiskRated

Thank you. Short version: sign off every commit, run the checks, keep claims honest.

## Sign off your commits (DCO)

RiskRated uses the [Developer Certificate of Origin](DCO) and no contributor license agreement. Add a
`Signed-off-by` line to every commit:

```bash
git commit -s -m "fix: describe the change"
```

That adds `Signed-off-by: Your Name <you@example.com>`, using your `user.name` and `user.email`. It
means you certify the four statements in [DCO](DCO): you wrote the change or have the right to submit it
under this project's license.

* **Use your GitHub no-reply address, not a personal one.** Commits are public for good, and so is the email in them. In GitHub, Settings, Emails, turn on "Keep my email addresses private" and "Block command line pushes that expose my email", then copy the address it shows (`<id>+<login>@users.noreply.github.com`) and run `git config user.email "<that address>"` in this clone. Pull requests fail the `public-only` check if a commit's author, committer or sign-off address is anything else.
* A forgotten sign-off on the last commit: `git commit --amend -s --no-edit`.
* On several commits: `git rebase --signoff main`, then `git push --force-with-lease`.
* The pull request check (`.github/workflows/dco.yml`, `scripts/check_dco.py`) fails a commit that has
  no sign-off from its author or committer email. Merge commits are skipped.

Your contribution is licensed under Apache-2.0, as in section 5 of [LICENSE](LICENSE). You keep your
copyright. The DCO gives the project no right to change the license; that would need every contributor.

**Code written with an AI tool.** The sign-off is still yours: you have read it, you stand behind it, and
you have the right to submit it. If a tool wrote a substantial part, say so in the pull request.

## How a change gets in

Every change to `main` is a pull request. Work on a branch, or in a git worktree made from this repository (`git worktree add ../riskrated-worktrees/NAME -b NAME origin/main`), never on `main`. The pull request must pass three required checks: `signoff` (DCO), `test` (ruff, mypy, pytest) and `public-only`. Then the maintainer approves and merges it. Nobody else, human or AI agent, merges to `main`.

Nothing private may enter this repository: no private repository names or links, no private project names, no personal paths, no unpublished notes. `public-only` (`scripts/check_public_only.py`) checks this; a link to another repository of the organisation needs a line in `.github/public-repos.txt`, which is a review step.

## Before you open a pull request

```bash
uv sync --extra dev
uv run ruff check . && uv run mypy && uv run pytest -q
```

Language and standard-pack changes need the extras for that language (`--extra rust --extra typescript
--extra c --extra cpp ...`; see [docs/languages.md](docs/languages.md)).

## What we expect

* A change that alters what a gate or report says comes with a test that would fail without it.
* If you change `docs/what-is-riskrated.md`, run `scripts/build_explainer_pdf.py` (needs `pandoc` and
  `weasyprint`) and commit the regenerated `docs/what-is-riskrated.pdf` and its `.sha256` file in the
  same commit. A test fails when the PDF is older than the markdown, and the release bundle ships it.
* Docs say what was run. Anything not run is marked `[UNVERIFIED]`. Nothing claims compliance or
  certification; RiskRated reports evidence against checks you state.
* New language analyzers, standards packs and tracers follow [docs/languages.md](docs/languages.md),
  [docs/adding-a-standard.md](docs/adding-a-standard.md) and
  [docs/tracing-a-new-language.md](docs/tracing-a-new-language.md). Corpus files are labelled by reading
  the code, not by pasting analyzer output.
* Do not put real personal data, secrets or another organisation's code in tests or examples.

Security problems: see [SECURITY.md](SECURITY.md); report privately, not in a public issue.
