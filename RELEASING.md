# Releasing riskrated to PyPI

Two distributions are published from one tag by `.github/workflows/release.yml`:

| PyPI project | Source | Licence |
|---|---|---|
| `riskrated-owasp` | `packages/riskrated-owasp` | CC BY-SA 4.0 |
| `riskrated` | the repository root | Apache-2.0 |

`riskrated-owasp` is published first, because `pip install "riskrated[owasp]"` needs it. Both carry the same version, and the tag must equal it (for example `v0.1.0a2` for version `0.1.0a2`); the workflow's first job fails otherwise. No API token is stored anywhere: PyPI trusts this workflow (trusted publishing).

**Publishing the sdist publishes the source.** Make the repository public first: project URLs on PyPI point at `https://github.com/Trusted-Autonomy/riskrated`, which 404s until the repository is public. A version, once published, can be yanked but its number can never be reused.

## Order of operations (first release)

1. Finish the document review and merge any text changes to `main`, including the install text (`pip install riskrated`). Merge it before the tag: a published version's description is fixed, and the PyPI page for it should already say how to install it.
2. **Go public** (see [repository-settings.md](docs/repository-settings.md), section 1). Do this before PyPI: project URLs and the release notes point at the repository, and branch rules, required reviewers and private vulnerability reporting are only available once it is public (GitHub refuses them on a private repository on the Free plan: HTTP 403/404/422, 2026-12-17/18).
3. **Repository settings** (repository-settings.md, sections 2 to 6): the `main` ruleset with the required checks and your approval, the release-tag ruleset, Actions approval for outside contributors, security features, CODEOWNERS.
4. **PyPI and the two environments** (next section).
5. Prepare, review, tag and release (section "Each release").

## Recommended tag ruleset

Any pushed tag matching `v*` starts `release.yml`. Its last job (`github-release`) holds a `contents: write` token, so limit who can push such a tag: add a **tag ruleset** for `v*` (*Settings → Rules → Rulesets → New tag ruleset*, target `v*`, *Restrict creations*, *Restrict deletions*, *Block force pushes*, bypass only *Repository admin*). The exact steps and the `gh api` form are in [repository-settings.md](docs/repository-settings.md), section 3. The workflow itself keeps the token out of the checkout (`persist-credentials: false`) and gives it only to the `gh release` step. Checked on 2026-12-22 with `gh api repos/Trusted-Autonomy/riskrated/rulesets`: the ruleset `release tags` is active on `refs/tags/v*` (creation, deletion and non-fast-forward blocked); only organisation owners and the repository *Admin* role may bypass it, and the `v0.1.0a3` tag was pushed that way. Still true: an admin account can create a tag, so the two environment approvals (`pypi`, `pypi-owasp`, one required reviewer each) are the second lock.

## AI-drafted release notes

The notes in `CHANGELOG.md` are drafted with an AI model, and the GitHub Release publishes them. Public text drafted with AI is to be labelled as AI-generated unless a person has reviewed it and takes responsibility for it (the Apache Software Foundation's generative-tooling guidance says this and cites the EU AI Act; that reading is the maintainers', not legal advice). So `scripts/release_notes.py` puts a notice above every release's notes: "AI-generated text ... not been reviewed by a person". To remove it for a version, a named person reads that version's notes with `release.py notes` and runs `release.py approve` (see "Each release"); the two review lines it adds, `Human-reviewed-by: NAME` and a hash of the reviewed text, are then part of the published notes, and the notice is dropped only while the hash matches the text. The same applies to any announcement text. The README and the docs say that riskrated has been reviewed by AI only.

## One-time PyPI and environment setup

**Why two environments.** PyPI allows only one pending publisher per combination of owner, repository, workflow file and environment, so a second new project cannot reuse the first one's settings: PyPI refuses it with an error page or "A pending trusted publisher matching this configuration has already been registered for a different project name" (pypi/warehouse issues 16920, 20006, 20112). The repository and workflow file are the same for both projects here, so the two projects differ by **environment name**.

| PyPI project name | Owner | Repository | Workflow file | Environment |
|---|---|---|---|---|
| `riskrated-owasp` | `Trusted-Autonomy` | `riskrated` | `release.yml` | `pypi-owasp` |
| `riskrated` | `Trusted-Autonomy` | `riskrated` | `release.yml` | `pypi` |

1. Sign in at <https://pypi.org> with two-factor authentication on.
2. *Your account → Publishing → Add a new pending publisher → GitHub*. Fill in the table row for `riskrated-owasp`, then again for `riskrated`. Case and spelling must match exactly; the workflow name is the file name only, without `.github/workflows/`.
3. In GitHub, *Settings → Environments*: both `pypi` and `pypi-owasp` exist and accept deployments only from tags matching `v*` (set through the GitHub API). Open each one, tick **Required reviewers**, add yourself, and leave **Prevent self-review** off (you are the only reviewer). Required reviewers are not available on a private Free-plan repository, so do this after step 2 of the order above. Result: pushing a tag starts the run, and each publish job waits for your click.
4. Check the names are still free: `curl -s -o /dev/null -w '%{http_code}\n' https://pypi.org/pypi/riskrated/json` (and `riskrated-owasp`); `404` means free. Both were free on 2026-12-17.
5. The first upload creates each project and turns its pending publisher into an ordinary trusted publisher, which then works for every later tag.

## Each release

Release notes are reviewed before the tag, and the release can show that the review was of this exact text. `scripts/release.py` does the mechanical steps and commits nothing. Run it with `python`, from the repository root.

1. Collect the notes during development under a `## Unreleased` heading in `CHANGELOG.md` (what was added, fixed, and the known limits, in plain words). `release.py prepare` refuses to run without it.
2. `python scripts/release.py prepare X [--date YYYY-MM-DD]` (a clean working tree is required): renames `## Unreleased` to `## X (date)`, sets the version in the three package files and in the pins and status lines of the README and docs, rebuilds `docs/what-is-riskrated.pdf`, runs `uv lock`. Update `PLAN.md` if a milestone completed.
3. `python scripts/release.py notes X` prints exactly what will be published for X (including the AI-generated notice, if it applies) and the `git log --oneline` since the previous tag. Read the notes against that list. If something is wrong or missing, edit the `## X` section of `CHANGELOG.md`; any edit invalidates an earlier approval (the next step records it again).
4. `python scripts/release.py approve X --by "NAME"` appends two lines to the section: `Human-reviewed-by: NAME` and `Reviewed-text-sha256: <hash>`. The hash covers the section text without those two lines (trailing whitespace ignored). Only a person who has read the output of step 3 should run it. If the section is edited afterwards, `release.py check` and `release_notes.py` fail with a message until the notes are approved again.
5. Run the checks: `python scripts/release.py check X`, `uv run ruff check .`, `uv run mypy`, `uv run pytest -q`. Rehearse the build (what the workflow's first job does):

   ```
   uv build --out-dir dist/riskrated
   uv build packages/riskrated-owasp --out-dir dist/riskrated-owasp
   uvx twine check dist/*/*
   ```

6. Commit the result on a branch (`git commit -s`), push it and open a pull request against `main` of `Trusted-Autonomy/riskrated`. Wait for the `ci`, `dco` and `public-only` checks to pass; the maintainer approves and merges it. An AI agent stops after opening the pull request. Everything happens in this repository; there is no other copy.
7. On `main` after the merge, tag and push: `git tag vX && git push origin vX`. The workflow's first job runs `python3 scripts/release.py check X` (tag equals both package versions, every listed file names X, no `## Unreleased`, the review hash matches) and fails before anything is built or uploaded otherwise.
8. Watch the run: `gh run watch -R Trusted-Autonomy/riskrated`. Approve the two waiting deployments in the *Actions* tab, `riskrated-owasp` first.
9. Check from a clean environment:

   ```
   python3 -m venv /tmp/rr-check && /tmp/rr-check/bin/pip install "riskrated[owasp]"
   /tmp/rr-check/bin/rr standard list
   ```

   The workflow's last job (`github-release`) then creates the GitHub Release for the tag: the CHANGELOG section as text, the wheels and sdists attached, marked pre-release for `a`, `b` and `rc` versions. It needs no click. Check `gh release view vX -R Trusted-Autonomy/riskrated`.

A release whose section has no review line still publishes, with the AI-generated notice above the notes. A review line with a missing or stale hash does not publish: the run fails. An alpha is a pre-release. `pip install riskrated` installs it only while no stable release exists; once a stable one exists, use `--pre` or pin `riskrated==X`.

## When something goes wrong

* **The first job fails on the tag check.** The tag and the two versions differ. Delete the tag (`git push origin :refs/tags/v0.1.0a2`), fix the versions, tag again. Nothing was uploaded.
* **A publish job fails with "invalid-publisher".** The pending publisher fields differ from the table above (the repository, workflow file name or environment name). Fix them on PyPI and re-run the failed job. If `riskrated-owasp` uploaded but `riskrated` did not, re-run only the failed job; do not re-tag.
* **A version is wrong after upload.** Yank it on PyPI (*Manage → Release → Options → Yank*), bump the version and release again. Yanking hides it from the resolver but keeps `==` pins working.
* **Do not** upload by hand with a token as a shortcut; it would bypass the build checks and leave a long-lived secret.
