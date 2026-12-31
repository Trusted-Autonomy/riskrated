# Repository settings the maintainers set by hand

These settings live on GitHub, not in the code, so a file cannot enforce them. Do them in this order, right after the repository is made public. Each step gives the browser route and the command-line route. The command-line routes marked `[UNVERIFIED]` were not run: GitHub refuses rulesets, required reviewers, fork-approval settings and private vulnerability reporting on a private repository on the Free plan (HTTP 403, 404 or 422, 2026-12-17/18). The check names `signoff` and `test` were read from a real pull request.

Needs `gh` logged in as an admin of the repository. `REPO=Trusted-Autonomy/riskrated`.

## 1. Make the repository public

Before you do: the review checklist (docs/review-checklist.md) items you own are done, the leak scan of the tree is clean, and you accept that every commit in the public history stays visible.

* Browser: *Settings → General → Danger zone → Change repository visibility → Make public*.
* Command: `gh repo edit $REPO --visibility public --accept-visibility-change-consequences`.

Everything committed so far, in every commit, becomes public and can be copied at once; a leaked secret must be rotated, not deleted from history.

## 2. A ruleset for `main`: required checks and your approval

CONTRIBUTING.md asks for a `Signed-off-by:` line on every commit. The `dco` workflow checks it on every pull request, but a failing check blocks nothing until GitHub is told it is **required**. The same ruleset makes you the approver of other people's pull requests.

What it does:

* `signoff` (the `dco` workflow), `test` (the `ci` workflow) and `public-only` (the `public-only` workflow, `scripts/check_public_only.py`) must pass before a merge.
* A pull request needs one approving review, and the review must come from a code owner. `.github/CODEOWNERS` names `@michaelhunley` for every path, so only your approval counts. New pushes dismiss an earlier approval; open review comments must be resolved.
* No force pushes to `main`, no deletion of `main`.
* **The maintainer can bypass it, but only through a pull request.** GitHub does not let an author approve their own pull request, so with a single maintainer a pull request the maintainer wrote could never merge without a bypass. The bypass list has *Repository admin* with mode *Pull request only* (set 2026-12-31): the maintainer must still open a pull request, nothing can be pushed straight to `main`, and the maintainer's own merge is the approval. Automation and AI agents never merge: they open the pull request and stop.

Browser:

1. *Settings → Rules → Rulesets → New ruleset → New branch ruleset*. Name `main`, Enforcement `Active`.
2. *Bypass list → Add bypass → Repository admin*, mode *Pull request only*.
3. *Target branches → Add target → Include default branch*.
4. Tick *Restrict deletions* and *Block force pushes*.
5. Tick *Require a pull request before merging*: required approvals `1`, *Dismiss stale pull request approvals when new commits are pushed*, *Require review from Code Owners*, *Require conversation resolution before merging*.
6. Tick *Require status checks to pass*, *Add checks*: add **`signoff`**, **`test`** and **`public-only`**. A check is only offered after it has run once on a pull request, so open a throwaway pull request first if one is missing. Leave *Require branches to be up to date* off.
7. *Create*.

Command `[UNVERIFIED]`:

```
gh api -X POST repos/$REPO/rulesets --input - <<'JSON'
{
  "name": "main",
  "target": "branch",
  "enforcement": "active",
  "conditions": { "ref_name": { "include": ["~DEFAULT_BRANCH"], "exclude": [] } },
  "bypass_actors": [
    { "actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "pull_request" }
  ],
  "rules": [
    { "type": "deletion" },
    { "type": "non_fast_forward" },
    { "type": "pull_request", "parameters": {
        "required_approving_review_count": 1,
        "dismiss_stale_reviews_on_push": true,
        "require_code_owner_review": true,
        "require_last_push_approval": false,
        "required_review_thread_resolution": true
    } },
    { "type": "required_status_checks", "parameters": {
        "strict_required_status_checks_policy": false,
        "required_status_checks": [ { "context": "signoff" }, { "context": "test" }, { "context": "public-only" } ]
    } }
  ]
}
JSON
```

`actor_id: 5` is GitHub's *Repository admin* role. List the result with `gh api repos/$REPO/rulesets`.

Check it works: open a pull request from a branch with a commit that has no `Signed-off-by:` line. The `signoff` check fails and the merge button is blocked. Open one with a sign-off: it waits for your approval.

## 3. A ruleset for release tags

Only you may create, move or delete a `v*` tag, because a tag starts the PyPI release.

Browser: *Rules → New ruleset → New tag ruleset*. Name `release tags`, Active, bypass *Repository admin* (Always), target pattern `v*` (type just `v*`: the form adds `refs/tags/` itself, and entering `refs/tags/v*` stored `refs/tags/refs/tags/v*`, which matches no tag), tick *Restrict creations*, *Restrict deletions*, *Block force pushes*.

Command `[UNVERIFIED]`:

```
gh api -X POST repos/$REPO/rulesets --input - <<'JSON'
{
  "name": "release tags",
  "target": "tag",
  "enforcement": "active",
  "conditions": { "ref_name": { "include": ["refs/tags/v*"], "exclude": [] } },
  "bypass_actors": [ { "actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always" } ],
  "rules": [ { "type": "creation" }, { "type": "deletion" }, { "type": "non_fast_forward" } ]
}
JSON
```

## 4. Outside contributors' workflows need your click

A pull request from a fork runs the repository's workflows on GitHub's runners. Make the first run wait for you.

* Browser: *Settings → Actions → General → Fork pull request workflows from outside collaborators → Require approval for all outside collaborators*. Then *Workflow permissions → Read repository contents and packages permissions*, with *Allow GitHub Actions to create and approve pull requests* off.
* Command `[UNVERIFIED]`: `gh api -X PUT repos/$REPO/actions/permissions/fork-pr-contributor-approval -f approval_policy=all_external_contributors`.
* The workflow permissions are already `read` and cannot approve pull requests (read with `gh api repos/$REPO/actions/permissions/workflow`, 2026-12-18).

## 5. Security features

* **Private vulnerability reporting** (SECURITY.md promises it): *Settings → Advanced Security → Private vulnerability reporting → Enable*, or `gh api -X PUT repos/$REPO/private-vulnerability-reporting`; check `gh api repos/$REPO/private-vulnerability-reporting` returns `{"enabled": true}`. GitHub offered it on public repositories only when checked (2026-12-17).
* **Secret scanning and push protection**: *Settings → Advanced Security* (older GitHub UIs call it *Code security*), under *Secret Protection* enable *Secret scanning* and *Push protection*. `[UNVERIFIED]` command: `gh api -X PATCH repos/$REPO --input - <<< '{"security_and_analysis":{"secret_scanning":{"status":"enabled"},"secret_scanning_push_protection":{"status":"enabled"}}}'`.
* **Dependabot alerts**: *Settings → Advanced Security → Dependabot alerts → Enable*, or `gh api -X PUT repos/$REPO/vulnerability-alerts` `[UNVERIFIED]`.
* **Description and topics**: *About* gear on the repository home page.

## 6. The two PyPI environments

`pypi` and `pypi-owasp` already exist and accept deployments only from tags `v*`. After the repository is public, add yourself as a required reviewer on each (*Settings → Environments → the environment → Required reviewers*; leave *Prevent self-review* off). RELEASING.md explains why there are two and has the PyPI side.

## State read back from GitHub, 2026-12-19

Read with `gh api` after the settings were applied in the browser (the `POST` JSON above was not itself run):

* Visibility public; private vulnerability reporting `enabled: true`; Dependabot alerts on; secret scanning enabled; push protection enabled (set with the `PATCH` above, which returned `enabled`).
* Fork pull request approval `all_external_contributors`; workflow permissions `read`, cannot approve pull requests.
* Ruleset `main`: deletion and force pushes blocked; one approving review, code-owner review required, stale approvals dismissed, threads resolved; required checks `signoff` and `test`; bypass for repository admins and organization admins, *always* until 2026-12-31, since then *pull request only* (changed with `gh api -X PUT`, read back). `public-only` is added as a required check after its first run on a pull request.
* Ruleset `release tags`: pattern `refs/tags/v*`; creation, deletion and non-fast-forward blocked; the same bypass.
* Environments `pypi` and `pypi-owasp`: tags `v*` only, required reviewer set.
* Not enabled: Dependabot security updates (it opens pull requests on its own; turn on if wanted).

## 3a. The private pattern list for the `public-only` check

`scripts/check_public_only.py` needs a list of patterns that name private things. The list must not be in this repository, because the list itself would name them. It is the repository secret `PRIVATE_DENYLIST`: a Python regular expression, set with `gh secret set PRIVATE_DENYLIST -R Trusted-Autonomy/riskrated < patterns.txt` by a maintainer. A pull request from this repository fails if the secret is unset. Pull requests from forks get no secrets, so they run only the two rules that need none (links to organisation repositories not listed in `.github/public-repos.txt`; absolute home-directory paths).

## What these settings do not do

* They do not make anyone else a reviewer. Add maintainers under *Settings → Collaborators and teams* and to `.github/CODEOWNERS` when there are any.
* A ruleset applies to the repository it is set on, not to its forks.
