# Repository settings the maintainers set by hand

These settings live on GitHub, not in the code, so a file cannot enforce them. Each one is listed with the exact steps and what it does.

## Make the DCO check required

CONTRIBUTING.md asks for a `Signed-off-by:` line on every commit. The `dco` workflow (`.github/workflows/dco.yml`, `scripts/check_dco.py`) checks it on every pull request, but a failing check only blocks a merge once GitHub is told the check is **required**.

**Plan limit.** GitHub does not allow branch protection or rulesets on a private repository on the Free plan (the API answers HTTP 403, "Upgrade to GitHub Pro or make this repository public", checked 2026-12-17 for `Trusted-Autonomy/riskrated`). The setting becomes available when the repository is public, at no cost, or on a paid plan.

### In the browser (recommended)

1. Open the repository on GitHub, then *Settings → Rules → Rulesets → New ruleset → New branch ruleset*.
2. Name: `main`. Enforcement status: `Active`.
3. *Bypass list*: add *Repository admin* with bypass mode *Always* if you still push to `main` directly (the public mirror is synced that way). Change it to *Pull request only* once all changes come by pull request.
4. *Target branches → Add target → Include default branch*.
5. Tick *Restrict deletions* and *Block force pushes*.
6. Tick *Require a pull request before merging*. Required approvals: `0` while there is one maintainer, `1` or more when there are several.
7. Tick *Require status checks to pass*, then *Add checks* and add both **`signoff`** (the `dco` workflow's job) and **`test`** (the `ci` workflow's job). The check list only offers a name after it has run once on a pull request, so open a pull request first if a name is missing.
8. Leave *Require branches to be up to date* off unless you want every pull request rebased before it merges.
9. *Create*.

Check the result: open a pull request with a commit that has no `Signed-off-by:` line. The `signoff` check fails and the merge button is blocked.

### With the command line

Needs `gh` logged in as an admin of the repository. The names `signoff` and `test` are the job names in the two workflow files.

```
gh api -X POST repos/Trusted-Autonomy/riskrated/rulesets --input - <<'JSON'
{
  "name": "main",
  "target": "branch",
  "enforcement": "active",
  "conditions": { "ref_name": { "include": ["~DEFAULT_BRANCH"], "exclude": [] } },
  "bypass_actors": [
    { "actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always" }
  ],
  "rules": [
    { "type": "deletion" },
    { "type": "non_fast_forward" },
    { "type": "pull_request", "parameters": {
        "required_approving_review_count": 0,
        "dismiss_stale_reviews_on_push": false,
        "require_code_owner_review": false,
        "require_last_push_approval": false,
        "required_review_thread_resolution": false
    } },
    { "type": "required_status_checks", "parameters": {
        "strict_required_status_checks_policy": false,
        "required_status_checks": [ { "context": "signoff" }, { "context": "test" } ]
    } }
  ]
}
JSON
```

`actor_id: 5` is GitHub's *Repository admin* role. Verify with `gh api repos/Trusted-Autonomy/riskrated/rulesets`. `[UNVERIFIED]`: this JSON was not run, because the API refuses it while the repository is private.

## Turn on private vulnerability reporting

SECURITY.md asks reporters to use GitHub's private vulnerability reporting. GitHub offers it on public repositories only (the API answered HTTP 404 for a private one, 2026-12-17).

1. *Settings → Code security → Private vulnerability reporting → Enable*.
2. Or: `gh api -X PUT repos/Trusted-Autonomy/riskrated/private-vulnerability-reporting`.
3. Check: `gh api repos/Trusted-Autonomy/riskrated/private-vulnerability-reporting` returns `{"enabled": true}`.
