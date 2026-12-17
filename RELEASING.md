# Releasing riskrated to PyPI

Two distributions are published from one tag by `.github/workflows/release.yml`:

| PyPI project | Source | Licence |
|---|---|---|
| `riskrated-owasp` | `packages/riskrated-owasp` | CC BY-SA 4.0 |
| `riskrated` | the repository root | Apache-2.0 |

`riskrated-owasp` is published first, because `pip install "riskrated[owasp]"` needs it. Both carry the same version, and the tag must equal it (`v0.1.0a1` for version `0.1.0a1`); the workflow's first job fails otherwise. No API token is stored anywhere: PyPI trusts this workflow (trusted publishing).

**Publishing the sdist publishes the source.** Do the release only when the repository is meant to be public, and project URLs on PyPI point at `https://github.com/Trusted-Autonomy/riskrated`, which 404s while it is private. A version, once published, can be yanked but its number can never be reused.

## One-time setup (maintainer account, in a browser)

1. Sign in at <https://pypi.org> with an account that has two-factor authentication on.
2. Go to *Your account → Publishing* and add a **pending publisher** (a project that does not exist yet) twice:

   | Field | First | Second |
   |---|---|---|
   | PyPI project name | `riskrated-owasp` | `riskrated` |
   | Owner | `Trusted-Autonomy` | `Trusted-Autonomy` |
   | Repository name | `riskrated` | `riskrated` |
   | Workflow name | `release.yml` | `release.yml` |
   | Environment name | `pypi` | `pypi` |

3. In GitHub, repository *Settings → Environments → New environment*, name it `pypi`. Optional but recommended: *Required reviewers* (yourself), so a pushed tag waits for your click before anything is uploaded.
4. Check the names are still free (the maintainers saw HTTP 404 for both on 2026-12-17): `curl -s -o /dev/null -w '%{http_code}\n' https://pypi.org/pypi/riskrated/json`.

## Each release

1. Set the same `version` in `pyproject.toml` and `packages/riskrated-owasp/pyproject.toml`. Update `PLAN.md` if a milestone completed.
2. Run the checks: `uv run ruff check .`, `uv run mypy`, `uv run pytest -q`.
3. Rehearse the build locally (this is what the workflow's first job does):

   ```
   uv build --out-dir dist/riskrated
   uv build packages/riskrated-owasp --out-dir dist/riskrated-owasp
   uvx twine check dist/*/*
   ```

4. Merge to `main` on `Trusted-Autonomy/riskrated`. Wait for the `ci` run to pass.
5. Tag and push: `git tag v0.1.0a1 && git push origin v0.1.0a1`.
6. Watch the run: `gh run watch -R Trusted-Autonomy/riskrated`. If the `pypi` environment has reviewers, approve it twice (once per project).
7. Check from a clean environment:

   ```
   python3 -m venv /tmp/rr-check && /tmp/rr-check/bin/pip install "riskrated[owasp]"
   /tmp/rr-check/bin/rr standard list
   ```

   An alpha is a pre-release. `pip install riskrated` installs it only while no stable release exists (pip falls back to pre-releases when nothing else satisfies the request); once a stable one exists, use `--pre` or pin `riskrated==0.1.0a1`.
8. Publish the install text: after step 7 works, merge the prepared documentation change that replaces "install from a checkout" with `pip install riskrated` (branch `docs/install-from-pypi`).

## When something goes wrong

* **The first job fails on the tag check.** The tag and the two versions differ. Delete the tag (`git push origin :refs/tags/v0.1.0a1`), fix the versions, tag again. Nothing was uploaded.
* **A publish job fails with "invalid-publisher".** The pending publisher fields differ from the table above (the repository, workflow file name or environment name). Fix them on PyPI and re-run the failed job. If `riskrated-owasp` uploaded but `riskrated` did not, re-run only the failed job; do not re-tag.
* **A version is wrong after upload.** Yank it on PyPI (*Manage → Release → Options → Yank*), bump the version and release again. Yanking hides it from the resolver but keeps `==` pins working.
* **Do not** upload by hand with a token as a shortcut; it would bypass the build checks and leave a long-lived secret.
