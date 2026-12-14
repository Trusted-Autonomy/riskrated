# Validation records

What is in this folder, and what is not.

**Kept (made on this repository or on public text only):**

* `standards-plan-nist-ssdf-riskrated-dogfood/`: the recommend, edit, check, apply and report loop for the NIST
  SSDF pack, run on riskrated itself (a validation-only register of five invented-score rows over real
  modules). Its frozen outputs are bound by hashes, so they are not edited. The static map in it lists test
  files that existed when it was taken, including a parity test that is no longer in this repository.
* `nist-ssdf-source-check/`: the script and transcript that check the pack's 42 clause ids and statement
  fingerprints against the public NIST text.
* `standards-plan-nist-ssdf.md` and `standards-plan-owasp-api-top10.md`: the write-ups of the standards-plan
  runs.

**Withheld (derived from a non-public codebase):** every saved record of a run on a non-public backend service
code base or on a non-public Rust workspace: the decision scan, the trace and mutation run, the dynamic test
map, the vv comparison, the miss-rate samples, the scoring re-score and compare outputs, and the saved plans
and reports of Run 1 of the NIST pack and of the OWASP pack. Where a document still quotes a figure from
one of those runs, the figure is kept as it was recorded and the pointer reads
"[raw record withheld: derived from a non-public codebase]". No one outside the owner can re-check those
figures, so treat them as reported, not as reproducible evidence.

**Where the withheld records live.** A record of running riskrated on a project describes that
project, so it is kept in that project's own private repository, next to the parity check that
proved the extraction lost nothing: a docs folder in the first adopter's backend service repository
and a docs folder in its Rust workspace repository. [UNVERIFIED until those branches are merged:
they were prepared on local branches and not pushed.] The method for doing the same on your own
project is [migrating-a-legacy-vv-setup.md](../migrating-a-legacy-vv-setup.md).

Nothing here is a compliance, certification or tool-qualification statement.
