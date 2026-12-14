# Validation: `rr plan recommend --standard owasp-api-top10`

One real run of the recommend, edit, check, apply, report loop on a non-public backend service code base.
The saved outputs were removed from this repository; the figures below are kept. The
pack is an `unreviewed-draft`: all 15 mappings are UNVERIFIED, so none of this is a statement about
the project's security. Nothing here claims that code base follows the OWASP list.

Pack: owasp-api-top10 0.1.0, sha256 `2eee49684a2d04db32a6034ec1d8731e9c2f7d5ff0fedc088212f98f5de9f5a1`.
Clauses: 10 = **1 compiled (API5:2023), 9 judgment, 0 out_of_scope, 0 undisposed**.
Source: the OWASP API Security Top 10 2023 list (`editions/2023/en/0x11-t10.md` of the
OWASP/API-Security repository, upstream commit `ea77cba5`, file sha256 `c396a9fc...40a3`); the ids
and titles were matched by an AI agent, not a practitioner. `rr check standard owasp-api-top10`:
PASS.

## Inputs

The run was made on a non-public backend service code base with a dynamic `rr map` result and the legacy
likelihood x impact scoring model (that project stays on it). The saved inputs, plans, apply outputs and
report are not in this repository [raw record withheld: derived from a non-public codebase]. Only the figures below are kept. The command shape was:

```
rr plan recommend --standard owasp-api-top10 --config <config> --root <checkout> --map <map> \
  --decisions-root <decisions root> --out riskrated.plan.recommended.yaml
rr plan check riskrated.plan.yaml <same inputs>
rr plan apply riskrated.plan.recommended.yaml <same inputs> --out-dir apply-unedited
rr plan apply riskrated.plan.yaml <same inputs> --out-dir apply-edited
rr report --standard owasp-api-top10 --plan riskrated.plan.yaml <same inputs> --out standards-report.md
```

## What it found

* Clause states: gap 1 (API5), needs-human-judgment 9. Actions: P1 9 (the nine judgment questions),
  P2 3. 808 lines. Two runs are byte-identical (`cmp`).
* API5:2023: the decision scan ran (450 decisions, 79 files, none unparsed); 3 of 55 guard-shaped
  decisions have no test reaching them; 34 of 55 sit outside every register row. That is a fact
  about guard-shaped decisions, not a statement about which of them are authorization decisions.
* API1:2023: **no** generated pattern (`pattern_applied`: gap, strength none) and no hand-written test
  whose name mentions cross-tenant, BOLA, IDOR, tenant isolation or object-level checks (file-name
  facts only). Hence a P2 `scaffold_pattern` action.
* No file whose name suggests SSRF/redirect (API7), error-leak/hardening (API8), mass-assignment
  (API3), abuse (API6) or an OpenAPI description (API9) was found; file names are not coverage, and a
  project may test these under other names. Files whose names match were found for API2 (6) and
  API10 (8), and API4 (2).
* **Hand edit** of the plan: the
  API1 pattern action set to `accepted` with an owner; the API5 `propose_rows` action rejected with a
  reason.
* `rr plan check`: PASS, 1 rejected action, evidence re-derived from the project.
* `rr plan apply` of the unedited plan: 3 scaffold stubs (API5 decision tests), **1 pattern starter
  spec**, 22 proposals, 0 skipped. Of the edited plan: 3 scaffold stubs, 1 pattern starter spec,
  **0 proposals, 1 skipped** (the rejected action and its reason are in
  the apply manifest). All files have `satisfies_gate: false`.
* The generated starter spec for `cross-tenant-object-auth` has EXAMPLE VALUES and a banner. It is not
  applied automatically; a person edits it for the service's routes and runs `rr pattern apply`.
* The report (`rr report --standard owasp-api-top10 --plan`) held the plan baseline hash
  and never the word "compliant".

## Not done

Applying the pattern to that service's real routes and wiring its fixtures was not done: the checkout
was read-only, and a wired pattern needs the service's test harness. The pattern pack's tests were run
against a fake service in riskrated's own suite (`tests/patterns/`), not against that service.
