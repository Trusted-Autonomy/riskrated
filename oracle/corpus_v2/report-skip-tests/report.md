# Assurance Case

**NON-EVIDENTIAL (GENERATED WITH --SKIP-TESTS; NOTHING WAS RE-RUN)**

*Assurance case, schema provisional v1. This report is an aid for an auditor: it states what was
checked, by which gate, against which evidence, and what it does not cover. It is not a
compliance statement and does not certify or qualify anything.*

## Document control

| Field | Value |
| --- | --- |
| Project | Corpus |
| Report version | 1.0.0 |
| Generator | `rr assurance` 0.1.0a2 |
| Register | `register.yaml` |
| Register SHA-256 | `b1c6ae4eddfcd8d02c5cf17db243a9be561b318706ab3709a27b9588b906d102` |
| Config SHA-256 | `bf047d4f1458150782b4fa82d28fff1eee8e4df47653dd732932a7701c009804` |
| Control baseline SHA-256 | `067220458bb8baf703349b0e08ddc8731a41d299c504f0c4c32f82ad653081d2` |
| Baseline check | NOT EVALUATED (no base baseline supplied) |
| Source commit | `unknown` |
| Working-tree fingerprint | `unknown` |
| Scoring model | impact-led-v2 |
| Method-table profile | custom |
| Adoption stage | enforce |
| Evidence status | NON-EVIDENTIAL (generated with --skip-tests; nothing was re-run) |
| Verdict | NOT SUPPORTED |

## 1. Control-baseline changes since the base

**No base baseline was supplied, so no baseline deltas were evaluated.** Nothing in this report shows whether any control was loosened since the protected base. Pass `--base FILE` or `--base-ref REF`.

## 2. Top-level claim

Claim: for the register `register.yaml` (SHA-256 above), every row required to carry evidence by profile `custom` under scoring model `impact-led-v2` carries it (2 row(s), 2 met), and the gates in section 4 found no unaccepted finding.

Verdict: **NOT SUPPORTED**. The verdict is SUPPORTED only if every gate passed (after the ratchet, if any), the baseline check passed (when a base was supplied) and no layer run failed. Layer status: layer run status: not evaluated (--skip-tests).

## 3. Argument and evidence

### FIN-01 -- tier CRITICAL, score 25

- Risk: corpus risk FIN-01
- Register status: `covered`; rated by rater-one on 2026-10-01
- Claim: every required (HR) method for tier CRITICAL in profile `custom` is met.
- Argument and evidence:
  - requirement_tests (HR): met; requirement(s) with tests: REQ-1
  - verification_tests (HR): met; cites verification (pytest:) evidence
  - validation_scenarios (HR): met; cites validation (functional:) evidence
- Cited evidence:
  - verification (pytest:): `server/tests/test_alpha.py::test_one`
  - validation (functional:): `scenario_a`
- Result: met

### FIN-02 -- tier HIGH, score 12

- Risk: corpus risk FIN-02
- Register status: `partial`; rated by rater-one on 2026-10-01
- Claim: every required (HR) method for tier HIGH in profile `custom` is met.
- Argument and evidence:
  - requirement_tests (HR): met; requirement(s) with tests: REQ-2
  - verification_tests (HR): met; cites verification (pytest:) evidence
  - validation_scenarios (HR): met; cites validation (functional:) evidence
- Cited evidence:
  - verification (pytest:): `server/tests/test_alpha.py::test_two`
  - validation (functional:): `scenario_a`
- Result: met

## 4. Gate results

- `coverage`: **PASS**
- `trace`: **PASS**
- `scoring`: **PASS**
- `profile`: **PASS**
  - note: recommended (R), not gated: verification_tests at LOW: 1 row(s) short (LOW-01)
  - note: recommended (R), not gated: requirement_tests at MEDIUM: 1 row(s) short (AUD-01)
  - note: recommended (R), not gated: validation_scenarios at MEDIUM: 1 row(s) short (AUD-01)
  - note: recommended (R), not gated: verification_tests at MEDIUM: 1 row(s) short (AUD-01)
  - note: methods with no checker yet (structural coverage tracing, mutation, review independence, fault injection) are listed as recommended and are not verified
- `requirements`: **FAIL**
  - finding: REQ-1: none of its linked tests is in a layer whose recorded run passed (layer status: verification=unknown)
  - finding: REQ-2: none of its linked tests is in a layer whose recorded run passed (layer status: verification=unknown)
- `req-links`: **PASS**
  - note: 2 scoped decision(s) checked

## 5. Assumptions

- The risk ratings and tiers are as recorded by the named raters; this tool derives tiers from them but cannot judge them.
- The requirements file, the decisions lockfile and the register are complete for the target's scope; a risk nobody wrote down is not detected.
- Layer status comes from running each layer once, at one commit; a flaky suite can change it.
- The baseline approval is a human review of the change record on a protected branch; it is unsigned.
- No base baseline was supplied; control loosening was NOT checked.

## 6. Out of scope (nothing here is claimed)

- Regulatory submission, compliance, certification, or tool qualification.
- Whether the risk ratings are right: they are recorded by the named rater(s); a second independent rater is the check (`rr score compare`).
- Whether the cited tests are good tests: presence, resolution and a passing layer are checked, adequacy is not.
- Per-test pass results: the run record holds one status per layer (phase 4 adds traces).
- Structural coverage measurement, mutation testing, review independence and fault injection: profile cells for them are listed, not verified.
- Anything outside the target's own repository and anything the register does not list.

## 7. Residual risk

- FIN-02 (tier HIGH): register status `partial`
- 2 row(s) are below the gating threshold and carry no required evidence claim in this report.
- layer `validation` is a manifest layer: its scenarios are listed and checked for existence, never executed, so a green result says nothing about them having run
- open finding (requirements): REQ-1: none of its linked tests is in a layer whose recorded run passed (layer status: verification=unknown)
- open finding (requirements): REQ-2: none of its linked tests is in a layer whose recorded run passed (layer status: verification=unknown)
- profile: methods with no checker yet (structural coverage tracing, mutation, review independence, fault injection) are listed as recommended and are not verified

## 8. Waivers and accepted findings

Time-bounded waivers and risk acceptances are phase 3 and are not implemented; no waiver is in effect.

## 9. Key risk indicators (point in time, no trend)

- Rows: 4 (CRITICAL 1, HIGH 1, MEDIUM 1, LOW 1)
- Rows with a required-evidence claim: 2; met: 2; unmet: 0
- Rows with no recorded rater: 0
- Accepted findings in the ratchet: 0

<!-- rr:attestation:begin -->
## Attestation (UNSIGNED)

The digest covers every byte of this document before the attestation marker. There is no signature: signing and write-once storage are not implemented.

```
digest_sha256: 5bc8575bf86d31bcc8a5440a24614cf87c62f5378e3b89d027ce5e84f07dd2aa
signature: none
```
<!-- rr:attestation:end -->

<!-- rr:run-evidence:begin -->
## Run evidence (not part of the digest)

- Generated at: 2026-12-21T17:36:06Z
- Git commit: unknown
- CI detected: no
- Layers: NOT RUN (--skip-tests)
<!-- rr:run-evidence:end -->
