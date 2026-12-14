---
type: plan
title: Phase 3 - Waivers and trust
description: Human-only signed waivers, risk acceptances and controlled baseline changes, with configurable enforcement layers, trust inputs read only from the protected base branch, central key revocation, and a unified break-glass.
tags: [assurance, waivers, signing, revocation, trust, break-glass, phase-3]
timestamp: 2026-10-11
---

# Phase 3: Waivers and trust

Revised after the red team (`99-red-team-review.md`, themes T1, T2, T9). The library-level threat model is `08-library-threat-model.md`; this plan delivers the controls for W1 to W11 listed there.

## 1. Goal and why now

MC/DC sometimes demands a vector for a condition that genuinely cannot occur. Someone must be able to say so, and **only a human may say so**. The same trust machinery also has to protect the gate's own settings: a lowered score, a weaker criterion, a removed pack rule or a downgraded enforcement mode must be as hard to forge as a waiver. This phase builds those controls, makes them revocable from a central authority, and gives them one audited emergency path.

The threat is concrete: agents in this ecosystem commit and push under the user's git identity and credentials, so commit authorship and GitHub identity cannot distinguish a human from an agent. The control must rest on something an agent cannot produce, and the verifier must not take its trust inputs from the code under test.

## 2. Scope and non-goals

In scope: signing and verification, signer allowlist, signed record kinds (waiver, risk acceptance, discovery suppression, baseline change, mode change, break-glass), trust inputs from the base branch, three enforcement modes, host-side timestamps, central revocation, unified break-glass, trust-root ceremony, `min_signers` policy, the upgrade of the Phase 1b control baseline from unsigned approval to signed approval, CLI, report output.

Not in scope: how waivers change the MC/DC gate result (phase 4 consumes them), identity proofing of the humans themselves, an enterprise key management service.

## 3. Threats (summary; full model in 08)

| ID | Attacker | Goal |
|---|---|---|
| W1 | AI agent with shell and repo credentials | Create or extend a waiver |
| W2 | AI agent with a signing key reachable without user presence | Sign a waiver |
| W3 | Former or compromised human signer | Keep influence after offboarding or key theft (backdating) |
| W4 | Anyone with repo write access | Alter a waiver or the allowlist after signing |
| W5 | Network attacker or compromised host | Suppress or roll back the revocation list |
| W6 | Developer | Make a waiver outlive the code it justified |
| W7 | Anyone | Replay a waiver on another decision or repo, or across artifact kinds |
| W8 | Agent or contributor | Change policy and trust inputs in the PR under test (mode, allowlist, trust-root pin, revocation source) |
| W9 | Agent or contributor | Lower scores, bands, profile, criterion, scope, floors, or remove rows and pack rules, with no waiver involved |
| W10 | Outside contributor | Malicious fork PR that runs or influences the gate |
| W11 | Compromised CI runner or host | Report a false pass |

## 4. Design

### 4.1 Design gate

**T1 is a design gate for the entire phase.** Nothing in this section about signature flags, timestamps or independent time sources is asserted until T1 reports. If T1 shows that required flags cannot be verified with acceptable tooling, the phase is re-planned before any other task starts.

### 4.2 Trust inputs come from outside the code under test (W8, W10)

The verifier reads these **only** from the protected base branch or an out-of-band pin, never from the PR head:

- `waiver_enforcement`, `require_hardware_key`, `min_signers`, `max_staleness`, `revocation_source`
- the signer allowlist
- the trust-root public key **fingerprint**, pinned out of band (CI organization secret or protected ruleset) and compared by the verifier
- the minimum revocation serial (root-signed, see 4.8)
- plugins and entry-point allowlist hashes
- the gate workflow itself

The gate runs only in a protected workflow whose command line is fixed and which is loaded from the base branch (never the PR head, and no `pull_request_target` checkout of PR code with secrets). Any PR that touches a path in this list fails the gate until a root-signed or allowlisted-signer approval of the change verifies against the out-of-band pin.

### 4.3 Signed record kinds and namespaces (W4, W7)

Every signed artifact kind has its own SSH signature namespace; the verifier passes the expected namespace explicitly and rejects any other:

| Kind | Namespace | Purpose |
|---|---|---|
| `mcdc-condition` waiver | `riskrated-waiver@v1` | Condition cannot occur in real use |
| `risk-acceptance` | `riskrated-acceptance@v1` | Owner accepts a residual risk with expiry |
| `discovery-suppression` | `riskrated-suppression@v1` | Suppress a HIGH or CRITICAL discovery candidate (phase 5) |
| `baseline-change` | `riskrated-baseline@v1` | Loosening of a control baseline item (phase 1b) |
| `mode-change` | `riskrated-mode@v1` | Enforcement mode or hardware-key policy change |
| `revocation-list` | `riskrated-revocation@v1` | Central revocation list (trust-root key only) |
| `break-glass` | `riskrated-breakglass@v1` | Emergency override (trust-root key only) |

The **trust-root key never signs waivers, acceptances, suppressions or baseline changes**, and the verifier enforces it. The signer is identified by the **allowlist entry that verifies the signature**, never by the `signer_key_fp` field inside the record; a mismatch between that field and the verifying key is a failure.

### 4.4 Record format and strict parsing (W4)

Records are canonical JSON (RFC 8785 canonicalization) with `schema_version`, `kind`, `repo`, and kind-specific fields. For a waiver: `decision_id, condition_id, claim` (`never-true` or `never-false`), `analysis_ref`, `reachability_argument`, `rationale, evidence_links[], decision_source_hash, requested_by, created_at, expires_at`, plus `approvals[]` (signer key, signature). Rules:

- `schema_version` and `kind` are inside the signed bytes.
- The parser **rejects duplicate keys, unknown fields and non-integer numbers**; integers must fit the safe range.
- The verifier signs and verifies the canonical bytes; the consumer must use the **same parsed object** the verifier used, never a second parse of the file.
- `rationale` and `evidence_links[]` must be non-empty for every kind. A `never-true` or `never-false` waiver must cite an `analysis_ref` and a `reachability_argument` (a defensive-code justification or a reachability analysis); it is dead or deactivated code analysis in all but name and is treated as such.
- Fuzz vectors (T2) cover duplicate keys, unicode normalization, number edge cases, key order, whitespace, truncation and wrong-namespace replays.

### 4.5 Signing (W2, W1)

SSH signatures. The preferred key type is FIDO2 `sk-ssh-ed25519` with verify-required, so every signature needs a physical touch and PIN. **The verifier parses the SSH signature blob and the security-key flags byte itself** and requires **both the user-presence and user-verification bits**; keys created with no-touch-required, or without verify-required, are rejected. The plan states which part comes from `ssh-keygen` (signature creation and base cryptographic verification, if T1 confirms they are exposed adequately) and which from our own parser (flags, namespace, key type, allowlist match). Plain software keys are accepted only when the project explicitly lowers `require_hardware_key`, and the report prints that downgrade at the top. The interactive-only TTY guard on `waiver sign` is kept as a courtesy but is **not a control** and is not in the exit criteria; the hardware touch is the control.

### 4.6 Signer allowlist and `min_signers` (W1, LIB-24)

`riskrated/trust/allowed_signers` holds human ID, key fingerprint, role, valid-from and a key-type attestation note. Changes need a `mode-change`-class signature and are read from the base branch.

`min_signers` is a policy: **2 distinct allowlisted signers for HIGH and CRITICAL rows**, 1 for lower. Records separate `requested_by` from `approvals[]`; the requester cannot be the sole approver. In a single-owner program this cannot be met: the policy still ships, and while `min_signers` is effectively 1 for HIGH or CRITICAL rows the report prints the residual risk in a banner at the top and counts it as a KRI. It never silently passes as if two people had signed.

### 4.7 Enforcement modes (W1 to W11)

`waiver_enforcement` is read from the base branch (4.2). Downgrading it is a `mode-change` record.

| Mode | A record is valid when | Honest limit |
|---|---|---|
| `layered` (default) | valid signature, allowlisted, not revoked, timestamp rule met, **and** the branch-protection audit check passes | Most setup; strongest |
| `crypto` | valid signature, allowlisted, not revoked, timestamp rule met | Trusts key hygiene and the hardware policy alone |
| `branch-protection` | the change reached the protected branch through a PR with an approving review by a CODEOWNER who is not the author and not a bot, protections active | **Audit evidence, not a control against W1.** An agent holding the user's token can approve as the user. Weakest; offered because owners asked for configurability |

The mode in force is printed in every report. The report **fails** (it does not merely print) when the effective mode is weaker than the mode recorded on the base branch.

### 4.8 Timestamps and revocation (W3, W5)

**Trusted timestamp (W3).** A record's own `created_at` is attacker-controlled and ignored for trust. The timestamp used is a **host-side fact**: the time the PR containing the exact record bytes was merged (host API `merged_at`), or the first-parent merge commit on a protected branch where force-push is disabled and verified. Author and committer dates are never used. Squash, rebase and amend are tested explicitly (T5). An **independent timestamp** (a root-countersigned log, or an RFC 3161-style token) is evaluated in a spike (T6); until it lands, the residual risk is documented.

**Revocation list (RL).** Signed by the offline trust root, with a monotonically increasing `serial`, entries `{key_fp, effective_from, reason_code, issued_at}`, and `valid_until`. A record signed by a revoked key is invalid if its trusted timestamp is at or after `effective_from`. Offboarding sets `effective_from` to the last day; suspected compromise sets it to the epoch, invalidating everything that key ever signed until a different human re-signs.

**Fetch rules.**
- CI verifies the root signature and rejects a `serial` below the **root-signed minimum serial pinned out of band** (this closes the empty-cache rollback case) and below the cached serial.
- `valid_until` is checked against a **trusted time source** in addition to the local clock; a disagreement beyond tolerance fails closed.
- `revocation_source` is immutable per 4.2.
- Unreachable or stale beyond `max_staleness` (default 24 hours) fails closed with the distinct **unavailable** exit code (4.11).
- **Residual risk, documented:** after a compromise there is up to `max_staleness` during which a revoked key can still verify in a runner holding a fresh-enough cached list. The window is a project-set trade-off and appears in the report.

### 4.9 Auto-invalidation and expiry (W6)

A record bound to a decision is invalid if the drift scan reports its `decision_source_hash` changed. Default maximum lifetime is 12 months, configurable; expired records are invalid; risk acceptances fail the gate on expiry and need recertification.

### 4.10 Risk acceptance and discovery suppression

**Risk acceptance** (`risk-acceptance`): owner, approver, compensating control, expiry, recertification date, required for rows whose status is `partial`, `unmitigated` or `time-bomb` at HIGH or above. **Discovery suppression** (`discovery-suppression`): binds to the candidate span hash and pack version; required to suppress a candidate whose suggested score is HIGH or above; a rising suppression count without a signed approval fails the gate (phase 5 consumes this).

### 4.11 Break-glass: one mechanism, one audit trail

A single emergency path covers two situations: recovery from a key compromise, and an outage of the revocation host or the GitHub API that blocks an urgent fix. It is a **`break-glass` record signed by the trust-root key**, **dual-approved when two approvers exist**, **time-boxed** (short expiry, default 24 hours), publicly logged, shown as a **banner at the top of every report** while active, **counted as a KRI**, and followed by a **mandatory post-hoc review** whose absence fails the gate once the box expires. Outages without a break-glass record fail closed with a distinct exit code: **0 pass, 1 gate failure, 2 configuration error (phase 1 contract), 3 dependency unavailable** (revocation host, host API, time source), so CI can tell "denied" from "could not check".

### 4.12 Trust root: custody and ceremony

The trust-root key is **offline hardware, never on a machine an agent can reach**, with documented custody, rotation and succession. A **bootstrap ceremony** defines the first allowlist, the first out-of-band pin, the first revocation list and the first minimum serial, each recorded. When N-of-M custody is not achievable (single owner), the runbook states the residual risk and the named recovery path. **Open item O5 (custody and hosting) blocks the design freeze of this phase.**

### 4.13 Baseline signing upgrade (W9)

The Phase 1b control baseline (bands, profile, scoring model, pack pins, floors, criterion, scope, lockfile, allowlist, trust-root pin identifier, enforcement mode, mutation setting) was approved there by protected-branch human review, labeled unsigned. This phase upgrades the approval of **loosening** changes to a signed `baseline-change` record. Tightening changes stay normal review. Report attestations (phase 1b) become signed here.

### 4.14 Branch-protection verification

The `layered` and `branch-protection` checks use the GitHub API with a **read-only token that is not the agent's**. They verify required reviews, stale-review dismissal, no admin bypass, force-push disabled, CODEOWNERS on trust paths, and the reviewing CODEOWNER is neither author nor bot. Verdicts are **cached by commit SHA**; rate limits and 5xx responses retry then return exit code 3. This check is documented as audit evidence and as a prerequisite for host-side timestamps, **not** as a defense against W1.

## 5. Interfaces produced

CLI: `rr waiver new|sign|verify|list|expire`, `rr accept new|sign|verify`, `rr trust show|check`, `rr trust revoke` and `rr trust break-glass` (trust-root tool, separate command and key), `rr check waivers|baseline-signatures`.
Files: `riskrated/trust/allowed_signers`, `riskrated/waivers/*.json`, `riskrated/acceptances/*.json`, `riskrated/trust/revocations.json` (cached copy). Config (read from base branch): `waiver_enforcement`, `require_hardware_key`, `min_signers`, `max_staleness`, `revocation_source`, `timestamp_source`.
Out-of-band: trust-root fingerprint, minimum serial.
Exit codes extend phase 1: 3 = dependency unavailable.

## 6. Work breakdown

| Task | Description | Acceptance check |
|---|---|---|
| T1 | **Design gate spike.** Confirm what `ssh-keygen -Y sign/verify` exposes for security-key signatures; implement our own signature-blob and flags parser; decide library vs shelling out; test with real FIDO2 keys (O4) | Written decision; UP and UV both enforced; no-touch-required and software-labeled `sk-` forgeries rejected; phase re-planned if not achievable |
| T2 | Canonical JSON, strict parser, fuzz vectors | Duplicate keys, unknown fields, non-integers rejected; cross-implementation canonicalization vector; fuzz corpus passes |
| T3 | Sign and verify with namespaces per kind; verify against allowlist key; trust root never a waiver signer | Cross-namespace replay and record-fingerprint spoof rejected |
| T4 | Allowlist loader, trust inputs from base branch, out-of-band pin comparison, protected workflow recipe | PR that edits any trust input fails; PR-head config ignored |
| T5 | Host-side timestamps (PR `merged_at`, first-parent merge, force-push disabled verification) | Squash, rebase, amend and backdated-commit fixtures behave as specified |
| T6 | Spike: independent timestamp (countersigned log or RFC 3161-style token) | Decision recorded |
| T7 | Revocation list, root signing tool, verifier with minimum serial, trusted time, staleness | Rollback, empty-cache rollback, expiry, bad signature, clock skew and unreachable source each fail closed |
| T8 | Effective-from semantics (offboarding vs compromise) | Both fixtures behave as specified |
| T9 | Branch-protection audit verifier with read-only token and SHA cache | Fixture repos for pass and each failure; rate limit returns exit 3 |
| T10 | Policy object for three modes; report fails on mode weaker than base branch | Mode matrix test: 3 modes x W1 to W11 |
| T11 | `min_signers`, requester/approver split, residual-risk banner | Single-signer HIGH record passes only with banner and KRI count |
| T12 | Risk-acceptance and `discovery-suppression` kinds; expiry and recertification | Expired acceptance fails the gate |
| T13 | Baseline-change signed class and report attestation signing | Unsigned loosening fails once signing is configured |
| T14 | Unified break-glass record, banner, KRI, post-hoc review gate | Active record shows banner; missing review fails after expiry |
| T15 | Auto-invalidation on `source_hash` change; `analysis_ref` and `reachability_argument` required for never-true | Drift scan integration test |
| T16 | Report section: every active, expired, revoked, invalidated record, mode, policy flags, signer counts, break-glass state | Weakened policy shown at the top |
| T17 | Trust-root bootstrap ceremony, custody, rotation and succession runbooks; key onboarding and offboarding | Dry-run of the ceremony on a sandbox repo |
| T18 | Adversarial pass (section 7) and docs | Results logged as register rows |

## 7. Verification of this phase

Library risk rows seeded or updated:

| ID | Risk | Score |
|---|---|---|
| LIB-07 | Trust inputs read from the PR head | 25 |
| LIB-20 | Agent forges or extends a waiver, acceptance or baseline change | 25 |
| LIB-21 | Revoked key's records accepted (stale or rolled-back RL, backdating, clock) | 20 |
| LIB-22 | Waiver outlives the code it justified | 16 |
| LIB-23 | Policy or mode silently downgraded | 16 |
| LIB-24 | Single signer rubber-stamps, or sole key custodian is unavailable | 16 |

The record validator is a compound authorization decision and gets MC/DC from the phase 2 engine (supplementary only; the independent oracle per the tool qualification plan is a mutation corpus of forged records checked by a separate script). A dedicated **adversarial pass** attempts W1 to W11 against a sandbox repo, including an agent given the repo token and a shell, a malicious fork PR, and a revoked-key backdating attempt, and records outcomes.

## 8. Exit criteria

1. T1 reported and the design either confirmed or re-planned; O5 resolved before design freeze.
2. Attack matrix W1 to W11 x three modes (as in 08): each cell documented as defended, partially defended (residual risk stated) or not defended.
3. `layered` mode defends W1 to W11 in the sandbox adversarial pass, with the documented residual risks for W11 and the revocation window.
4. Revocation works end to end: compromise (epoch) and offboarding (date) fixtures; rollback, empty cache, clock skew and unreachable source fail closed with the right exit code.
5. Break-glass exercised end to end, including post-hoc review enforcement.
6. LIB-07, LIB-20 to LIB-24 have both evidence layers.

## 9. Risks and open questions

| # | Item | Notes |
|---|---|---|
| a | No hardware key available (O4) | Software-key mode works but is labeled weak in every report |
| b | Trust-root custody and hosting (O5) | Format and verifier are location-agnostic; **custody and bootstrap block the design freeze** |
| c | `branch-protection` mode cannot defend W1 when the agent holds the user's token | Documented; `layered` recommended; crypto layer closes it |
| d | Single-owner program cannot satisfy `min_signers` 2 or N-of-M custody | Residual risk printed in every report; second human needed (O8) |
| e | T1 may show the flag checks need custom code in each consumer | Decision recorded in T1; verifier ships as part of the library |
| f | Break-glass becomes a routine bypass | Short expiry, banner, KRI, post-hoc review, trend in KRI section |

## 10. Size and ordering

Size **L** (resized from M). T1 first and alone; nothing else starts until it reports. Then T2 to T6 in parallel, T7 to T10, then T11 to T16, T17 in parallel with T10 onward, T18 last. Rough estimate 6 to 10 agent-assisted person-weeks, stop rule at 1.5x the high end. Runs in parallel with phase 2 after the register schema freezes.
