---
type: threat-model
title: Library threat model
description: Threats against the assurance library itself (W1 to W11 plus library-specific threats), with attacker, goal, attack path, control, delivering phase, residual risk, and a defended/partial/not-defended matrix across the three waiver enforcement modes.
tags: [assurance, threat-model, security, trust, waivers, supply-chain]
timestamp: 2026-10-11
---

# Library threat model

Scope: threats to the library as a verification tool, not to the projects it verifies. A successful attack here means a gate reports green when it should not (a false green), or a human-only control is exercised by something that is not a human. Delivered by the phases named per row; the waiver and trust controls are specified in `03-waivers-and-trust.md`. Findings behind this model are in `99-red-team-review.md`.

## 1. Assumptions

1. AI coding agents act with the human owner's git identity, GitHub token and local shell. Authorship, commit identity and a valid token prove nothing about whether a human acted.
2. The owner's hardware security key and the offline trust-root key are not reachable by an agent without a physical touch (assumption to be confirmed by spike T1 in phase 3; until confirmed it is stated here as an assumption, not a fact).
3. The protected base branch has required reviews and force-push disabled. Where this is not true, the matrix below degrades and the report says so.
4. The program is currently single-owner. Controls that need two people (`min_signers` 2, N-of-M custody) cannot be satisfied today; the residual risk is reported, not hidden.

## 2. Threats

Format: attacker, goal, attack path, control, phase, residual risk.

### 2.1 Waiver and trust threats (W1 to W11)

| ID | Attacker and goal | Attack path | Control | Phase | Residual risk |
|---|---|---|---|---|---|
| W1 | Agent with shell and credentials; create or extend a waiver | Writes a waiver file and commits it, or approves its own PR as the user | Signature with an allowlisted hardware-backed key (user presence and verification required); agent cannot supply the touch; branch-protection check as audit evidence only | 3 | Software-key policy lowers this to partial; a user who touches a prompt an agent triggered (social engineering) |
| W2 | Agent with a signing key reachable without user presence; sign a waiver | Software key on disk, unlocked ssh-agent, or an `sk-` key created with no-touch-required | Own parser requires UP and UV flag bits; reject no-touch-required and software-labeled `sk-` keys; policy printed in report | 3 (T1 gate) | Depends on T1 confirming flag verification; remains a hardware trust assumption |
| W3 | Former or compromised signer; keep influence after revocation | Backdates `created_at`; rewrites history so the earliest containing commit looks old; pre-signs waivers | Trusted timestamp from host-side facts (PR `merged_at` or first-parent merge, force-push disabled); revocation with effective-from; independent timestamp spike | 3 | Until the independent timestamp lands, trust rests on the host; host compromise defeats it |
| W4 | Anyone with repo write; alter a waiver or the allowlist after signing | Edits reason, expiry, scope; swaps fields between duplicate keys; changes the allowlist | Signature covers canonical bytes including `schema_version` and `kind`; strict parsing rejects duplicates, unknown fields, non-integers; consumer uses the verifier's parsed object; allowlist changes need a signed class and are read from the base branch | 3 | Parser differences in a downstream consumer that re-parses (documented as forbidden) |
| W5 | Network attacker or compromised host; roll back or suppress the revocation list | Serves an old list; empty CI cache accepts any serial; manipulates local clock around `valid_until` | Root signature; root-signed minimum serial pinned out of band; trusted time source; fail closed on unreachable or stale; immutable `revocation_source` | 3 | Up to `max_staleness` (default 24h) exposure after compromise; stated in the report |
| W6 | Developer; waiver outlives the code it justified | Refactor makes the "impossible" condition possible | Record bound to `decision_source_hash`; drift scan invalidates; 12-month expiry; `never-true` needs analysis ref and reachability argument | 2, 3 | A decision refactored without changing its normalized hash |
| W7 | Anyone; replay a signed artifact elsewhere | Copies a valid waiver to another decision, repo or artifact kind | Repo, decision and condition inside signed bytes; distinct namespace per artifact kind; verifier passes expected namespace; trust-root key never a waiver signer | 3 | None known beyond W4 residual |
| W8 | Agent or contributor; change policy and trust inputs in the PR under test | Sets `waiver_enforcement=crypto`, `require_hardware_key=false`, own trust-root pin, own allowlist entry, own `revocation_source` | Policy, allowlist, trust-root fingerprint, minimum serial, plugin hashes and the gate workflow read from the protected base branch or out-of-band pin; any PR touching those paths fails until root-signed or allowlisted-signer approval verifies; report fails if effective mode is weaker than base-branch mode | 1b (baseline), 3 | Compromise of the base branch itself or of the out-of-band pin store |
| W9 | Agent or contributor; weaken the gate with no waiver | Lowers likelihood or impact, flips `status` to `covered`, raises a band threshold, removes a row, deletes a pack rule, lowers a recall floor, sets `mutation=off`, weakens the criterion or scope, edits the lockfile | Control baseline compared against the protected base branch; loosening classified and needs a change record (unsigned human approval in 1b, signed in 3); floors ratchet up only; baseline deltas at the top of every report; impact tier cannot be lowered by likelihood edits (scoring v2) | 1b, 3 | Between 1b and 3, loosening approval is unsigned and rests on branch protection (labeled in the report) |
| W10 | Outside contributor; malicious fork PR | PR changes tests, plugins or workflow; abuses `pull_request_target` to run PR code with secrets; spoofs a required check name | Gate workflow loaded from the base branch; fork PR code never gets secrets; required status check pinned by workflow identity; plugin and layer commands under allowlist hashes | 1b, 3 | Misconfiguration of the consumer's repository settings (checked by the audit verifier, not fixable by the library) |
| W11 | Compromised CI runner or host; report a false pass | Tampers with the runner, the installed package, the evidence store or the report | Hash-pinned install verified outside PR control; evidence bound to SHA, config and hook version; report attestation (signed in 3) published to write-once storage; independent oracle corpus run on a separate runner periodically | 1b, 3, plus the oracle in 07 | A fully compromised runner can fabricate a consistent run; detection relies on the independent runner and attestation comparison |

### 2.2 Library-specific threats

| ID | Attacker and goal | Attack path | Control | Phase | Residual risk |
|---|---|---|---|---|---|
| L1 | Anyone who can edit config or plugins; run attacker code inside the gate | A layer `command` prints a passing scenario list; a local plugin or entry point emits fabricated results or edits state | Config commands, plugins and entry points treated as code under the base-branch rule; allowlist by hash; test commands run out of process with recorded hashes; minimal environment (isolated interpreter flags, cleared `PYTHONPATH`, no `sitecustomize`) | 1b, 3 | A legitimately allowlisted but malicious plugin |
| L2 | Anyone who can alter the tracer; forge or hide traces | The import hook is a privileged position in every test run; writes fake traces, or swallows probe exceptions | Hook version hash-bound into evidence; traces bound to run and node ID; reverse-direction seeded faults (duplicated, reordered, contaminated, forged traces must not create pairs); uninstrumented pass/fail run required and must match | 4 | A hook compromise before binding is established; relies on the supply-chain controls |
| L3 | Upstream or typosquat actor; compromise via dependencies | Malicious or vulnerable dependency update; lockfile edited | Dependencies hash-pinned; lockfile changes are a controlled change class; SBOM per release; scheduled pin refresh with review; vulnerability-response SLA | 1a, 1b | Zero-day in a pinned dependency before refresh |
| L4 | Upstream grammar or build chain; compromise via tree-sitter grammars | Grammar commit altered; native code built differently on different machines; parse bugs hide decisions | Grammars pinned by commit and hash; reproducible builds with recorded hashes; grammar quality gate (parse failure rate on corpora; unparseable in-scope file fails closed); grammar change is a controlled class | 2 | Subtle mis-parse that preserves the parse tree shape but changes meaning |
| L5 | Anyone positioned between consumer and package source; install provenance | Private repo install via token; substituted package; mutable tag | Hash-pinned install in consumers, verified outside the PR's control; signed releases; version pinned by hash in config; fork right documented | 1a, 1b | Token theft grants read access to the private source |
| L6 | Agent or contributor; hide a finding with a suppression comment | Adds a suppression to a HIGH candidate, or lowers the suggested score by renaming symbols | Suppressions hash-bound to span and pack version; HIGH and above need a signed `discovery-suppression`; suppression count reported and gated (rising count fails without signed approval) | 5 (needs 3 for HIGH) | LOW-score suppressions rely on ordinary review until the count gate triggers |
| L7 | Anyone; forge or reuse a report as evidence | Hand-edits a report; reuses a `--skip-tests` or stale report; generates a fail-open report | `--skip-tests` reports marked non-evidential and refused in CI; missing run record fails in CI; report carries digest, SHA, CI run ID, tool version; attestation to write-once storage (signed in 3); determinism definition and double-run test | 1b, 3 | An auditor who does not verify the attestation |
| L8 | Author of scanned code or of standards text; prompt injection into the LLM layer | Code or fixtures contain instructions to dismiss a hazard or alter pack output; poisoned fixture or reference URL in a pack brief | Model gets no tools, no file or network access, fixed output schema; output validated and never executed; no candidate dismissed on model verdict alone; random audit sample of model-rejected candidates; human-written or independently sourced fixtures; pack PR diff review with model output labeled | 6 | Subtle degradation of detection that passes fixtures (mitigated by held-out corpus and audit sample) |
| L9 | Anyone observing egress or logs; source code or secrets leave the machine | Overbroad `allow_paths`; weak scrubber; committed LLM logs | Default deny; `allow_paths` under control baseline; path denylist (keys, env, `.git`) overrides it; scrubber plus dry-run; in-tenant endpoint option; `llm-log` gitignored by default with retention and access rules; data-classification check | 6 | Proprietary logic that no scrubber recognizes; hence the classification check and opt-in per project |

## 3. Status matrix across enforcement modes

Statuses: **D** defended, **P** partially defended (residual risk stated above), **N** not defended, **n/a** control not applicable in that mode. Modes: **layered**, **crypto**, **branch-protection** (as defined in `03-waivers-and-trust.md` section 4.7). "Same" means the threat is independent of the waiver enforcement mode. All "D" entries assume the stated assumptions in section 1 and phase 3's T1 confirming flag verification. Where a project lowers `require_hardware_key`, W1, W2 and W11 move down one level.

| Threat | layered | crypto | branch-protection | Note |
|---|---|---|---|---|
| W1 agent creates or extends a waiver | D | D | N | Branch-protection mode accepts approval made with the agent-held token |
| W2 signing without user presence | D | D | n/a | No signature in this mode, so W1's N covers it |
| W3 revoked or compromised signer backdates | D | D | P | No key revocation list in this mode; relies on removing the reviewer and the host merge time |
| W4 alteration after signing | D | D | P | No integrity binding; review is the only check |
| W5 revocation rollback | D | D | n/a | No revocation list in this mode |
| W6 waiver outlives code | D | D | D | Source-hash binding is verified by the tool in all modes |
| W7 replay across decision, repo, kind | D | D | P | Repo and decision binding present; no namespace separation without signatures |
| W8 policy and trust-input tampering | D | D | P | Base-branch reads and branch protection are the only control |
| W9 register, baseline, pack tampering | D | D | P | Unsigned approval, same limit as W1 |
| W10 malicious fork PR | D | D | P | Depends on repository settings the audit verifier checks but cannot enforce |
| W11 compromised runner or host | P | P | N | Independent runner and attestation comparison reduce but do not remove |
| L1 config, plugin, command as code | Same: P | | | Hash allowlist and out-of-process execution; allowlisted malicious plugin remains |
| L2 import hook privileged position | Same: P | | | Binding and reverse-direction seeded faults; hook compromise relies on supply chain |
| L3 dependency supply chain | Same: P | | | |
| L4 grammar supply chain | Same: P | | | |
| L5 install provenance | Same: P | | | |
| L6 suppression comments | D for HIGH and above (needs signature); P below | | N for HIGH in branch-protection | Signed suppression is unavailable in branch-protection mode |
| L7 report forgery | Same: P | | | Defended only for a verifier that checks the attestation |
| L8 LLM prompt injection | Same: P | | | Mode independent; layer 6 is outside every gate path |
| L9 LLM egress | Same: P | | | Opt-in per project |

Reading the matrix: no mode defends everything. `layered` is the recommended default and the only one that defends W1 to W10. `branch-protection` is offered for owners who prefer it and is reported as the weakest.

## 4. Residual risk register (carried into the report)

1. Trust-root custody is single-owner today (`min_signers` and N-of-M unmet) until a second human exists (O8).
2. Revocation exposure window up to `max_staleness`.
3. Independent timestamp pending spike; host trust is the interim.
4. Between phase 1b and phase 3, baseline loosening approval is unsigned.
5. A compromised runner can fabricate a consistent run; independent-runner and attestation comparison reduce but do not eliminate it.
6. Discovery gives no completeness claim and LLM output can degrade detection quietly; both bounded by audit samples and held-out corpora.
7. The reviews behind this model were AI-played roles; real practitioner review is required before any external compliance claim (O9).
