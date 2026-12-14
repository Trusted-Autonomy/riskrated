# {{ doc_title }}

{{ status_banner }}

*Assurance case, schema provisional v1. This report is an aid for an auditor: it states what was
checked, by which gate, against which evidence, and what it does not cover. It is not a
compliance statement and does not certify or qualify anything.*

## Document control

| Field | Value |
| --- | --- |
| Project | {{ project_name }} |
| Report version | {{ report_version }} |
| Generator | `rr assurance` {{ tool_version }} |
| Register | `{{ register_path }}` |
| Register SHA-256 | `{{ register_sha256 }}` |
| Config SHA-256 | `{{ config_sha256 }}` |
| Control baseline SHA-256 | `{{ baseline_sha256 }}` |
| Baseline check | {{ baseline_evaluation }} |
| Source commit | `{{ source_commit }}` |
| Working-tree fingerprint | `{{ tree_sha256 }}` |
| Scoring model | {{ scoring_model }} |
| Method-table profile | {{ profile_name }} |
| Adoption stage | {{ stage }} |
| Evidence status | {{ evidence_status }} |
| Verdict | {{ verdict }} |

## 1. Control-baseline changes since the base

{{ baseline_deltas }}

## 2. Top-level claim

{{ top_claim }}

## 3. Argument and evidence

{{ claims }}

## 4. Gate results

{{ gate_results }}

## 5. Assumptions

{{ assumptions }}

## 6. Out of scope (nothing here is claimed)

{{ out_of_scope }}

## 7. Residual risk

{{ residual_risk }}

## 8. Waivers and accepted findings

{{ waivers }}

## 9. Key risk indicators (point in time, no trend)

{{ kris }}
