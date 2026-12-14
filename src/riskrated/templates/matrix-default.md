# {{ project_name }} -- Requirements Traceability Matrix

## Document Control

| Field | Value |
|---|---|
| Report Version | {{ report_version }} |
| Report Type | Requirements -> Architecture -> Implementation -> Evidence matrix (an aid for auditors; not a compliance statement) |
| Run Timestamp (UTC) | {{ run_timestamp }} |
| Assessed Commit | `{{ assessed_commit }}` (branch `{{ branch }}`) |
| Working Tree State at Run Time | {{ tree_state }} |
| Source of Truth | `{{ register_path }}` |
| Generator | {{ generator }} |
| Tool Version | {{ tool_version }} |
| Git SHA | {{ git_sha }} |
| Config SHA-256 | {{ config_sha256 }} |
| Register SHA-256 | {{ register_sha256 }} |
| Evidence Status | {{ evidence_status }} |

## 1. How to read this matrix

Each row is one requirement, reframed from a risk description as "the system SHALL prevent X". The columns name the architecture area, the implementation, and the evidence cited per layer. A blank evidence cell renders as `*none*`; it is not hidden.

## 2. Coverage of this matrix itself

{{ matrix_self_coverage }}

### Traceability validation

{{ traceability_block }}

## 3. Matrix, by system architecture area

{{ matrix_sections }}
## 4. Sign-off

This matrix is generated evidence, not a substitute for human review.

| Role | Name | Date |
|---|---|---|
| Prepared by | | |
| Reviewed by | | |
