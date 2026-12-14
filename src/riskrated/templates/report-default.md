# {{ project_name }} -- {{ doc_title }}

## Document Control

| Field | Value |
|---|---|
| Report Version | {{ report_version }} |
| Report Type | Risk-register coverage {{ report_kind }} (an aid for auditors; not a compliance statement) |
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

## 1. Executive Summary

This report lists every risk in the register ({{ row_count }} rows) as of the commit above and maps each one to the test evidence it cites. {{ closed_count }} of {{ row_count }} risks have status `covered`. {{ gated_closed }} of {{ gated_count }} gated risks (score at or above the configured threshold) cite evidence in every required layer. The coverage gate checks that evidence is cited and that it exists; it does not judge whether the evidence is adequate.

**Risk count by severity band:**

| Band | Count |
|---|---|
{{ band_rows }}

**Risk count by status:**

| Status | Count |
|---|---|
{{ status_rows }}

## 2. Scope & Methodology

Scope: every row of the register named in Document Control.{{ scope_note_block }}

**Scoring:** Likelihood x Impact, banded CRITICAL (>=20) / HIGH (12-19) / MEDIUM (6-11) / LOW (<=5). Scores are recorded by people; the tool does not validate them.

**What this report does not establish:** that the register is complete, that the cited tests are adequate, or that the software is correct. It is generated evidence for a human reviewer, not a certification or a statement of compliance with any standard.

## 3. Test Run Evidence

### 3.1 Test suite

{{ pytest_evidence }}

### 3.2 Coverage gate

{{ coverage_evidence }}

### 3.3 Traceability validation

Does every `covering_tests` citation resolve to a test or scenario that exists right now, and which test files are cited by no risk (informational)?

{{ traceability_evidence }}

### 3.4 Scenario results (not re-run by this generator)

{{ functional_evidence }}

## 4. Detailed Findings Register

Every risk-register row, grouped by severity band (highest first), sorted by score descending within each band.

{{ findings }}

## 5. Sign-off

This report is generated evidence, not a substitute for human review. It should be read alongside `{{ register_path }}` (the authoritative source).

| Role | Name | Date |
|---|---|---|
| Prepared by | | |
| Reviewed by | | |
