# Test mapping (rr map)

> riskrated is an aid for software and operations auditors. These links are discovered, not asserted: a static link says a test appears to reach code, a dynamic link says lines ran during the test. Neither says the test checks the risk, and nothing here is a compliance, certification or regulatory statement. Proposed citations are not evidence.

Schema `rr-test-mapping` v1 (provisional). Discovered = static link >= `medium` or, when dynamic mapping ran, a passing test that executed lines of the row's implementation. Weak and heuristic links are counted separately and never as discovered.

## Inputs

- register `docs/validation/standards-plan-nist-ssdf-riskrated-dogfood/risk_register.yaml` sha256 `1cc673a6db2efdddab0a014b923008441bd651367e14b89c7439cd6058570b70`, 5 rows, gate score >= 12
- source roots: `src`; 0 routes indexed
- dynamic mapping: no

## Summary

| measure | value |
|---|---|
| tests_total | 781 |
| scenarios_total | 0 |
| tests_cited_by_a_row | 6 |
| test_files_total | 34 |
| test_files_cited_by_a_row | 3 |
| test_files_uncited | 31 |
| tests_static_link_ge_min | 44 |
| tests_static_link_ge_weak | 325 |
| tests_static_link_any_incl_heuristic | 325 |
| scenarios_static_link_ge_min | 0 |
| scenarios_static_link_ge_weak | 0 |
| tests_dynamic_link | 0 |
| tests_dynamic_state | {} |
| tests_discovered_any | 44 |
| tests_discovered_uncited | 39 |
| tests_unmapped | 456 |
| static_analysis_unavailable | 0 |
| rows_total | 5 |
| rows_gated | 4 |
| rows_zero_discovered | 1 |
| rows_zero_discovered_gated | 1 |
| rows_zero_links_any_kind | 1 |
| rows_no_mappable_implementation | 0 |
| citations_total | 6 |
| citations_dead | 0 |
| citation_verdicts | {"plausible-static": 5, "suspect-static": 1} |
| citations_suspect_dynamic | 0 |
| citations_suspect_static | 1 |
| promotion_candidate_tests | 33 |
| promotion_candidate_files | 4 |
| uncited_files_total | 34 |
| decisions_total | 0 |
| decisions_stale_or_unmappable | 0 |
| decisions_reached_static | 0 |
| decisions_reached_dynamic | 0 |
| proposals | 34 |

## Rows with zero discovered tests

These rows have no test that reaches their implementation by any trusted evidence. `cannot-assess` means the row lists no mappable Python implementation, which is a different problem from having no tests.

| row | score | gated | state | citations | implementation problems |
|---|---|---|---|---|---|
| PLAN-02 | 18 | gated | no links | 1 |  |

## Dead citations

None.

## Suspect citations

A live citation whose test shows no evidence of reaching the row's implementation. `suspect-dynamic`: the test passed in the mapping run and executed none of the row's lines. `suspect-static`: no static link, not verified dynamically. These are questions for a human, not findings of fault.

| row | score | citation | verdict |
|---|---|---|---|
| PLAN-02 | 18 | pytest:tests/plan/test_apply.py::test_the_register_config_and_project_are_never_written | suspect-static |

## Cited vs discovered (gated rows)

| row | score | cited tests | static | dynamic | cited and discovered | discovered, not cited | cited, not discovered |
|---|---|---|---|---|---|---|---|
| STD-01 | 20 | 2 | 18 | 0 | 2 | 16 | 0 |
| PLAN-01 | 18 | 2 | 18 | 0 | 2 | 16 | 0 |
| PLAN-02 | 18 | 1 | 0 | 0 | 0 | 0 | 1 |
| SCAF-01 | 14 | 0 | 2 | 0 | 0 | 2 | 0 |

## Layer-aware view (gated rows)

State per required layer: `cited-and-supported` (a cited test is confirmed), `cited-unsupported` (cited, but no evidence), `discovered-only` (evidence exists but no citation), `none`. Validation scenarios are mapped statically only.

| row | score | verification |
|---|---|---|
| STD-01 | 20 | cited-and-supported (cited 2, discovered 18) |
| PLAN-01 | 18 | cited-and-supported (cited 2, discovered 18) |
| PLAN-02 | 18 | cited-unsupported (cited 1, discovered 0) |
| SCAF-01 | 14 | discovered-only (cited 0, discovered 2) |

## Tests that reach gated rows but are cited by no row

Candidates to promote into the audit suite. `rr map --suggest` turns them into a reviewable patch; nothing is applied automatically.

| test | max score | rows |
|---|---|---|
| tests/standards/test_pack.py::test_a_clause_cannot_carry_two_dispositions_worth_of_fields | 20 | STD-01 |
| tests/standards/test_pack.py::test_a_paraphrase_that_reproduces_the_source_is_flagged | 20 | STD-01 |
| tests/standards/test_pack.py::test_compiled_clause_needs_a_required_mapping | 20 | STD-01 |
| tests/standards/test_pack.py::test_duplicate_clause_is_caught | 20 | STD-01 |
| tests/standards/test_pack.py::test_invented_clause_is_caught | 20 | STD-01 |
| tests/standards/test_pack.py::test_judgment_clause_needs_a_rubric | 20 | STD-01 |
| tests/standards/test_pack.py::test_out_of_scope_needs_a_reason_and_an_approver | 20 | STD-01 |
| tests/standards/test_pack.py::test_paraphrase_cap | 20 | STD-01 |
| tests/standards/test_pack.py::test_passages_fingerprint_check | 20 | STD-01 |
| tests/standards/test_pack.py::test_pending_approver_is_refused_outside_a_draft_pack | 20 | STD-01 |
| tests/standards/test_pack.py::test_require_approved_fails_on_the_draft_pack | 20 | STD-01 |
| tests/standards/test_pack.py::test_shipped_pack_is_listed_and_passes | 20 | STD-01 |
| tests/standards/test_pack.py::test_unknown_collector_and_params_fail | 20 | STD-01 |
| tests/standards/test_pack.py::test_unknown_disposition_fails | 20 | STD-01 |
| tests/standards/test_pack.py::test_unknown_keys_are_rejected | 20 | STD-01 |
| tests/plan/test_check.py::test_a_fresh_plan_passes | 18 | PLAN-01 |
| tests/plan/test_check.py::test_changed_disposition_fails | 18 | PLAN-01 |
| tests/plan/test_check.py::test_deleting_a_recommended_action_fails | 18 | PLAN-01 |
| tests/plan/test_check.py::test_duplicate_yaml_keys_are_an_error | 18 | PLAN-01 |
| tests/plan/test_check.py::test_duplicated_and_invented_clauses_fail | 18 | PLAN-01 |
| tests/plan/test_check.py::test_editing_a_tool_owned_action_field_needs_modified_and_a_reason | 18 | PLAN-01 |
| tests/plan/test_check.py::test_excluding_a_clause_needs_a_reason | 18 | PLAN-01 |
| tests/plan/test_check.py::test_modified_without_a_change_is_an_error | 18 | PLAN-01 |
| tests/plan/test_check.py::test_pack_hash_mismatch_fails | 18 | PLAN-01 |
| tests/plan/test_check.py::test_recomputing_the_evidence_hash_by_hand_is_still_caught | 18 | PLAN-01 |
| tests/plan/test_check.py::test_stale_config_or_register_is_a_warning_and_strict_is_an_error | 18 | PLAN-01 |
| tests/plan/test_check.py::test_status_notes_owner_and_constraints_are_free_to_edit | 18 | PLAN-01 |
| tests/plan/test_check.py::test_tampered_evidence_is_detected | 18 | PLAN-01 |
| tests/plan/test_check.py::test_the_record_names_the_edited_plan_hash | 18 | PLAN-01 |
| tests/plan/test_check.py::test_unknown_keys_enums_and_schema_version_fail_closed | 18 | PLAN-01 |
| tests/plan/test_check.py::test_user_added_actions | 18 | PLAN-01 |
| tests/decisions/test_lock_scope_scaffold.py::test_stub_detector_flags_unfilled_and_accepts_filled_tests | 14 | SCAF-01 |
| tests/plan/test_apply.py::test_every_scaffold_is_a_failing_stub_that_cannot_satisfy_a_gate | 14 | SCAF-01 |

## Unmapped tests

456 tests have no link of any trusted kind to any row.

- `tests/assurance/test_baseline.py::test_every_changed_component_is_classified_never_silently_dropped`
- `tests/assurance/test_baseline.py::test_parse_rejects_unknown_schema_version`
- `tests/assurance/test_calibration.py::test_kappa_basics`
- `tests/assurance/test_profile_requirements.py::test_legacy_profile_is_exactly_the_1a_coverage_gate`
- `tests/assurance/test_scoring.py::test_default_matrix_is_itself_valid`
- `tests/assurance/test_scoring.py::test_default_matrix_monotone_in_likelihood`
- `tests/assurance/test_scoring.py::test_impact_class_alone_decides_the_floor`
- `tests/assurance/test_scoring.py::test_likelihood_and_detectability_only_raise_by_at_most_one_tier`
- `tests/assurance/test_scoring.py::test_validator_rejects_matrices_that_break_the_rule[I1-cells1-more than one]`
- `tests/assurance/test_scoring.py::test_validator_rejects_matrices_that_break_the_rule[I2-cells2-never give a lower tier]`
- `tests/assurance/test_scoring.py::test_validator_rejects_matrices_that_break_the_rule[I3-cells0-below]`
- `tests/decisions/test_analyzer_python.py::test_assigned_boolean_consumed_directly_is_merged`
- `tests/decisions/test_analyzer_python.py::test_assigned_boolean_inside_a_larger_condition_is_substituted`
- `tests/decisions/test_analyzer_python.py::test_cap_overflow_is_unanalyzable_not_truncated`
- `tests/decisions/test_analyzer_python.py::test_chained_comparison_expands_to_and_of_adjacent_comparisons`
- `tests/decisions/test_analyzer_python.py::test_changing_the_expression_changes_the_hash`
- `tests/decisions/test_analyzer_python.py::test_decision_forms[def f(a, b):\n    assert a and b, 'm'\n-assert-a and b]`
- `tests/decisions/test_analyzer_python.py::test_decision_forms[def f(a, b):\n    if a and b:\n        pass\n-if-a and b]`
- `tests/decisions/test_analyzer_python.py::test_decision_forms[def f(a, b):\n    if not (a and b):\n        pass\n-if-not (a and b)]`
- `tests/decisions/test_analyzer_python.py::test_decision_forms[def f(a, b):\n    return a and b\n-return-a and b]`
- `tests/decisions/test_analyzer_python.py::test_decision_forms[def f(a, b):\n    while a or b:\n        pass\n-while-a or b]`
- `tests/decisions/test_analyzer_python.py::test_decision_forms[def f(a, b):\n    x = 1 if a and b else 2\n    return x\n-ternary-a and b]`
- `tests/decisions/test_analyzer_python.py::test_decision_forms[def f(a, b, c):\n    if (a and b) and c:\n        pass\n-if-a and b and c]`
- `tests/decisions/test_analyzer_python.py::test_decision_forms[def f(a, b, c):\n    if a and (b or c):\n        pass\n-if-a and (b or c)]`
- `tests/decisions/test_analyzer_python.py::test_decision_forms[def f(x, a, b):\n    match x:\n        case 1 if a and b:\n            pass\n-match-guard-a and b]`
- `tests/decisions/test_analyzer_python.py::test_decision_forms[def f(xs):\n    return [x for x in xs if p(x) and q(x)]\n-comprehension-filter-p(x) and q(x)]`
- `tests/decisions/test_analyzer_python.py::test_decision_forms[def f(xs):\n    return [x for x in xs if p(x) if q(x)]\n-comprehension-filter-p(x) and q(x)]`
- `tests/decisions/test_analyzer_python.py::test_decision_forms[if X and Y:\n    pass\n-if-X and Y]`
- `tests/decisions/test_analyzer_python.py::test_hash_distinguishes_structurally_different_normal_forms`
- `tests/decisions/test_analyzer_python.py::test_identical_repeat_is_one_condition_and_classified`
- `tests/decisions/test_analyzer_python.py::test_inserting_a_decision_earlier_shifts_later_ordinals`
- `tests/decisions/test_analyzer_python.py::test_lambda_method_and_module_scope_names`
- `tests/decisions/test_analyzer_python.py::test_negation_of_a_single_condition_is_folded_into_the_condition_text`
- `tests/decisions/test_analyzer_python.py::test_normalize_is_idempotent_and_json_roundtrips`
- `tests/decisions/test_analyzer_python.py::test_operand_order_is_significant_for_the_hash`
- `tests/decisions/test_analyzer_python.py::test_ordinals_are_per_function_in_source_order`
- `tests/decisions/test_analyzer_python.py::test_parse_failure_is_raised_not_swallowed`
- `tests/decisions/test_analyzer_python.py::test_reformatting_does_not_change_id_or_hash`
- `tests/decisions/test_analyzer_python.py::test_same_operator_nesting_flattens_but_order_is_kept`
- `tests/decisions/test_analyzer_python.py::test_single_conditions_are_not_compound_decisions`
- `tests/decisions/test_analyzer_python.py::test_unanalyzable_data_flow_is_reported_with_a_reason_not_dropped[def f(a, b):\n    ok = a and b\n    if ok:\n        pass\n    return ok\n-read 2 times]`
- `tests/decisions/test_analyzer_python.py::test_unanalyzable_data_flow_is_reported_with_a_reason_not_dropped[def f(a, b):\n    ok = a and b\n    ok = not ok\n    if ok:\n        pass\n-bound 2 times]`
- `tests/decisions/test_analyzer_python.py::test_unanalyzable_data_flow_is_reported_with_a_reason_not_dropped[def f(a, b):\n    ok = a and b\n-never read]`
- `tests/decisions/test_analyzer_python.py::test_unanalyzable_data_flow_is_reported_with_a_reason_not_dropped[def f(o, a, b):\n    o.ok = a and b\n-non-simple target]`
- `tests/decisions/test_analyzer_python.py::test_value_select_default_idiom_is_flagged_and_analyzable`
- `tests/decisions/test_coupling.py::test_condition_cap_overflow_is_reported_not_truncated`
- `tests/decisions/test_coupling.py::test_conditions_that_cannot_be_independent_are_uncovered_with_the_reason`
- `tests/decisions/test_coupling.py::test_contradictory_vector_is_reported_infeasible_with_its_constraint[a < b or a >= b-FF]`
- `tests/decisions/test_coupling.py::test_contradictory_vector_is_reported_infeasible_with_its_constraint[s == 'a' or s != 'a'-FF]`
- `tests/decisions/test_coupling.py::test_contradictory_vector_is_reported_infeasible_with_its_constraint[x == 1 and x == 2-TT]`
- `tests/decisions/test_coupling.py::test_contradictory_vector_is_reported_infeasible_with_its_constraint[x > 0 or x <= 0-FF]`
- `tests/decisions/test_coupling.py::test_contradictory_vector_is_reported_infeasible_with_its_constraint[x > 5 and x < 3-TT]`
- `tests/decisions/test_coupling.py::test_contradictory_vector_is_reported_infeasible_with_its_constraint[x in (1, 2) and x == 3-TT]`
- `tests/decisions/test_coupling.py::test_contradictory_vector_is_reported_infeasible_with_its_constraint[x or not x-FF]`
- `tests/decisions/test_coupling.py::test_coupling_class[a > 0 and b > 0-uncoupled]`
- `tests/decisions/test_coupling.py::test_coupling_class[a and b-uncoupled]`
- `tests/decisions/test_coupling.py::test_coupling_class[account is None or account.status != 'active'-shared-variable]`
- `tests/decisions/test_coupling.py::test_coupling_class[f(x) and f(x)-identical-condition-repeat]`
- `tests/decisions/test_coupling.py::test_coupling_class[x == 1 or x == 2-value-coupled]`
- `tests/decisions/test_coupling.py::test_coupling_class[x > 5 and x < 3-value-coupled]`

_396 more in the JSON._
