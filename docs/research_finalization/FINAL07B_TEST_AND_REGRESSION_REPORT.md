# FINAL07B — Test and Regression Report (B3)

## 1. Command Executed
```powershell
.\.venv\Scripts\pytest.exe tests\unit\test_final07b_e2_adapter_safety.py tests\api\test_api_final06e_reconciliation.py tests\api\test_api_e2_research_summary.py -v
```

## 2. Results Summary
- **Total collected**: 25 tests
- **Passed**: 25
- **Failed**: 0
- **Skipped**: 0

## 3. New Targeted Adapter Safety Suite (`tests/unit/test_final07b_e2_adapter_safety.py`)
1. `test_01_structured_telemetry_survives_without_duplicate_executable_name` — PASSED
2. `test_02_explicit_observed_executable_name_promotes_verbatim_without_fabrication` — PASSED
3. `test_03_reference_only_executable_mention_is_not_promoted` — PASSED
4. `test_04_hypothetical_or_recommendation_mention_is_not_promoted` — PASSED
5. `test_05_negated_observation_is_not_promoted` — PASSED
6. `test_06_ambiguous_indicator_without_execution_context_is_not_promoted` — PASSED
7. `test_07_structured_image_conflict_never_overwritten` — PASSED
8. `test_08_domain_without_dns_role_not_promoted_to_query_name` — PASSED
9. `test_09_domain_with_dns_query_tag_promoted_to_query_name` — PASSED
10. `test_10_ip_without_network_role_not_promoted_to_destination_ip` — PASSED
11. `test_11_file_path_process_image_not_promoted_to_target_filename` — PASSED
12. `test_12_unknown_platform_and_logsource_never_silently_default_to_windows` — PASSED
13. `test_13_provenance_mapping_preserves_origins_and_never_defaults_missing_to_flat` — PASSED
14. `test_14_stage7_diagnostics_persisted_and_schtasks_without_cmdline_abstains_safely` — PASSED

## 4. Preserved API Reconciliation Suites
- `tests/api/test_api_final06e_reconciliation.py`: 3/3 PASSED
- `tests/api/test_api_e2_research_summary.py`: 8/8 PASSED
