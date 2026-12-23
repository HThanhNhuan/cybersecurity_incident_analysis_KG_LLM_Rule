# AW09-WP02A.4-B2 — R1 Test Execution Evidence (`groq_strict_schema_v1`)

**Exact Command:**
```powershell
.\.venv\Scripts\python.exe -m pytest tests/unit/test_wp02a4_b2_strict_schema_v1.py tests/unit/test_wp02a4_b1_groq_and_transport.py tests/unit/test_wp02a4_b2_groq_error_observability.py tests/unit/test_wp02a4_b2_single_dispatch_diagnostic.py -v
```

**Summary:**
- **Collected Unique Tests:** `38` (`19` in `test_wp02a4_b2_strict_schema_v1.py` + `19` in existing regression suites)
- **Passed:** `38`
- **Failed:** `0`
- **Skipped:** `0`
- **Warnings:** `0`
- **Elapsed Time:** `70.03s` (`0:01:10`)
- **Actual Mock Dispatches:** `1` in `test_t05_t06_t07...`, `2` in `test_t08...`, `0` in `test_t09...`, `0` in `test_t10...`, `1` in `test_t12...`, `1` in `test_t13...`, `1` in `test_t14...`, `1` in `test_t15...`, `1` in `test_t16...` (plus existing mocked dispatches in regression suites).
- **Actual External Dispatches:** `0`

---

## Exact Executed Node IDs (`38/38 PASSED`)

1. `tests/unit/test_wp02a4_b2_strict_schema_v1.py::test_t01_normalized_schema_structure` — `PASSED`
2. `tests/unit/test_wp02a4_b2_strict_schema_v1.py::test_t02_all_object_nodes_strict_required_and_no_additional_properties` — `PASSED`
3. `tests/unit/test_wp02a4_b2_strict_schema_v1.py::test_t03_nullable_defaults_enums_arrays_nested_pydantic_compat` — `PASSED`
4. `tests/unit/test_wp02a4_b2_strict_schema_v1.py::test_t04_local_references_resolve_and_acyclic` — `PASSED`
5. `tests/unit/test_wp02a4_b2_strict_schema_v1.py::test_t05_t06_t07_request_json_schema_strict_no_duplicate_append_and_base_prompts_unchanged` — `PASSED`
6. `tests/unit/test_wp02a4_b2_strict_schema_v1.py::test_t08_fingerprint_deterministic_and_distinct_from_historical` — `PASSED`
7. `tests/unit/test_wp02a4_b2_strict_schema_v1.py::test_t09_mismatch_missing_and_invalid_fingerprint_block_before_dispatch` — `PASSED`
8. `tests/unit/test_wp02a4_b2_strict_schema_v1.py::test_t10_preflight_only_verifies_p01_fingerprint_without_real_key_or_dispatches` — `PASSED`
9. `tests/unit/test_wp02a4_b2_strict_schema_v1.py::test_t11_missing_flags_non_tty_wrong_phrase_eof_and_interrupt_block_dispatch` — `PASSED`
10. `tests/unit/test_wp02a4_b2_strict_schema_v1.py::test_t12_mocked_http_400_preserves_diagnostics_without_retry_repair_fallback` — `PASSED`
11. `tests/unit/test_wp02a4_b2_strict_schema_v1.py::test_t13_mocked_http_200_malformed_json_and_r1_f03_ambiguity_semantics` — `PASSED`
12. `tests/unit/test_wp02a4_b2_strict_schema_v1.py::test_t14_mocked_http_200_schema_invalid_json_fails_local_validation` — `PASSED`
13. `tests/unit/test_wp02a4_b2_strict_schema_v1.py::test_t15_schema_valid_semantically_unsupported_cannot_verify_or_compile` — `PASSED`
14. `tests/unit/test_wp02a4_b2_strict_schema_v1.py::test_t16_r1_f01_grounded_positive_downstream_path_succeeds_without_external_eligibility` — `PASSED`
15. `tests/unit/test_wp02a4_b2_strict_schema_v1.py::test_t17_budget_enforcement_blocks_second_dispatch` — `PASSED`
16. `tests/unit/test_wp02a4_b2_strict_schema_v1.py::test_t18_existing_output_path_collision_fails_closed` — `PASSED`
17. `tests/unit/test_wp02a4_b2_strict_schema_v1.py::test_t19_protected_artifact_mismatch_rejects_runner_and_preflight` — `PASSED`
18. `tests/unit/test_wp02a4_b2_strict_schema_v1.py::test_t20_historical_live_evidence_files_unchanged` — `PASSED`
19. `tests/unit/test_wp02a4_b2_strict_schema_v1.py::test_r1_f02_f05_classifier_negative_predicates_and_synthetic_live_separation` — `PASSED`
20. `tests/unit/test_wp02a4_b1_groq_and_transport.py::test_groq_runtime_factory_strict_selection_and_readiness` — `PASSED`
21. `tests/unit/test_wp02a4_b1_groq_and_transport.py::test_groq_safety_switches_and_secret_redaction` — `PASSED`
22. `tests/unit/test_wp02a4_b1_groq_and_transport.py::test_groq_structured_output_modes_fingerprint_and_no_silent_switch` — `PASSED`
23. `tests/unit/test_wp02a4_b1_groq_and_transport.py::test_groq_typed_errors_and_bounded_retries` — `PASSED`
24. `tests/unit/test_wp02a4_b1_groq_and_transport.py::test_effective_transport_proxy_mounts_redirects_loopback_and_model_mismatch` — `PASSED`
25. `tests/unit/test_wp02a4_b1_groq_and_transport.py::test_pilot_dispatch_budget_guard_cap_and_concurrency` — `PASSED`
26. `tests/unit/test_wp02a4_b1_groq_and_transport.py::test_capabilities_endpoint_groq_readiness_without_network` — `PASSED`
27. `tests/unit/test_wp02a4_b2_groq_error_observability.py::test_obs_01_07_09_structured_http_400_json_request_id_and_fatal_accounting` — `PASSED`
28. `tests/unit/test_wp02a4_b2_groq_error_observability.py::test_obs_02_sdk_normalized_error_dict` — `PASSED`
29. `tests/unit/test_wp02a4_b2_groq_error_observability.py::test_obs_03_08_missing_empty_and_closed_unread_stream_lifecycle` — `PASSED`
30. `tests/unit/test_wp02a4_b2_groq_error_observability.py::test_obs_04_malformed_non_json_response` — `PASSED`
31. `tests/unit/test_wp02a4_b2_groq_error_observability.py::test_obs_05_oversized_response_body` — `PASSED`
32. `tests/unit/test_wp02a4_b2_groq_error_observability.py::test_obs_06_secret_authorization_prompt_and_ticket_redaction` — `PASSED`
33. `tests/unit/test_wp02a4_b2_groq_error_observability.py::test_obs_10_successful_response_and_historical_telemetry_compatibility` — `PASSED`
34. `tests/unit/test_wp02a4_b2_single_dispatch_diagnostic.py::test_diag_01_preflight_only_and_cli_confirmation_gate` — `PASSED`
35. `tests/unit/test_wp02a4_b2_single_dispatch_diagnostic.py::test_diag_02_missing_or_synthetic_credentials_fail_before_dispatch` — `PASSED`
36. `tests/unit/test_wp02a4_b2_single_dispatch_diagnostic.py::test_diag_03_single_dispatch_matching_fp_persistence_redaction_and_status` — `PASSED`
37. `tests/unit/test_wp02a4_b2_single_dispatch_diagnostic.py::test_diag_04_pre_dispatch_fp_mismatch_and_missing_fp_block_before_dispatch` — `PASSED`
38. `tests/unit/test_wp02a4_b2_single_dispatch_diagnostic.py::test_diag_05_interactive_confirmation_and_immutable_output_and_exit_codes` — `PASSED`
