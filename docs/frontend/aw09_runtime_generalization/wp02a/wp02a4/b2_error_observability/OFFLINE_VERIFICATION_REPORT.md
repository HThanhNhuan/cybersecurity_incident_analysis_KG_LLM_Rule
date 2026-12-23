# Offline Verification Report (`AW09-WP02A.4-B2-ERROR-OBSERVABILITY`)

**Command:** `.venv\Scripts\python.exe docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/run_b2_preflight_r2_isolated.py --json-out docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_error_observability/observability_tests.json --log docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_error_observability/observability_tests.log tests/unit/test_wp02a4_b2_groq_error_observability.py tests/unit/test_wp02a4_b2_preflight_r2.py tests/unit/test_wp02a4_b2_preflight_r1.py tests/unit/test_wp02a4_b2_preflight.py tests/unit/test_wp02a4_b1_r1_corrections.py tests/unit/test_wp02a1_provider_telemetry.py tests/unit/test_wp02a1_r2_provenance.py -v`  
**Result:** `40 collected, 40 passed, 0 failed, 0 skipped, 1 warning in 84.00s (0:01:24)` (`exit_code: 0`)  
**Isolation & Integrity:** `self_test_passed: true`, `pre_manifest_ok: true`, `post_manifest_ok: true`, `911/911` protected files matched, `suite_blocked_write_attempts: []`, `suite_blocked_network_attempts: []`, `suite_dotenv_suppressed_count: 3`.  
**Warning:** Third-party `DeprecationWarning` in `starlette/testclient.py:53` (`anyio.abc.BlockingPortal`); zero impact on acceptance.

## Collected & Executed Test Node IDs (40/40 PASSED)
1. `tests/unit/test_wp02a4_b2_groq_error_observability.py::test_obs_01_07_09_structured_http_400_json_request_id_and_fatal_accounting`
2. `tests/unit/test_wp02a4_b2_groq_error_observability.py::test_obs_02_sdk_normalized_error_dict`
3. `tests/unit/test_wp02a4_b2_groq_error_observability.py::test_obs_03_08_missing_empty_and_closed_unread_stream_lifecycle`
4. `tests/unit/test_wp02a4_b2_groq_error_observability.py::test_obs_04_malformed_non_json_response`
5. `tests/unit/test_wp02a4_b2_groq_error_observability.py::test_obs_05_oversized_response_body`
6. `tests/unit/test_wp02a4_b2_groq_error_observability.py::test_obs_06_secret_authorization_prompt_and_ticket_redaction`
7. `tests/unit/test_wp02a4_b2_groq_error_observability.py::test_obs_10_successful_response_and_historical_telemetry_compatibility`
8. `tests/unit/test_wp02a4_b2_preflight_r2.py::test_r1_f01_authoritative_ticket_resolution_and_hash_enforcement`
9. `tests/unit/test_wp02a4_b2_preflight_r2.py::test_r1_f02_scientific_kg_treatment_contrast_and_flat_cleanliness`
10. `tests/unit/test_wp02a4_b2_preflight_r2.py::test_r1_f03_n01_zero_dispatch_guard_and_unexpected_dispatch_block`
11. `tests/unit/test_wp02a4_b2_preflight_r2.py::test_r1_f04_f05_primary_ok_repair_fatal_abort_and_compilation_status`
12. `tests/unit/test_wp02a4_b2_preflight_r2.py::test_r1_f06_isolation_guards_block_syscalls_and_overlapping_staging`
13. `tests/unit/test_wp02a4_b2_preflight_r2.py::test_r1_f07_provider_telemetry_strict_normalization_and_api_projection`
14. `tests/unit/test_wp02a4_b2_preflight_r2.py::test_r3_repair_invocation_grounding_failure_and_abort`
15. `tests/unit/test_wp02a4_b2_preflight_r2.py::test_r3_runner_exposure_projection_states_and_negative_controls`
16. `tests/unit/test_wp02a4_b2_preflight_r2.py::test_r3_kg_flat_contrast_with_admissible_kg_evidence`
17. `tests/unit/test_wp02a4_b2_preflight_r1.py::test_b2_f01_f03_f04_f05_runner_n01_first_abort_on_fatal_dto_and_unique_staging`
18. `tests/unit/test_wp02a4_b2_preflight_r1.py::test_b2_f01_unsupported_model_or_bad_request_and_unverified_provenance_abort`
19. `tests/unit/test_wp02a4_b2_preflight_r1.py::test_b2_f06_active_write_protection_and_unexpected_network_rejection`
20. `tests/unit/test_wp02a4_b2_preflight_r1.py::test_b2_f02_effective_kg_flat_mode_selection`
21. `tests/unit/test_wp02a4_b2_preflight_r1.py::test_b2_f07_explicit_groq_correlation_and_actual_api_projection`
22. `tests/unit/test_wp02a4_b2_preflight.py::test_b2_p01_p03_missing_http_status_and_instrumented_transport_entry`
23. `tests/unit/test_wp02a4_b2_preflight.py::test_b2_p02_pilot_mode_rejects_injected_clients_and_blocks_dispatch_11`
24. `tests/unit/test_wp02a4_b2_preflight.py::test_b2_p03_stage8_persistence_and_api_projection`
25. `tests/unit/test_wp02a4_b1_r1_corrections.py::test_b1_f01_actual_transport_boundary_accounting_and_failures`
26. `tests/unit/test_wp02a4_b1_r1_corrections.py::test_b1_f02_mandatory_shared_pilot_budget_across_instances_and_paths`
27. `tests/unit/test_wp02a4_b1_r1_corrections.py::test_b1_f03_strict_provider_injection_parity`
28. `tests/unit/test_wp02a4_b1_r1_corrections.py::test_b1_f04_differential_fingerprints_and_strict_schema_normalization`
29. `tests/unit/test_wp02a4_b1_r1_corrections.py::test_b1_f05_transport_negative_controls_and_model_eligibility`
30. `tests/unit/test_wp02a4_b1_r1_corrections.py::test_b1_f06_negated_fields_platforms_and_file_event_controls`
31. `tests/unit/test_wp02a1_provider_telemetry.py::test_gemini_request_scoped_telemetry_extracts_runtime_model_without_fallback`
32. `tests/unit/test_wp02a1_provider_telemetry.py::test_openai_runtime_model_extraction_and_sdk_max_retries_enforced`
33. `tests/unit/test_wp02a1_provider_telemetry.py::test_concurrent_shared_provider_has_zero_telemetry_cross_talk`
34. `tests/unit/test_wp02a1_provider_telemetry.py::test_sequential_stale_metadata_negative_control`
35. `tests/unit/test_wp02a1_provider_telemetry.py::test_retry_policy_bounds_and_retry_after_cap`
36. `tests/unit/test_wp02a1_provider_telemetry.py::test_request_fingerprint_excludes_secrets_and_reflects_parameters`
37. `tests/unit/test_wp02a1_r2_provenance.py::test_r2_01_openai_loopback_custom_and_synthetic_endpoints_ineligible`
38. `tests/unit/test_wp02a1_r2_provenance.py::test_r2_02_exact_class_identity_blocks_module_name_and_subclass_spoofing`
39. `tests/unit/test_wp02a1_r2_provenance.py::test_r2_02_direct_injection_and_override_enforce_vendor_model_live_and_conflicts`
40. `tests/unit/test_wp02a1_r2_provenance.py::test_r2_03_missing_null_false_true_and_invalid_provenance_semantics`

## Pre/Post Source & Test SHA-256 Fingerprints (All 9 Files Identical)
| File | Bytes | Pre & Post SHA-256 |
| :--- | ---: | :--- |
| `backend/detection_spec/groq_provider.py` | 80,280 | `25e45889450f70bf1518b5547c956f869841f0e68959e1360d6a967446e9d23a` |
| `backend/detection_spec/provider_telemetry.py` | 66,953 | `73bbdf51023f3f6c5e3d0048c05c897392e2346bad308e89470e1eb5fd8a64c6` |
| `tests/unit/test_wp02a4_b2_groq_error_observability.py` | 11,734 | `7c52628488cad8954072fa1ea66288bf851e3c86eae7155387c8ae81eeed338d` |
| `tests/unit/test_wp02a4_b2_preflight_r2.py` | 49,821 | `ca144961cd8d026bb36cf78085293f5d9311248dd83fae60c230e608731f684a` |
| `tests/unit/test_wp02a4_b2_preflight_r1.py` | 14,925 | `59d3713f381ce88223bd4e1b82b557c51762617e9205cb26c2bffe6dc98912bd` |
| `tests/unit/test_wp02a4_b2_preflight.py` | 11,371 | `fd8e655e523bc09f458ff4022f074d18ef428852195dac84befc8eb9a4c8c52f` |
| `tests/unit/test_wp02a4_b1_r1_corrections.py` | 23,019 | `7eb5b53fdeef7d04471a042c2ab38cda2ef88088044389d6f94e29f83f48c9d5` |
| `tests/unit/test_wp02a1_provider_telemetry.py` | 16,368 | `e081af5a3e5746061fb5b42594756a5deacbb207edc1ecb6a1e4c4a9179a41d3` |
| `tests/unit/test_wp02a1_r2_provenance.py` | 18,098 | `8ce4f76b9f9c46c07dbe3154050a42330e58ed9dd6189b5e17bbc212f8418e6e` |
