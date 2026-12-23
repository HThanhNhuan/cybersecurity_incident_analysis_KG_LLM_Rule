# AW09-WP02A.4-B2-PREFLIGHT-R3 — Minimal Fail-Closed Predicate Closure

**Stop Gate Status:** `AW09_WP02A4_B2_PREFLIGHT_R3_READY_FOR_LIVE_AUTHORIZATION`  
**Execution Scope:** OFFLINE ONLY (`0` external LLM calls, `0` `--execute-live` runs, `0` production backend changes, `.env` untouched/unexposed).  
**Live Execution Authorization:** `NOT_GRANTED`.  
**Historical Artifacts Preserved:** `05_R3_TEST_EVOLUTION_RECONCILIATION.md`, `06_R3_FINAL_CONSISTENCY_CLOSURE.md`, and `07_R3_PROJECTION_CORRECTION_AND_LIVE_HANDOFF.md` are preserved unchanged.

---

## 1. Fail-Closed Predicate 1: Strict Invocation Binding (`_extract_single_prompt_exposure`)

- **Location:** `docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/run_wp02a4_b2_pilot_r2.py` (`_extract_single_prompt_exposure`).
- **Correction:** `inv_bound` now defaults to `False` and becomes `True` **only** when:
  - `isinstance(invocation, dict)`
  - `invocation_id` is a non-empty string
  - `run_id` is a non-empty string
  - `invocation.get("generation_run_id")` is a non-empty string matching `run_id`
  - `verification_status != "FAILED_INVOCATION_MISMATCH"` and `error_code != "INVOCATION_CORRELATION_MISMATCH"`
- **Negative-Control Verification (`test_r3_runner_exposure_projection_states_and_negative_controls`):** Verified `invocation_bound is False` and `serialized_kg_verified is False` for `invocation=None`, `invocation={}`, missing/blank `invocation_id`, missing/blank `generation_run_id` on invocation, and missing/blank `run_id`. Independent `primary_prompt_exposure` and `repair_prompt_exposure` records are preserved.

---

## 2. Fail-Closed Predicate 2: Strict Flat Cleanliness (`_evaluate_flat_cleanliness`)

- **Location:** `docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/run_wp02a4_b2_pilot_r2.py` (`_evaluate_flat_cleanliness`, called in `P05`).
- **Correction:** Distinguishes three states explicitly:
  1. `MISSING_LINEAGE` (`FLAT_MODE_MISSING_LINEAGE`, `p05_flat_clean=False`): missing `snap_sum`, missing `selected_evidence_ids_by_origin`, missing/bool `selected_graph_triples_count`, missing `primary_exposure` (`status == "MISSING"`), missing `serialized_ids_by_origin`, or missing/bool `kg_triples_injected_count`.
  2. `UNVERIFIED_EXPOSURE` (`FLAT_MODE_UNVERIFIED_EXPOSURE`, `p05_flat_clean=False`): `primary_exposure["status"] != "VERIFIED"`, `error_code is not None`, or `invocation_bound is not True`.
  3. `KG_LEAKAGE_DETECTED` (`FLAT_MODE_KG_LEAKAGE_DETECTED`, `p05_flat_clean=False`): any `kg_only`/`kg_assisted` in `selected_evidence_ids_by_origin`, `selected_graph_triples_count > 0`, `kg_triples_injected_count > 0`, `KG_ONLY`/`DUAL_ORIGIN` in `serialized_ids_by_origin`, or non-Flat effective architecture/mode.
  4. `VERIFIED_ZERO_KG_LEAKAGE` (`p05_flat_clean=True`): only when all lineage and prompt exposure checks are present, verified, bound, and zero-KG.
- **Authoritative `P01` Note:** Authoritative `P01` (`TICKET-LIVE-E2E-005`) reporting `NOT_ESTABLISHED` when `serialized_kg_verified` is `False` remains valid.

---

## 3. Executed Test Inventory (33/33 PASSED) & Pre/Post Fingerprints

**Command:** `.venv\Scripts\python.exe docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/run_b2_preflight_r2_isolated.py --json-out docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/b2_preflight_r3_predicate_tests.json --log docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/b2_preflight_r3_predicate_tests.log tests/unit/test_wp02a4_b2_preflight_r2.py tests/unit/test_wp02a4_b2_preflight_r1.py tests/unit/test_wp02a4_b2_preflight.py tests/unit/test_wp02a4_b1_r1_corrections.py tests/unit/test_wp02a1_provider_telemetry.py tests/unit/test_wp02a1_r2_provenance.py -v`  
**Result:** `33 collected, 33 passed, 0 failed, 0 skipped, 1 warning in 83.46s (0:01:23)` (`exit_code: 0`, `self_test_passed: true`, `pre_manifest_ok: true`, `post_manifest_ok: true`, `911/911` protected matched, `suite_blocked_write_attempts: []`, `suite_blocked_network_attempts: []`, `suite_dotenv_suppressed_count: 3`).  
**Warning:** Third-party `DeprecationWarning` in `starlette/testclient.py:53` (`anyio.abc.BlockingPortal`); zero impact on acceptance.

### Executed Node IDs (33)
1. `tests/unit/test_wp02a4_b2_preflight_r2.py::test_r1_f01_authoritative_ticket_resolution_and_hash_enforcement`
2. `tests/unit/test_wp02a4_b2_preflight_r2.py::test_r1_f02_scientific_kg_treatment_contrast_and_flat_cleanliness`
3. `tests/unit/test_wp02a4_b2_preflight_r2.py::test_r1_f03_n01_zero_dispatch_guard_and_unexpected_dispatch_block`
4. `tests/unit/test_wp02a4_b2_preflight_r2.py::test_r1_f04_f05_primary_ok_repair_fatal_abort_and_compilation_status`
5. `tests/unit/test_wp02a4_b2_preflight_r2.py::test_r1_f06_isolation_guards_block_syscalls_and_overlapping_staging`
6. `tests/unit/test_wp02a4_b2_preflight_r2.py::test_r1_f07_provider_telemetry_strict_normalization_and_api_projection`
7. `tests/unit/test_wp02a4_b2_preflight_r2.py::test_r3_repair_invocation_grounding_failure_and_abort`
8. `tests/unit/test_wp02a4_b2_preflight_r2.py::test_r3_runner_exposure_projection_states_and_negative_controls`
9. `tests/unit/test_wp02a4_b2_preflight_r2.py::test_r3_kg_flat_contrast_with_admissible_kg_evidence`
10. `tests/unit/test_wp02a4_b2_preflight_r1.py::test_b2_f01_f03_f04_f05_runner_n01_first_abort_on_fatal_dto_and_unique_staging`
11. `tests/unit/test_wp02a4_b2_preflight_r1.py::test_b2_f01_unsupported_model_or_bad_request_and_unverified_provenance_abort`
12. `tests/unit/test_wp02a4_b2_preflight_r1.py::test_b2_f06_active_write_protection_and_unexpected_network_rejection`
13. `tests/unit/test_wp02a4_b2_preflight_r1.py::test_b2_f02_effective_kg_flat_mode_selection`
14. `tests/unit/test_wp02a4_b2_preflight_r1.py::test_b2_f07_explicit_groq_correlation_and_actual_api_projection`
15. `tests/unit/test_wp02a4_b2_preflight.py::test_b2_p01_p03_missing_http_status_and_instrumented_transport_entry`
16. `tests/unit/test_wp02a4_b2_preflight.py::test_b2_p02_pilot_mode_rejects_injected_clients_and_blocks_dispatch_11`
17. `tests/unit/test_wp02a4_b2_preflight.py::test_b2_p03_stage8_persistence_and_api_projection`
18. `tests/unit/test_wp02a4_b1_r1_corrections.py::test_b1_f01_actual_transport_boundary_accounting_and_failures`
19. `tests/unit/test_wp02a4_b1_r1_corrections.py::test_b1_f02_mandatory_shared_pilot_budget_across_instances_and_paths`
20. `tests/unit/test_wp02a4_b1_r1_corrections.py::test_b1_f03_strict_provider_injection_parity`
21. `tests/unit/test_wp02a4_b1_r1_corrections.py::test_b1_f04_differential_fingerprints_and_strict_schema_normalization`
22. `tests/unit/test_wp02a4_b1_r1_corrections.py::test_b1_f05_transport_negative_controls_and_model_eligibility`
23. `tests/unit/test_wp02a4_b1_r1_corrections.py::test_b1_f06_negated_fields_platforms_and_file_event_controls`
24. `tests/unit/test_wp02a1_provider_telemetry.py::test_gemini_request_scoped_telemetry_extracts_runtime_model_without_fallback`
25. `tests/unit/test_wp02a1_provider_telemetry.py::test_openai_runtime_model_extraction_and_sdk_max_retries_enforced`
26. `tests/unit/test_wp02a1_provider_telemetry.py::test_concurrent_shared_provider_has_zero_telemetry_cross_talk`
27. `tests/unit/test_wp02a1_provider_telemetry.py::test_sequential_stale_metadata_negative_control`
28. `tests/unit/test_wp02a1_provider_telemetry.py::test_retry_policy_bounds_and_retry_after_cap`
29. `tests/unit/test_wp02a1_provider_telemetry.py::test_request_fingerprint_excludes_secrets_and_reflects_parameters`
30. `tests/unit/test_wp02a1_r2_provenance.py::test_r2_01_openai_loopback_custom_and_synthetic_endpoints_ineligible`
31. `tests/unit/test_wp02a1_r2_provenance.py::test_r2_02_exact_class_identity_blocks_module_name_and_subclass_spoofing`
32. `tests/unit/test_wp02a1_r2_provenance.py::test_r2_02_direct_injection_and_override_enforce_vendor_model_live_and_conflicts`
33. `tests/unit/test_wp02a1_r2_provenance.py::test_r2_03_missing_null_false_true_and_invalid_provenance_semantics`

### Pre/Post Source & Test SHA-256 Fingerprints (All 15 Files Identical)
| File | Bytes | Pre & Post SHA-256 |
| :--- | ---: | :--- |
| `docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/run_wp02a4_b2_pilot_r2.py` | 50,501 | `e51b2ce2792273f5bdbaa4a36ce7f2b2c2452f3ccea19cd86e5643db3687c64a` |
| `docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/run_b2_preflight_r2_isolated.py` | 2,566 | `67f5256ca1d5909992177d25a2257067050fc762092f5554f87583d562e95f5a` |
| `docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/wp02a4_b2_pilot_manifest_r2.json` | 3,033 | `a37099878d45148ce489fd8090a797bea0e090386d495f901bb2b81864b73641` |
| `backend/detection_spec/provider_telemetry.py` | 66,441 | `3b49349373bde3b19b18cf9c414ae0947be08a268ddc34d0c54ce40b40c3dbce` |
| `backend/detection_spec/groq_provider.py` | 67,846 | `79cbe20b9f5678217629383992f9ec5297f7e956323d7e05a2bceb6ab37d80f2` |
| `backend/application/services/generation_workflow_service.py` | 146,736 | `39d0b83e5691fb714f6e3bec9635142e6346d68446b9456bdc352e2ab588354b` |
| `backend/detection_spec/detection_spec_service.py` | 16,528 | `4fba369265c33b5aa04c35aac885fc5491fac80f6f23e3597f6cdf9538fc1362` |
| `backend/detection_spec/detection_spec_validator.py` | 117,720 | `e911de81faf431f3a5a3dddf43b464474e80be9bb16edf32a930c7e502cea8bd` |
| `backend/detection_spec/prompt_exposure_verifier.py` | 25,495 | `afa48fd3be50d1ddd72c1a719d7f7506367acae9846ff1a6d92c9e4fcb1e0001` |
| `tests/unit/test_wp02a4_b2_preflight_r2.py` | 49,821 | `ca144961cd8d026bb36cf78085293f5d9311248dd83fae60c230e608731f684a` |
| `tests/unit/test_wp02a4_b2_preflight_r1.py` | 14,925 | `59d3713f381ce88223bd4e1b82b557c51762617e9205cb26c2bffe6dc98912bd` |
| `tests/unit/test_wp02a4_b2_preflight.py` | 11,371 | `fd8e655e523bc09f458ff4022f074d18ef428852195dac84befc8eb9a4c8c52f` |
| `tests/unit/test_wp02a4_b1_r1_corrections.py` | 23,019 | `7eb5b53fdeef7d04471a042c2ab38cda2ef88088044389d6f94e29f83f48c9d5` |
| `tests/unit/test_wp02a1_provider_telemetry.py` | 16,368 | `e081af5a3e5746061fb5b42594756a5deacbb207edc1ecb6a1e4c4a9179a41d3` |
| `tests/unit/test_wp02a1_r2_provenance.py` | 18,098 | `8ce4f76b9f9c46c07dbe3154050a42330e58ed9dd6189b5e17bbc212f8418e6e` |

---

## 4. Human-Only Live Execution Handoff (Retained)

- **Working Directory:** `C:\CT502H\thesis-cti`
- **Offline Preflight:**
  ```powershell
  Set-Location C:\CT502H\thesis-cti
  .venv\Scripts\python.exe docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/run_wp02a4_b2_pilot_r2.py `
      --preflight-only `
      --staging-root "$env:TEMP\wp02a4_b2_preflight_r2_stage" `
      --out docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/sanitized_preflight_result_r2.json
  ```
- **Human-Only Live Command (after explicit reviewer authorization):**
  ```powershell
  Set-Location C:\CT502H\thesis-cti
  $confirm = Read-Host "Type EXECUTE_LIVE_PILOT_R2 after explicit reviewer authorization"
  if ($confirm -ne "EXECUTE_LIVE_PILOT_R2") { throw "Live pilot aborted by operator before dispatch." }
  $sec = Read-Host "Enter GROQ_API_KEY" -AsSecureString
  $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
  try {
      $env:GROQ_API_KEY = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
      .venv\Scripts\python.exe docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/run_wp02a4_b2_pilot_r2.py `
          --execute-live `
          --confirm-human-live-authorization `
          --staging-root "$env:TEMP\wp02a4_b2_live_stage" `
          --out docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/live_pilot_result_r2.json
  }
  finally {
      [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
      Remove-Item Env:GROQ_API_KEY -ErrorAction SilentlyContinue
  }
  ```
- **Interruption Notice:** Pressing `Ctrl+C` stops local execution and clears `$env:GROQ_API_KEY` via `finally`, **but `Ctrl+C` cannot retract an already dispatched external HTTP request and may leave partial staging evidence (`$env:TEMP\wp02a4_b2_live_stage\run_<timestamp>_<hex>\`) without a final summary JSON.** Do not automatically restart or resume; inspect the partial staging DB/logs before any subsequent decision.
