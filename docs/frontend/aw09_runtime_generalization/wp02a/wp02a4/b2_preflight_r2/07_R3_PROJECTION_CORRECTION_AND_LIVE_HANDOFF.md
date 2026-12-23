# AW09-WP02A.4-B2-PREFLIGHT-R3 — Targeted Evidence Projection Correction & Live Handoff

**Stop Gate Status:** `AW09_WP02A4_B2_PREFLIGHT_R3_READY_FOR_LIVE_AUTHORIZATION`  
**Execution Scope:** OFFLINE ONLY (`0` external LLM calls, `0` `--execute-live` runs, `.env` untouched/unexposed).  
**Live Execution Authorization:** `NOT_GRANTED` (readiness does not grant live execution authorization).  
**Historical Artifacts Preserved:** `05_R3_TEST_EVOLUTION_RECONCILIATION.md` and `06_R3_FINAL_CONSISTENCY_CLOSURE.md` are preserved unchanged.

---

## 1. Corrected Runner KG Exposure Projection (`run_wp02a4_b2_pilot_r2.py`)

- **Root Cause Fixed:** `run_wp02a4_b2_pilot_r2.py` previously read non-existent `spec_step.get("prompt_exposure_verified")` and `spec_step.get("by_origin")`, whereas `GenerationWorkflowService` persists authoritative exposure metadata on `DRAFT_GENERATED` under `prompt_exposure_verification`, `repair_prompt_exposure_verification`, `kg_triples_injected_count`, `context_selected_evidence_ids`, and `cited_evidence_ids_by_origin`.
- **Correction Implemented (`_extract_single_prompt_exposure` in `run_wp02a4_b2_pilot_r2.py`):**
  1. Reads `DRAFT_GENERATED` (`spec_step`) `prompt_exposure_verification` and `repair_prompt_exposure_verification` independently (`primary_prompt_exposure`, `repair_prompt_exposure`).
  2. Never infers verified exposure from `kg_triples_injected_count > 0` alone: requires `verification_status == "VERIFIED"`, `error_code is None`, valid invocation/run binding (`generation_run_id` match and no `FAILED_INVOCATION_MISMATCH` / `INVOCATION_CORRELATION_MISMATCH`), and positive KG payload (`kg_triples_injected_count > 0` or non-empty `KG_ONLY`/`DUAL_ORIGIN` in `serialized_ids_by_origin`).
  3. Preserves `"NOT_RECORDED"` when `prompt_exposure_verification` is missing (`status == "MISSING"`), `False` when unverified/mismatched/0-triple, and `True` only when verified with positive KG payload.
  4. Preserves Flat-arm fail-closed leakage checks (`FLAT_MODE_MISSING_LINEAGE`, `FLAT_MODE_KG_LEAKAGE_DETECTED` checking `selected_evidence_ids_by_origin`, `selected_graph_triples_count`, `kg_triples_injected_count`, and `serialized_ids_by_origin`).
- **Authoritative Staging `P01` Note:** In `test_r1_f02` against the snapshotted `TICKET-LIVE-E2E-005` (`09fa08ae-f267-47fe-a9b5-ecf5e6c1e3cc`), `P01` reports `primary_prompt_exposure["status"] == "VERIFIED"` with `0` KG triples injected (`serialized_kg_verified == False`), so `verified_exposure_contrast` is genuinely `"NOT_ESTABLISHED"` (not caused by a missing field).

---

## 2. Synthetic Fixture Identity & Strengthened Test Coverage (`test_wp02a4_b2_preflight_r2.py`)

- **Separate Synthetic Namespace (`test_r3_kg_flat_contrast_with_admissible_kg_evidence`):** Uses `SYNTH_CONTRAST_UUID = "syn-r3-kg-flat-contrast-001"` and `SYNTH_CONTRAST_TICKET_ID = "SYNTH-R3-KG-FLAT-001"` with its own computed SHA-256 (`synth_hash`), keeping `AUTHORITATIVE_TICKET_UUID` / `AUTHORITATIVE_TICKET_ID` reserved for locked-manifest tests (`test_r1_f01`, `test_r1_f02`).
- **Strengthened KG/Flat Assertions:** Asserts equivalent non-treatment config (`model`, `structured_output_mode`, `live_enabled`), actual `prompt_exposure_verification` values (`verification_status == "VERIFIED"`, `error_code is None`, `kg_triples_injected_count >= 1`), positive runner projection via `_extract_single_prompt_exposure` (`serialized_kg_verified is True`, `invocation_bound is True`), all 6 lineage stages, and `SPEC_VERIFIED` status/reasons without requiring final rule generation success.
- **Projection Negative Controls (`test_r3_runner_exposure_projection_states_and_negative_controls`):** Verifies missing metadata (`"NOT_RECORDED"`), injected-but-unverified (`FAILED_CONTEXT_MISMATCH` with `kg_triples_injected_count == 3` -> `False`), `FAILED_INVOCATION_MISMATCH` (`False`), `generation_run_id` mismatch (`False`), Flat 0-triple (`status == "VERIFIED"`, `serialized_kg_verified is False`), and positive KG verified (`True`).
- **Strengthened Repair Assertions (`test_r3_repair_invocation_grounding_failure_and_abort`):** Verifies actual mock SDK call counts (`P01=1`, `P02=2`, `P03=0`, `P04=0`, `P05=0`), exactly one repair invocation with distinct `invocation_id`, independent `primary_prompt_exposure` (`VERIFIED`) vs `repair_prompt_exposure` (`FAILED_INVALID_PROMPT_BLOCK`, `serialized_kg_verified is False`), and `P03`, `P04`, `P05` all marked `SKIPPED_AFTER_ABORT`.

---

## 3. Executed Test Inventory (33/33 PASSED) & Warning Assessment

**Command:** `.venv\Scripts\python.exe docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/run_b2_preflight_r2_isolated.py --json-out docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/b2_preflight_r3_projection_tests.json --log docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/b2_preflight_r3_projection_tests.log tests/unit/test_wp02a4_b2_preflight_r2.py tests/unit/test_wp02a4_b2_preflight_r1.py tests/unit/test_wp02a4_b2_preflight.py tests/unit/test_wp02a4_b1_r1_corrections.py tests/unit/test_wp02a1_provider_telemetry.py tests/unit/test_wp02a1_r2_provenance.py -v`  
**Result:** `33 collected, 33 passed, 0 failed, 0 skipped, 1 warning in 86.58s (0:01:26)` (`exit_code: 0`, `self_test_passed: true`, `pre_manifest_ok: true`, `post_manifest_ok: true`, `911/911` protected matched, `suite_blocked_write_attempts: []`, `suite_blocked_network_attempts: []`, `suite_dotenv_suppressed_count: 3`).  
**Warning Assessment:** Single third-party `DeprecationWarning` in `starlette/testclient.py:53` (`anyio.abc.BlockingPortal`); zero impact on safety or acceptance.

### Collected & Executed Node IDs (33)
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

---

## 4. Pre/Post Source & Test Fingerprints + Protected Integrity (`911/911`)

All 15 executed files matched identically before and after execution:

| File | Bytes | Pre & Post SHA-256 |
| :--- | ---: | :--- |
| `docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/run_wp02a4_b2_pilot_r2.py` | 49,114 | `d5fd92e061784dc5c334e459d22bb4ffc0a92d7ef7a10c965fed21ccc2ff2e61` |
| `docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/run_b2_preflight_r2_isolated.py` | 2,566 | `67f5256ca1d5909992177d25a2257067050fc762092f5554f87583d562e95f5a` |
| `docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/wp02a4_b2_pilot_manifest_r2.json` | 3,033 | `a37099878d45148ce489fd8090a797bea0e090386d495f901bb2b81864b73641` |
| `backend/detection_spec/provider_telemetry.py` | 66,441 | `3b49349373bde3b19b18cf9c414ae0947be08a268ddc34d0c54ce40b40c3dbce` |
| `backend/detection_spec/groq_provider.py` | 67,846 | `79cbe20b9f5678217629383992f9ec5297f7e956323d7e05a2bceb6ab37d80f2` |
| `backend/application/services/generation_workflow_service.py` | 146,736 | `39d0b83e5691fb714f6e3bec9635142e6346d68446b9456bdc352e2ab588354b` |
| `backend/detection_spec/detection_spec_service.py` | 16,528 | `4fba369265c33b5aa04c35aac885fc5491fac80f6f23e3597f6cdf9538fc1362` |
| `backend/detection_spec/detection_spec_validator.py` | 117,720 | `e911de81faf431f3a5a3dddf43b464474e80be9bb16edf32a930c7e502cea8bd` |
| `backend/detection_spec/prompt_exposure_verifier.py` | 25,495 | `afa48fd3be50d1ddd72c1a719d7f7506367acae9846ff1a6d92c9e4fcb1e0001` |
| `tests/unit/test_wp02a4_b2_preflight_r2.py` | 45,325 | `aed1e1d02eaf85b4c116a56ac8f4964e947201aad61ccb9603e2e1ab1502a23d` |
| `tests/unit/test_wp02a4_b2_preflight_r1.py` | 14,925 | `59d3713f381ce88223bd4e1b82b557c51762617e9205cb26c2bffe6dc98912bd` |
| `tests/unit/test_wp02a4_b2_preflight.py` | 11,371 | `fd8e655e523bc09f458ff4022f074d18ef428852195dac84befc8eb9a4c8c52f` |
| `tests/unit/test_wp02a4_b1_r1_corrections.py` | 23,019 | `7eb5b53fdeef7d04471a042c2ab38cda2ef88088044389d6f94e29f83f48c9d5` |
| `tests/unit/test_wp02a1_provider_telemetry.py` | 16,368 | `e081af5a3e5746061fb5b42594756a5deacbb207edc1ecb6a1e4c4a9179a41d3` |
| `tests/unit/test_wp02a1_r2_provenance.py` | 18,098 | `8ce4f76b9f9c46c07dbe3154050a42330e58ed9dd6189b5e17bbc212f8418e6e` |

---

## 5. Changed Files Inventory (This Targeted Correction)

- `docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/run_wp02a4_b2_pilot_r2.py`
- `tests/unit/test_wp02a4_b2_preflight_r2.py`
- `docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/sanitized_preflight_result_r2.json`
- `docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/b2_preflight_r3_projection_tests.json`
- `docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/b2_preflight_r3_projection_tests.log`
- `docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/07_R3_PROJECTION_CORRECTION_AND_LIVE_HANDOFF.md`
- `docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/AW09_WP02A4_B2_PREFLIGHT_R2_REVIEW.zip`

---

## 6. Human-Only Live Execution Handoff

- **Exact Working Directory:** `C:\CT502H\thesis-cti`
- **Offline Preflight Command (run first, zero external calls):**
  ```powershell
  Set-Location C:\CT502H\thesis-cti
  .venv\Scripts\python.exe docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/run_wp02a4_b2_pilot_r2.py `
      --preflight-only `
      --staging-root "$env:TEMP\wp02a4_b2_preflight_r2_stage" `
      --out docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/sanitized_preflight_result_r2.json
  ```
- **Secure Credential Entry, Interactive Confirmation & Human-Only Live Command:**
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
- **Expected Progress & Safe Interruption:** `N01` runs first (`0` dispatches, `APPLICATION_INTEGRATION_BLOCKER`), followed sequentially by `P01`, `P02`, `P03`, `P04`, `P05` (bounded by `max_primary=6`, `max_repair=2`, `max_retry=2`, `max_total=10`). Any fatal provider error, model mismatch, or unverified provenance aborts immediately and marks remaining slots `SKIPPED_AFTER_ABORT`. Press `Ctrl+C` once to safely interrupt; `finally` clears `$env:GROQ_API_KEY` and `data/app.db` remains untouched.
- **Unique Result & Evidence Paths:**
  - Unique staging directory: `$env:TEMP\wp02a4_b2_live_stage\run_<UTC_TIMESTAMP>_<HEX>\` (`pilot_app.db`, `outputs\`)
  - Sanitized summary JSON: `docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2/live_pilot_result_r2.json`
- **Evidence Packaging Without Rerunning the Pilot:**
  ```powershell
  .venv\Scripts\python.exe -c "import hashlib, zipfile; from pathlib import Path; r2=Path('docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_preflight_r2'); z=r2/'AW09_WP02A4_B2_LIVE_EVIDENCE.zip'; fs=[r2/'live_pilot_result_r2.json', r2/'wp02a4_b2_pilot_manifest_r2.json', r2/'07_R3_PROJECTION_CORRECTION_AND_LIVE_HANDOFF.md']; zf=zipfile.ZipFile(z,'w',zipfile.ZIP_DEFLATED); [zf.write(p,p.name) for p in fs if p.exists()]; zf.close(); print(z, hashlib.sha256(z.read_bytes()).hexdigest())"
  ```
