# AW09-WP02A.4-B2 — Classification Correction Test Execution Evidence

- **Command Executed (After Final Code/Test Edit):**
  `.\.venv\Scripts\python.exe -m pytest tests/unit/test_wp02a4_b2_quota_aware_continuation.py tests/unit/test_wp02a4_b2_multi_category_pilot.py -q`
- **Observed Outcome:** **`53 passed in 281.33s (0:04:41)`** (`0` failed, `0` skipped)
  - `tests/unit/test_wp02a4_b2_quota_aware_continuation.py`: `44/44` passed (`test_01`–`test_29`, including parameterized provenance & failure checks)
  - `tests/unit/test_wp02a4_b2_multi_category_pilot.py`: `9/9` passed

## Added Provenance Contract Tests (`test_21`–`test_29`)

1. `test_21_actual_p02_provenance_contract_reconciles_to_rule_ready`: Reconciles `P02` observed provenance (`VENDOR_RESPONSE_CORROBORATED`, `ACTUAL_EXTERNAL_TRANSPORT`, `OFFICIAL_VENDOR_ENDPOINT`, `external_execution_verified=True`, `provider_trusted_external=True`, `provider_vendor="groq"`, `actual_provider_attempt_id="NOT_RECORDED"`) -> `COMPLETED_RULE_READY`, `exit_code == 0`.
2. `test_22_corroborated_external_execution_passes_all_predicates`: Confirms full acceptance predicate pass.
3. `test_23_mocked_execution_rejected_in_live_classification`: Rejects `MOCKED_NOT_VENDOR` in live mode (`FAILED_VERIFICATION_INCOMPLETE`, `exit_code == 1`).
4. `test_24_pending_or_uncorroborated_vendor_rejected`: Rejects `OFFICIAL_VENDOR_TRANSPORT_PENDING_OR_UNCORROBORATED` (`exit_code == 1`).
5. `test_25_missing_or_invalid_execution_origin_rejected`: Rejects `[None, "", "MOCK_TRANSPORT", "LOCAL_SIMULATION"]` (`4` cases, `exit_code == 1`).
6. `test_26_missing_or_invalid_endpoint_classification_rejected`: Rejects `[None, "", "CUSTOM_ENDPOINT", "LOCALHOST_ENDPOINT"]` (`4` cases, `exit_code == 1`).
7. `test_27_missing_false_or_nontyped_external_verified_rejected`: Rejects `[None, False, 1, "true", "True"]` (`5` cases, `exit_code == 1`).
8. `test_28_existing_model_fingerprint_correlation_and_rule_failures_rejected`: Rejects runtime model mismatch, fingerprint mismatch, missing `provider_request_id`, `CONFORMANCE_FAILED`, and missing `rule_rec` (`5` cases, `exit_code == 1`).
9. `test_29_p02_remains_consumed_and_cannot_dispatch_again`: Verifies real continuation ledger has `used_dispatches == 1`, `P02` in `reserved_slots`, and `check_slot_available("P02")` raises `DUPLICATE_OR_IN_FLIGHT_SLOT_BLOCKED`.
