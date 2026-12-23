# AW09-WP02A.4-B2 — Quota-Aware Continuation Offline Test Execution Evidence

- **Command Executed (After Final Code/Test Edit):**
  `.\.venv\Scripts\python.exe -m pytest tests/unit/test_wp02a4_b2_quota_aware_continuation.py tests/unit/test_wp02a4_b2_multi_category_pilot.py -q`
- **Observed Outcome:** `30 passed in 320.40s (0:05:20)` (`0` failed, `0` skipped)
  - `tests/unit/test_wp02a4_b2_quota_aware_continuation.py`: `21/21` passed (`test_01`–`test_20`, with `test_09` parameterized across HTTP `401` and `403`)
  - `tests/unit/test_wp02a4_b2_multi_category_pilot.py`: `9/9` passed

## Verified Continuation Test Matrix (21/21)

1. `test_01_only_p02_to_p06_eligible` — Rejects `P01`, `N01`, `P99`, `INVALID` (`INELIGIBLE_CASE_SLOT`).
2. `test_02_single_case_per_invocation_contract` — Enforces `max_dispatches == 1` (`max_primary == 1`, `max_repair == 0`, `max_retry == 0`) and requires `--case-slot` for `--execute-live`.
3. `test_03_persistent_5_dispatch_budget_across_invocations` — Sequential execution across `P02`–`P06` increments persistent ledger `used_dispatches` `1..5`.
4. `test_04_duplicate_slot_dispatch_blocked` — Blocks re-execution of `P02` (`DUPLICATE_OR_IN_FLIGHT_SLOT_BLOCKED`).
5. `test_05_concurrent_execution_cannot_bypass_ledger_lock` — `ThreadPoolExecutor` lock contention caps per-slot at `1` and campaign total at `5`.
6. `test_06_sixth_dispatch_rejected_before_transport` — Rejects 6th dispatch (`CONTINUATION_BUDGET_EXHAUSTED`, `transport_calls == 0`).
7. `test_07_fingerprint_and_original_evidence_mismatch_abort_before_transport` — Aborts on `ORIGINAL_EVIDENCE_INTEGRITY_FAILED` and `FINGERPRINT_MISMATCH` with `transport_calls == 0`.
8. `test_08_mock_http_429_stops_without_retry_and_consumes_one_dispatch` — HTTP `429` stops without retry (`calls == 1`, `HTTP_429_QUOTA_EXHAUSTED`, `recommended_exit_code == 2`, `COMPLETED_HTTP_429`).
9. `test_09_mock_http_401_403_fails_closed_without_retry[401]` & `[403]` — Parameterized HTTP `401` and `403` raise `PROVIDER_AUTH_REJECTION` (`exit_code == 3`), set `campaign_halted = True`, and block subsequent slots (`CAMPAIGN_HALTED_FATAL_PROVIDER_REJECTION`).
10. `test_10_reserved_in_flight_slot_cannot_be_reused` — Blocks `RESERVED_IN_FLIGHT` reuse (`DUPLICATE_OR_IN_FLIGHT_SLOT_BLOCKED`, `transport_calls == 0`).
11. `test_11_missing_or_corrupted_ledger_fails_closed_before_dispatch` — Fails closed on `LEDGER_MISSING` and `LEDGER_CORRUPTED` (`transport_calls == 0`).
12. `test_12_mock_http_200_p02_reaches_persisted_rule_ready` — Mock HTTP `200` on `P02` verifies `COMPLETED_RULE_READY` (`recommended_exit_code == 0`), `rule_id`, `rule_artifact_sha256`, `staging_db_path`, `post_execution_integrity.ok == True`, and `actual_external_execution_verified == False`.
13. `test_13_unexecuted_cases_remain_not_executed_in_status` — Unexecuted slots `P03`–`P06` report `NOT_EXECUTED`.
14. `test_14_preflight_and_status_zero_dispatches_and_zero_credentials` — `external_llm_calls == 0`, `credential_access == 0` without `GROQ_API_KEY`.
15. `test_15_execute_live_refuses_without_confirmations` — CLI `--execute-live --case-slot P02` refuses without confirmations (`returncode == 4`, `HUMAN_AUTHORIZATION_REQUIRED`).
16. `test_16_deleting_ledger_after_reservation_blocks_reinitialization` — Deleting ledger after reservation blocks `--init-ledger` / `initialize()` and `read()` with `CAMPAIGN_ALREADY_INITIALIZED_LEDGER_MISSING`.
17. `test_17_windows_cross_process_ledger_enforcement` — Independent Windows `subprocess.Popen` processes share the ledger, serialize same-slot races (`1` `OK:P02`, `1` `ERR:DUPLICATE_OR_IN_FLIGHT_SLOT_BLOCKED`), preserve `RESERVED_IN_FLIGHT` lock across processes, and enforce the `5`-dispatch cap across `6` concurrent processes.
18. `test_18_human_authorization_boundary_and_unsafe_override_prevention` — Blocks direct live calls without `HumanAuthorizationContext`, forged/mismatched tokens, wrong interactive `EXECUTE_<SLOT>`, unsafe live overrides (`UNSAFE_LIVE_OVERRIDE`), multiple CLI modes, and `--case-slot` without `--execute-live`.
19. `test_19_mock_http_400_config_rejection_halts_campaign` — Mock HTTP `400` raises `PROVIDER_CONFIGURATION_REJECTION` (`exit_code == 3`), records `FAILED_FATAL_CONFIG`, sets `campaign_halted = True`, and blocks subsequent dispatches (`CAMPAIGN_HALTED_FATAL_PROVIDER_REJECTION`, `calls == 1`).
20. `test_20_case_level_json_timeout_and_semantic_classifications` — Verifies `REJECTED_JSON_GENERATION` (`json_parse_status == "FAILED"`), `FAILED_TIMEOUT_OR_UNCERTAIN` (`confirmed_transport_dispatched == False`, `responses_received == 0`), `REJECTED_SEMANTIC` (`DETECTION_SPEC_NOT_VERIFIED`), and `REJECTED_COMPILER` (all `recommended_exit_code == 1`).
