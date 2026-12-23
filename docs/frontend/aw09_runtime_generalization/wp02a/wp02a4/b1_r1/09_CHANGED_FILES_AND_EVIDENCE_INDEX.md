# AW09-WP02A.4-B1-R1 — Changed Files & Evidence Index

## Production Files Modified in B1-R1 (Strictly Within Section 9 Allowlist)

1. `backend/detection_spec/groq_provider.py` — `SharedPilotBudgetGuard`, `PilotExecutionContext`, `GroqBudgetGuardMissingError`, `httpx` request/response `event_hooks` transport boundary instrumentation, `_normalize_strict_schema_node`, `effective_response_format` fingerprinting, and `invocation_correlated` checks.
2. `backend/detection_spec/provider_telemetry.py` — `sdk_invocation_count`, `budget_reservation_count`, `http_response_received`, `parsed_response_ok`, `actual_request_url`, `invocation_correlated`, mismatched `sdk_client`/`http_client` & `max_retries > 0` rejections, missing `runtime_model` cohort-eligibility guard, and expanded fingerprint inputs.
3. `backend/application/integration/llm_runtime_factory.py` — `groq` strict injection parity in `_validate_injected_provider()` (`groq_live`, `GROQ_LIVE_DISABLED`, `GROQ_MODEL_MISSING`, `CONFIGURED_MODEL_MISMATCH`) and `pilot_context` binding in `get_llm_provider()`.
4. `backend/application/integration/grounding_contract_adapter.py` — Clause-local positive gating for `DestinationPort`, `TargetObject`, `TargetImage`, `GrantedAccess`, and platform inference (`B1-F06`).

## Test Files Added in B1-R1

1. `tests/unit/test_wp02a4_b1_r1_corrections.py` (`B1-F01` through `B1-F06` targeted tests).
2. `tests/unit/test_wp02a4_b1_groq_and_transport.py` (updated standalone `PilotDispatchBudgetGuard` concurrency test `max_primary=10`).

## Deliverables (`docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b1_r1/`)

- `01_B1_REVIEWER_FINDINGS_CLOSURE_MATRIX.md` through `10_FINAL_HANDOFF.md`
- `wp02a4_b1_r1_acceptance_criteria.json`, `wp02a4_b1_r1_diagnostics.json`, `wp02a4_b1_r1_protected_before.json`, `wp02a4_b1_r1_protected_after.json`, `wp02a4_b1_r1_pre_git_status.txt`, `wp02a4_b1_r1_post_git_status.txt`
- `b1_r1_new_tests.{json,log}`, `b1_r1_regression_batch_a.{json,log}`, `b1_r1_regression_batch_b.{json,log}`, `run_b1_r1_isolated.py`
