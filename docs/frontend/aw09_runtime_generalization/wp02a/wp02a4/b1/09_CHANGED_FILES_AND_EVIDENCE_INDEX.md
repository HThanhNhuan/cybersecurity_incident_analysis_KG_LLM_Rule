# AW09-WP02A.4-B1 — Changed Files & Evidence Index

## Production Files Changed / Added

1. `backend/detection_spec/groq_provider.py` *(new)* — `GroqProvider`, `PilotDispatchBudgetGuard`, typed exceptions, explicit structured-output modes, direct TLS `httpx.Client` defaults.
2. `backend/detection_spec/provider_telemetry.py` — Registered `GroqProvider`, `OFFICIAL_VENDOR_HOSTS["groq"]`, `gsk_` secret redaction, `assess_groq_transport_origin`, `_inspect_httpx_effective_transport`, `_check_groq_response_provenance`, `model_mismatch`, and `scientific_cohort_eligible`.
3. `backend/application/integration/llm_runtime_factory.py` — `LLM_PROVIDER=groq`, `GROQ_LIVE_ENABLED`/`GROQ_API_KEY`/`GROQ_MODEL` validation, strict conflict checks, zero silent fallback, and `probe_readiness_detail()`.
4. `backend/api/routes/system.py` — Additive `config_error_code` and `fallback_policy="NO_SILENT_CROSS_VENDOR_FALLBACK"` on `/api/v1/capabilities`.
5. `backend/tickets/observable_extractor.py` — `B0-F01` source-local negation & trimmed `CommandLine` `char_span` alignment (removed duplicate cross-source loop in `extract_all()`).
6. `backend/application/integration/grounding_contract_adapter.py` — `B0-F02` clause-local negation/hypothesis filtering for narrative triggers.
7. `backend/rule_execution/app44d_mde_mapping.py` — `B0-F03` `MDE_NORMALIZATION_CONTRACT_VERSION = "app44d_mde_v1.1"` and documented path heuristic limitations.

## Test Files Added

1. `tests/unit/test_wp02a4_b1_preflight_closures.py`
2. `tests/unit/test_wp02a4_b1_groq_and_transport.py`

## Evidence & Review Artifacts (`docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b1/`)

- `01_B0_REVIEWER_CORRECTION_CLOSURE_MATRIX.md`
- `02_GROQCLOUD_IMPLEMENTATION_REPORT.md`
- `03_EFFECTIVE_TRANSPORT_AND_PROVENANCE_CONTRACT.md`
- `04_STRUCTURED_OUTPUT_AND_MODEL_COMPATIBILITY.md`
- `05_RETRY_AND_DISPATCH_BUDGET_REPORT.md`
- `06_OFFLINE_TEST_AND_ACCEPTANCE_REPORT.md`
- `07_REGRESSION_AND_PROTECTED_INTEGRITY_REPORT.md`
- `08_REVISED_LIVE_PILOT_PROTOCOL.md`
- `09_CHANGED_FILES_AND_EVIDENCE_INDEX.md`
- `10_FINAL_HANDOFF.md`
- `wp02a4_b1_acceptance_criteria.json`, `wp02a4_b1_diagnostics.json`, `wp02a4_b1_protected_before.json`, `wp02a4_b1_protected_after.json`, `wp02a4_b1_pre_git_status.txt`, `wp02a4_b1_post_git_status.txt`
- `b1_new_tests.{json,log}`, `b1_regression_batch_a.{json,log}`, `b1_regression_batch_b.{json,log}`, `run_b1_isolated.py`
