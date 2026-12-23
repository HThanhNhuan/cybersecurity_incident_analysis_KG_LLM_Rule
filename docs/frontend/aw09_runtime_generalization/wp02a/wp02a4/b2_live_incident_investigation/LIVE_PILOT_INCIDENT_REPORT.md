# AW09-WP02A.4-B2 — Live Pilot Incident Report

**Incident Status:** `AW09_WP02A4_B2_INCIDENT_ROOT_CAUSE_UNCONFIRMED`  
**Root Cause Finding:** `ROOT_CAUSE_NOT_CONFIRMED` (exact provider HTTP 400 error body was not retained in `live_pilot_result_r2.json` or `pilot_app.db`).  
**Execution Scope:** Read-only offline investigation (`0` additional external LLM calls, `0` `--execute-live` runs, original evidence preserved untouched).

---

## 1. Incident Summary

- **Pilot ID:** `aw09_wp02a4_b2_pilot_r2`
- **N01 (`PILOT-B2-N01-NEG`):** `FAILED` with `APPLICATION_INTEGRATION_BLOCKER`, `budget_delta.total == 0` (`0` external dispatches).
- **P01 (`TICKET-LIVE-E2E-005`, `09fa08ae-f267-47fe-a9b5-ecf5e6c1e3cc`):**
  - `generation_run_id`: `61d10739-4af1-4d34-800d-57bffcd7b97e`
  - `invocation_id`: `ed704e1b-3f76-4da1-aa95-24ff67a0b2f1` (`SPEC_DRAFT`)
  - `actual_request_url`: `https://api.groq.com/openai/v1/chat/completions`
  - `effective_transport_mode`: `DIRECT_VENDOR_TLS` (`proxy_detected: false`, `custom_mount_detected: false`, `redirects_enabled: false`, `tls_verify_enabled: true`, `trust_env_enabled: false`)
  - `requested_model`: `openai/gpt-oss-20b` (`runtime_model: null`)
  - `http_status`: `400`, `sanitized_error_code`: `GROQ_BAD_REQUEST`, `sanitized_error_message`: `"Error code: 400"`
  - `provider_request_id`: `null`
  - `budget_delta`: `{"total": 1, "primary": 1, "repair": 0, "retry": 0}`
  - `repair_attempts`: `0`, `retry_attempts`: `0`
  - `external_execution_verified`: `false`, `scientific_eligibility`: `INELIGIBLE_UNKNOWN_ORIGIN`
- **P02–P05:** `SKIPPED_AFTER_ABORT` (`reason`: `FATAL_PROVIDER_CONDITION:GROQ_BAD_REQUEST`).
- **Protected Integrity:** `911/911` matched (`protected_manifest_ok: true`).

---

## 2. Read-Only Staging DB Inspection (`pilot_app.db`)

Inspected `generation_steps` for `generation_run_id = '61d10739-4af1-4d34-800d-57bffcd7b97e'` in SQLite read-only mode (`?mode=ro`):
- `CREATED` through `CONTEXT_BUILT`: `SUCCESS`
- `DRAFT_GENERATED`: `FAILED` (`error_code: "LLM_DRAFT_FAILED"`, `system_prompt_char_count: 3519`, `user_prompt_char_count: 12186`, `kg_triples_injected_count: 0`, `prompt_exposure_verification.verification_status: "VERIFIED"`, `provider_telemetry.sanitized_error_message: "Error code: 400"`, `provider_request_id: null`)
- `SPEC_VERIFIED` through `RULE_READY`: `SKIPPED`

No more specific provider error code (`error.code`, `error.type`, `error.param`) or sanitized response body was retained in `live_pilot_result_r2.json` or `pilot_app.db`.

---

## 3. Scientific Interpretation Preserved

- `P01` recorded `KG_ASSISTED` architecture, `EXECUTED` KG mode, `2` selected graph triples, `0` injected KG triples (`kg_triples_injected_count: 0`), no serialized `KG_ONLY` or `DUAL_ORIGIN` evidence, and no successful external generation.
- `P05` was not executed (`SKIPPED_AFTER_ABORT`).
- `treatment_contrast.verified_exposure_contrast` remains `NOT_ESTABLISHED`.
