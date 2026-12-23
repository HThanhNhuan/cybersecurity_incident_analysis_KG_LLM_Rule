# AW09-WP02A.4-B2 — Single-Dispatch Diagnostic Design

**Stop Gate:** `AW09_WP02A4_B2_SINGLE_DISPATCH_DIAGNOSTIC_SAFETY_CLOSED_READY_FOR_REVIEW`  
**Scope:** Integration diagnostic only (`0` external LLM calls in preparation/verification; `LIVE_EXECUTION_AUTHORIZATION_NOT_GRANTED`).

## 1. Locked Configuration & Request Equivalence (F01)
- **Runner:** `docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_single_dispatch_diagnostic/run_p01_single_diagnostic.py`
- **Manifest:** `docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_single_dispatch_diagnostic/diag_p01_manifest.json`
- **Preserved Parameters:** `LLM_PROVIDER=groq`, `GROQ_MODEL=openai/gpt-oss-20b`, `LLM_EXECUTION_POLICY=external_strict`, `GROQ_STRUCTURED_OUTPUT_MODE=json_object`, `GROQ_STRUCTURED_OUTPUT_STRICT=false`, `GROQ_TIMEOUT_SECONDS=45`, `NO_SILENT_CROSS_VENDOR_FALLBACK`, `provider_default_sampling`, `max_output_tokens=null`.
- **Authoritative Ticket:** `TICKET-LIVE-E2E-005` (`09fa08ae-f267-47fe-a9b5-ecf5e6c1e3cc`, `raw_hash`: `990a16bb73a505606a030ca08edfaa95c6d162bc41ad8cc379aed8a454bee23c`).
- **Pre-Dispatch Fingerprint Gate (`F01`):** `_pre_dispatch_fingerprint_gate` verifies canonical `compute_request_fingerprint` output against `e49a65ec3027b0dbba246afb12e351eeb4f97e56179bd0eaedac40dae6bc6f8c` *before* SDK invocation, transport dispatch, or budget reservation; post-execution comparison is retained as corroboration.

## 2. Interactive Confirmation, Immutable Output & Fail-Closed Status (F02–F04)
- **Interactive Gate (`F02`):** `--execute-live` + `--confirm-human-live-authorization` + interactive TTY prompt for `EXECUTE_SINGLE_P01_DIAGNOSTIC`.
- **Immutable Output (`F03`):** Default result path is `run_dir\diag_p01_result.json` inside unique staging; existing `--out` paths fail closed before dispatch.
- **Fail-Closed Status (`F04`):** `DIAGNOSTIC_COMPLETED_HTTP_SUCCESS`, `DIAGNOSTIC_COMPLETED_PROVIDER_ERROR`, `DIAGNOSTIC_ABORTED_PRE_DISPATCH`, `DIAGNOSTIC_INCOMPLETE_EVIDENCE`; CLI returns `0` only on `DIAGNOSTIC_COMPLETED_HTTP_SUCCESS` with `protected_manifest_ok`.
