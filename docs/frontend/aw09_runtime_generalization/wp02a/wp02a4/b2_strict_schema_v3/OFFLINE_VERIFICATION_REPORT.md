# AW09-WP02A.4-B2 — Strict Schema V3 Offline Verification Report

**Stop Gate:** `AW09_WP02A4_B2_STRICT_SCHEMA_V3_OFFLINE_READY_FOR_REVIEW`  
**Execution Mode:** OFFLINE ONLY (`0` external LLM calls, `0` `.env` access)  
**Provider Acceptance:** `PROVIDER_ACCEPTANCE_NOT_VERIFIED`  
**Additional Live Authorization:** `NOT_GRANTED`  
**V3 Canonical Request Fingerprint (`SHA-256`):** `50e5744917e22ad48d836ca03e8b0b4a6e0a3048e333d65fc37dd6be7f41bfe8`

---

## Summary
- **Configuration:** `groq_strict_schema_v3` (`GROQ_STRUCTURED_OUTPUT_MODE="json_schema"`, `GROQ_STRUCTURED_OUTPUT_STRICT="true"`, `GROQ_STRUCTURED_OUTPUT_MODE_VERSION="groq_strict_schema_v2"`, `GROQ_MAX_COMPLETION_TOKENS="8192"`).
- **Production Changes:** Minimal `max_completion_tokens` (`GROQ_MAX_COMPLETION_TOKENS`) support and conflict guard (`max_output_tokens` + `max_completion_tokens` rejected) in `backend/detection_spec/groq_provider.py` and `backend/detection_spec/provider_telemetry.py`. V1 (`d5bfa091...`) and V2 (`48d1e44d...`) fingerprints and schemas remain bit-for-bit unchanged.
- **V2 vs V3 Equivalence:** `V2_V3_REQUEST_PARAMETER_DIFF.json` confirms identical system prompt SHA-256, identical user prompt SHA-256, identical V2 normalized schema SHA-256, identical model (`openai/gpt-oss-20b`), identical sampling setting, and only `max_completion_tokens: null -> 8192`.
- **Offline Tests:** `50 passed in 121.04s` (`0` failed, `0` skipped, `0` warnings, `0` external calls).
- **Protected Artifacts:** `911/911` verified.
- **Historical Live Evidence:** `8/8` files verified unchanged against `HISTORICAL_EVIDENCE_INTEGRITY_MANIFEST.json`.
