# AW09-WP02A.4-B2 — JSON Generation Failure Analysis

**Stop Gate:** `AW09_WP02A4_B2_JSON_GENERATION_CORRECTION_READY_FOR_REVIEW`  
**Provider Failure Mechanism:** `invalid_request_error` / `json_validate_failed` (`"Failed to validate JSON. Please adjust your prompt. See 'failed_generation' for more details."`)  
**Underlying Generation Cause:** `UNDERLYING_GENERATION_CAUSE_NOT_CONFIRMED` (exact `failed_generation` payload was not retained per privacy contract).  
**Scope:** Offline investigation & correction design (`0` additional external LLM calls, `0` production/test/manifest modifications).

---

## 1. Confirmed Live Evidence Summary

- **Original Pilot (`live_pilot_result_r2.json`):** `N01=0` dispatches; `P01` (`TICKET-LIVE-E2E-005`) dispatched 1 request (`e49a65ec3027b0dbba246afb12e351eeb4f97e56179bd0eaedac40dae6bc6f8c`) -> HTTP 400 `GROQ_BAD_REQUEST` (`"Error code: 400"`).
- **Single-Dispatch Diagnostic (`diag_p01_result.json`):** Reproduced the exact `P01` request (`fingerprint_match: true`, `e49a65ec3027b0dbba246afb12e351eeb4f97e56179bd0eaedac40dae6bc6f8c`, `req_01m8zjn449eam9g283wpwv5028`, `3533 ms`) -> HTTP 400 `invalid_request_error` / `json_validate_failed` (`"Failed to validate JSON. Please adjust your prompt. See 'failed_generation' for more details."`).
- Both failed external attempts remain preserved as integration evidence (`external_execution_verified: false`, `scientific_cohort_eligible: false`, `treatment_contrast: NOT_ESTABLISHED`).

---

## 2. Why `json_validate_failed` Occurred (Confirmed Mechanisms vs. Unconfirmed Exact Tokens)

1. **Confirmed Configuration Mechanism:** The locked configuration uses `response_format={"type": "json_object"}` (`GROQ_STRUCTURED_OUTPUT_MODE="json_object"`, `GROQ_STRUCTURED_OUTPUT_STRICT="false"`). In `json_object` mode, Groq does **not** apply constrained schema decoding (`json_schema` `strict: true`); instead, the model generates tokens freely and Groq's server-side JSON validator rejects the output with `400 json_validate_failed` if the generated text is not valid JSON.
2. **Confirmed Prompt/Schema Factors:**
   - `PromptBuilder.USER_PROMPT_TEMPLATE` (`backend/detection_spec/prompt_builder.py` L61–100) embeds a pseudo-JSON example containing non-JSON placeholders (`"subtechnique": true/false`, `"parent_technique_id": "Txxxx" or null`, `"model_confidence": <0.0 to 1.0>`).
   - `GroqProvider.generate_with_telemetry` (`backend/detection_spec/groq_provider.py` L674–678) appends a second `7,363`-char raw JSON Schema onto `effective_user_prompt` when `structured_output_mode == "json_object"`.
   - `openai/gpt-oss-20b` is a reasoning model (default `reasoning_effort="medium"`), and `max_output_tokens` is `None`.
3. **Unresolved Limitation:** Because `failed_generation` is intentionally not persisted (privacy/security contract), we cannot observe whether `openai/gpt-oss-20b` emitted non-JSON prose, `<think>`/reasoning text, markdown fences, truncated JSON, or placeholder tokens from the pseudo-JSON example.
