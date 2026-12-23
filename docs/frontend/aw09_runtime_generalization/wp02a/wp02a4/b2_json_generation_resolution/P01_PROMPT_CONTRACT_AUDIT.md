# P01 Prompt Contract Audit (`TICKET-LIVE-E2E-005`)

**Source Locations:**
- `backend/detection_spec/prompt_builder.py` (`SYSTEM_PROMPT_TEMPLATE` L23–57, `USER_PROMPT_TEMPLATE` L59–115)
- `backend/detection_spec/detection_spec_models.py` (`LLMDetectionSpecificationDraft`)
- `backend/detection_spec/groq_provider.py` (`generate_with_telemetry` L663–695, `_build_response_format` L621–631)

## 1. Prompt & Schema Metrics (Observed Offline / Staging DB)
- `system_prompt_char_count`: `3,519` (`system_prompt_sha256`: `53fb3406984473be9c0949ab490851bbac1e47e3c41cad2d81a7026578db0c9c`)
- `user_prompt_char_count` (pre-GroqProvider schema append): `12,186` (`user_prompt_sha256`: `399b3b9a6ab9a5458c2e2acd7e53cbcef08a3a55ea7427b198cba5cfdebfb86a`)
- Appended `LLMDetectionSpecificationDraft.model_json_schema()` (`groq_provider.py` L674–678): `7,363` chars (`defs: []`, 12 top-level properties, 4 required: `title`, `detection_objective`, `log_source`, `rationale`).
- Effective `user` message sent to Groq: `19,623` chars (~5,000–5,500 tokens), total input ~6,000–6,400 tokens (well within `131,072`-token context window).
- Canonical request fingerprint: `e49a65ec3027b0dbba246afb12e351eeb4f97e56179bd0eaedac40dae6bc6f8c` (verified identical across original pilot and single-dispatch diagnostic).

## 2. Audit Findings
- **Evidence Boundary:** `<UNTRUSTED_SECURITY_DATA>` cleanly isolates ticket/evidence JSON (`prompt_exposure_verification.verification_status == "VERIFIED"`). No prompt-injection strings exist in `TICKET-LIVE-E2E-005`.
- **Format Instructions:** Both `SYSTEM_PROMPT_TEMPLATE` (L56) and `USER_PROMPT_TEMPLATE` (L114) forbid markdown fences/backticks and extra prose, and `GroqProvider` appends `"Respond strictly with a single valid JSON object conforming to schema:"` (satisfying Groq's `json_object` JSON-mention requirement).
- **Identified Prompt Friction:**
  1. `USER_PROMPT_TEMPLATE` L62–100 includes non-JSON syntax (`true/false`, `"Txxxx" or null`, `<0.0 to 1.0>`) in `EXPECTED JSON OUTPUT SCHEMA:`.
  2. In `json_object` mode, `GroqProvider` duplicates schema specification by appending the full `7,363`-char JSON Schema after `<UNTRUSTED_SECURITY_DATA>`, increasing prompt complexity without enabling constrained decoding.
  3. Reasoning behavior is left at Groq's default (`reasoning_effort="medium"`, `max_tokens` omitted).
