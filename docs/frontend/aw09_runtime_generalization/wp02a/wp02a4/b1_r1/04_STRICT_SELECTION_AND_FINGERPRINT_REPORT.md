# AW09-WP02A.4-B1-R1 — Strict Selection & Request Fingerprint Verification

## 1. Strict Injection Parity (`LLMRuntimeFactory._validate_injected_provider`)

- Enforces identical policy, vendor, live-flag, pinned-model, and configured-model checks across `get_llm_provider()`, `validate_direct_provider_injection()`, and `test_provider_override` for `groq`, `gemini`, and `openai`.
- Zero silent cross-vendor or controlled-demo fallback.

## 2. Effective Request Fingerprint (`fingerprint_scope="CANONICAL_EFFECTIVE_REQUEST_PARAMETERS"`)

- Explicitly a **canonical parameter fingerprint** (not an HTTP wire fingerprint).
- Includes: `provider_vendor`, `requested_model`, `invocation_purpose`, `system_prompt`, `user_prompt`, `response_schema`, `temperature`, `max_output_tokens`, `structured_output_mode`, `structured_output_mode_version`, `strict_json_schema`, `effective_response_format`, and `sampling_setting`.
- Differential tests (`test_b1_f04_differential_fingerprints_and_strict_schema_normalization`) verified distinct SHA-256 digests when varying mode, `strict_json_schema`, schema, `max_output_tokens`, or prompt.

## 3. Groq Strict-Schema Audit (`LLMDetectionSpecificationDraft`)

- **Finding:** `LLMDetectionSpecificationDraft.model_json_schema()` omitted `8` defaulted fields from root `required` (`attack_techniques`, `condition`, `evidence_ids`, `filters`, `limitations`, `model_confidence`, `required_fields`, `selection_conditions`), which violates Groq `strict: true` requirements.
- **Resolution:** Added `_normalize_strict_schema_node()` when `strict_json_schema=True` (sets `additionalProperties: false` and all `properties` in `required`).
- **Pilot Recommendation:** Lock **`openai/gpt-oss-20b`** with explicit `structured_output_mode="json_object"` (or `json_schema` `strict=True` with normalized schema) — recommending **`json_object`** + full local `LLMDetectionSpecificationDraft.model_validate` + `DetectionSpecValidator` for maximum cross-model reliability. Actual account availability remains `NOT_VERIFIED`.
