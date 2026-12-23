# Recommended Correction & Offline Verification Plan

## 1. Recommended Minimal Correction: Option B (`json_schema` + `strict: true`)

- **Configuration Change (Upon Separate Reviewer Approval):**
  - `GROQ_STRUCTURED_OUTPUT_MODE = "json_schema"`
  - `GROQ_STRUCTURED_OUTPUT_STRICT = "true"`
  - Keep `model = "openai/gpt-oss-20b"`, `external_strict`, `TICKET-LIVE-E2E-005`, `P01`–`P05` protocol, KG retrieval, and Pydantic `LLMDetectionSpecificationDraft` validation completely unchanged.
- **Why Smallest Evidence-Supported Choice:**
  - `GroqProvider` already implements `_build_response_format` (`json_schema`) and `_normalize_strict_schema_node` (`additionalProperties: False`, all properties `required`), so **no production code rewrite** is needed unless Groq's `strict: true` schema validator rejects Pydantic metadata keywords (`minimum`/`maximum`, `default`, `title`, `description`) — in which case stripping unsupported schema keywords in `_normalize_strict_schema_node` is a 5-line follow-up.
  - Creates a **new request configuration version** (`groq_structured_v1` / `json_schema` `strict=true`) with a new canonical request fingerprint; original `e49a65ec3027b0dbba246afb12e351eeb4f97e56179bd0eaedac40dae6bc6f8c` failed runs remain preserved as separate `json_object` integration evidence.

## 2. Offline Verification Plan (Before Any Future Single-Dispatch Test)
1. Verify `_normalize_strict_schema_node(LLMDetectionSpecificationDraft.model_json_schema())` offline for `additionalProperties: False`, complete `required` lists, and absence of `$defs`/recursion.
2. Verify `GroqProvider(structured_output_mode="json_schema", strict_json_schema=True)` emits `response_format={"type": "json_schema", "json_schema": {"name": "llm_detection_specification_draft", "strict": True, ...}}` and does **not** append the duplicate `7,363`-char schema string to `effective_user_prompt`.
3. Update the diagnostic manifest's `expected_request_fingerprint_sha256` to the new `json_schema` `strict=true` canonical fingerprint (tagged as a new configuration version) and verify `1` offline pre-dispatch gate pass before requesting human-only single-dispatch authorization.
