# AW09-WP02A.4-B1 — Structured-Output & Model Compatibility Findings

**Reference Documentation Checked:** GroqCloud Structured Outputs (`console.groq.com/docs/structured-outputs`)
**Live Account Verification Status:** `NOT_VERIFIED` (Zero external API calls executed in B1)

## 1. Documented GroqCloud Structured-Output Support

- **Strict JSON Schema Mode (`response_format={"type": "json_schema", "json_schema": {"strict": True, ...}}`):**
  - Uses constrained token decoding to enforce schema compliance.
  - Documented as supported on **`openai/gpt-oss-20b`** and **`openai/gpt-oss-120b`**.
- **Best-Effort JSON Schema (`strict: False`) & JSON Object Mode (`{"type": "json_object"}`):**
  - Supported more broadly across Groq chat completion models (e.g. `llama-3.3-70b-versatile`, `meta-llama/llama-4-scout-17b-16e-instruct`), without token-level strict schema guarantees.

## 2. Implementation & Scientific Controls in `GroqProvider`

- **Explicit, Versioned Mode:** `structured_output_mode` (`"json_schema"` | `"json_object"`) and `structured_output_mode_version = "groq_structured_v1"` are explicit configuration fields included in `compute_request_fingerprint(...)` and `ProviderExecutionTelemetry`.
- **No Silent Mode Switching:** If a request fails (e.g., `BadRequestError` 400 on `json_schema`), `GroqProvider` fails closed with `GroqMalformedResponseError` (`GROQ_BAD_REQUEST`) and **never** silently retries in `json_object` mode.
- **Full Local Verification Regardless of Mode:** Both `json_schema` and `json_object` outputs undergo full `LLMDetectionSpecificationDraft.model_validate(...)` parsing and deterministic `DetectionSpecValidator` checks.
- **Proposed Pilot Primary Model:** `openai/gpt-oss-20b` (with `structured_output_mode="json_schema"`, `strict_json_schema=True` candidate, subject to live account availability verification when authorized).
