# AW09-WP02A.4-B2 — Completion Token Budget Audit (`V2` -> `V3`)

## 1. V2 Request Parameters Observed (`groq_provider.py`, `openai==3.31.0`)
- **Internal Config:** `GroqProvider.max_output_tokens` was `None` (no `GROQ_MAX_...` env var existed).
- **SDK `chat.completions.create` (`request_kwargs`):**
  - `model`: `"openai/gpt-oss-20b"`
  - `messages`: `[system, user]`
  - `response_format`: `{"type": "json_schema", "json_schema": {"name": "llm_detection_specification_draft", "strict": true, "schema": <V2>}}`
  - `max_completion_tokens`: **omitted**
  - `max_tokens`: **omitted**
  - `reasoning_effort`, `reasoning_format`, `temperature`, `top_p`: **omitted**
- **Gap Identified:** Previously, setting `max_output_tokens` in `GroqProvider` mapped to deprecated `max_tokens` rather than `max_completion_tokens`, and no env-configurable `GROQ_MAX_COMPLETION_TOKENS` existed.

## 2. Model & SDK Compatibility (`8192`)
- **Installed SDK (`openai==3.31.0`):** `Completions.create` explicitly accepts `max_completion_tokens` (as well as `max_tokens`, `reasoning_effort`, `temperature`, `top_p`).
- **Groq Public Docs (`console.groq.com`):** `max_completion_tokens` is the standard parameter for `openai/gpt-oss-20b` (context window `131,072`, max output `65,536` tokens), replacing deprecated `max_tokens`. `8192` is well within `65,536`.

## 3. Minimal Production Support Added for V3
- `backend/detection_spec/provider_telemetry.py`: Added optional `max_completion_tokens: Optional[int] = None` to `compute_request_fingerprint` (included in canonical payload only when non-`None`, preserving V1 and V2 fingerprints bit-for-bit).
- `backend/detection_spec/groq_provider.py`: Added `max_completion_tokens` (`GROQ_MAX_COMPLETION_TOKENS`), fail-closed validation (`<= 0` or conflicting with `max_output_tokens` raises `GroqConfigurationError`), `request_kwargs["max_completion_tokens"] = self.max_completion_tokens`, and fingerprint inclusion.
