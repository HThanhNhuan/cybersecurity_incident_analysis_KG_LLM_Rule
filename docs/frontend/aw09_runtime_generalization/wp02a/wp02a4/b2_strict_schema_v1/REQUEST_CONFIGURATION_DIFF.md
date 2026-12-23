# AW09-WP02A.4-B2 — Request Configuration Difference Report

**Historical Failed Configuration (`json_object`):**
- Manifest: `docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_single_dispatch_diagnostic/diag_p01_manifest.json`
- Canonical Request Fingerprint (`SHA-256`): `e49a65ec3027b0dbba246afb12e351eeb4f97e56179bd0eaedac40dae6bc6f8c`

**New Versioned Configuration (`groq_strict_schema_v1`):**
- Manifest: `docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_strict_schema_v1/strict_schema_manifest.json`
- Canonical Request Fingerprint (`SHA-256`): `d5bfa0910c44fc556cc4b01d9f313fda8947fae8858ad3b88de117c8315a37fb`

---

## Sanitized Canonical Request Parameter Diff

| Parameter | Historical (`diag_p01_manifest.json`) | New (`groq_strict_schema_v1`) | Changed? |
| :--- | :--- | :--- | :--- |
| `provider_vendor` | `groq` | `groq` | No |
| `requested_model` | `openai/gpt-oss-20b` | `openai/gpt-oss-20b` | No |
| `LLM_EXECUTION_POLICY` | `external_strict` | `external_strict` | No |
| `GROQ_TIMEOUT_SECONDS` | `45` | `45` | No |
| `sampling_setting` | `provider_default_sampling` | `provider_default_sampling` | No |
| `max_output_tokens` | `null` | `null` | No |
| `source_ticket_id` / `uuid` | `TICKET-LIVE-E2E-005` / `09fa08ae-f267-47fe-a9b5-ecf5e6c1e3cc` | `TICKET-LIVE-E2E-005` / `09fa08ae-f267-47fe-a9b5-ecf5e6c1e3cc` | No |
| `ticket_content_hash` | `990a16bb73a505606a030ca08edfaa95c6d162bc41ad8cc379aed8a454bee23c` | `990a16bb73a505606a030ca08edfaa95c6d162bc41ad8cc379aed8a454bee23c` | No |
| `system_prompt` (`len` / `sha256`) | `3,519` chars / `53fb3406984473be9c0949ab490851bbac1e47e3c41cad2d81a7026578db0c9c` | `3,519` chars / `53fb3406984473be9c0949ab490851bbac1e47e3c41cad2d81a7026578db0c9c` | No |
| `base_user_prompt` (`len` / `sha256`) | `12,186` chars / `399b3b9a6ab9a5458c2e2acd7e53cbcef08a3a55ea7427b198cba5cfdebfb86a` | `12,186` chars / `399b3b9a6ab9a5458c2e2acd7e53cbcef08a3a55ea7427b198cba5cfdebfb86a` | No |
| `GROQ_STRUCTURED_OUTPUT_MODE` | `"json_object"` | `"json_schema"` | **Yes** |
| `GROQ_STRUCTURED_OUTPUT_STRICT` | `"false"` | `"true"` | **Yes** |
| `effective_response_format` | `{"type": "json_object"}` | `{"type": "json_schema", "json_schema": {"name": "llm_detection_specification_draft", "strict": true, "schema": <normalized_7717_chars>}}` | **Yes** |
| `effective_user_prompt` | Base prompt + `7,363`-char appended raw schema (`~19,623` chars) | Base prompt only (`12,186` chars; duplicate raw schema append removed) | **Yes** |
| `request_fingerprint_sha256` | `e49a65ec3027b0dbba246afb12e351eeb4f97e56179bd0eaedac40dae6bc6f8c` | `d5bfa0910c44fc556cc4b01d9f313fda8947fae8858ad3b88de117c8315a37fb` | **Yes** |
