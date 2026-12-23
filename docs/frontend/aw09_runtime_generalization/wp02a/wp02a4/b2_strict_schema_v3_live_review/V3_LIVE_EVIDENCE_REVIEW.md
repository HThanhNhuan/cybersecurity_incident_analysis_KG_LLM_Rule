# AW09-WP02A.4-B2 — V3 Live Evidence Review (`groq_strict_schema_v3`)

- **Timestamp:** `2026-12-04T06:11:15.934737+00:00`
- **Configuration:** `groq_strict_schema_v3` (`groq_strict_schema_v2` schema, `openai/gpt-oss-20b`, `max_completion_tokens=8192`)
- **Canonical Request Fingerprint:** `50e5744917e22ad48d836ca03e8b0b4a6e0a3048e333d65fc37dd6be7f41bfe8`
- **Generation Run ID:** `29280990-997a-4756-85dd-c22045df030b` (`TICKET-LIVE-E2E-005`)
- **Invocation ID / Provider Request ID:** `cd6f50cc-35a9-4b8d-9852-ef8088403f68` / `req_01m8ztv7rwedqa5syhx779jv97`
- **Provider Execution:** `HTTP 200`, `SUCCEEDED` (`3526 ms`), `runtime_model` matched, `actual_external_execution_verified = true`
- **Local Parsing & Pydantic:** `PASSED` (`LLMDetectionSpecificationDraft` valid)
- **Downstream Stage 9 (`SPEC_VERIFIED`):** `FAILED` (`validation_status = "NEEDS_REVISION"`, `validated_confidence = 0.4`, `failure_category = "SEMANTIC_GROUNDING_REJECTION"`, `sigma_compilation_blocked = true`)
- **Stages 10–12 (`RULE_COMPILED`, `RULE_VALIDATED`, `RULE_READY`):** `SKIPPED` (`DETECTION_SPEC_NOT_VERIFIED`)
- **Detection Specification Table:** `0` rows persisted (`NOT_RECORDED` — Stage 9 only persists `DetectionSpecificationRecord` when `VERIFIED`).
- **Integrity:** `10/10` historical live evidence files intact; `911/911` protected artifacts verified.
