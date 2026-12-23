# AW09-WP02A.4-B0 — Proposed File Allowlist for WP02A.4-B1 Implementation

**Scope:** Proposed file allowlist for the future `AW09-WP02A.4-B1` offline implementation phase (NOT yet authorized for edit in B0).

## 1. New Production Files (Proposed)

1. `backend/detection_spec/groq_provider.py` — `GroqProvider` implementing `LLMProvider` over `openai.OpenAI(base_url="https://api.groq.com/openai/v1")` using `chat.completions.create` structured outputs, bounded retry (`<= 1`), typed errors, and `ProviderExecutionTelemetry`.

## 2. Modified Production Files (Proposed)

1. `backend/detection_spec/provider_telemetry.py` — Register `GroqProvider` in `_TRUSTED_IMPLEMENTATION_SPECS`, `OFFICIAL_VENDOR_HOSTS["groq"]`, `DEFAULT_VENDOR_BASE_URLS["groq"]`, `_SECRET_PATTERNS` (`gsk_...`), `_check_groq_response_provenance`, and effective transport / proxy inspection fields.
2. `backend/application/integration/llm_runtime_factory.py` — Add `"groq"` to `get_explicit_provider_env()`, `GROQ_LIVE_ENABLED` / `GROQ_API_KEY` / `GROQ_MODEL` validation, conflict detection, and `probe_readiness_detail()`.
3. `backend/api/routes/system.py` & `backend/api/schemas/system.py` — Additive readiness fields (`api_family`, `effective_endpoint_classification`, `fallback_policy: "NO_SILENT_CROSS_VENDOR_FALLBACK"`) if needed without breaking existing schema contracts.
4. `backend/application/services/generation_workflow_service.py` — Persist effective transport & proxy audit fields in `GenerationStepRecord` / `ProviderExecutionTelemetry` summaries.
5. `frontend/src/types/system.ts` & `frontend/src/services/researchEvidenceService.ts` — Optional additive display of configured vendor (`groq` / `gemini` / `openai`) and `configured_unverified` vs `verified_external` readiness.

## 3. New & Updated Test Files (Proposed)

1. `tests/unit/test_groq_provider.py` — Offline unit tests (mocked/loopback transport, safety switches, `gsk_` secret redaction, `json_schema` + `json_object` parsing, 0-retry auth/quota/malformed, 1-retry 429/timeout/5xx, `effective_transport_mode`).
2. `tests/unit/test_llm_runtime_factory_groq.py` — Policy/flag conflict matrix (`auto`, `external_strict`, `controlled_only`, `groq` vs `gemini` vs `openai`, no silent fallback).
3. `tests/unit/test_effective_transport_provenance.py` — Proxy/mount detection, loopback downgrade, custom endpoint downgrade, exact class identity spoofing rejection.

## 4. Strictly Forbidden / Out-of-Scope Paths

- `.env` (never read/printed/modified)
- `data/**`, `outputs/**`, `docs/research/**`, `docs/experiments/**`, `app44c_sup_v3_freeze_package/**`, `scratch/thesis_reference/**`, `AW08_C03_FINAL_CLOSURE_REVIEW.zip`
- Frozen `docs/frontend/aw09_runtime_generalization/wp01/**`, `wp02a0/**`, `wp02a1/**`, `wp02a1_r1/**`, `wp02a1_r2/**`, `wp02a2/**`, `wp02a3/**`
- Database schema migrations (`alembic/**` or table DDL changes)
