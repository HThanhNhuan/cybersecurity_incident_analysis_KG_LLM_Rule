# AW09-WP02A.4-B0 — Offline Test & Acceptance Plan for WP02A.4-B1

**Work Package:** `AW09-WP02A.4-B0` (Design Only)

## 1. Mandatory Offline Verification Gates (Before Any Pilot Dispatch)

All B1 verification MUST execute inside the fail-closed isolated test runner (`isolated_test_runner.py` with `NO_PROXY=127.0.0.1,localhost` for local loopback tests) with **0 external network calls** and **100% protected manifest integrity**.

| Gate ID | Test Scope | Required Pass Criteria |
|---|---|---|
| **G-01** | `GroqProvider` safety switches & secret protection | Missing `GROQ_LIVE_ENABLED`, `GROQ_API_KEY`, or `GROQ_MODEL` fails closed pre-dispatch (`attempt_count=0`, `PRE_DISPATCH_CONFIG_ERROR`); `gsk_...` redacted in all logs/errors. |
| **G-02** | `GroqProvider` retry & error taxonomy | 401/403/404/Quota/Malformed -> 0 retries; 429/Timeout/5xx -> max 1 retry with `AttemptOutcomeRecord` & bounded `Retry-After <= 5s`. |
| **G-03** | Effective transport & proxy provenance | Loopback `MockServer` -> `SIMULATED_LOCAL_ENDPOINT`, `external_execution_verified=False`; proxy env/mount -> `proxy_detected=True`; `MockTransport` -> `MOCKED_EXTERNAL_TRANSPORT`; only genuine `httpx2.HTTPTransport` + `api.groq.com` + `ChatCompletion` ID/model -> `ELIGIBLE_EXTERNAL_VERIFIED`. |
| **G-04** | `LLMRuntimeFactory` strictness & no silent fallback | `external_strict` + `groq` never falls back to `gemini`, `openai`, or `controlled`; ambiguous dual/triple live flags raise `AMBIGUOUS_MULTIPLE_LIVE_PROVIDERS`. |
| **G-05** | `/api/v1/capabilities` & frontend readiness | Zero external calls during probe; `configured_provider="groq"` reports `readiness_state="configured_unverified"`, `external_execution_verified=False`. |
| **G-06** | Preflight & multi-category regression | `test_wp02a4_b0_preflight.py`, `test_wp02a3_*`, `test_grounding_contract_adapter.py`, `test_fresh_ticket_workflow.py`, `test_app44d_mde_mapping.py` all pass with 0 regressions. |
