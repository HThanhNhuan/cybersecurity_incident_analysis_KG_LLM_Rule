# Live OpenAI Provider Integration (Phase LLM-1.2A)

This document details the architecture, SDK integration contract, parameter compatibility, and safety mechanisms implemented in `backend/detection_spec/openai_provider.py`.

---

## 1. Provider Architecture & Interface Contract

Implemented in `backend/detection_spec/openai_provider.py`, `OpenAIResponsesProvider` connects the thesis pipeline to OpenAI's modern Responses API using typed structured outputs:

```mermaid
flowchart TD
    PromptBuilder["DetectionPromptBuilder\n(System Instructions + Context)"] --> Provider["OpenAIResponsesProvider"]
    
    subgraph Safeguards ["Provider Trust & Safety Boundary"]
        SafetySwitch{"OPENAI_LIVE_ENABLED == true?\n(Default: false)"}
        SecretSanitizer["Secret Masking & Sanitizer\n(Intercepts sk- keys in logs & exceptions)"]
        RetryPolicy["Bounded Retry Policy\n(max_retries=0 for smoke; <=1 runtime)"]
        ParamAdapter["Parameter Adapter\n(Omits temperature for gpt-6-luna)"]
    end
    
    Provider --> SafetySwitch
    SafetySwitch -->|False| OfflineBlock["Block / Raise ProviderError\n(Zero Network Traffic)"]
    SafetySwitch -->|True| SecretSanitizer
    SecretSanitizer --> RetryPolicy
    RetryPolicy --> ParamAdapter
    ParamAdapter --> ResponsesAPI["client.responses.parse(\n  model=OPENAI_MODEL,\n  instructions=system_prompt,\n  input=user_prompt,\n  text_format=LLMDetectionSpecificationDraft\n)"]
    ResponsesAPI --> Telemetry["Record SafeProviderMetadata\n(Response ID, Latency, Token Usage)"]
    ResponsesAPI --> ParsedDraft["LLMDetectionSpecificationDraft"]
```

---

## 2. Responses API & Local SDK Contract Audit

Audited against `openai==3.31.0` and `python-dotenv==1.2.4`:

1. **Native Structured Output:** Invoking `client.responses.parse(text_format=LLMDetectionSpecificationDraft)` automatically configures OpenAI's strict JSON Schema engine (`strict: True`, `additionalProperties: False`), guaranteeing that the server-returned JSON directly validates into the Pydantic draft model.
2. **Separation of Instructions and Input:** System instructions are passed via `instructions`, while bounded context and prompt constraints are passed via `input`.
3. **Telemetry Capture (`SafeProviderMetadata`):** The provider automatically extracts and records `response_id`, `input_tokens`, `output_tokens`, `total_tokens`, and `latency_ms` without exposing internal client handles.

---

## 3. Parameter Compatibility: Removal of Unconditional Temperature

During the initial live smoke execution with `OPENAI_MODEL=gpt-6-luna`, the OpenAI API returned HTTP 400:
`Unsupported parameter: 'temperature' is not supported with this model.`

- **Root Cause:** Reasoning and frontier models (such as `gpt-6-luna`) enforce fixed internal sampling policies and reject explicit `temperature` arguments.
- **Provider Patch (LLM-1.2A.2):** `OpenAIResponsesProvider` removes unconditional `temperature` passing. If `temperature` is `None` (or when using models that prohibit it), the argument is omitted entirely from the API call.

---

## 4. Safety & Governance Policies

1. **Fail-Closed Offline Default:** `OPENAI_LIVE_ENABLED=false` is enforced across all runtime configuration files. Unless explicitly set to `true` in a local, unversioned `.env`, the provider refuses execution with `ProviderOfflineError`.
2. **Offline Dry-Run Boundary:** The manual smoke script supports `--dry-run` (`python scratch/run_live_llm_smoke.py --dry-run`), verifying schema construction and prompt assembly with verified `NETWORK_CALLS=0`.
3. **Bounded Retry Semantics:** `max_retries` defaults to `0` for manual smoke tests (guaranteeing an exact-one-request limit) and is strictly capped at `1` for production flows. Unbounded retry loops are prohibited.
4. **Secret Protection & Exception Sanitization:** All exception strings and log messages are processed through an active sanitizer that strips configured API keys and masks OpenAI key patterns (`sk-[A-Za-z0-9_\-]{8,}` $\rightarrow$ `[REDACTED]`).

---

## 5. Cross-References

- Grounded Specification Contract: [LLM1_DETECTION_SPEC.md](file:///C:/CT502H/thesis-cti/docs/06_llm/LLM1_DETECTION_SPEC.md)
- Empirical Live Smoke Findings: [LLM12_LIVE_PILOT.md](file:///C:/CT502H/thesis-cti/docs/06_llm/LLM12_LIVE_PILOT.md)
- Test Suite Breakdown: [TEST_STATUS.md](file:///C:/CT502H/thesis-cti/docs/00_project_status/TEST_STATUS.md)

