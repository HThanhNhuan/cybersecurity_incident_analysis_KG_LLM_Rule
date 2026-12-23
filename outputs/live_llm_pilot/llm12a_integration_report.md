# Phase LLM-1.2A / LLM-1.2A.1: OpenAI Live Provider Integration & Pre-Live Smoke Report

**Date:** 2026-10-15  
**Workspace:** `C:\CT502H\thesis-cti`  
**Active Branch:** `research/llm-1.2-live-pilot`  
**Frozen Parent Checkpoint:** `62371b6 feat(llm): freeze grounded detection specification baseline`  
**Status:** IMPLEMENTED, DRY-RUN VERIFIED & TESTED (Mocked Offline Boundary; Zero additional live API calls were made during LLM-1.2A.2.
One prior controlled live smoke attempt was executed in LLM-1.2A
and failed at API parameter validation before generation.)

---

## 1. Executive Summary

Phase LLM-1.2A (and patch LLM-1.2A.1) establishes the production OpenAI provider integration layer (`OpenAIResponsesProvider`) for the thesis research repository. This adapter connects the previously frozen LLM-1 deterministic contract (`DetectionSpecificationService`, `DetectionContextAssembler`, `DetectionPromptBuilder`, and `DetectionSpecValidator`) to OpenAI's modern Responses API using native structured outputs.

All engineering and verification activities strictly adhered to an offline safety boundary:

- **Zero live network calls** were made during this phase or test execution.
- **`OPENAI_LIVE_ENABLED` remains `false`** by default across all runtime configurations.
- All integration tests are 100% mocked offline.
- Synthetic smoke fixtures in `scratch/run_live_llm_smoke.py` strictly adhere to the frozen schemas of `EnrichedSecurityTicket` (ST-2.3.1) and `EvidenceBundle` (EF-1.1).
- Offline dry-run verification (`python scratch/run_live_llm_smoke.py --dry-run`) succeeded completely with verified `NETWORK_CALLS=0`.
- The manual smoke script enforces an **exact-one-request policy** (`max_retries=0`), guaranteeing that when researchers eventually execute a live smoke test, at most one network request is made.
- No historical retrieval, Knowledge Graph (Method D), Evidence Fusion (EF-1.1), or Security Ticket (ST-2.3.1) algorithms were altered.

---

## 2. Local SDK Contract Audit

A preliminary audit of the installed Python packages confirmed:

- `openai==3.31.0`
- `python-dotenv==1.2.4`
- `pydantic>=2.0`

### 2.1 Responses API Interface

In `openai==3.31.0`, the primary structured generation endpoint is:

```python
client.responses.parse(
    model=model,
    instructions=system_prompt,
    input=user_prompt,
    text_format=LLMDetectionSpecificationDraft,
) -> ParsedResponse[TextFormatT]
```

Key verified characteristics:

1. **Separation of Instructions and Input**: The system prompt is passed via `instructions`, and the bounded context / user prompt is passed via `input`.
2. **Native Structured Output**: By supplying `text_format=LLMDetectionSpecificationDraft`, the SDK generates a strict JSON schema (`strict: True`, `additionalProperties: False`) and validates the server response directly into a typed Pydantic instance accessible via `response.output_parsed`.
3. **Fallback Parsing**: If `output_parsed` is missing or when `output_text` is returned (e.g. from markdown-fenced responses), defensive JSON deserialization extracts the draft dictionary.
4. **Telemetry Extraction**: The returned `ParsedResponse` exposes `.id`, `.status`, and `.usage` (`input_tokens`, `output_tokens`, `total_tokens`), which are recorded into `SafeProviderMetadata`.

---

## 3. Provider Architecture & Trust Boundaries

The system architecture cleanly maintains the untrusted model draft vs. trusted validated specification separation established in Phase LLM-1.1:

```
+-------------------------------------------------------------+
|                  EnrichedSecurityTicket                     |
|                            +                                |
|                      EvidenceBundle                         |
+-------------------------------------------------------------+
                              |
                              v
                 [DetectionContextAssembler]
             (bounded budget, anti-leakage audit)
                              |
                              v
                  [DetectionPromptBuilder]
             (untrusted delimiter, schema anchor)
                              |
                              v
                 [OpenAIResponsesProvider]
         - Fail-closed safety switch (LIVE_ENABLED)
         - Secret protection (API key masked)
         - Bounded retry policy (max 1 for runtime; 0 for smoke)
         - Responses API parse(text_format=Draft)
                              |
                              v
               [LLMDetectionSpecificationDraft]
           (12 model-permitted draft fields only;
           ZERO system-owned identity/validation fields)
                              |
                              v
                 [DetectionSpecValidator]
             (grounding, log source, ATT&CK,
             observables, logic syntax validation)
                              |
                              v
                 [DetectionSpecificationResult]
          (trusted ticket_id, bundle_id, spec_hash,
          validated_confidence, validation_status)
```

### 3.1 Model-Generated Fields vs. System-Owned Fields

The model draft (`LLMDetectionSpecificationDraft`) permits ONLY:

- `title`
- `detection_objective`
- `attack_techniques`
- `log_source`
- `required_fields`
- `selection_conditions`
- `filters`
- `condition`
- `rationale`
- `evidence_ids`
- `model_confidence`
- `limitations`

The model is strictly prohibited from controlling system-owned fields:

- `ticket_id`
- `evidence_bundle_id`
- `spec_version`
- `confidence`
- `validated_confidence`
- `validation_status`
- `validation_messages`
- `generated_at`
- `spec_hash`

Any attempt by the LLM or raw payload to supply these fields results in immediate rejection by `DetectionSpecificationService`.

---

## 4. Environment Configuration & Secret Protection

### 4.1 Environment Variables

All configuration is resolved dynamically from environment variables or `.env` via `python-dotenv`:

- `OPENAI_API_KEY`: Secret API key for authentication.
- `OPENAI_MODEL`: Target model identifier dynamically read from environment (e.g. `gpt-6-sol`, `gpt-6-luna`, or custom model). Code never hardcodes model identifiers as authoritative requirements.
- `OPENAI_LIVE_ENABLED`: Global live execution safety switch (must be `"true"` to permit network calls).
- `OPENAI_BASE_URL`: Optional custom API endpoint base URL.

### 4.2 Multi-Layer Secret Protection Policy

To guarantee zero credential leakage across all artifacts, telemetry, and debugging:

1. **`__repr__` and `__str__` Masking**: `OpenAIResponsesProvider.__repr__()` explicitly renders `api_key='***'` when configured, or `None` when empty.
2. **Exception Sanitization**: An active string sanitizer `_sanitize()` intercepts all exception strings, stripping explicit occurrences of the configured key and running regex replacement on generic OpenAI key patterns (`sk-[A-Za-z0-9_\-]{8,}` -> `[REDACTED]`).
3. **Telemetry Redaction**: `SafeProviderMetadata` excludes API keys, headers, and credentials by schema definition (`extra="forbid"`).
4. **No Raw API Logging**: Raw API payloads and headers are not logged to disk or console.

---

## 5. Live-Call Safety Switch

Before any network client invocation or SDK dispatch, `OpenAIResponsesProvider._check_safety_switch()` enforces three fail-closed preconditions:

1. **Live Generation Switch**:
   ```python
   if not self.live_enabled:
       raise OpenAILiveDisabledError(...)
   ```
2. **API Key Presence**:
   ```python
   if not self._api_key:
       raise OpenAIKeyMissingError(...)
   ```
3. **Model Configuration**:
   ```python
   if not self.model:
       raise OpenAIModelMissingError(...)
   ```

If any condition fails, execution halts immediately with zero network requests and zero retries.

---

## 6. Error Mapping & Retry Policy

The provider establishes explicit taxonomy separation for API errors:

| Exception Class                | Underlying Trigger                                        | Transient? | Provider Default Retry |       Smoke Retry Policy        |
| :----------------------------- | :-------------------------------------------------------- | :--------: | :--------------------: | :-----------------------------: |
| `OpenAILiveDisabledError`      | `OPENAI_LIVE_ENABLED != 'true'`                           |     No     |       0 retries        |            0 retries            |
| `OpenAIKeyMissingError`        | `OPENAI_API_KEY` empty / missing                          |     No     |       0 retries        |            0 retries            |
| `OpenAIModelMissingError`      | `OPENAI_MODEL` empty / missing                            |     No     |       0 retries        |            0 retries            |
| `OpenAIAuthenticationError`    | HTTP 401 (`AuthenticationError`)                          |     No     |       0 retries        |            0 retries            |
| `OpenAIPermissionDeniedError`  | HTTP 403 / 404 (`PermissionDeniedError`, `NotFoundError`) |     No     |       0 retries        |            0 retries            |
| `OpenAIQuotaError`             | Insufficient quota / billing exhaustion                   |     No     |       0 retries        |            0 retries            |
| `OpenAIMalformedResponseError` | Output missing structured fields or unparseable JSON      |     No     |       0 retries        |            0 retries            |
| `OpenAIRateLimitError`         | HTTP 429 (`RateLimitError`, non-quota)                    |    Yes     |    **Max 1 retry**     | **0 retries** (`max_retries=0`) |
| `OpenAITimeoutError`           | Request timeout (`APITimeoutError`)                       |    Yes     |    **Max 1 retry**     | **0 retries** (`max_retries=0`) |
| `OpenAIServerError`            | HTTP 5xx (`InternalServerError`, `APIConnectionError`)    |    Yes     |    **Max 1 retry**     | **0 retries** (`max_retries=0`) |

### Distinct Retry Policies:

1. **Production / Runtime Default:** `max_retries=1` allows a single bounded retry for transient network/server hiccups.
2. **LLM-1.2A Manual Smoke Policy:** `max_retries=0` strictly enforces **at most ONE API request** to prevent unexpected automated re-requests during initial connectivity testing.

---

## 7. Safe Provider Telemetry (`SafeProviderMetadata`)

For monitoring latency and token economy during future live pilots, `SafeProviderMetadata` captures:

- `provider`: `"openai"`
- `model`: Target model name (e.g. `"gpt-6-sol"`, `"gpt-6-luna"`)
- `api_family`: `"responses"`
- `response_id`: Unique OpenAI response ID if returned
- `status`: Completion status
- `latency_ms`: Measured end-to-end latency in milliseconds
- `input_tokens`: Prompt token count from `usage.input_tokens`
- `output_tokens`: Completion token count from `usage.output_tokens`
- `total_tokens`: Total token count from `usage.total_tokens`

The model is frozen (`frozen=True`) with `extra="forbid"` to prevent accidental attachment of sensitive context.

---

## 8. Mocked Unit Test Suite

The test suite in `tests/test_openai_llm_provider.py` provides 18 comprehensive tests with 100% mocked offline execution:

| Test Name                                                | Verified Invariant                                                         |
| :------------------------------------------------------- | :------------------------------------------------------------------------- |
| `test_live_provider_disabled_by_default`                 | Refuses execution when `OPENAI_LIVE_ENABLED=false`                         |
| `test_live_provider_requires_api_key`                    | Fails closed on missing or empty API key (env and arg)                     |
| `test_live_provider_requires_model`                      | Fails closed on missing or empty model (env and arg)                       |
| `test_openai_provider_uses_configured_model`             | Passes configured model name directly to `client.responses.parse`          |
| `test_response_schema_passed_to_openai_adapter`          | Passes `LLMDetectionSpecificationDraft` as `text_format`                   |
| `test_structured_response_mapped_to_draft_dict`          | Converts Pydantic model response to dict and populates telemetry           |
| `test_api_key_never_exposed_in_error`                    | Proves secret key is redacted in exception messages, `str()`, and `repr()` |
| `test_auth_error_fail_closed`                            | HTTP 401 fails closed with exactly 1 call (0 retries)                      |
| `test_rate_limit_retry_is_bounded`                       | HTTP 429 transient retries exactly once (2 calls); quota fails with 1 call |
| `test_fake_provider_remains_unchanged`                   | Verifies `FakeLLMProvider` remains default deterministic provider          |
| `test_provider_max_retries_zero_enforces_single_attempt` | Verifies `max_retries=0` limits execution to exactly 1 attempt             |
| `test_timeout_retry_is_bounded`                          | Timeout error retries at most once (2 calls)                               |
| `test_server_error_retry_is_bounded`                     | 500 error retries at most once (2 calls)                                   |
| `test_permission_denied_fail_closed`                     | 403 / 404 fails closed with 0 retries (1 call)                             |
| `test_malformed_response_handling`                       | Missing output raises `OpenAIMalformedResponseError`                       |
| `test_fallback_output_text_parsing`                      | Fallback markdown-fenced text is parsed into structured dictionary         |
| `test_offline_smoke_fixture_build`                       | Proves smoke fixtures assemble valid context and prompts offline           |
| `test_offline_smoke_dry_run_execution`                   | Proves smoke script dry-run executes cleanly with `NETWORK_CALLS=0`        |

---

## 9. Dependency Manifest Analysis

An audit of the repository root confirmed that no root-level `requirements.txt` or `pyproject.toml` is tracked in the repository. Dependencies are managed directly within the active `.venv` environment, which contains:

- `openai==3.31.0`
- `python-dotenv==1.2.4`
- `pydantic>=2.0`

In accordance with Section 10 of the governance directives, no duplicate dependency manifest was created.

---

## 10. Smoke Script: Dry-Run Proof & Manual Invocation Procedure

A standalone smoke test harness is implemented at:
`scratch/run_live_llm_smoke.py`

### 10.1 Offline Dry-Run Verification Proof

Command executed:

```powershell
.\.venv\Scripts\python.exe scratch\run_live_llm_smoke.py --dry-run
```

Verified Output:

```
============================================================
OFFLINE DRY-RUN EXECUTION SUMMARY
============================================================
Ticket ID:                TICKET-SMOKE-001
Bundle ID:                BUNDLE-SMOKE-001
Context Hash:             ae6378e6b8bc0acfe2e3bb14d6578e8366c7071b24c5fdd183e6b1107f2d13df
Context Serialized Chars: 4796
Configured Model:         gpt-6-sol
System Prompt Chars:      1987
User Prompt Chars:        7758
Response Schema Valid:    True (LLMDetectionSpecificationDraft)
NETWORK_CALLS=0
============================================================
```

### 10.2 Procedure for Later Researcher Manual Live Call:

1. Verify credentials and model in local `.env`:
   ```bash
   OPENAI_API_KEY=sk-...
   OPENAI_MODEL=<configured_model>
   ```
2. Enable live generation in the active shell:
   ```powershell
   $env:OPENAI_LIVE_ENABLED = "true"
   .\.venv\Scripts\python.exe scratch\run_live_llm_smoke.py
   $env:OPENAI_LIVE_ENABLED = "false"
   ```

The script instantiates `OpenAIResponsesProvider(..., max_retries=0)` enforcing strictly at most one network request attempt. It prints only safe summary fields and never leaks API keys or full prompts.

---

## 11. First Controlled Live Smoke Attempt

A single, controlled live manual smoke request was executed by the researcher with the following parameters:

- `OPENAI_MODEL=gpt-6-luna`
- `max_retries=0`

### 11.1 Diagnostic Metadata

| Attribute                      | Observed Value                                                           | Notes                                           |
| :----------------------------- | :----------------------------------------------------------------------- | :---------------------------------------------- |
| **Model**                      | `gpt-6-luna`                                                             | Target model configured in `.env`               |
| **Result**                     | `HTTP 400 Bad Request`                                                   | Fail-closed immediate termination               |
| **Failure Stage**              | API request parameter validation                                         | Client-to-server parameter validation           |
| **Reported Reason**            | `Unsupported parameter: 'temperature' is not supported with this model.` | Provider sent `temperature=0.0` unconditionally |
| **Network Attempts**           | `1`                                                                      | `max_retries=0` enforced exactly one attempt    |
| **Generation Completed**       | `false`                                                                  | Request rejected before generation execution    |
| **Structured Output Received** | `false`                                                                  | Zero output tokens generated                    |
| **Validator Executed**         | `false`                                                                  | Pipeline halted at API network boundary         |

_(Note: Sensitive credentials, API keys, and authorization headers were strictly excluded and never stored)._

---

## 12. Scientific Interpretation & Hotfix (LLM-1.2A.2)

### 12.1 Interpretation

The rejection of `temperature` by `gpt-6-luna` represents an **API-surface compatibility finding**, not a model-quality or prompt-engineering failure. Specifically:

- It provides **zero evidence** regarding model reasoning capabilities, ATT&CK grounding fidelity, hallucination rates, or detection specification quality, because generation never began.
- The error occurred purely at the HTTP parameter parsing stage of OpenAI's Responses API for this specific model family.

### 12.2 Resolution: Model-Agnostic Parameter Dispatch

Phase LLM-1.2A.2 resolved this defect across all models:

1. Removed unconditional `temperature` dispatch from `OpenAIResponsesProvider.generate()`.
2. Cleaned `request_kwargs` to supply only required semantic inputs: `model`, `instructions`, `input`, and `text_format`.
3. Preserved strict model-agnosticism without model-name hardcoding (e.g. no `if model == 'gpt-6-luna'`).
4. Enhanced `BadRequestError` exception mapping to explicitly identify parameter validation errors (`OpenAI request rejected as invalid/unsupported API parameters`).

---

## 13. Scientific Limitations & Boundaries

1. **No Live Model Quality Claims**: Phase LLM-1.2A / LLM-1.2A.2 validates ONLY the SDK adapter, schema dispatch, safety switches, and response mapping. No claims are made regarding model reasoning quality or detection accuracy.
2. **No Benchmark Evaluation**: This phase does NOT evaluate against CTI-REALM benchmark ground-truth labels.
3. **No Sigma Rule Generation**: Rule syntax compilation and translation remain deferred to downstream phases.
4. **No Telemetry Validation**: In-cluster telemetry verification and false positive testing remain deferred.

---

## 14. Verification Sign-Off

- **Parent Checkpoint:** `62371b6`
- **Active Branch:** `research/llm-1.2-live-pilot`
- **Total Provider & Smoke Tests:** 20 passing (100% mocked offline)
- **Cumulative Test Regression:** 375 tests passing across 5 stages
- **Dry-Run Status:** Verified (`NETWORK_CALLS=0`)
- **First Live Attempt:** Exactly 1 call executed (HTTP 400 parameter rejection; documented)
- **Live Calls in LLM-1.2A.2:** ZERO (purely offline verification)
- **Recommendation:** `READY FOR SECOND MANUAL SMOKE ATTEMPT`
