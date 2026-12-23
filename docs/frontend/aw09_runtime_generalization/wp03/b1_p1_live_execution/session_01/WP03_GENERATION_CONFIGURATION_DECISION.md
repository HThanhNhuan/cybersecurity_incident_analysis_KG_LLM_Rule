# AW09-WP03 — Generation Budget Failure Assessment & Final Configuration Decision

**Stop Gate:** `AW09_WP03_GENERATION_CONFIGURATION_DECISION_READY`
**New Reservations:** `0` | **New External LLM Dispatches:** `0`
**Credential Accesses:** `0` | **Provider Connectivity Tests:** `0`
**Cumulative Reserved Attempts:** `3` | **Remaining Logical Campaign Budget:** `29`
**DEFAULT_RUNTIME_PROJECTION:** `KG_V1` | **Historical Continuation Budget:** `1/5 USED`
**P03–P06:** `DEFERRED_NOT_AUTHORIZED` | **Further Live Execution:** `NOT_AUTHORIZED`

---

## 1. Reconciled Observed Campaign State (3 Consumed Reservations)

From `docs/frontend/aw09_runtime_generalization/wp03/b1_p1_live_execution/campaign_state/WP03_B_PAIRED_M2_VS_M3/campaign_ledger.jsonl` (preserved unmodified):

1. **`REQ-R1-02-M3` (`TKT-8841`, `M3`):** `PROVIDER_FAILURE` (`TRANSPORT_ERROR`, `GroqServerError: Connection error.`, `http_status: null`, `runtime_model: null`).
2. **`REQ-R1-02-M2` (`TKT-8841`, `M2`):** `PROVIDER_FAILURE` (`MALFORMED_RESPONSE`, HTTP 400 `json_validate_failed`).
3. **`REQ-R1-03-M2` (`TKT-8840`, `M2`, `effective_max_completion_tokens=2816`):**
   - **Actual HTTP Response:** `200` | **Actual Finish Reason:** `length`
   - **Runtime Model:** `openai/gpt-oss-20b` (`provider_request_id: req_01m92m7my8ek8stegy4rabx5jz`)
   - **Actual Usage:** `prompt_tokens: 4771`, `completion_tokens: 2816`, `total_tokens: 7587`
   - **Raw Output Captured:** `YES` (`541` chars visible JSON, syntax valid, missing `rationale`)
   - **Output-Budget Exhaustion:** `OBSERVED` | **Complete `DetectionSpecification`:** `NO`
   - **Local Schema Validation:** `FAILED` (`MALFORMED_RESPONSE`)
   - **Verification:** `NOT_EXECUTED` | **Compilation:** `NOT_EXECUTED` | **Replay Effectiveness:** `NOT_EVALUATED`

---

## 2. Actual Generation Configuration & Groq Documentation Findings

- **`GroqProvider` SDK Request Kwargs (`backend/detection_spec/groq_provider.py` lines 1325–1339):** Passes `model`, `messages`, `response_format` (`json_schema`, `strict: false`), and `max_completion_tokens`. **`reasoning_effort` and `reasoning_format` are NOT explicitly supplied.**
- **Documented `openai/gpt-oss-20b` Defaults (`console.groq.com`):**
  - Default `reasoning_effort` is **`"medium"`**; supported values are **`"low"`**, **`"medium"`**, and **`"high"`**.
  - **Reasoning tokens consume `max_completion_tokens`:** `max_completion_tokens` bounds total generated tokens (internal reasoning tokens + visible completion tokens).
  - **`reasoning_format`** (`"parsed"`, `"raw"`, `"hidden"`) controls only returned representation (and `"raw"` is incompatible with JSON mode -> 400 error); it does **not** reduce token consumption.
- **`strict: true` Compatibility:** Raw `LLMDetectionSpecificationDraft.model_json_schema()` does **not** satisfy `strict: true` without `_build_strict_schema` normalization (defaulted fields are omitted from `required` in raw Pydantic output). Even with `_build_strict_schema`, `strict: true` enforces token-level constrained decoding without reducing reasoning-token usage and cannot prevent `finish_reason="length"` truncation.

---

## 3. Comparison of Minimal Configuration Alternatives

| Dimension | Alt A: Current Frozen Config (`reasoning_effort` omitted / `"medium"`, `strict=false`) | Alt B: `reasoning_effort="low"`, `strict=false` (All other settings unchanged) | Alt C: `reasoning_effort="low"`, `strict=true` |
|---|---|---|---|
| **Output Sufficiency** | High truncation risk (`REQ-R1-03-M2` exhausted `2,816` tokens with `541`-char JSON). | Expected to reduce internal reasoning tokens and leave more of `1,536`–`4,224` cap for JSON; **does not guarantee** zero truncation. | Same reasoning savings as B, but constrained decoding does not prevent `finish_reason="length"`. |
| **Reasoning Quality** | Baseline (`"medium"`), but frequently truncated before completion. | Reduced chain-of-thought depth (`"low"`), trading reasoning depth for completion feasibility. | Reduced chain-of-thought depth (`"low"`). |
| **Schema Compatibility** | Already compatible (`strict=false`). | Already compatible (`strict=false`). | Raw Pydantic schema needs `_build_strict_schema` normalization; higher risk of `400` schema rejections. |
| **Token-Budget Impact** | Same `max_completion_tokens` (`1,536`–`4,224`); `8,000` TPM preserved. | Same `max_completion_tokens` (`1,536`–`4,224`); `8,000` TPM preserved. | Same `max_completion_tokens`; `8,000` TPM preserved. |
| **Scientific Comparability** | Fully preregistered; no new protocol version needed. | Requires **new preregistered protocol version** (`reasoning_effort="low"`), new manifest/config/auth fingerprints, and explicit stratification from the 3 prior attempts. | Requires new protocol version + schema-mode change, confounding two variables. |

---

## 4. Final Recommendation (For Researcher Review — Not Applied)

- **Recommended Strategy:** **Alternative B (`reasoning_effort="low"`, `strict=false`, all other settings unchanged)** — if the researcher wishes to continue under the `8,000` TPM free-tier ceiling without switching models or upgrading tiers.
- **Mandatory Governance Conditions if Adopted:**
  1. Preserve the original amended manifest, original authorizations, and all `3` consumed reservations (`REQ-R1-02-M3`, `REQ-R1-02-M2`, `REQ-R1-03-M2`) unmodified.
  2. Maintain the single remaining **`29`-attempt cap** (no independent new budget).
  3. Issue a new append-only protocol version (`reasoning_effort="low"` bound in `FROZEN_EFFECTIVE_PROVIDER_CONFIG`, `GroqProvider`, and `effective_execution_fingerprint`) and a new `GRANTED` authorization.
  4. Explicitly document that this amendment is **informed by observed operational failures** (not originally preregistered), stratify prior `"medium"`-effort attempts separately from `"low"`-effort attempts, and keep `M2`/`M3` identical for every newly evaluated pair.
