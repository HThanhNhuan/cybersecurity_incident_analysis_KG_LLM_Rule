# AW09-WP03-B1-P1 — Quota-Constrained Protocol Amendment Assessment

**Stop Gate:** `AW09_WP03_QUOTA_AMENDMENT_NO_FEASIBLE_COMMON_BUDGET`
**Recommendation Code:** `NO_DEFENSIBLE_FULL_CAMPAIGN_COMPLETION_BUDGET`
**New Reserved Attempts:** `0` | **External LLM Dispatches:** `0` | **Credential Accesses:** `0` | **Provider Connectivity Tests:** `0`
**Original Campaign Budget:** `32` remaining | **Default Runtime Projection:** `KG_V1`
**Historical Continuation Budget:** `1/5 USED, 4/5 REMAINING` | **P03–P06:** `DEFERRED_NOT_AUTHORIZED`
**Further WP03 Live Execution:** `NOT_AUTHORIZED_IN_THIS_TASK`

## 1. Q01 — 32-Request Token Footprint Summary

- **Local Tokenizer:** `tiktoken:cl100k_base` (local approximation; exact Groq/`openai/gpt-oss-20b` tokenizer not fetched).
- **Effective Schema & Wrapper Overhead:** `GroqProvider._build_response_format` (`json_schema`, `strict=false`, compact JSON) = `1,468` tokens (`7,022` bytes); chat message wrapper estimate = `8` tokens.
- **First-Request Reconciliation (`REQ-R1-02-M3`):** Prompt-only = `3,992` tokens (unchanged); previous `1,869` measured raw `model_json_schema()` with default JSON spacing, whereas compact `_build_response_format` + `8`-token wrapper = `1,476` tokens, yielding `5,468` total estimated input tokens.
- **32-Request Input Statistics (with schema & wrapper):**
  - Minimum: `3,495` | Maximum: `6,140` (`REQ-R1-10-M3`, `TICKET-ST2-002`, `M3`)
  - Mean: `5,121.28` | Median: `5,310.0`
  - `M2` Maximum: `5,529` | `M3` Maximum: `6,140`
  - Total campaign prompt-only: `116,649` | Total campaign input (with schema): `163,881`

## 2. Q02 — Rate-Limit Accounting Semantics

- Known organization-level limits (`openai/gpt-oss-20b`): `RPM: 30`, `RPD: 1,000`, `TPM: 8,000`, `TPD: 200,000`. Project-level limits and remaining usage are unconfirmed.
- Public Groq rate-limit documentation (`console.groq.com/docs/rate-limits`) states that TPM caps combined input + output tokens over a 60s rolling window and warns that high `max_completion_tokens` with large prompts can trigger `429`/`413`, without publishing the exact internal pre-allocation formula.
- Accordingly, this assessment uses **`total_input_tokens_estimate + max_completion_tokens <= 8000`** as a conservative feasibility criterion.

## 3. Q03 — Common Completion Budget Feasibility (`8000 - 6140 - 512 = 1348`)

| Common Cap | Within 8000 TPM | Exceeding 8000 TPM | Feasible Pairs | Max Request Allowance | Min Headroom | >= 512 Margin | Total Campaign Allowance | Within 200k TPD |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 8192 | 0 | 32 | 0 | 14,332 | -6,332 | False | 426,025 | False |
| 4096 | 2 | 30 | 1 | 10,236 | -2,236 | False | 294,953 | False |
| 3072 | 12 | 20 | 5 | 9,212 | -1,212 | False | 262,185 | False |
| 2048 | 29 | 3 | 13 | 8,188 | -188 | False | 229,417 | False |
| 1792 | 32 | 0 | 16 | 7,932 | 68 | False | 221,225 | False |
| 1536 | 32 | 0 | 16 | 7,676 | 324 | False | 213,033 | False |
| 1024 | 32 | 0 | 16 | 7,164 | 836 | True | 196,649 | True |

## 4. Q04 & Q05 — Output Sufficiency & Recommendation

- **Historical `openai/gpt-oss-20b` Telemetry:**
  - `P01`: `prompt_tokens = 5,786`, **`completion_tokens = 2,632`**, `total_tokens = 8,418` (`http_status = 200`, `outcome = SUCCEEDED`; visible `generated_spec` = `2,271` chars).
  - `P02`: `prompt_tokens = 5,565`, **`completion_tokens = 2,092`**, `total_tokens = 7,657` (`http_status = 200`, `json_parse_status = PASSED`, `pydantic_validation_status = PASSED`).
  - Reasoning tokens are not separately reported by provider telemetry, so visible JSON size does not imply total completion sufficiency.
- **Verdict (`NO_DEFENSIBLE_FULL_CAMPAIGN_COMPLETION_BUDGET`):**
  - Caps `>= 2,048` fail the conservative `8,000` TPM ceiling on `3` to `32` requests.
  - Caps `1,536` and `1,792` violate the `512`-token safety margin (`324` and `68` headroom) and exceed `200,000` TPD allowance (`213,033` and `221,225`).
  - `1,024` (and the computed `1,348` ceiling) is less than half to two-thirds of the historical `2,092`–`2,632` completion tokens needed by `openai/gpt-oss-20b` for reasoning + `DetectionSpecification` JSON.

## 5. Q06 — Alternatives for Researcher Review (No Changes Applied)

1. **Confirm / Upgrade Quota:** Confirm whether Groq project/tier TPM can be raised above `~15,000` TPM so the frozen `8,192` cap remains feasible without changing the scientific protocol.
2. **Explicit Revised Protocol Amendment:** Only if explicitly approved by the researcher, issue a separate revised protocol amendment (e.g., switching to a non-reasoning model or revising prompt/budget structure) with new manifest, effective config, and authorization fingerprints.
