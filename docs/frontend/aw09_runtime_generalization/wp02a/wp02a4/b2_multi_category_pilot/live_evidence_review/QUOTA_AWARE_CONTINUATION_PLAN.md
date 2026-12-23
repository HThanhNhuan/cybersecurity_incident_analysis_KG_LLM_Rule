# AW09-WP02A.4-B2 — Quota-Aware Continuation Plan (`P02`–`P06`)

> [!IMPORTANT]
> **DESIGN ONLY — NOT IMPLEMENTED AND NOT AUTHORIZED FOR EXECUTION.**
> Requires separate reviewer approval and human-only terminal execution.

## 1. Preserved Baseline & Locked Configuration

- **Preserved Original Pilot**: `P01` (`rule_id = 2155fea5-2568-47d7-bc4f-b60901b10325`), `N01` (`BLOCKED_NEGATIVE_CONTROL`), and all 5 original HTTP 429 records (`P02`–`P06`) remain immutable in `run_20261204T085930Z_c3607b`. **Do not rerun `P01` or `N01`.**
- **Locked Cases**: Only `P02` (`TICKET-DS-003`), `P03` (`PILOT-B2-P02-FILE`), `P04` (`PILOT-B2-P03-REG`), `P05` (`PILOT-B2-P04-DNS`), and `P06` (`PILOT-MC-P06-ACCESS`) with identical raw input hashes and canonical request fingerprints (`REQUEST_FINGERPRINT_MANIFEST.json`).
- **Locked Runtime**: `openai/gpt-oss-20b`, `condition_aligned_v1`, `aligned_v1`, `groq_strict_schema_v2`, `max_completion_tokens=8192`, `max_retries=0`, `R1_SINGLE_REVISION`, `0` LLM repairs, `0` retries, `0` fallbacks.
- **Budget**: Maximum `5` new external dispatches (`1` per remaining case `P02`–`P06`).

## 2. Quota-Aware One-Case-at-a-Time Strategy

Because Groq's confirmed limit is **8000 TPM** (and each single request requires `5722–6846` tokens as observed in `P02`–`P06`), firing multiple cases within the same 60-second TPM window will trigger HTTP 429:
1. **Single-Slot Human Execution (`--case-slot P02`, then `P03`, ..., `P06`)**:
   - The human operator executes **one case per invocation** (or confirms readiness between cases only after the confirmed Groq TPM window has reset, rather than blind hardcoded sleeping or automated retries).
2. **Stop-on-429 Policy**:
   - Any HTTP 429 immediately halts further dispatches in that continuation session (`0` automatic retries).
   - Unexecuted cases remain explicitly recorded as `NOT_EXECUTED` (never marked failed).
3. **Separate Lineage & Reporting**:
   - Separate `run_id`, separate staging DB, and separate output directory (`continuation_runs/run_<timestamp>_<id>/`).
   - Report original pilot (`1/6` external 200, `5/6` HTTP 429) and continuation denominators separately; never merge or overwrite original pilot artifacts.
   - Scope remains `MULTI_CATEGORY_INTEGRATION_DIAGNOSTIC_ONLY` (`scientific_cohort_eligible = false`).
