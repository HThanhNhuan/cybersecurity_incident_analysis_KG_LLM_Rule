# AW09-WP02A.4-B2 — Multi-Category Live Evidence Review Report

**Stop Gate:** `AW09_WP02A4_B2_MULTI_CATEGORY_LIVE_EVIDENCE_REVIEW_READY`  
**Live Authorization:** `NOT_GRANTED`  
**Evidence Scope:** `MULTI_CATEGORY_INTEGRATION_DIAGNOSTIC_ONLY` (`scientific_cohort_eligible = false`)

## 1. Evidence Preservation & Integrity

- Original result JSON (`51815` bytes, `50a353cb276631c830fc22e0d1c3d66441e26e2415e3a2c54c45769cb4c91448`) and staging SQLite (`1232896` bytes, `b33aaac80b330f2977f8a2593eea6ff0be61627ac22cd38f27e0b4f5b5d5cbb6`) verified intact and archived byte-identically under `live_evidence_review/archive/` with zero WAL/SHM sidecar files (`ORIGINAL_LIVE_EVIDENCE_MANIFEST.json`).
- Protected artifacts: **911/911** intact; Prior historical live evidence: **10/10** intact.

## 2. Independent P01 Verification (`TICKET-LIVE-E2E-005`)

- **Persisted DB Lineage**: `generation_runs.status = COMPLETED`, `current_stage = RULE_READY`, `detection_specifications.validation_status = VERIFIED`, `sigma_rules.id = 2155fea5-2568-47d7-bc4f-b60901b10325`, `validation_runs.conformance_status = CONFORMANCE_VERIFIED` (`pysigma_valid = True`, `schema_valid = True`), `draft_revision_attempts = 0`.
- **Provider Telemetry**: `http_status = 200`, `provider_request_id = req_01m904g0e3eadtnv65mcn0z6n0`, `requested_model = runtime_model = openai/gpt-oss-20b` (`model_mismatch = False`), `actual_request_url = https://api.groq.com/openai/v1/chat/completions`, `external_execution_verified = True`. Expected, observed, and persisted request fingerprints all match (`1a401f6936e128285a917993c92bc27b56d697b5120179d9f83acc0dd077760f`).
- **Provider Attempt ID**: `NOT_RECORDED` (schema records `attempt_number = 1` inside `attempt_outcomes` correlated to `invocation_id` and `provider_request_id` without a separate attempt UUID).
- **Exported Sigma Rule**: Saved unmodified to `P01_GENERATED_SIGMA_RULE.yml` (`sha256` matches `sigma_rules.artifact_sha256`).

## 3. P01 KG Evidence Lineage (`P01_KG_LINEAGE_VERIFICATION.json`)

| Stage | Flat-only | KG-only |
|---|---:|---:|
| Discovered | 50 | 1 |
| Selected | 10 | 0 |
| Included | 10 | 0 |
| Serialized | 10 | 0 |
| Cited | 3 | 0 |
| Verified | 3 | 0 |

The single KG-only candidate was excluded at selection with fusion score `0.295` (`BELOW_FUSION_BUDGET_CUTOFF`). KG did **not** contribute to the generated P01 rule.

## 4. Budget, N01, and P02–P06 Summary

- **Global Budget**: `6` reservations, `6` actual transport dispatches, `6` responses received (`1` HTTP 200 + `5` HTTP 429), `0` retries, `0` LLM repairs, `0` fallbacks, `0` mock dispatches (`BUDGET_AND_NEGATIVE_CONTROL_VERIFICATION.json`).
- **N01 (`PILOT-B2-N01-NEG`)**: Stopped at `CONTEXT_BUILT` with `error_code = APPLICATION_INTEGRATION_BLOCKER`, `0` reservations, `0` dispatches, `0` specifications, `0` rules.
- **P02–P06**: HTTP 429 (`GROQ_QUOTA_EXHAUSTED` / `rate_limit_exceeded`, `type='tokens'`) due to Groq's **8000 tokens per minute (TPM)** organization limit (`PROVIDER_429_ROOT_CAUSE_REPORT.md`).
