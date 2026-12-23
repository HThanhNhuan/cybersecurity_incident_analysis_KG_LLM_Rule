# AW09-WP03-B1-P0 — Human Authorization Form (Updated Closure)

**Status:** `PENDING_RESEARCHER_SIGNATURE` (`LIVE_AUTHORIZATION: NOT_GRANTED`)

## 1. Bound Reference Identifiers

- **Campaign ID:** `WP03_B_PAIRED_M2_VS_M3`
- **Canonical Manifest-Body SHA-256 (`campaign_manifest_sha256`):** `57109bb8ced46ddae88a97c6fcde41c8bca7976c2010142305cdfc5fa53675e2`
- **Manifest Raw File-Bytes SHA-256:** `3722a98cd9affd75939e402484ed38493ab4cc4cde46a5a091e106b08cc82a9c`
- **Approved Adjudication Artifact (`WP03_B0_ADJUDICATION_RECOMMENDATIONS.json`) SHA-256:** `634765162ebba97e7424ab2a9b9bb317054cb5a0ae9a5eaea7c3ee4b6fd526b5`
- **Frozen Provider Config:** `{"provider": "groq", "model": "openai/gpt-oss-20b", "effective_timeout_seconds": 45.0, "max_completion_tokens": 8192, "automatic_retries": false, "automatic_fallback": false}`

## 2. Researcher Sign-Off Fields (Required in Signed JSONs Prior to WP03-B1-P1)

1. `human_approval.json`:
   - `overall_status`: `"APPROVED"`
   - `researcher_approval_ref`: `"<RESEARCHER_NAME_OR_ID>"`
   - `approved_adjudication_artifact_sha256`: `"634765162ebba97e7424ab2a9b9bb317054cb5a0ae9a5eaea7c3ee4b6fd526b5"`
   - `approved_evaluation_scope`: `"WP03_B_PAIRED_M2_VS_M3"`
2. `authorization_record.json`:
   - `live_authorization`: `"GRANTED"`
   - `campaign_id`: `"WP03_B_PAIRED_M2_VS_M3"`
   - `campaign_manifest_sha256`: `"57109bb8ced46ddae88a97c6fcde41c8bca7976c2010142305cdfc5fa53675e2"`
   - `approved_adjudication_artifact_sha256`: `"634765162ebba97e7424ab2a9b9bb317054cb5a0ae9a5eaea7c3ee4b6fd526b5"`
   - `researcher_approval_ref`: `"<RESEARCHER_NAME_OR_ID>"` (must match `human_approval.json`)
   - `approved_request_ids`: complete M2/M3 pairs from `WP03_B1_P0_FINAL_CAMPAIGN_MANIFEST.json`
   - `total_authorized_cap`: `<= 32` (and `<= len(approved_request_ids)`)
   - `authorization_timestamp`: ISO-8601 UTC timestamp
   - `provider_config`: exact match to Frozen Provider Config above

## 3. Exact Proposed Live Execution Command (For Future Researcher Use Only — DO NOT RUN Without Authorization)

```powershell
$env:PYTHONPATH = "."
.\.venv\Scripts\python.exe scripts/run_wp03_live_campaign.py `
  --manifest docs/frontend/aw09_runtime_generalization/wp03/b1_p0_execution_adapter/WP03_B1_P0_FINAL_CAMPAIGN_MANIFEST.json `
  --out-dir docs/frontend/aw09_runtime_generalization/wp03/b1_p1_live_execution/run_01 `
  --mode live `
  --authorize-live `
  --authorization-manifest-sha256 57109bb8ced46ddae88a97c6fcde41c8bca7976c2010142305cdfc5fa53675e2 `
  --human-approval-file <PATH_TO_SIGNED_HUMAN_APPROVAL_JSON> `
  --authorization-file <PATH_TO_SIGNED_AUTHORIZATION_RECORD_JSON>
```
