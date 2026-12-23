# AW09-WP02A.4-B2 — P02 Live Evidence Reconciliation Report

- **Decision:** **`CONFIRMED_RUNNER_CLASSIFICATION_DEFECT`**
- **P02 Outcome:** Persisted pipeline execution **succeeded** (`COMPLETED` / `RULE_READY` / `VERIFIED` / `CONFORMANCE_VERIFIED` / HTTP `200` / `VENDOR_RESPONSE_CORROBORATED` / `external_execution_verified = true`), while `run_quota_aware_continuation.py` erroneously classified it as `FAILED_VERIFICATION_INCOMPLETE` (`exit_code = 1`).
- **Continuation Budget State:** `1/5` used (`P02`), `4/5` remaining (`P03`–`P06` `NOT_EXECUTED`).

## 1. Exact Classification Root Cause

In `run_quota_aware_continuation.py:676-679`:
```python
prov_ok = (not allow_live_groq_network) or (
    bool(tel.get("external_execution_verified", False))
    and tel.get("vendor_execution_provenance") == "REAL_GROQ_EXTERNAL_API"
)
```
- **Defect:** `run_quota_aware_continuation.py` checked for `"REAL_GROQ_EXTERNAL_API"`, a string that does **not** exist anywhere in `backend/detection_spec/`.
- **Canonical Backend Telemetry (`backend/detection_spec/provider_telemetry.py:1001-1019`):** For genuine Groq external transport with corroborated vendor response, `assess_groq_transport_origin()` emits `vendor_execution_provenance = "VENDOR_RESPONSE_CORROBORATED"`, `execution_origin = "ACTUAL_EXTERNAL_TRANSPORT"`, `official_vendor_dispatch = True`, `vendor_execution_verified = True`.
- **`actual_provider_attempt_id = NOT_RECORDED` (`attempt_number = 1`):** `AttemptOutcomeRecord` (`backend/detection_spec/provider_telemetry.py:1421-1441`, `extra="forbid"`) has no `attempt_id` field; it records `attempt_number = 1`, `http_status = 200`, `provider_request_id = "req_01m909n0ayejm9ca054nakhkax"`. `NOT_RECORDED` is therefore expected and non-blocking.

## 2. Independent Persisted Verification Summary (`continuation_P02.db`)

- **Run & Ticket:** `7cedcb74-cd57-4a48-b8e7-b9a97ef267b2` (`COMPLETED` / `RULE_READY`), `TICKET-DS-003` (`raw_hash = db058e39a535cca3d4a839cd2d938ebdb8800baeb570aad7cb4c20dc21c57e0a`).
- **Transport & Models:** HTTP `200`, `https://api.groq.com/openai/v1`, `openai/gpt-oss-20b` == `openai/gpt-oss-20b`, fingerprints match (`7707e937...`), tokens `5565 + 2092 = 7657`.
- **Policy Counts:** `1` continuation reservation, `1` actual external dispatch, `0` mock dispatches, `0` repairs, `0` retries, `0` fallbacks.
- **Rule & Validation:** `rule_id = 305e6d80-4240-4b45-b283-a660b7d41f76`, YAML SHA-256 `3b004114abcd1ffb1e00a5b16e6165a2f5690a015dc363bb800b23b7bd28a277` verified byte-exact (`525` bytes), `CONFORMANCE_VERIFIED` (`pysigma_valid = 1`, `schema_valid = 1`).
- **KG Lineage:** `50/10/10/10/4/3` `FLAT_ONLY` and `0/0/0/0/0/0` `KG_ONLY`/`DUAL_ORIGIN`; `2a88917f...` cited on `log_source` remained `NOT_VERIFIABLE` (`promoted_to_verified = false`). See `P02_KG_NON_CONTRIBUTION_ROOT_CAUSE.md`.
