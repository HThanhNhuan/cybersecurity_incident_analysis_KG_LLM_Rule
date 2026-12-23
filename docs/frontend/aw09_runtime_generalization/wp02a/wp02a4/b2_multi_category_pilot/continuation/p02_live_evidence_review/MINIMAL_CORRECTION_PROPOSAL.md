# AW09-WP02A.4-B2 — Minimal Correction Proposal (Not Yet Implemented)

## 1. Root Cause & Minimal Runner Fix

In `docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_multi_category_pilot/continuation/run_quota_aware_continuation.py` (`_classify_outcome`, lines 676–679):

**Current (defective):**
```python
prov_ok = (not allow_live_groq_network) or (
    bool(tel.get("external_execution_verified", False))
    and tel.get("vendor_execution_provenance") == "REAL_GROQ_EXTERNAL_API"
)
```

**Proposed minimal fix (aligned to `backend/detection_spec/provider_telemetry.py:1001-1019`):**
```python
prov_ok = (not allow_live_groq_network) or (
    bool(tel.get("external_execution_verified", False))
    and tel.get("vendor_execution_provenance") == "VENDOR_RESPONSE_CORROBORATED"
    and tel.get("execution_origin") == "ACTUAL_EXTERNAL_TRANSPORT"
    and tel.get("endpoint_classification") == "OFFICIAL_VENDOR_ENDPOINT"
)
```
This does **not** weaken provenance verification or whitelist arbitrary strings; it checks the exact canonical backend telemetry contract emitted by `assess_groq_transport_origin()`.

## 2. Targeted Regression Tests to Add (After Authorization)

1. Live-provenance classification unit test using `tel` matching `VENDOR_RESPONSE_CORROBORATED` + `ACTUAL_EXTERNAL_TRANSPORT` + `OFFICIAL_VENDOR_ENDPOINT` + `external_execution_verified=True` -> `COMPLETED_RULE_READY` (`exit_code = 0`).
2. Negative provenance test ensuring `MOCKED_NOT_VENDOR` or `OFFICIAL_VENDOR_TRANSPORT_PENDING_OR_UNCORROBORATED` with `allow_live_groq_network=True` still fails (`FAILED_VERIFICATION_INCOMPLETE`, `exit_code = 1`).

## 3. Append-Only Reconciliation of Existing P02 Result

- **Do not** rewrite `CONTINUATION_P02_RESULT.json`, `continuation_P02.db`, or `continuation_budget_ledger.json`.
- Record this `p02_live_evidence_review/` package as an **append-only reconciliation artifact** (`P02_RECONCILED_LIVE_RULE_READY`) referencing the immutable `CONTINUATION_P02_RESULT.json` SHA-256 (`887b351fc9834e642d70f45e7a44d1875535d14868a08478ab91c6d8c4ba17cd`) and `continuation_P02.db` SHA-256 (`e7b6a716b68559c7a9c736e8555b2118fd17f840d25f7a0637e12f30cb2160d4`).
