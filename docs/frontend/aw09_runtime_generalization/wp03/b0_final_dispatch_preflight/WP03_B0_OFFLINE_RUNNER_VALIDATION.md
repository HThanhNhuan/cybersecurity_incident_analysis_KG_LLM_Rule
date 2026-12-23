# WP03-B0 Offline Runner Validation

**Runner:** `scripts/run_wp03_live_campaign.py`  
**Blind Scorer:** `scripts/score_wp03_blind_eval.py`

## 1. Dry-Run Execution Evidence

Executed offline (`--mode dry-run`, zero external LLM calls, zero credential accesses):
- `campaign_id`: `WP03_B_PAIRED_M2_VS_M3`
- `campaign_manifest_sha256`: `57109bb8ced46ddae88a97c6fcde41c8bca7976c2010142305cdfc5fa53675e2`
- `dispatched_count`: `0`
- `records_processed`: `32`
- `ledger_path`: `docs/frontend/aw09_runtime_generalization/wp03/b0_final_dispatch_preflight/artifacts/dry_run/campaign_ledger.jsonl`

## 2. Fail-Closed Invariants Verified (`test_wp03_b0_final_dispatch_preflight.py`)

- Default `dry-run` mode dispatches `0` requests.
- `live` mode without `--authorize-live` or without matching `campaign_manifest_sha256` or without `live_authorization="GRANTED"` raises `PermissionError`.
- Controlled mocked-provider test verifies hard dispatch cap (`max_dispatches`), append-only `campaign_ledger.jsonl` resumption without duplicate dispatch, raw response preservation, and `score_wp03_blind_eval.py` deterministic arm blinding (`ARM_A` / `ARM_B`).
