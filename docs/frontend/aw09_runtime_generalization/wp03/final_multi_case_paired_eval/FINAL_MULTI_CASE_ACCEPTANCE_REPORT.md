# WP03 — Final Multi-Case Paired Evaluation Acceptance & Readiness Report

**Status:** `STOPPED_AT_PENDING_AUTHORIZATION_CHECKPOINT` (`0` new Ollama calls, `0` Groq calls)

---

## 1. Cohort Audit Numbers (Zero Fabrication)

- **Original baseline cases audited:** `16` (plus `3` synthetic controlled cases = `19` total in [FINAL_MULTI_CASE_DATASET_AUDIT.csv](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/final_multi_case_paired_eval/FINAL_MULTI_CASE_DATASET_AUDIT.csv))
- **Generation-eligible positive cases:** `3` (`case_01_powershell_encoded`, `case_02_scheduled_task`, `case_03_c2_network_connection` — `0/16` original baseline cases have observed telemetry)
- **Replay-eligible cases:** `3` (exact-match fidelity + benign/boundary replay only)
- **Cases with genuine unseen positive variants:** **`0`** (all `POSITIVE` replay events repeat exact source values; **precise data gap** documented in [FINAL_MULTI_CASE_ELIGIBILITY_MATRIX.csv](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/final_multi_case_paired_eval/FINAL_MULTI_CASE_ELIGIBILITY_MATRIX.csv))
- **KG-enriched cases:** `3` controlled cases (reference ATT&CK + `DETECTS` relation in M3) + `1` abstention control (`TKT-8840`)
- **Identical-context cases:** `0` in the `5`-pair selected cohort (`4` in the `16` original baseline cases)
- **Insufficient-evidence abstention controls:** `2` (`TICKET-LIVE-E2E-003`, `TKT-8840`)
- **Total proposed paired requests:** `10` (`6` positive generation-eligible + `4` abstention controls)

## 2. Offline Runner Verification (`deterministic_v1` Direct Support)

- Updated [run_wp03_local_campaign.py](file:///c:/CT502H/thesis-cti/scripts/run_wp03_local_campaign.py) (`grounded_predicate_selection_v1` route only) to apply `logsource_resolution_policy=manifest.get("logsource_resolution_policy")` directly.
- Verified via [test_wp03_grounded_predicate_selection.py](file:///c:/CT502H/thesis-cti/tests/unit/test_wp03_grounded_predicate_selection.py) (`test_14_direct_runner_deterministic_v1_no_manual_recovery`): **11 passed in 15.42s** (`0` failed, `0` skipped).

## 3. Exact Next Execution Command (Only After Explicit Researcher Authorization)

*(Note: `FINAL_PAIRED_AUTHORIZATION_PENDING.json` is `NOT_GRANTED`, and the `4` abstention-control requests are intentionally blocked by `NOT_GENERATION_ELIGIBLE` unless explicitly authorized under an abstention-control run. For the `6` generation-eligible positive requests after granting authorization, use `--session-max-dispatches 6` with a separate granted file.)*

```powershell
$env:PYTHONPATH = "."; .\.venv\Scripts\python.exe scripts/run_wp03_local_campaign.py --manifest docs/frontend/aw09_runtime_generalization/wp03/final_multi_case_paired_eval/FINAL_PAIRED_CAMPAIGN_MANIFEST.json --out-dir docs/frontend/aw09_runtime_generalization/wp03/final_multi_case_paired_eval/live_run --mode live --authorize-local --authorization-manifest-sha256 fc1638fde81d4a8868a2cc60aed1e83c4e992cc7c9317f611ee22c10647556b4 --authorization-file docs/frontend/aw09_runtime_generalization/wp03/final_multi_case_paired_eval/FINAL_PAIRED_AUTHORIZATION_PENDING.json --session-max-dispatches 6
```
