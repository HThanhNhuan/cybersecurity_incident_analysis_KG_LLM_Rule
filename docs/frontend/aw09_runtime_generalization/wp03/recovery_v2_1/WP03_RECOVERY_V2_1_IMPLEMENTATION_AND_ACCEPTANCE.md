# SigmaGen — Recovery V2.1 Telemetry Closure & Live Readiness

- **CODE_CORRECTION_STATUS:** `COMPLETE` (A1–A6 implemented)
- **TELEMETRY_EVIDENCE_RECOVERY_STATUS:** `COMPLETE_WITH_SYNTHETIC_CONTROLLED_PAIR` (no raw incident logs exist in `data/app.db` or frozen catalog for `TKT-8840` / `TICKET-LIVE-E2E-003`; positive pair grounded from existing `datasets/app44d_splunk_parity/controlled_events.jsonl` `SGD212_001` with evaluation labels stripped)
- **SEMANTIC_GROUNDING_STATUS:** `COMPLETE_FOR_CONTROLLED_PAIR` (`COMPLETE` on `PILOTV21-POS-01-M2/M3`; `INSUFFICIENT_TELEMETRY` preserved on `PILOTV21-CTRL-01-M2/M3`)
- **REAL_RUNNER_INTEGRATION_STATUS:** `PASSED` (executed real `run_local_campaign` V2.1 route -> `run_recovery_v2_reprocess` -> real `C0` + `DetectionSpecValidator` + `DeterministicSigmaCompiler` + `PySigmaAdapter` including `core_validator_status`)
- **OFFLINE_ACCEPTANCE_STATUS:** `PASSED` (`23/23` pytest tests passed in `66.93s`, `0` failed, `0` skipped)
- **BASELINE_INTEGRITY_STATUS:** `PRESERVED` (`0` live Ollama calls, `0` Groq calls, `29` remaining Groq budget; frozen WP03 V1, `APP-4.4C-SUP`, and `APP-4.4D` untouched)
- **PILOT_GENERATION_ELIGIBLE_REQUEST_COUNT:** `2` (`PILOTV21-POS-01-M2`, `PILOTV21-POS-01-M3`; plus `2` `EXPECTED_SAFE_ABSTENTION` safety controls `PILOTV21-CTRL-01-M2`, `PILOTV21-CTRL-01-M3`)
- **PILOT_READINESS_STATUS:** `READY_FOR_EXPLICIT_RESEARCHER_AUTHORIZATION` (`WP03_LOCAL_RECOVERY_PILOT_V2_1_AUTHORIZATION_PENDING.json` is `NOT_GRANTED`)

## Exact Manual PowerShell Command (Do Not Execute Without Explicit Authorization)

```powershell
$env:PYTHONPATH = "."; .\.venv\Scripts\python.exe scripts/run_wp03_local_campaign.py --manifest docs/frontend/aw09_runtime_generalization/wp03/recovery_v2_1/WP03_LOCAL_RECOVERY_PILOT_V2_1_MANIFEST.json --out-dir docs/frontend/aw09_runtime_generalization/wp03/recovery_v2_1/pilot_v2_1/live_run --mode live --authorize-local --authorization-manifest-sha256 fe157e7946d5b884fb806779726bf3b72f0ec50727ad0548ce45f626d93b29f4 --authorization-file docs/frontend/aw09_runtime_generalization/wp03/recovery_v2_1/WP03_LOCAL_RECOVERY_PILOT_V2_1_AUTHORIZATION_PENDING.json --session-max-dispatches 4
```
*(Replace `--authorization-file` with an explicitly granted authorization record before live execution.)*
