# FINAL-04A-R1 — Build Gate Diagnostic (Read-Only)

## 1. Observed Official Build Failure

Running `npm run build` inside `frontend/` executes `prebuild`:
```text
python ../scripts/gen_app44d_frozen_snapshot.py --verify-only --evolution-ledger ../docs/research/app44d/APP44D_EVOLUTION_DELTA_LEDGER.json && python ../scripts/gen_aw08_research_bundle.py --verify-only
```
Captured output in `raw_npm_run_build.txt` (exit code `1`):
```text
[FATAL] Manifest verification failed for 'backend/rule_execution/app44d_mde_mapping.py'. Expected: fcbff1006dc6b798288c1b39aa927701368185caaed2c29619ea78cc322a1b23, Found: b19948273b4b84a56513b7ac3256c33b278df5fdb5788b1b18a4fdd08fa481ed
```

## 2. Read-Only Root-Cause Diagnosis

- `docs/research/app44d/APP44D_FREEZE_MANIFEST.json` (line 23) and `docs/research/app44d/APP44D_FREEZE_MANIFEST_V2.json` (line 53) record expected SHA-256 `fcbff1006dc6b798288c1b39aa927701368185caaed2c29619ea78cc322a1b23` for `backend/rule_execution/app44d_mde_mapping.py`.
- In the clean working tree (`git status -s` clean on `backend/rule_execution/app44d_mde_mapping.py`, `14293` bytes, `372` LF-only lines, `0` CRLF), the actual SHA-256 is `b19948273b4b84a56513b7ac3256c33b278df5fdb5788b1b18a4fdd08fa481ed`.
- This mismatch predates FINAL-04A and FINAL-04A-R1. Per mandatory constraints, neither `backend/rule_execution/app44d_mde_mapping.py` nor the APP-4.4D freeze manifests/prebuild gate were modified or bypassed.

## 3. Separate Gate Reporting

| Gate | Command | Exit Code | Status | Log File |
|---|---|---|---|---|
| TypeScript / Vue Check | `npx vue-tsc --noEmit` | `0` | `PASS` | `raw_vue_tsc.txt` |
| Direct Vite Bundle | `npx vite build` | `0` | `PASS` | `raw_vite_build.txt` |
| Official `npm run build` | `npm run build` | `1` | `FAIL (PREBUILD_BLOCKED)` | `raw_npm_run_build.txt` |
| Frontend Unit Tests | `npm test` (`vitest run`) | `1` | `PARTIAL (52/64 files, 1176/1343 tests passed)` | `raw_frontend_vitest.txt` |

Note: Because `npm run build` fails at `prebuild`, the **Official Application Build Integrity Gate** is reported honestly as **FAILED / BLOCKED**.
