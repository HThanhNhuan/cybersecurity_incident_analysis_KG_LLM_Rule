# SIGMAGEN — FINAL-05B: APP-4.4D Integrity Diagnosis (`ISS-009`)

**Status:** `BLOCKED` (Read-Only Diagnosis — No Frozen Files Modified)  
**Target File:** `backend/rule_execution/app44d_mde_mapping.py`  
**Expected SHA-256 (`APP44D_FREEZE_MANIFEST_V2.json`):** `fcbff1006dc6b798288c1b39aa927701368185caaed2c29619ea78cc322a1b23` (`1682` bytes)  
**Actual SHA-256 on Disk:** `b19948273b4b84a56513b7ac3256c33b278df5fdb5788b1b18a4fdd08fa481ed` (`14293` bytes, LF line endings)

---

## 1. Root Cause Analysis
1. **Not a line-ending mismatch:** Converting `app44d_mde_mapping.py` between LF (`14293` bytes, `b1994827...`) and CRLF (`14665` bytes, `1f0ea318...`) confirms the file on disk is already LF-normalized and is **12,611 bytes larger** than the `1682`-byte version recorded in `docs/research/app44d/APP44D_FREEZE_MANIFEST_V2.json`.
2. **Untracked / Post-Freeze Expansion:** `git status -s backend/rule_execution/app44d_mde_mapping.py` reports `??` (untracked in current HEAD).
3. **Downstream Dependencies:** Three unit test suites directly import expanded symbols from `backend/rule_execution/app44d_mde_mapping.py`:
   - `tests/unit/test_wp02a3_runtime_safe_projection.py`
   - `tests/unit/test_wp02a4_b0_preflight.py` (`_join_mde_path_and_filename`, `map_mde_file_event`)
   - `tests/unit/test_wp02a4_b1_preflight_closures.py`
4. **Why `npm run prebuild` Fails:** `scripts/gen_app44d_frozen_snapshot.py --verify-only --evolution-ledger docs/research/app44d/APP44D_EVOLUTION_DELTA_LEDGER.json` enforces byte-for-byte parity against `APP44D_FREEZE_MANIFEST_V2.json` unless an explicitly reviewed delta is registered under `approved_operational_deltas` in `APP44D_EVOLUTION_DELTA_LEDGER.json` (which currently lists only `backend/rule_generation/sigma_compiler.py`).

---

## 2. Proposed Safe Reconciliation Procedure (Requires Separate Researcher Authorization)
1. **Inspect & Diff:** Compare the `1682`-byte frozen baseline against the current `14293`-byte `app44d_mde_mapping.py` to confirm all WP02A3/WP02A4 additions are non-scientific operational mapping helpers and leave frozen `APP-4.4D` experimental outputs untouched.
2. **Option A (Preferred — Evolution Ledger):** Add an explicitly reviewed entry for `backend/rule_execution/app44d_mde_mapping.py` under `approved_operational_deltas` in `docs/research/app44d/APP44D_EVOLUTION_DELTA_LEDGER.json` with `historical_sha256: "fcbff1006dc6b798288c1b39aa927701368185caaed2c29619ea78cc322a1b23"` and `approved_operational_sha256: "b19948273b4b84a56513b7ac3256c33b278df5fdb5788b1b18a4fdd08fa481ed"`, preserving `APP44D_FREEZE_MANIFEST_V2.json` byte-for-byte.
3. **Verify:** Run `cd frontend; npm run prebuild` and `pytest tests/unit/test_wp02a3_runtime_safe_projection.py tests/unit/test_wp02a4_b0_preflight.py tests/unit/test_wp02a4_b1_preflight_closures.py` after authorization.
