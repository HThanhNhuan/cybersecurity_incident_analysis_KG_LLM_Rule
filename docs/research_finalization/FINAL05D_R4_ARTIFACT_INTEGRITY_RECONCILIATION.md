# FINAL-05D-R4 Artifact Integrity Reconciliation

## 1. Root Cause of `null` Request/Response Digests
- `FrozenE2ReplayLoader.get_m3_case_detail()` previously read `mc.get("request_sha256")` and `mc.get("response_sha256")`.
- However, `TASK03J_E2_CLOSURE_EXECUTION_MANIFEST.json` and `verify_cell_integrity()` store:
  - `mc["request_payload_sha256"]`
  - `mc["canonical_registry_sha256"]`
  - `mc["alias_map_sha256"]`
  - `mc["requirement_bundle_sha256"]`
  - `ckpt.get("response_sha256")` (or `"NONE"` for preflight-abstained cells)

## 2. Reconciled Bindings
- `get_m3_case_detail()` now binds `request_sha256` from `mc.get("request_payload_sha256")` and `response_sha256` from `ckpt.get("response_sha256")` (normalized to `None` when `"NONE"`), alongside `canonical_registry_sha256`, `alias_map_sha256`, `requirement_bundle_sha256`, and `checkpoint_sha256`.
- Each artifact entry in `artifacts[]` reports its individual `integrity_status`:
  - `VERIFIED_SHA256` when verified by `verify_cell_integrity()`
  - `NOT_APPLICABLE_PREFLIGHT_ABSTENTION` for abstained response artifacts
  - `NOT_RECORDED` if absent
- Example verified digests (`pub_01_otrf_bitsadmin_download`):
  - `request_sha256`: `a5d6ea8f096fca94b489aaa66f6a077d33693d346e041867a475c93359bfe52c`
  - `response_sha256`: `c8f5dde63a08801e48265108d6813514fb8c19f1167c2b64e3515c2893fc5a29`
