# FINAL07C — Scientific Invariance Report

## 1. Frozen & Production Fingerprints Verified After Execution
- **`data/app_ollama_smoke.db`**:
  - Expected: `b5df85f1c22efe6c907d4dd706e01ad71b8642f8081b68ac9282c7cdeacaf1d5`
  - Actual: `b5df85f1c22efe6c907d4dd706e01ad71b8642f8081b68ac9282c7cdeacaf1d5` (**MATCH**)
- **Run 003 Sigma YAML (`data/run_artifacts/4b388066-3ed8-4ed0-8f16-5f69cc3bb568/sigma_rule.yml`)**:
  - Expected: `9da71c40e5b997af8e5751e0969826b9e51c0efbc57c94e5b9041c9d9ca0d944`
  - Actual: `9da71c40e5b997af8e5751e0969826b9e51c0efbc57c94e5b9041c9d9ca0d944` (**MATCH**)
- **Run 003 Evaluation Result (`outputs/application_evaluations/b16c392e-b54a-4709-ba1e-cdbce02d89d9/evaluation_result.json`)**:
  - Expected: `41b2b8fd384a1455537e41a29d82d85c7fc91273484eba2070d2507e8e07c4bb`
  - Actual: `41b2b8fd384a1455537e41a29d82d85c7fc91273484eba2070d2507e8e07c4bb` (**MATCH**)
- **Frozen E2 Manifest (`EXPECTED_E2_MANIFEST_SHA256`)**: `e944ef14ed95d5ad160bedc54444bbaa3ec0d194d227cfe9314616328dc71127` (**VERIFIED_SHA256** in `FINAL07B-R1` pytest suite; untouched in `FINAL07C`).

## 2. Boundary Preservation
- `RETAIN_E2_WITH_EXPLICIT_LIMITS`, `task03j_e2_brgdg_v1`, `APP-4.4D`, `APP-4.4C-SUP V1–V3`, `Task05B`, `Task05C (DEFERRED)`, and `ISS-009` remain untouched.
- Zero evaluations, replays, or projections executed during `FINAL07C`.
- `POS-01` is a development-exposed regression control, not an unseen generalization claim.
