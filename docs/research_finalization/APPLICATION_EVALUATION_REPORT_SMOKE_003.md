# SIGMAGEN — Application Detection Evaluation Report for Run 003 (`TKT-FINAL04C-SMOKE-003`)

**Status:** `APPLICATION_EVALUATION_COMPLETED`  
**Ticket:** `TKT-FINAL04C-SMOKE-003`  
**Generation Run:** `4b388066-3ed8-4ed0-8f16-5f69cc3bb568` (`task03j_e2_brgdg_v1`)  
**Application Rule ID:** `dba23720-bc8b-4679-bfb4-e5905f314087` (`LR-TKT-FINAL04C-SMOKE-003`, version `1`)  
**Sigma UUID:** `1df7adf8-87f0-54c9-80e0-b89a00013cb6`  
**Evaluation ID:** `b16c392e-b54a-4709-ba1e-cdbce02d89d9`  
**Additional Real LLM Inference:** `0`

---

## 1. Frozen Dataset & Ground-Truth Artifacts
- **Registry:** `datasets/application_evaluations/registry.json` (`app_eval_smoke003_hidden_window_v1`, version `1.0.0`, `APPROVED`)
- **Telemetry Artifact:** `datasets/application_evaluations/app_eval_smoke003_hidden_window_v1/telemetry.jsonl`
  - `telemetry_sha256`: `0cb1d6793ea9b24f0359bcc6f613c6adbdafdea1d1dd471b23048118d96ea71c`
- **Ground-Truth Artifact:** `datasets/application_evaluations/app_eval_smoke003_hidden_window_v1/ground_truth.json`
  - `ground_truth_sha256`: `13f37c2bc5e6233823c89a00b81c9a4993920149c88f633080f294fff9813335`
- **Dataset Manifest:** `datasets/application_evaluations/app_eval_smoke003_hidden_window_v1/manifest.json`
  - `manifest_sha256`: `7a5fedb2862c6fcbae40e186d65d71ca49a536d6240c0e7a459ac1608ddb09c5`

---

## 2. Actual Evaluation API Request & Response
- **Request:** `POST http://127.0.0.1:8000/api/v1/rules/dba23720-bc8b-4679-bfb4-e5905f314087/evaluation-runs`
  ```json
  {
    "dataset_id": "app_eval_smoke003_hidden_window_v1",
    "dataset_version": "1.0.0"
  }
  ```
- **Response (`HTTP 201`):**
  - `id`: `b16c392e-b54a-4709-ba1e-cdbce02d89d9`
  - `rule_id`: `dba23720-bc8b-4679-bfb4-e5905f314087`
  - `evaluation_status`: `EVALUATED`
  - `ground_truth_status`: `AVAILABLE`
  - `benchmark_type`: `SYNTHETIC_APPLICATION_APPROVED`
  - `leakage_status`: `CLEAN`
  - `evaluated_at`: `2026-12-09T01:01:53.397799Z`

---

## 3. Event-Level Results (`EV-01`–`EV-08`)

| Event ID | Category | Ground Truth | Engine Outcome | Matched Predicates | Missing Fields | Classification |
|---|---|---|---|---|---|---|
| `EV-01` | `target_behavior` | `POSITIVE` | `MATCH` (`true`) | `can_0015702332`, `can_537c93bf6f` | `[]` | `TP` |
| `EV-02` | `target_behavior_case_variant` | `POSITIVE` | `MATCH` (`true`) | `can_0015702332`, `can_537c93bf6f` | `[]` | `TP` |
| `EV-03` | `near_neighbor_normal_windowstyle` | `NEGATIVE` | `MATCH` (`true`) | `can_0015702332`, `can_537c93bf6f` | `[]` | `FP` |
| `EV-04` | `near_neighbor_minimized_windowstyle` | `NEGATIVE` | `MATCH` (`true`) | `can_0015702332`, `can_537c93bf6f` | `[]` | `FP` |
| `EV-05` | `near_neighbor_different_binary` | `NEGATIVE` | `NO_MATCH` (`false`) | `can_537c93bf6f` | `[]` | `TN` |
| `EV-06` | `ordinary_benign_powershell` | `NEGATIVE` | `NO_MATCH` (`false`) | `can_0015702332` | `[]` | `TN` |
| `EV-07` | `ordinary_benign_non_powershell` | `NEGATIVE` | `NO_MATCH` (`false`) | `[]` | `[]` | `TN` |
| `EV-08` | `missing_required_field` | `UNKNOWN` | `INDETERMINATE` (`null`) | `can_0015702332` | `["CommandLine"]` | Excluded (`non-determinate`) |

---

## 4. Confusion Matrix, Metrics & Coverage
- **Determinate Event Coverage:** `7 / 8` (`0.875` / `87.5%`). `EV-08` (`UNKNOWN` ground truth, missing `CommandLine`) is excluded from the confusion matrix and reported separately as `INDETERMINATE` (`INSUFFICIENT_TELEMETRY`).
- **Confusion Matrix (`N = 7` determinate events):**
  - `TP`: `2`
  - `FP`: `2`
  - `TN`: `3`
  - `FN`: `0`
- **Eligible Metrics:**
  - `Precision`: `2 / (2 + 2) = 0.5` (`50.0%`)
  - `Recall`: `2 / (2 + 0) = 1.0` (`100.0%`)
  - `F1 Score`: `2 * 0.5 * 1.0 / (0.5 + 1.0) = 0.666667` (`66.7%`)
  - `False Positive Rate (FPR)`: `2 / (2 + 3) = 0.4` (`40.0%`)

---

## 5. Persistence & Data Continuity
- **Runtime Database:** `data/app_ollama_smoke.db` (`evaluation_runs` row `b16c392e-b54a-4709-ba1e-cdbce02d89d9` bound to `rule_id = dba23720-bc8b-4679-bfb4-e5905f314087`).
- **Versioned Application Evaluation Artifact:** `outputs/application_evaluations/b16c392e-b54a-4709-ba1e-cdbce02d89d9/evaluation_result.json` (separate from frozen `outputs/rule_evaluation/`).
- **API Continuity Verified:**
  - `GET /api/v1/generation-runs/4b388066-3ed8-4ed0-8f16-5f69cc3bb568/e2-investigation` -> `evaluation_status: "EVALUATED"`
  - `GET /api/v1/rules/dba23720-bc8b-4679-bfb4-e5905f314087/evaluation-runs` -> `[b16c392e-b54a-4709-ba1e-cdbce02d89d9]` (`1` record)
  - `GET /api/v1/evaluation-runs/b16c392e-b54a-4709-ba1e-cdbce02d89d9` -> `EVALUATED`, `TP=2, FP=2, TN=3, FN=0`
- **Browser Continuity:** Live browser inspection via `chrome_devtools` MCP was unavailable in this session; frontend `evaluationGate.ts`, `evaluationWorkbench.spec.ts`, and `services.spec.ts` (`342` tests) pass.

---

## 6. Behavioral-Scope Interpretation & Remaining Limitations
- **Structural Sigma Validity:** Valid (`pySigma` + schema checks passed upstream; persisted YAML unmodified).
- **Detection Specification Preservation:** Faithfully compiles the persisted specification (`Image|endswith: \powershell.exe` AND `CommandLine|contains: -WindowStyle`).
- **Behavioral Scope Completeness vs. Actual Detection Performance:** Because `can_537c93bf6f` matches `-WindowStyle` without constraining the value to `Hidden`, the rule achieved `Recall = 1.0` on `EV-01` and `EV-02` but produced **2 False Positives** on `EV-03` (`-WindowStyle Normal`) and `EV-04` (`-WindowStyle Minimized`), yielding `Precision = 0.5` and `FPR = 0.4`.
- **Scope Disclaimer:** This 8-event synthetic application evaluation verifies end-to-end downstream execution and quantifies the `-WindowStyle` specificity gap; it is **not** a representative scientific benchmark or an estimate of production detection performance.

---

## 7. Verification Tests
- Backend: `.\.venv\Scripts\python.exe -m pytest tests/integration/test_application_evaluation_boundary.py tests/integration/test_final04c_r2_data_binding.py -v --tb=short` -> `5 passed, 1 warning in 2.04s`
- Frontend unit tests: `cd frontend; npm test -- src/__tests__/evaluationWorkbench.spec.ts src/__tests__/services.spec.ts` -> `342 passed` (6 test files)
- Frontend typecheck: `cd frontend; npx vue-tsc --noEmit` -> verified cleanly.
