# FINAL07B-R1 — Regression and Invariance Report

## 1. Pytest Results (Post-Final-Edit)
```powershell
.\.venv\Scripts\pytest.exe tests\unit\test_final07b_e2_adapter_safety.py tests\unit\test_final07b_r1_authorization_hardening.py tests\api\test_api_final06e_reconciliation.py tests\api\test_api_e2_research_summary.py -v
```
- **Total**: 39 collected, **39 passed**, 0 failed, 0 skipped.
  - `test_final07b_e2_adapter_safety.py`: 14/14 PASSED
  - `test_final07b_r1_authorization_hardening.py`: 14/14 PASSED
  - `test_api_final06e_reconciliation.py`: 3/3 PASSED
  - `test_api_e2_research_summary.py`: 8/8 PASSED (confirms `EXPECTED_E2_MANIFEST_SHA256 = e944ef14ed95d5ad160bedc54444bbaa3ec0d194d227cfe9314616328dc71127` `VERIFIED_SHA256`).

## 2. Invariance Verification
- **`data/app_ollama_smoke.db` SHA-256**:
  - Pre: `b5df85f1c22efe6c907d4dd706e01ad71b8642f8081b68ac9282c7cdeacaf1d5`
  - Post: `b5df85f1c22efe6c907d4dd706e01ad71b8642f8081b68ac9282c7cdeacaf1d5` (**EXACT MATCH**)
- **Run 003 Sigma YAML (`data/run_artifacts/4b388066-3ed8-4ed0-8f16-5f69cc3bb568/sigma_rule.yml`)**: `9da71c40e5b997af8e5751e0969826b9e51c0efbc57c94e5b9041c9d9ca0d944` (**MATCH**)
- **Run 003 Evaluation Result (`outputs/application_evaluations/b16c392e-b54a-4709-ba1e-cdbce02d89d9/evaluation_result.json`)**: `41b2b8fd384a1455537e41a29d82d85c7fc91273484eba2070d2507e8e07c4bb` (**MATCH**)
- **Execution Discipline**: 0 live LLM dispatches, 0 Ollama calls, 0 new DB records, 0 UI/frozen-E2 edits.
