# FINAL-01 Batch 04 Acceptance Report

**Recommendation:** **`BATCH_04_ACCEPTANCE_READY`** (`Additional LLM inference executed = 0`; remaining unique inference budget = `0`).

## 1. Execution Integrity Verification ([FINAL01_EXECUTION_INTEGRITY_REPORT.json](file:///c:/CT502H/thesis-cti/docs/research_finalization/final01_comparative_evaluation/FINAL01_EXECUTION_INTEGRITY_REPORT.json))
- **Manifest & Inputs:** Exact match to `e944ef14ed95d5ad160bedc54444bbaa3ec0d194d227cfe9314616328dc71127`; `0` input-hash mismatches.
- **192 Frozen Artifacts:** `192 / 192` present and exact SHA-256 hash-verified (`requests`, `registries`, `alias_maps`, `requirements`).
- **37 Unique Responses & 48 Checkpoints:** `10` migrated E1 + `27` newly executed E2; `0` `response_content_sha256` or `raw_response` mismatches; all `37` match pinned `model_digest = f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe` (`gpt-oss:20b`, `MXFP4`, `temperature=0.0`, `transport_status=OK`, `done_reason=stop`). `39` response-backed checkpoints (incl. `2` reused) + `9` deterministic abstentions (`response_sha256='NONE'`).
- **Dispatch Journals & Acceptances:** E1 journal `10/10` pairs (`0` errors); E2 journal `27/27` `DISPATCH_STARTED`/`DISPATCH_COMPLETED` pairs (`0` duplicates/unclosed/errors); `batch_01`, `batch_02`, `batch_03` acceptance records verified; `batch_04_ACCEPTED.json` not prematurely created; lock released (`[]`).

## 2. Batch 04 Seven Cell Outcomes ([FINAL01_BATCH04_7_CELL_RESULTS.csv](file:///c:/CT502H/thesis-cti/docs/research_finalization/final01_comparative_evaluation/FINAL01_BATCH04_7_CELL_RESULTS.csv))
- **`M3__syn_04_lsass_procdump`:** `SUCCEEDED` (`COMPILED_STRUCTURALLY_COVERED`, `TP=1, TN=2, FN=1, SKIPPED=1`)
- **`M2_B__syn_04_lsass_procdump`:** `BEHAVIORAL_VERIFICATION_REJECTED` (`INVALID_REQUIREMENT_COVERAGE_ALIASES:REQ_02:['C04', 'C08']`)
- **`M2_A__syn_05_wmic_shadowcopy_delete`:** `SUCCEEDED` (`COMPILED_STRUCTURALLY_COVERED`, `TP=2, TN=2, INDETERMINATE=1`)
- **`M3__syn_05_wmic_shadowcopy_delete`:** `SUCCEEDED` (`COMPILED_STRUCTURALLY_COVERED`, `TP=2, TN=2, INDETERMINATE=1`)
- **`M2_B__syn_05_wmic_shadowcopy_delete`:** `SUCCEEDED` (`COMPILED_STRUCTURALLY_COVERED`, `TP=2, TN=2, INDETERMINATE=1`)
- **`M2_A__syn_07_startup_folder_drop`:** `SUCCEEDED` (`COMPILED_PARTIAL_SCOPE`, `TN=2, FN=2, SKIPPED=1`)
- **`M2_B__syn_07_startup_folder_drop`:** `SUCCEEDED` (`COMPILED_STRUCTURALLY_COVERED`, `TN=2, FN=2, SKIPPED=1`)

## 3. Exact Researcher Acceptance Command (Do Not Auto-Execute)
```powershell
.\.venv\Scripts\python.exe -c "import json; from pathlib import Path; from scripts.run_task03j_e2_closure_benchmark import record_batch_acceptance_e2; rd=Path('docs/research_refinement/task03j_e2_closure_runs/e944ef14ed95'); m=json.loads(Path('docs/research_refinement/task03j_e2_execution_closure/TASK03J_E2_CLOSURE_EXECUTION_MANIFEST.json').read_text(encoding='utf-8')); print(record_batch_acceptance_e2(run_dir=rd, manifest_sha256='e944ef14ed95d5ad160bedc54444bbaa3ec0d194d227cfe9314616328dc71127', batch_id='batch_04', frozen_manifest=m))"
```
