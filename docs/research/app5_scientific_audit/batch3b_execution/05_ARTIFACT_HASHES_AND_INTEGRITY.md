# SIGMAGEN APP-5 BATCH 3B — DELIVERABLE 05
# MASTER ARTIFACT HASHES & CRYPTOGRAPHIC INTEGRITY MANIFEST

**Repository:** `C:\CT502H\thesis-cti`  
**Audit Timestamp:** 2026-11-15T10:55:00+07:00 (UTC: 2026-11-15T03:55:00Z)  
**Git Baseline Commit:** `3afef97b21304bdb9478dec7f29abaec42811894`  
**Git Working Tree Status:** **`DIRTY`** (Documented truthfully; uncommitted UI and experimental harness additions present)  

---

## 1. Protected Database & Historical Benchmark Invariants

The following critical repositories were frozen under APP-5 Batch 3A. Their SHA-256 digests were audited before and after execution to guarantee zero data pollution or corruption:

| Critical Resource Path | Pre-Execution SHA-256 | Post-Execution SHA-256 | Verification Status |
| :--- | :---: | :---: | :---: |
| [`data/app.db`](file:///C:/CT502H/thesis-cti/data/app.db) | `10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec` | `10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec` | **MATCH (INVARIANT)** |
| [`outputs/rule_evaluation/benchmark/labeled_events.jsonl`](file:///C:/CT502H/thesis-cti/outputs/rule_evaluation/benchmark/labeled_events.jsonl) | `b377afeac858cd9f1721ff5127be0015760bc7878eade1c022dfa241a7fdd3e7` | `b377afeac858cd9f1721ff5127be0015760bc7878eade1c022dfa241a7fdd3e7` | **MATCH (INVARIANT)** |

Both critical files maintained bit-for-bit invariance throughout the entire Batch 3B execution.

---

## 2. Core Execution Code Modules

The primary Python source files executing the generation, compilation, and evaluation logic were verified with the following SHA-256 digests:

| Code Module Path | Role in Execution Path | Module SHA-256 |
| :--- | :--- | :---: |
| [`scripts/run_no_kg_ablation_experiment.py`](file:///C:/CT502H/thesis-cti/scripts/run_no_kg_ablation_experiment.py) | EXP-A Hardened Offline Runner | `8e1fba2e5ce18f003492711a6643f0de96988a463a8fe6e058a25a297bc2bb90` |
| [`scripts/run_prospective_eval_case04.py`](file:///C:/CT502H/thesis-cti/scripts/run_prospective_eval_case04.py) | EXP-B Prospective Case 04 Runner | `30a9fb727aa5c112b19f2293df483ef47762a750f0ffe95570d95e913c60c3b5` |
| [`backend/detection_spec/detection_spec_validator.py`](file:///C:/CT502H/thesis-cti/backend/detection_spec/detection_spec_validator.py) | Stage 8 Grounding Validator | `f3e60d7a07cb6338a74bd5051d1101c8fcdffaded81ee375c95fadedee8ee4cf` |
| [`backend/rule_generation/sigma_compiler.py`](file:///C:/CT502H/thesis-cti/backend/rule_generation/sigma_compiler.py) | Stage 10 Deterministic Sigma Compiler | `e4842516b3084d5ff615a958882b5fc481da18cb36bab2525e3edcfd1adfbcf4` |
| [`backend/rule_evaluation/evaluator.py`](file:///C:/CT502H/thesis-cti/backend/rule_evaluation/evaluator.py) | Stage 12 Rule Replay Evaluator | `d5f0954e28ead1735d126bfd571e235f3b56a035c6f05ce3b137c14011410722` |
| [`backend/fusion/evidence_fusion_service.py`](file:///C:/CT502H/thesis-cti/backend/fusion/evidence_fusion_service.py) | Stage 4 Evidence Fusion Engine | `469789da4ce5e34707bad2656d88ec970d9dd673a7b91f66464f7dff816502eb` |

---

## 3. Newly Generated Experiment Output Artifacts

### EXP-A: Knowledge Graph Ablation Artifacts (`outputs/experiments/no_kg_ablation/run_01`)

| Artifact Relative Path | File Type | SHA-256 Digest |
| :--- | :---: | :---: |
| [`outputs/experiments/no_kg_ablation/run_01/hardened_smoke_test_summary.json`](file:///C:/CT502H/thesis-cti/outputs/experiments/no_kg_ablation/run_01/hardened_smoke_test_summary.json) | JSON | `a1adf01b9fe806dc9984c6994977762894783bc18868dfac32d45fc70e165678` |
| [`outputs/experiments/no_kg_ablation/run_01/HARDENED_SMOKE_TEST_REPORT.md`](file:///C:/CT502H/thesis-cti/outputs/experiments/no_kg_ablation/run_01/HARDENED_SMOKE_TEST_REPORT.md) | Markdown | `9184c39161bdbb472a25c8086a69effe51a00052f66c395bd90cd30a07e98f22` |
| [`outputs/experiments/no_kg_ablation/run_01/study_manifest.json`](file:///C:/CT502H/thesis-cti/outputs/experiments/no_kg_ablation/run_01/study_manifest.json) | JSON | `a6a8242132e5a56804e79b3e1e1d1c8d05203943a6ab461d4fd58397b92c1afb` |
| [`outputs/experiments/no_kg_ablation/run_01/trial_TICKET-SMOKE-PS-001_A0_KG_final-smoke-a0.json`](file:///C:/CT502H/thesis-cti/outputs/experiments/no_kg_ablation/run_01/trial_TICKET-SMOKE-PS-001_A0_KG_final-smoke-a0.json) | JSON | `f1309c454e54af83d408710bb73b975d134244e012834bdeb6849b310425bc5b` |
| [`outputs/experiments/no_kg_ablation/run_01/trial_TICKET-SMOKE-PS-001_A1_NO_KG_final-smoke-a1.json`](file:///C:/CT502H/thesis-cti/outputs/experiments/no_kg_ablation/run_01/trial_TICKET-SMOKE-PS-001_A1_NO_KG_final-smoke-a1.json) | JSON | `3fee5ed144032959d29268c444794ab3535942018e6f37197c20f8ca328a9cc6` |

### EXP-B: Case 04 Prospective Evaluation Artifacts (`outputs/experiments/case_04_prospective_eval`)

| Artifact Relative Path | File Type | SHA-256 Digest |
| :--- | :---: | :---: |
| [`outputs/experiments/case_04_prospective_eval/summary_v2.json`](file:///C:/CT502H/thesis-cti/outputs/experiments/case_04_prospective_eval/summary_v2.json) | JSON | `b0219497515c9db084b643e9b500169a61508f93986cffabe7a4f05cdc70bc0f` |
| [`outputs/experiments/case_04_prospective_eval/trial_record.json`](file:///C:/CT502H/thesis-cti/outputs/experiments/case_04_prospective_eval/trial_record.json) | JSON | `d0942f1083fd49a299ec165868cd56e31af772b836a6922f86bee9f18e74c72e` |
| [`outputs/experiments/case_04_prospective_eval/PROSPECTIVE_CASE04_REPORT.md`](file:///C:/CT502H/thesis-cti/outputs/experiments/case_04_prospective_eval/PROSPECTIVE_CASE04_REPORT.md) | Markdown | `829f2459da1188665d5ceafd3828406167f29af97085544d1d2245bf465518f2` |
| [`outputs/experiments/case_04_prospective_eval/benchmark_v2/labeled_events.jsonl`](file:///C:/CT502H/thesis-cti/outputs/experiments/case_04_prospective_eval/benchmark_v2/labeled_events.jsonl) | JSONL | `17a6080db6c8b4e2ed94cebd7fc683ec9ff748d9be831cfaa36f25c5d35b4ff7` |
| [`outputs/experiments/case_04_prospective_eval/rules/sigma_t1003_001.yml`](file:///C:/CT502H/thesis-cti/outputs/experiments/case_04_prospective_eval/rules/sigma_t1003_001.yml) | YAML | `c87c6030e21ad8953def7a54626c306df1a43d08abe532172a15f31e9b7088e7` |

---

## 4. Cryptographic Validation Statement

All generated JSON and Markdown summary records have been cross-checked:
- In `summary_v2.json`, `benchmark_sha256` exactly matches the on-disk hash of `benchmark_v2/labeled_events.jsonl` (`17a6080d...`).
- In `summary_v2.json`, `yaml_sha256` exactly matches the on-disk hash of `rules/sigma_t1003_001.yml` (`c87c6030...`).
- In `study_manifest.json`, the trial records match their respective on-disk files.

This cryptographic manifest guarantees complete auditability and reproducibility for academic review.
