# SIGMAGEN KNOWLEDGE GRAPH CONTRIBUTION & PAIRED ABLATION ACCEPTANCE REPORT
## Task B10 & Task 8: Automated Scientific Validity Verification, Negative Control Suite, Real HTTP API Assertions, Chrome CDP UI Evaluation & Database Invariant Audit

**Repository:** `C:\CT502H\thesis-cti`  
**Official Thesis Title:** *"Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện"*  
**Milestone:** APP-4.4B Knowledge Graph Contribution & Paired Ablation Evaluation (Validity Patch 1)  
**Date:** 2026-11-16  
**Final Verification Verdict:** `APP44B_PASS`  
**Overall Empirical Verdict:** `MIXED_BY_METRIC` (Dimension-separated conclusions across Retrieval, Fusion, Context, Specification, Normalized Sigma Logic, Empirical Telemetry, and Latency)  

---

## 1. Executive Summary & Acceptance Matrix

This report documents the full-stack acceptance and scientific validity verification for **APP-4.4B**, including all 8 mandatory negative controls (`tests/test_app44b_scientific_validity.py`) and end-to-end API/UI browser assertions (`scripts/verify_app44b_kg_ablation.cjs`).

| Verification Gate | Required Condition | Actual Result | Status |
| :--- | :--- | :--- | :---: |
| **G1: Pre/Post DB Invariant** | SHA-256 == `10555ae76997...` | Pre: `10555ae7...` / Post: `10555ae7...` | **PASSED** |
| **G2: 8 Negative Controls** | All 8 validity negative controls pass | 8/8 passed (`NEGATIVE_CONTROLS_OK`) | **PASSED** |
| **G3: API Suite Results** | `GET /api/v1/research/ablation-results` | HTTP 200 OK, `MIXED_BY_METRIC`, 7 dimensions, dynamic archive flags | **PASSED** |
| **G4: API Live Pair Ablation** | `POST /tickets/TICKET-LIVE-E2E-002/research-ablation` | HTTP 200 OK, 2 KG-only fusion items, verified | **PASSED** |
| **G5: API Failed Arm Retention** | `POST /tickets/TICKET-DEMO-FINAL-001/research-ablation` | HTTP 200 OK, `NEEDS_REVISION` retained | **PASSED** |
| **G6: UI Overview & Dimensions** | `#tab-comparison`, `MIXED_BY_METRIC`, 7 dimensions, provider sensitivity, frozen holdout provenance | Rendered and asserted via CDP | **PASSED** |
| **G7: UI Pair Diff, Null Semantics & Archived Drawer** | `TICKET-LIVE-E2E-002`: 2 KG slots, `NOT_EVALUATED (null)` F1 delta, `17 / 17` real MDE matches, inline Archived Run Inspector | Rendered, opened, and asserted via CDP | **PASSED** |
| **G8: UI Controlled Tab Compatibility** | `#tab-ablation` intact | Methodology banner & controls intact | **PASSED** |
| **G9: Viewport Screenshots** | 3 PNGs at exactly 1440x900 | Verified (1440x900, >620 KB each) | **PASSED** |

---

## 2. Scientific Validity & Negative Control Suite (`tests/test_app44b_scientific_validity.py`)

| Negative Control ID | Scientific Validity Requirement | Test Function | Result |
| :--- | :--- | :--- | :---: |
| **NC-1** | Missing labelled telemetry must not produce numeric F1, precision, recall, FPR, or TP/FP counts (must be `null` and `DETECTION_EFFECTIVENESS_NOT_EVALUATED`). | `test_negative_control_1_missing_labelled_telemetry_produces_null_f1` | **PASS** |
| **NC-2** | A compiled rule without replay execution must not produce a match count (`flat_rule_matches` and `kg_rule_matches` must be `null`). | `test_negative_control_2_compiled_rule_without_replay_produces_null_match_count` | **PASS** |
| **NC-3** | Missing holdout artifact must not become zero improvement (must return `NOT_EVALUATED_ARTIFACT_MISSING` and `null` deltas). | `test_negative_control_3_missing_holdout_artifact_does_not_become_zero_improvement` | **PASS** |
| **NC-4** | A deliberately changed Sigma predicate must be classified as changed (`DIFFERENT_DETECTION_LOGIC`) even when context IDs are identical. | `test_negative_control_4_changed_sigma_predicate_detected_even_when_context_identical` | **PASS** |
| **NC-5** | A genuinely identical normalized Sigma predicate must remain identical (`SAME_CONTEXT_SAME_RULE`) despite metadata differences (`id`, `title`, `date`, `author`, `description`, `tags`, `level`). | `test_negative_control_5_identical_sigma_predicate_preserved_despite_metadata_differences` | **PASS** |
| **NC-6** | Different retrieval effects and downstream effects must not collapse into a single misleading verdict (computes 7 dimension verdicts and `MIXED_BY_METRIC`). | `test_negative_control_6_disagreeing_dimensions_do_not_collapse_into_uniform_verdict` | **PASS** |
| **NC-7** | Failed arms must remain in experiment records (`BOTH_ARMS_FAILED` retained with `null` fingerprints, `null` match counts, and missing stage tracking). | `test_negative_control_7_failed_arms_retained_with_null_downstream_metrics` | **PASS** |
| **NC-8** | Archived experiment links must resolve correctly or be marked archived (`flat_run_live_in_db=false`, snapshot DB SHA-256 verified, full `flat_arm_archive` & `kg_arm_archive` verified). | `test_negative_control_8_archived_experiment_records_and_provider_sensitivity` | **PASS** |

---

## 3. Physical Database Protection & Reproducible Snapshot Audit

| Asset | File Path | Measured SHA-256 Digest | Status |
| :--- | :--- | :--- | :---: |
| **Authoritative DB (Pre-Flight)** | `data/app.db` | `10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec` | **MATCH** |
| **Authoritative DB (Post-Flight)** | `data/app.db` | `10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec` | **MATCH (0 bytes modified)** |
| **Preserved Experiment Snapshot DB** | `outputs/experiments/app44b_kg_paired_ablation_snapshot.db` | `5356c93980a94daf2b1be57d28e1da14acdc555503bd58807ac873bbaf03550a` | **PRESERVED** |

---

## 4. Chrome CDP Headless UI Verification & Screenshot Ledger

| Screenshot Filename | Dimensions | File Size | Verified UI Elements |
| :--- | :---: | :---: | :--- |
| `01_app44b_comparison_overview_1440x900.png` | 1440x900 | 675,195 bytes | `VERDICT: MIXED_BY_METRIC`, 7-dimension scientific matrix, `REUSED_FROZEN_RESEARCH_EVIDENCE` holdout card (`0.8 -> 0.7833`), provider sensitivity panel (`PREDICATE_INSENSITIVE_TICKET_DERIVED_CONTROLLED_PROVIDER`) |
| `02_app44b_e2e002_context_diff_1440x900.png` | 1440x900 | 674,389 bytes | `PAIR-TICKET-LIVE-E2E-002`, 2 KG-only context items (`KG INTRODUCED`), `DETECTION_EFFECTIVENESS_NOT_EVALUATED`, `NOT_EVALUATED (null)` F1 delta, `17 / 17` real MDE replay matches, `ARCHIVED SNAPSHOT RUN` badge, and open **Archived Experiment Detail** drawer |
| `03_app44b_controlled_ablation_tab_1440x900.png` | 1440x900 | 627,624 bytes | `#tab-ablation` methodology banner and interactive ablation controls |

---

## 5. Exact Acceptance Harness Execution Transcript

```text
================================================================
SIGMAGEN APP-4.4B: KNOWLEDGE GRAPH CONTRIBUTION ABLATION HARNESS
================================================================
[2026-11-16T10:56:24.654Z] [STEP START] Pre-Flight DB Invariant Check
[Baseline] data/app.db initial hash: 10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec
[2026-11-16T10:56:24.657Z] [STEP DONE] Pre-Flight DB Invariant Check hash=10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec
[2026-11-16T10:56:24.657Z] [STEP START] Setup Isolated Temp DB
[Setup] Created temp isolated DB at: C:\Users\Legion\AppData\Local\Temp\sigmagen_app44b_acceptance_1794826584653_3280.db
[2026-11-16T10:56:24.658Z] [STEP DONE] Setup Isolated Temp DB
[2026-11-16T10:56:24.658Z] [STEP START] Verify Paired Results Artifact & Negative Controls
[2026-11-16T10:56:25.887Z] [STEP DONE] Verify Paired Results Artifact & Negative Controls total_pairs=10
[2026-11-16T10:56:25.887Z] [STEP START] Port Availability Check
[2026-11-16T10:56:25.909Z] [STEP DONE] Port Availability Check
[2026-11-16T10:56:25.909Z] [STEP START] FastAPI Backend Launch
[2026-11-16T10:56:27.477Z] [STEP DONE] FastAPI Backend Launch
[2026-11-16T10:56:27.477Z] [STEP START] API Check 1: GET /research/ablation-results
[2026-11-16T10:56:27.504Z] [STEP DONE] API Check 1: GET /research/ablation-results Schema, dimensions, holdout, and archive flags asserted
[2026-11-16T10:56:27.504Z] [STEP START] API Check 2: POST /tickets/TICKET-LIVE-E2E-002/research-ablation
[BACKEND STDERR] Loading weights: 100%|██████████| 103/103 [00:00<00:00, 2636.66it/s]
[2026-11-16T10:56:39.193Z] [STEP DONE] API Check 2: POST /tickets/TICKET-LIVE-E2E-002/research-ablation Context difference and verification asserted
[2026-11-16T10:56:39.193Z] [STEP START] API Check 3: POST /tickets/TICKET-DEMO-FINAL-001/research-ablation (Failed Arm Retention)
[2026-11-16T10:56:41.177Z] [STEP DONE] API Check 3: POST /tickets/TICKET-DEMO-FINAL-001/research-ablation Failed arm preservation asserted
[2026-11-16T10:56:41.178Z] [STEP START] Vite Frontend Launch
[2026-11-16T10:56:41.814Z] [STEP DONE] Vite Frontend Launch
[2026-11-16T10:56:41.814Z] [STEP START] Chrome CDP Launch
[2026-11-16T10:56:42.185Z] [STEP DONE] Chrome CDP Launch
[2026-11-16T10:56:42.185Z] [STEP START] UI Check 1: Navigate to Comparison View
[UI Verdict Badge]: VERDICT: MIXED_BY_METRIC
[Screenshot 1]: 01_app44b_comparison_overview_1440x900.png (1440x900)
[2026-11-16T10:56:43.114Z] [STEP DONE] UI Check 1: Navigate to Comparison View
[2026-11-16T10:56:43.114Z] [STEP START] UI Check 2: Inspect Pair TICKET-LIVE-E2E-002
[Active Pair ID]: PAIR-TICKET-LIVE-E2E-002
[KG Only Context Count]: 2 items
[Screenshot 2]: 02_app44b_e2e002_context_diff_1440x900.png (1440x900)
[2026-11-16T10:56:44.710Z] [STEP DONE] UI Check 2: Inspect Pair TICKET-LIVE-E2E-002
[2026-11-16T10:56:44.710Z] [STEP START] UI Check 3: Controlled Ablation Tab
[Screenshot 3]: 03_app44b_controlled_ablation_tab_1440x900.png (1440x900)
[2026-11-16T10:56:45.797Z] [STEP DONE] UI Check 3: Controlled Ablation Tab

================================================================
ALL API AND UI CHECKS PASSED SUCCESSFULLY!
================================================================
[2026-11-16T10:56:45.797Z] [STEP START] Process Cleanup
[2026-11-16T10:56:46.958Z] [STEP DONE] Process Cleanup
[2026-11-16T10:56:46.958Z] [STEP START] Post-Flight DB Invariant Check
[Verification] data/app.db final hash: 10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec
[2026-11-16T10:56:46.961Z] [STEP DONE] Post-Flight DB Invariant Check hash=10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec

>>> FINAL VERDICT: APP44B_PASS <<<
```
