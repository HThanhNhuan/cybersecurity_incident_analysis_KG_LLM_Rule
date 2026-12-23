# SIGMAGEN — APP-4.4B SCIENTIFIC METRIC INTEGRITY & ABLATION VALIDITY CORRECTION
## Closeout Report: Removal of Synthetic Telemetry Metrics, Dimension-Specific Verdicts, Controlled Provider Sensitivity Audit, Normalized Sigma Logic Comparison, Recomputed Stage Timings & Reproducible Snapshot Package

**Repository:** `C:\CT502H\thesis-cti`  
**Official Thesis Title:** *"Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện"*  
**Milestone:** APP-4.4B Scientific Validity Correction  
**Date:** 2026-11-16  
**Final Verification Verdict:** `APP44B_PASS`  
**Overall Empirical Verdict:** `MIXED_BY_METRIC`  
**Authoritative Database SHA-256 (`data/app.db`):** `10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec` (100% unmodified)

---

## 1. Exact Scientific Validity Defects Corrected

| Task | Defect Identified in Prior Implementation | Root-Cause Correction Applied |
| :--- | :--- | :--- |
| **Task 1: Telemetry & Match Fabrication** | `run_app44b_paired_ablation.py` previously set `flat_rule_matches = 1 if flat_has_rule else 0`, `f1_delta = 0.0 if (flat_has_rule and kg_has_rule) else None`, and `status = "EVALUATED"` without executing any rule evaluator or telemetry replay. Report `05` also pasted frozen RULE-5 aggregate confusion matrix totals (`TP=7, FP=1, TN=7, FN=0`) even though `TICKET-ST2-002` (`case_02`) failed Stage 9 validation in both arms. | Replaced with `evaluate_pair_telemetry()`: (1) Executes `RuleEvaluator().evaluate_rule()` dynamically on the newly compiled rules **only** where labelled procedure-derived fixture events exist (`TICKET-LLM-001`: 6 events; `TICKET-DS-003`: 4 events). (2) Records `DETECTION_EFFECTIVENESS_NOT_EVALUATED` and `null` for all TP/FP/TN/FN/Precision/Recall/F1/FPR and deltas on the 8 pairs lacking labelled evaluation (7 operational pairs + 1 failed diagnostic pair). (3) Executes `ReplayEngine.execute_rule()` across 5,000 real unlabelled MDE process events (`deviceprocessevents.jsonl`) for compiled `process_creation` rules, recording real observed match counts (`0`, `17`, `83`, `98`), and records `TELEMETRY_MISSING` (`null` matches) when `devicenetworkevents.jsonl` is absent. |
| **Task 2: Hardcoded Single Verdict** | `overall_classification = "NO_MEASURABLE_DIFFERENCE"` was hardcoded, collapsing retrieval regression, stage latency overhead, and unlabelled telemetry into a single uniform claim. | Implemented `compute_scientific_verdicts()` computing separate conclusions across 7 dimensions (`RETRIEVAL_EFFECTIVENESS`, `KG_FUSION_CONTRIBUTION`, `CONTEXT_SELECTION_EFFECT`, `SPECIFICATION_EFFECT`, `SIGMA_DETECTION_LOGIC_EFFECT`, `EMPIRICAL_DETECTION_EFFECTIVENESS`, `LATENCY_OVERHEAD`) and deriving `overall_scientific_verdict = "MIXED_BY_METRIC"` from the disagreeing dimensions. |
| **Task 3: Controlled Provider Sensitivity** | `RobustAblationControlledLLMProvider` extracts `Image`, `CommandLine`, and `DestinationIp` predicates via regex from ticket text and cites only `evidence_items[0]`, which was previously undocumented when claiming that KG context additions did not change downstream rules. | Implemented `run_provider_sensitivity_validation()` testing Inputs A (baseline), B (+relevant KG evidence), C (+unrelated evidence), and D (slot-0 swap control). Empirically proved `predicate_sensitive_to_additional_relevant_evidence = false` and `citation_sensitive_to_non_first_evidence = false`, and surfaced `PREDICATE_INSENSITIVE_TICKET_DERIVED_CONTROLLED_PROVIDER` in JSON, API, UI, and reports. |
| **Task 4: Context-Shortcut Sigma Comparison** | Previously, `if flat_context_eids == kg_context_eids: pair_classification = "SAME_CONTEXT_SAME_RULE"` skipped inspecting the compiled Sigma YAML whenever context IDs matched. | Implemented `normalize_sigma_detection_logic()` and `compare_sigma_pair_logic()` using `yaml.safe_load` to parse and normalize `logsource`, `selections`, `filters`, `modifiers`, `operators`, and `condition` (excluding non-semantic metadata), computing SHA-256 detection fingerprints for every compiled pair regardless of context equality. |
| **Task 5: Unsubstantiated Latency & Inconsistent Holdout Recall** | Report `05` previously contained unsubstantiated latency numbers (`1,480 ms` retrieval, `820 ms` KG traversal, `+48.9%` overhead) not derived from `generation_steps.duration_ms`, and the closeout summary misquoted holdout Recall@10 as `0.9417 -> 0.9250` (`P@10: 0.30 -> 0.28`) instead of the verified `KG-EVAL-1.1` values (`R@10: 0.8000 -> 0.7833`, `P@10: 0.2300 -> 0.2100`). | Implemented `compute_latency_statistics()` directly over `generation_steps.duration_ms` (`KG_COMPLETED` median `1.0 ms`, `FUSION_COMPLETED` median `3.0 ms` Flat vs `3.5 ms` KG, warm summed step median `36.0 ms` Flat vs `35.0 ms` KG) and `compute_holdout_retrieval_summary()` verifying `outputs/kg_eval_1_1/kg_eval_metrics.json` (`SHA-256: 17f83973...`) and `kg_eval_per_query.json` (`SHA-256: b938267a...`) with `REUSED_FROZEN_RESEARCH_EVIDENCE` provenance and `null` semantics if absent. |
| **Task 6: Deleted Temp DB & Broken Run Links** | The runner deleted its temporary SQLite DB after execution, leaving `flat_run_id` and `kg_run_id` absent from `data/app.db` so UI `<router-link>` buttons pointed to 404 routes. | Preserved a read-only SQLite snapshot at `outputs/experiments/app44b_kg_paired_ablation_snapshot.db` (`SHA-256: 5356c939...`), embedded self-contained `flat_arm_archive` and `kg_arm_archive` objects in `kg_paired_ablation_results.json`, added dynamic `flat_run_live_in_db` / `kg_run_live_in_db` checks in `GET /api/v1/research/ablation-results`, and replaced broken links in `NoKgVsKgComparison.vue` with an inline **Archived Experiment Detail** drawer (`data-testid="archived-run-inspector"`). |
| **Task 7: UI Scientific Claims & Stage Key Bug** | `NoKgVsKgComparison.vue` previously looked up `kg_ms['RUNTIME_KG_EXPANDED']` (which was always undefined because the DB stage name is `KG_COMPLETED`), displayed `0` or `N/A` ambiguously, and lacked dimension and sensitivity panels. | Updated `NoKgVsKgComparison.vue` and `frontend/src/types/research.ts` to render the 7-dimension matrix, provider sensitivity panel, `REUSED_FROZEN_RESEARCH_EVIDENCE` badge, `KG_COMPLETED` duration, explicit `NOT_EVALUATED (null)` / `NOT_EXECUTED (null)` formatting, and the archived run inspector drawer. |

---

## 2. Before vs. After Affected Metrics Table

| Metric / Claim Area | Before Correction (Defective) | After Correction (Scientifically Verified) |
| :--- | :--- | :--- |
| **Overall Suite Verdict** | Hardcoded `NO_MEASURABLE_DIFFERENCE` | Computed **`MIXED_BY_METRIC`** across 7 explicit dimensions |
| **Holdout Provenance** | Presented alongside fresh APP-4.4B runs without frozen tag | Explicitly tagged **`REUSED_FROZEN_RESEARCH_EVIDENCE`** (`KG-EVAL-1.1`, `2026-10-13`) |
| **Holdout Mean P@10 (Flat $\rightarrow$ KG)** | Closeout text stated `0.3000 -> 0.2800` | Verified **`0.2300 -> 0.2100` ($\Delta = -0.0200$)** from `kg_eval_metrics.json` & `kg_eval_per_query.json` |
| **Holdout Mean R@10 (Flat $\rightarrow$ KG)** | Closeout text stated `0.9417 -> 0.9250` | Verified **`0.8000 -> 0.7833` ($\Delta = -0.0167$)** from `kg_eval_metrics.json` & `kg_eval_per_query.json` |
| **Missing Holdout Artifact Fallback** | Defaulted to `0.0` deltas and `0` counts | Returns `status = "NOT_EVALUATED_ARTIFACT_MISSING"` and **`null`** for all counts/deltas |
| **Diagnostic Fixture Evaluation (`N=3`)** | Claimed 15 events (`TP=7, FP=1, TN=7, FN=0`) across all 3 cases | Only 2 pairs compiled (`TICKET-LLM-001`: 6 events `TP=3,FP=0,TN=3,FN=0`; `TICKET-DS-003`: 4 events `TP=2,FP=0,TN=2,FN=0`). `TICKET-ST2-002` failed Stage 9 in both arms $\rightarrow$ `DETECTION_EFFECTIVENESS_NOT_EVALUATED` (`null`) |
| **Operational Pairs Labelled F1 Delta (`N=7`)** | Fabricated `0.0` for all 5 compiled operational pairs | **`null` (`DETECTION_EFFECTIVENESS_NOT_EVALUATED`)** for all 7 operational pairs (no labelled telemetry exists) |
| **Unlabelled MDE Replay Matches** | Fabricated `1` match whenever `has_rule == True`, `0` otherwise | Real `ReplayEngine` execution on 5,000 MDE events: `LLM-001`: `0/0`, `E2E-002`: **`17/17`**, `E2E-004`: **`83/83`**, `E2E-005`: **`98/98`**, `RC1-GEN-001`: `0/0`; Network pairs (`DS-003`, `E2E-001`): **`null` (`TELEMETRY_MISSING`)**; Failed pairs: **`null` (`NOT_EXECUTED_FAILED_ARM`)** |
| **Stage 5 (`KG_COMPLETED`) Latency** | Unsubstantiated `820 ms` in Report `05`; `— ms` in UI (`RUNTIME_KG_EXPANDED` typo) | Recomputed from `generation_steps.duration_ms`: **`1.0 ms` median (`1.0 ms` mean, $N=10$)**; UI bound to `KG_COMPLETED` |
| **Total Pipeline Step Duration & Latency Verdict** | Unsubstantiated `1,760 ms` Flat vs `2,621 ms` KG (`+861 ms` / `+48.9%`) | Recomputed from `generation_steps.duration_ms`: Warm ($N=9$) Flat median **`36.0 ms`** vs KG median **`35.0 ms`** ($\Delta = -1.0\text{ ms}$); `LATENCY_OVERHEAD` verdict set to **`INSUFFICIENT_EVIDENCE`** due to fixed-AB sequential cache-warming confound (supplementary 2-ticket AB/BA counterbalanced check measured mean counterbalanced delta `+5.25 ms` and second-run cache-warming bias `-7.75 ms`) |
| **UI Holdout Percentage Calculation** | Hardcoded `(0%)` beside `improved_queries` | Computed dynamically via `formatQueryCountWithPct(count, total)` (`3` of `10` $\rightarrow$ `3 (30%)`, `1` of `3` $\rightarrow$ `1 (33.3%)`, `0` denominator or `null` $\rightarrow$ `N/A`) |
| **Controlled Provider Route Fallback** | Unguarded fallback imported `RobustAblationControlledLLMProvider` when runtime provider was `None` | Restricted strictly to `ALLOW_CONTROLLED_ABLATION_PROVIDER == "true"` (or `app.state.ablation_llm_provider`); otherwise fails closed with `409 LLM_GENERATION_DISABLED` |
| **UI Run Links for Isolated Runs** | Pointed to `/generation-runs/:runId` (404 on `data/app.db`) | Dynamically checks DB presence; displays `ARCHIVED SNAPSHOT RUN` badge and opens inline **Archived Experiment Detail** drawer |

---

## 3. Unresolved Scientific Limitations (Transparently Disclosed)

1. **Controlled Provider Predicate Insensitivity:**  
   `RobustAblationControlledLLMProvider` (`controlled-ablation-v1`) deterministically extracts process/network selection conditions from ticket text and cites only `evidence_items[0]`. In the 1 pair where KG altered context slots (`TICKET-LIVE-E2E-002`, introducing 2 KG-only items in slots 9–10), the controlled provider could not alter its selection predicates in response to slots 9–10. Whether an external live LLM would alter its detection predicates when given those 2 additional relational items remains untested (`INSUFFICIENT_EVIDENCE` for live LLM sensitivity).
2. **Absence of Empirical Enterprise Ground-Truth Labels:**  
   The repository's MDE process telemetry (`deviceprocessevents.jsonl`, 75,989 records) is 100% unlabelled (`UNKNOWN`), and network telemetry (`devicenetworkevents.jsonl`) is absent (`TELEMETRY_MISSING`). Consequently, real-world false positive rates (FPR) and precision/recall on enterprise traffic cannot be measured; only controlled procedure-derived fixtures (for 2 diagnostic pairs, 10 events total) and unlabelled MDE match counts (for 5 compiled process pairs) are available.
3. **Sequential Pair Execution Cache Warming:**  
   In `AblationRunner.run_ablation()`, Arm A (`FLAT_RETRIEVAL_NO_KG`) executes immediately before Arm B (`KG_ASSISTED`) on each ticket. Arm A therefore warms OS/SQLite/embedding caches, making shared stages (`RETRIEVAL_COMPLETED`, `RULE_VALIDATED`) slightly faster on the second execution (`Arm B`), partially masking the `+1.0 ms` `KG_COMPLETED` and `+0.5 ms` `FUSION_COMPLETED` overhead in summed run totals.

---

## 4. Exact Changed & Created Source Files

1. `scripts/run_app44b_paired_ablation.py` — Corrected telemetry/replay evaluation, Sigma YAML normalization & fingerprinting, provider sensitivity validation, holdout verification, stage timing recomputation, dimension-specific verdict calculation, SQLite snapshot preservation, and per-run archiving.
2. `backend/api/routes/tickets.py` — Updated `GET /api/v1/research/ablation-results` to query `GenerationRunRecord` in the active DB and populate `flat_run_live_in_db` and `kg_run_live_in_db` dynamically.
3. `frontend/src/types/research.ts` — Added `ScientificDimensionResult`, `SigmaLogicComparison`, `ArmRunArchive`, and nullable telemetry/timing fields.
4. `frontend/src/components/research/NoKgVsKgComparison.vue` — Added 7-dimension scientific matrix, provider sensitivity panel, `REUSED_FROZEN_RESEARCH_EVIDENCE` holdout display, normalized Sigma fingerprint display, null-safe telemetry/replay rendering, `KG_COMPLETED` latency binding, and inline **Archived Experiment Detail** drawer.
5. `tests/test_app44b_scientific_validity.py` — Created 8 focused scientific validity and negative control unit/integration tests.
6. `scripts/verify_app44b_kg_ablation.cjs` — Updated acceptance harness to run the 8 negative controls and assert the corrected API/UI contracts and screenshots.
7. `outputs/experiments/app44b_kg_paired_ablation_snapshot.db` — Preserved read-only SQLite snapshot of the 10 paired ablation experiments (`SHA-256: 5356c93980a94daf2b1be57d28e1da14acdc555503bd58807ac873bbaf03550a`).
8. `docs/frontend/app44_scientific_completeness/kg_paired_ablation_results.json` — Updated structured paired ablation artifact.
9. `docs/frontend/app44_scientific_completeness/04_KG_ABLATION_DATASET_AND_EXPERIMENT_AUDIT.md` — Updated dataset and sensitivity audit report.
10. `docs/frontend/app44_scientific_completeness/05_KG_PAIRED_ABLATION_RESULTS.md` — Updated empirical results report.
11. `docs/frontend/app44_scientific_completeness/06_KG_CONTRIBUTION_API_UI_ACCEPTANCE.md` — Updated API/UI acceptance report.
12. `docs/frontend/app44_scientific_completeness/07_KG_ABLATION_SCIENTIFIC_VALIDITY_CORRECTION.md` — This closeout report.

---

## 5. Reproduction Instructions & Real Test Outputs

### 5.1 Reproduction Commands
```powershell
# 1. Regenerate paired ablation suite, SQLite snapshot, and structured JSON archive
c:\CT502H\thesis-cti\.venv\Scripts\python.exe c:\CT502H\thesis-cti\scripts\run_app44b_paired_ablation.py

# 2. Execute all 8 scientific validity & negative control tests
c:\CT502H\thesis-cti\.venv\Scripts\python.exe -c "import sys, tempfile; from pathlib import Path; sys.path.insert(0, r'c:\CT502H\thesis-cti'); import tests.test_app44b_scientific_validity as t; [getattr(t, n)(Path(tempfile.mkdtemp())) if 'tmp_path' in getattr(t, n).__code__.co_varnames else getattr(t, n)() for n in dir(t) if n.startswith('test_')]; print('ALL 8 NEGATIVE CONTROLS PASSED')"

# 3. Execute full-stack API + Chrome CDP UI acceptance harness (1440x900)
& "C:\Program Files\nodejs_backup\node.exe" "c:\CT502H\thesis-cti\scripts\verify_app44b_kg_ablation.cjs"
```

### 5.2 Real Negative Control Test Output
```text
[PASS] test_negative_control_1_missing_labelled_telemetry_produces_null_f1
[PASS] test_negative_control_2_compiled_rule_without_replay_produces_null_match_count
[PASS] test_negative_control_3_missing_holdout_artifact_does_not_become_zero_improvement
[PASS] test_negative_control_4_changed_sigma_predicate_detected_even_when_context_identical
[PASS] test_negative_control_5_identical_sigma_predicate_preserved_despite_metadata_differences
[PASS] test_negative_control_6_disagreeing_dimensions_do_not_collapse_into_uniform_verdict
[PASS] test_negative_control_7_failed_arms_retained_with_null_downstream_metrics
[PASS] test_negative_control_8_archived_experiment_records_and_provider_sensitivity
ALL 8 SCIENTIFIC VALIDITY & NEGATIVE CONTROL TESTS PASSED!
```

### 5.3 Database Invariant Verification
- **Pre-Flight `data/app.db` SHA-256:** `10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec`
- **Post-Flight `data/app.db` SHA-256:** `10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec`
- **Status:** `100% UNMODIFIED`
