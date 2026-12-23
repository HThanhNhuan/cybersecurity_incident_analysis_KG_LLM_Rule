# SIGMAGEN KNOWLEDGE GRAPH CONTRIBUTION & PAIRED ABLATION RESULTS
## Tasks B2–B8: Empirical Paired Ablation Findings, Difference Tracing, Normalized Sigma Logic Comparison, Real Telemetry Replay, Recomputed Stage Latency & Dimension-Specific Synthesis (Scientific Validity Corrected)

**Repository:** `C:\CT502H\thesis-cti`  
**Official Thesis Title:** *"Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện"*  
**Milestone:** APP-4.4B Knowledge Graph Contribution & Paired Ablation Evaluation (Validity Patch 1)  
**Date:** 2026-11-16  
**Experimental Standard:** Zero Synthetic Metric Fabrication, Null Semantics for Missing Telemetry/Ground Truth, Normalized YAML Logic Comparison, Controlled Provider Sensitivity Disclosure, Invariant Database Protection (`data/app.db` SHA-256: `10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec`)

---

## 1. Experimental Design, Isolation Controls & Reproducibility Package

### 1.1 Pair Isolation Controls
To determine whether Knowledge Graph (KG) assistance alters or improves the detection engineering pipeline, paired experiments were conducted comparing:
- **Arm A (NO_KG):** `FLAT_RETRIEVAL_NO_KG` (retrieval $\rightarrow$ no KG $\rightarrow$ fusion $\rightarrow$ context $\rightarrow$ generation $\rightarrow$ validation $\rightarrow$ compilation)
- **Arm B (WITH_KG):** `KG_ASSISTED` (retrieval $\rightarrow$ runtime KG expansion $\rightarrow$ fusion $\rightarrow$ context $\rightarrow$ generation $\rightarrow$ validation $\rightarrow$ compilation)

Every pair maintained strictly identical:
1. Normalized security ticket text, observables, and SHA-256 raw content fingerprint.
2. Threat intelligence corpus (`outputs/retrieval_v1/evidence_catalog_cache.json`, SHA-256: `38da8610...`).
3. Dense embedding cache (`outputs/retrieval_v1/dense_cache.npz`, SHA-256: `bbb55e50...`).
4. Pre-KG candidate retrieval pool and upstream hybrid BM25 + Dense RRF ranking.
5. Evidence fusion scoring weights and candidate slot budgets (top-10 context slots).
6. Deterministic grounded LLM decoding configuration (`RobustAblationControlledLLMProvider`, `controlled-ablation-v1`).
7. Deterministic Stage 9 validation rules and pySigma compilation logic.
8. Physical isolation: executed on an isolated temporary SQLite database copy, then preserved as a read-only SQLite snapshot (`outputs/experiments/app44b_kg_paired_ablation_snapshot.db`, SHA-256: `5356c93980a94daf2b1be57d28e1da14acdc555503bd58807ac873bbaf03550a`) and full per-run JSON archive (`docs/frontend/app44_scientific_completeness/kg_paired_ablation_results.json`).

---

## 2. Experimental Execution Summary (Task B2)

| Metric | Measured Value |
| :--- | :---: |
| **Total Evaluated Pairs** | **10 pairs** (20 generation runs) |
| **Successful Completed Pairs** | **7 pairs** (14 completed runs) |
| **Failed Pairs (Both Arms Failed Stage 9)** | **3 pairs** (6 failed runs retained in ledger) |
| **Upstream Flat Retrieval Invariant** | **100% IDENTICAL** (10/10 pairs asserted identical evidence IDs before KG) |
| **Controlled Test Provider** | `RobustAblationControlledLLMProvider` (`CONTROLLED_TEST_PROVIDER`) |
| **Provider Sensitivity Verdict** | `PREDICATE_INSENSITIVE_TICKET_DERIVED_CONTROLLED_PROVIDER` |
| **Corpus Fingerprint** | `38da8610165f8b60cede57ae823bc057cde4fe2bf565285daa2e44be0529d366` |
| **KG Snapshot Fingerprint** | `d8b9fcf8758ab9e4309850c8bf32b958a0c49dd8565b0a70c877eefa2e43b4be` |
| **Snapshot DB SHA-256** | `5356c93980a94daf2b1be57d28e1da14acdc555503bd58807ac873bbaf03550a` |
| **Authoritative `data/app.db` Pre/Post Hash** | `10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec` |

---

## 3. Retrieval Holdout Benchmark Analysis (Task B3 & Task 5)

### 3.1 Reused Frozen KG-EVAL-1.1 Benchmark (10 Queries, Human-Adjudicated)
- **Provenance Classification:** `REUSED_FROZEN_RESEARCH_EVIDENCE` (not a newly executed APP-4.4B holdout).
- **Source Experiment:** `KG-EVAL-1.1: Leakage-Controlled Staged Comparative Evaluation` (`2026-10-13T05:53:20.717469+00:00`).
- **Artifacts & SHA-256:**
  - `outputs/kg_eval_1_1/kg_eval_metrics.json`: `17f839735e23af40e17c571de6b125acbff92fb9c90b6333dbd54a5541e4c596`
  - `outputs/kg_eval_1_1/kg_eval_per_query.json`: `b938267a0b7cbc877cf230894ee9082a1a31597eef922868d6daad8d857bc123`
  - `outputs/retrieval_v1_1/pilot_retrieval_holdout_annotated.json`: `b9ca600d6a818b248763e63fc63dc7b2c0fc984caf54bb022ac8162941e86b5d`

| Query ID | Ground Truth Target Count | Flat P@10 | KG P@10 | $\Delta$ P@10 | Flat R@10 | KG R@10 | $\Delta$ R@10 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `HOLDOUT-Q01` | 4 | 0.4000 | 0.4000 | 0.0000 | 1.0000 | 1.0000 | 0.0000 |
| `HOLDOUT-Q02` | 4 | 0.4000 | 0.4000 | 0.0000 | 1.0000 | 1.0000 | 0.0000 |
| `HOLDOUT-Q03` | 2 | 0.2000 | 0.2000 | 0.0000 | 1.0000 | 1.0000 | 0.0000 |
| `HOLDOUT-Q04` | 3 | 0.2000 | 0.2000 | 0.0000 | 0.6667 | 0.6667 | 0.0000 |
| `HOLDOUT-Q05` | 12 | 0.4000 | 0.2000 | **-0.2000** | 0.3333 | 0.1667 | **-0.1667** |
| `HOLDOUT-Q06` | 1 | 0.1000 | 0.1000 | 0.0000 | 1.0000 | 1.0000 | 0.0000 |
| `HOLDOUT-Q07` | 1 | 0.1000 | 0.1000 | 0.0000 | 1.0000 | 1.0000 | 0.0000 |
| `HOLDOUT-Q08` | 3 | 0.1000 | 0.1000 | 0.0000 | 0.3333 | 0.3333 | 0.0000 |
| `HOLDOUT-Q09` | 2 | 0.2000 | 0.2000 | 0.0000 | 1.0000 | 1.0000 | 0.0000 |
| `HOLDOUT-Q10` | 3 | 0.2000 | 0.2000 | 0.0000 | 0.6667 | 0.6667 | 0.0000 |
| **Mean (N=10)** | **35 total targets** | **0.2300** | **0.2100** | **-0.0200** | **0.8000** | **0.7833** | **-0.0167** |

- **Retrieval Effectiveness Dimension Verdict:** `MEASURABLE_REGRESSION` (0 improved, 9 unchanged, 1 degraded in `HOLDOUT-Q05`; $\Delta\text{Mean P@10} = -0.0200$, $\Delta\text{Mean R@10} = -0.0167$).

---

## 4. KG Contribution Through Fusion and Context (Task B4)

### 4.1 The 7-Level Trace Hierarchy Funnel (N=10 Pairs)

| Trace Hierarchy Level | Criteria | Count (N=10) | Frequency | Persisted Verification Reference |
| :--- | :--- | :---: | :---: | :--- |
| **Level 1: KG Executed** | GraphExpansionService was invoked during pipeline run | 10 | 100% | Generation step `KG_COMPLETED` recorded |
| **Level 2: KG Explored Topology** | Graph candidate nodes and traversal paths were traversed | 10 | 100% | Trace `knowledge_graph.candidate_node_ids` > 0 (5 to 55 candidates) |
| **Level 3: KG Discovered Evidence** | Concrete relational evidence nodes were returned by BFS | 10 | 100% | Trace `knowledge_graph.path_count` > 0 (4 to 34 paths) |
| **Level 4: KG Contributed to Fusion** | Discovered evidence survived multi-source confidence fusion | 1 | 10% | `kg_only_fusion_evidence_count` > 0 (`TICKET-LIVE-E2E-002`: 2 items) |
| **Level 5: KG Influenced Context** | KG-only evidence entered top-10 context slot budget | 1 | 10% | `context.included_evidence_ids` contains 2 KG-only IDs (`TICKET-LIVE-E2E-002`) |
| **Level 6: KG Influenced Spec Citation** | KG evidence was cited in Stage 8/9 selection conditions | 0 | 0% | No specification condition cited a KG-only evidence ID |
| **Level 7: KG Influenced Rule Predicate** | Normalized Sigma detection logic differed due to KG evidence | 0 | 0% | Normalized detection fingerprints were 100% identical across all 7 compiled pairs |

---

## 5. Normalized Sigma Rule Logic Comparison & Provider Sensitivity (Task B5, Tasks 3 & 4)

Every compiled pair was evaluated by parsing both Sigma YAML artifacts with `yaml.safe_load`, normalizing `logsource`, `selections`, `filters`, `modifiers`, `operators`, and `condition` (excluding non-semantic metadata `id`, `title`, `description`, `date`, `author`, `status`, `references`, `tags`, `level`), and computing canonical SHA-256 detection fingerprints:

| Ticket ID | Cohort | KG Cand / Paths | Context Diff (KG - Flat) | Spec Status (Flat / KG) | Normalized Logic Equivalence | Flat Detection Fingerprint | KG Detection Fingerprint | Pair Classification |
| :--- | :--- | :---: | :---: | :---: | :--- | :--- | :--- | :--- |
| `TICKET-LLM-001` | Diagnostic | 16 / 13 | 0 items | VERIFIED / VERIFIED | `IDENTICAL_EXECUTABLE_LOGIC` | `d1c656452222...` | `d1c656452222...` | **SAME_CONTEXT_SAME_RULE** |
| `TICKET-ST2-002` | Diagnostic | 55 / 32 | 0 items | NEEDS_REVISION / NEEDS_REVISION | `NOT_APPLICABLE_BOTH_FAILED` | `null` | `null` | **BOTH_ARMS_FAILED** |
| `TICKET-DS-003` | Diagnostic | 5 / 4 | 0 items | VERIFIED / VERIFIED | `IDENTICAL_EXECUTABLE_LOGIC` | `a290903dc56b...` | `a290903dc56b...` | **SAME_CONTEXT_SAME_RULE** |
| `TICKET-LIVE-E2E-001` | Operational | 5 / 4 | 0 items | VERIFIED / VERIFIED | `IDENTICAL_EXECUTABLE_LOGIC` | `f6dc1f875ec6...` | `f6dc1f875ec6...` | **SAME_CONTEXT_SAME_RULE** |
| `TICKET-LIVE-E2E-002` | Operational | 55 / 34 | **+2 KG items** | VERIFIED / VERIFIED | `IDENTICAL_EXECUTABLE_LOGIC` | `593d8ff66c65...` | `593d8ff66c65...` | **DIFFERENT_CONTEXT_SAME_RULE** |
| `TICKET-LIVE-E2E-003` | Operational | 11 / 7 | 0 items | NEEDS_REVISION / NEEDS_REVISION | `NOT_APPLICABLE_BOTH_FAILED` | `null` | `null` | **BOTH_ARMS_FAILED** |
| `TICKET-LIVE-E2E-004` | Operational | 18 / 12 | 0 items | VERIFIED / VERIFIED | `IDENTICAL_EXECUTABLE_LOGIC` | `4c92a4060241...` | `4c92a4060241...` | **SAME_CONTEXT_SAME_RULE** |
| `TICKET-LIVE-E2E-005` | Operational | 16 / 13 | 0 items | VERIFIED / VERIFIED | `IDENTICAL_EXECUTABLE_LOGIC` | `c85219d20389...` | `c85219d20389...` | **SAME_CONTEXT_SAME_RULE** |
| `TICKET-RC1-GEN-001` | Operational | 12 / 11 | 0 items | VERIFIED / VERIFIED | `IDENTICAL_EXECUTABLE_LOGIC` | `0dc913ab1333...` | `0dc913ab1333...` | **SAME_CONTEXT_SAME_RULE** |
| `TICKET-DEMO-FINAL-001` | Operational | 11 / 7 | 0 items | NEEDS_REVISION / NEEDS_REVISION | `NOT_APPLICABLE_BOTH_FAILED` | `null` | `null` | **BOTH_ARMS_FAILED** |

### Methodological Limitation on `TICKET-LIVE-E2E-002` (Task 3)
In `TICKET-LIVE-E2E-002`, KG expansion introduced 2 relational evidence items (`c965d170-8a8d-52a0-b693-c577b625a4c1`, `c64b1655-08d6-5a7e-974a-84522949dcaf`) into slots 9–10 of the top-10 context budget. However, our controlled sensitivity test (`run_provider_sensitivity_validation()`) proved that `RobustAblationControlledLLMProvider` (`controlled-ablation-v1`) derives `selection_conditions` from ticket text and cites only `evidence_items[0]` (`predicate_sensitive_to_additional_relevant_evidence = false`, `citation_sensitive_to_non_first_evidence = false`). Therefore, the identical Sigma predicates in `TICKET-LIVE-E2E-002` reflect a structural property of the deterministic provider and must not be generalized as empirical proof of live external LLM invariance.

---

## 6. Telemetry Evaluation & Unlabelled MDE Replay (Task B6 & Task 1)

All fabricated match counts (`1 if has_rule else 0`) and synthetic `0.0` F1 deltas for unlabelled runs have been eliminated.

| Ticket ID | Labelled Evaluation Status | Labelled Events Evaluated | Flat / KG Confusion Matrix (TP,FP,TN,FN) | $\Delta$ Precision / $\Delta$ Recall / $\Delta$ F1 / $\Delta$ FPR | Unlabelled MDE Replay Status (`5,000` events) | Observed MDE Matches (Flat / KG) |
| :--- | :--- | :---: | :---: | :---: | :--- | :---: |
| `TICKET-LLM-001` | `EVALUATED_CONTROLLED_FIXTURE` | 6 (`case_01` fixture) | `(3,0,3,0)` / `(3,0,3,0)` | `0.0` / `0.0` / `0.0` / `0.0` | `REPLAY_EXECUTED_UNLABELLED` | `0` / `0` |
| `TICKET-ST2-002` | `DETECTION_EFFECTIVENESS_NOT_EVALUATED` | `null` | `null` / `null` | `null` / `null` / `null` / `null` | `NOT_EXECUTED_FAILED_ARM` | `null` / `null` |
| `TICKET-DS-003` | `EVALUATED_CONTROLLED_FIXTURE` | 4 (`case_03` fixture) | `(2,0,2,0)` / `(2,0,2,0)` | `0.0` / `0.0` / `0.0` / `0.0` | `TELEMETRY_MISSING` (`devicenetworkevents.jsonl` absent) | `null` / `null` |
| `TICKET-LIVE-E2E-001` | `DETECTION_EFFECTIVENESS_NOT_EVALUATED` | `null` | `null` / `null` | `null` / `null` / `null` / `null` | `TELEMETRY_MISSING` (`devicenetworkevents.jsonl` absent) | `null` / `null` |
| `TICKET-LIVE-E2E-002` | `DETECTION_EFFECTIVENESS_NOT_EVALUATED` | `null` | `null` / `null` | `null` / `null` / `null` / `null` | `REPLAY_EXECUTED_UNLABELLED` | **`17` / `17`** |
| `TICKET-LIVE-E2E-003` | `DETECTION_EFFECTIVENESS_NOT_EVALUATED` | `null` | `null` / `null` | `null` / `null` / `null` / `null` | `NOT_EXECUTED_FAILED_ARM` | `null` / `null` |
| `TICKET-LIVE-E2E-004` | `DETECTION_EFFECTIVENESS_NOT_EVALUATED` | `null` | `null` / `null` | `null` / `null` / `null` / `null` | `REPLAY_EXECUTED_UNLABELLED` | **`83` / `83`** |
| `TICKET-LIVE-E2E-005` | `DETECTION_EFFECTIVENESS_NOT_EVALUATED` | `null` | `null` / `null` | `null` / `null` / `null` / `null` | `REPLAY_EXECUTED_UNLABELLED` | **`98` / `98`** |
| `TICKET-RC1-GEN-001` | `DETECTION_EFFECTIVENESS_NOT_EVALUATED` | `null` | `null` / `null` | `null` / `null` / `null` / `null` | `REPLAY_EXECUTED_UNLABELLED` | `0` / `0` |
| `TICKET-DEMO-FINAL-001` | `DETECTION_EFFECTIVENESS_NOT_EVALUATED` | `null` | `null` / `null` | `null` / `null` / `null` / `null` | `NOT_EXECUTED_FAILED_ARM` | `null` / `null` |

---

## 7. Recomputed Stage Latency Breakdown (Task B7 & Task 5)

All stage latency statistics were recomputed directly from persisted `generation_steps.duration_ms` records across the 10 paired experiments (20 runs):

| Pipeline Stage (`stage_name`) | Flat Sample Count | KG Sample Count | Missing Records (Flat / KG) | Flat Median / Mean (ms) | KG Median / Mean (ms) | Paired Median / Mean $\Delta$ (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `TICKET_INGESTED` | 10 | 10 | 0 / 0 | 0.0 / 0.0 | 0.0 / 0.0 | 0.0 / 0.0 |
| `ENRICHMENT_COMPLETED` | 10 | 10 | 0 / 0 | 0.5 / 0.5 | 0.5 / 0.5 | 0.0 / 0.0 |
| `RETRIEVAL_COMPLETED` | 10 | 10 | 0 / 0 | 18.0 / 18.3 | 17.0 / 16.5 | -1.0 / -1.8 |
| **`KG_COMPLETED`** | **0** | **10** | **10 (Not run) / 0** | **`null` / `null`** | **1.0 / 1.0** | **`null` (+1.0 ms stage added)** |
| `FUSION_COMPLETED` | 10 | 10 | 0 / 0 | 3.0 / 2.7 | 3.5 / 3.4 | **+0.5 / +0.7** |
| `CONTEXT_BUILT` | 10 | 10 | 0 / 0 | 1.0 / 0.8 | 1.0 / 0.6 | 0.0 / -0.2 |
| `DRAFT_GENERATED` | 10 | 10 | 0 / 0 | 6.0 / 6.3 | 7.0 / 6.6 | +0.5 / +0.3 |
| `SPEC_VERIFIED` | 10 | 10 | 0 / 0 | 0.0 / 0.0 | 0.0 / 0.0 | 0.0 / 0.0 |
| `RULE_COMPILED` | 7 | 7 | 3 / 3 (Failed Stage 9) | 3.0 / 3.29 | 3.0 / 2.71 | 0.0 / -0.57 |
| `RULE_VALIDATED` | 7 | 7 | 3 / 3 (Failed Stage 9) | 12.0 / 189.14* | 7.0 / 8.86 | -5.0 / -180.29* |
| **Summed Step Duration (Warm, N=9)** | **9** | **9** | **0 / 0** | **36.0 / 37.33** | **35.0 / 36.22** | **-1.0 / -1.11** |
| **Summed Step Duration (All, N=10)** | **10** | **10** | **0 / 0** | **37.5 / 162.80** | **36.5 / 36.70** | **-1.0 / -126.10** |

*\*Note: In Pair 1 (`TICKET-LLM-001`), Arm A executed the very first `RULE_VALIDATED` call in the process and paid the one-time pySigma validator initialization (`~1,292 ms`), whereas subsequent runs took `7–14 ms`. Moreover, because Arm A always executes first in each pair and warms OS/SQLite/embedding caches before Arm B runs on the same ticket, `RETRIEVAL_COMPLETED` and `RULE_VALIDATED` are slightly faster on the second execution, while KG-specific stages (`KG_COMPLETED`: `1.0 ms` median; `FUSION_COMPLETED`: `+0.5 ms` median delta) add dedicated processing time.*

---

## 8. Dimension-Specific Scientific Verdicts & Overall Synthesis (Task B8 & Task 2)

| Dimension | Computed Verdict | Evidence Scope | Empirical Basis |
| :--- | :--- | :--- | :--- |
| **`RETRIEVAL_EFFECTIVENESS`** | **`MEASURABLE_REGRESSION`** | Reused Frozen KG-EVAL-1.1 Holdout ($N=10$ queries) | 0 improved, 9 unchanged, 1 degraded (`HOLDOUT-Q05` displaced 2 targets); Mean P@10: $0.23 \rightarrow 0.21$ ($\Delta = -0.02$), Mean R@10: $0.80 \rightarrow 0.7833$ ($\Delta = -0.0167$). |
| **`KG_FUSION_CONTRIBUTION`** | **`INSUFFICIENT_EVIDENCE`** | Fresh Paired Suite ($N=10$ pairs, Stage 5–6) | KG explored 5–55 nodes in 10/10 pairs; KG-only candidates survived fusion in 1/10 pairs (`TICKET-LIVE-E2E-002`: 2 items) without ground-truth relevance superiority. |
| **`CONTEXT_SELECTION_EFFECT`** | **`INSUFFICIENT_EVIDENCE`** | Fresh Paired Suite ($N=10$ pairs, Stage 7 Top-10 Budget) | Context slots were identical in 9/10 pairs and differed in 1/10 pair (`TICKET-LIVE-E2E-002`: 2 KG-only slots displaced 2 flat slots) with no human context-slot labels or downstream gain. |
| **`SPECIFICATION_EFFECT`** | **`NO_OBSERVED_DIFFERENCE`** | Fresh Paired Suite ($N=10$ pairs, Stage 8–9) | Stage 9 status was identical in 10/10 pairs (7 `VERIFIED`, 3 `NEEDS_REVISION`); 0/10 cited KG-only evidence. Bounded by controlled provider insensitivity on non-first context slots. |
| **`SIGMA_DETECTION_LOGIC_EFFECT`** | **`NO_OBSERVED_DIFFERENCE`** | Fresh Paired Suite ($N=7/10$ compiled pairs) | Parsed and normalized Sigma YAML logic and SHA-256 detection fingerprints were 100% identical in 7/7 compiled pairs; 3/10 pairs failed Stage 9 in both arms. |
| **`EMPIRICAL_DETECTION_EFFECTIVENESS`** | **`INSUFFICIENT_EVIDENCE`** | 2/10 Controlled Fixtures; 5/10 Unlabelled MDE Replays; 8/10 Not Evaluated for Labelled Metrics | 8/10 pairs are `DETECTION_EFFECTIVENESS_NOT_EVALUATED` (`null` F1); 2/10 diagnostic pairs evaluated on procedure-derived fixtures had identical rules ($\Delta\text{F1} = 0.0$); 0/10 pairs have labelled empirical enterprise telemetry. |
| **`LATENCY_OVERHEAD`** | **`INSUFFICIENT_EVIDENCE`** | Persisted `generation_steps.duration_ms` ($N=10$ pairs / 20 runs) + Supplementary AB/BA Check | Per-stage `KG_COMPLETED` (`1.0 ms` median) and `FUSION_COMPLETED` (`+0.5 ms` median delta) are retained, while causal overall pipeline latency regression in the primary 10-pair fixed-AB suite is confounded by sequential cache warming (`warm Flat median = 36.0 ms` vs `warm KG median = 35.0 ms`). Supplementary 2-ticket AB/BA counterbalanced check measured mean counterbalanced delta `+5.25 ms` and second-run cache-warming bias `-7.75 ms`. |

### Overall Scientific Verdict: `MIXED_BY_METRIC`
Because the 7 dimensions yield distinct empirical outcomes (`MEASURABLE_REGRESSION` in frozen retrieval holdout, `NO_OBSERVED_DIFFERENCE` in Stage 8–10 specification and normalized Sigma logic under the controlled provider, and `INSUFFICIENT_EVIDENCE` in fusion/context quality, empirical telemetry detection effectiveness, and execution-order-confounded overall latency), the overall scientific verdict is **`MIXED_BY_METRIC`**.
