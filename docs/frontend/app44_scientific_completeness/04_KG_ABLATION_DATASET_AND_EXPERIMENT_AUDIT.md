# SIGMAGEN RESEARCH INVENTORY AND DATASET VALIDATION REPORT
## Task B1: Pre-Registered Assets, Corpus Snapshots, Telemetry Corpora, Controlled Provider Sensitivity, and Experiment Eligibility (Scientific Validity Corrected)

**Repository:** `C:\CT502H\thesis-cti`  
**Official Thesis Title:** *"Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện"*  
**Milestone:** APP-4.4B Knowledge Graph Contribution & Paired Ablation Evaluation (Validity Patch 1)  
**Date:** 2026-11-16  
**Evaluation Standard:** Zero Synthetic Metric Fabrication, Leakage Isolation, Null Semantics for Missing Telemetry/Ground Truth, Physical Database Invariant Protection (`data/app.db` SHA-256: `10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec`)

---

## 1. Executive Summary & Audit Mandate

The primary objective of APP-4.4B is to empirically evaluate whether Knowledge Graph (KG) assistance improves evidence retrieval, evidence selection, grounded detection specification generation, Sigma rule production, and downstream detection effectiveness relative to the exact same pipeline without KG.

### 1.1 Distinction Between Reused Frozen Evidence and Newly Executed APP-4.4B Experiments
To prevent conflating historical research benchmarks with newly executed paired runs, all evidence sources are strictly categorized:

1. **Reused Frozen Research Benchmark (`REUSED_FROZEN_RESEARCH_EVIDENCE`):**
   - **Experiment:** `KG-EVAL-1.1: Leakage-Controlled Staged Comparative Evaluation` (evaluated `2026-10-13T05:53:20.717469+00:00`).
   - **Annotated Holdout Benchmark:** `outputs/retrieval_v1_1/pilot_retrieval_holdout_annotated.json` (SHA-256: `b9ca600d6a818b248763e63fc63dc7b2c0fc984caf54bb022ac8162941e86b5d`).
   - **Frozen Metrics Artifact:** `outputs/kg_eval_1_1/kg_eval_metrics.json` (SHA-256: `17f839735e23af40e17c571de6b125acbff92fb9c90b6333dbd54a5541e4c596`).
   - **Frozen Per-Query Artifact:** `outputs/kg_eval_1_1/kg_eval_per_query.json` (SHA-256: `b938267a0b7cbc877cf230894ee9082a1a31597eef922868d6daad8d857bc123`).
   - **Verified Results (`seed_k=3`, budget=10):**
     - Flat Mean Precision@10 = `0.2300`, KG Mean Precision@10 = `0.2100` ($\Delta = -0.0200$).
     - Flat Mean Recall@10 = `0.8000`, KG Mean Recall@10 = `0.7833` ($\Delta = -0.0167$).
     - Improved queries = `0`, Unchanged queries = `9`, Degraded queries = `1` (`HOLDOUT-Q05`, where BFS expansion displaced 2 target items beyond the top-10 cutoff).
2. **Newly Executed APP-4.4B Paired Generation Suite (`FRESH_CONTROLLED_PAIRED_GENERATION`):**
   - 10 same-input paired generation runs (20 total runs) across the 3-ticket Diagnostic Cohort and 7-ticket Operational Cohort under `RobustAblationControlledLLMProvider` (`controlled-ablation-v1`).
   - Preserved in a reproducible SQLite snapshot (`outputs/experiments/app44b_kg_paired_ablation_snapshot.db`) and structured archive (`docs/frontend/app44_scientific_completeness/kg_paired_ablation_results.json`).

---

## 2. Research Inventory of Assets & Cryptographic Fingerprints

### 2.1 Threat Intelligence (CTI) Catalog & Embedding Snapshot
- **Evidence Catalog Cache:** `outputs/retrieval_v1/evidence_catalog_cache.json`
  - Size: 23,211,894 bytes | SHA-256: `38da8610165f8b60cede57ae823bc057cde4fe2bf565285daa2e44be0529d366`
- **Dense Vector Embedding Cache:** `outputs/retrieval_v1/dense_cache.npz`
  - Size: 16,514,054 bytes | SHA-256: `bbb55e509bbd8dc7b4c5565dd5305a2ba7d857ceba09012834e3bcb56db0a12d`
- **Canonical Entity Registry:** `outputs/canonical_entities.json`
  - Size: 3,863,370 bytes | SHA-256: `e100313b9ce8ee5a724c697a9c698c334aeffc7badf544361f1267e6c9197664`

### 2.2 Physically Isolated Runtime Knowledge Graph Snapshot
- **Runtime Nodes:** `outputs/kg_v1_runtime/runtime_nodes.jsonl`
  - Size: 21,674,362 bytes | Total Nodes: 15,418 | SHA-256: `c82a74f25788a72725a51bf315eb6d566f22c873257a856f0fe6edbd9af5553e`
- **Runtime Edges:** `outputs/kg_v1_runtime/runtime_edges.jsonl`
  - Size: 9,935,858 bytes | Total Edges: 6,640 | SHA-256: `55ab3b257fcd62dd8df3f45bf5000e044c3bdc926ae31fa9d27d3f3cb1c3c3b9`
- **Runtime Manifest:** `outputs/kg_v1_runtime/runtime_manifest.json`
  - Size: 682 bytes | SHA-256: `d8b9fcf8758ab9e4309850c8bf32b958a0c49dd8565b0a70c877eefa2e43b4be`
- **Evaluation Isolation Constraint:** Zero `EVALUATION_ONLY` graph edges are traversable.

### 2.3 Telemetry Corpora & Ground-Truth Availability Audit
1. **Controlled Procedure-Derived Fixture Benchmark (`GroundTruthBuilder`, Non-Empirical R5.1A Testbed):**
   - Scope: 15 procedure-derived labelled events covering **only** the 3 diagnostic cases:
     - `case_01_powershell_encoded` (`TICKET-LLM-001`): 6 events (3 `ATTACK`, 3 `BENIGN`).
     - `case_02_scheduled_task` (`TICKET-ST2-002`): 5 events (2 `ATTACK`, 3 `BENIGN`). *Note: In APP-4.4B paired runs, `TICKET-ST2-002` fails Stage 9 validation in both arms, so no rule is compiled or evaluated for `case_02`.*
     - `case_03_c2_network_connection` (`TICKET-DS-003`): 4 events (2 `ATTACK`, 2 `BENIGN`).
   - Limitation: These are controlled procedure-derived test fixtures, **not** empirical enterprise telemetry.
2. **Unlabelled Enterprise Telemetry Cache (MDE `DeviceProcessEvents`):**
   - Path: `datasets/inspect_evals/src/inspect_evals/cti_realm/docker/kusto_init/data/deviceprocessevents.jsonl`
   - Size: 268,435,752 bytes (75,989 total lines; 5,000 records streamed per replay run, 4,838 executable after MDE field normalization).
   - SHA-256: `5878dbf75cc92e357fa9337ae1d1171653c60aeecb90766e706911f56ba82934`
   - Scientific Status: **100% UNLABELLED (`UNKNOWN`)**. Cannot support TP, FP, TN, FN, Precision, Recall, F1, or FPR calculations. Replay produces *observed match counts only*.
3. **Network Connection Telemetry (`devicenetworkevents.jsonl`):**
   - Status: **ABSENT FROM REPOSITORY (`TELEMETRY_MISSING`)**. Network rules (`TICKET-DS-003`, `TICKET-LIVE-E2E-001`) cannot be replayed against MDE network logs and must record `flat_rule_matches = null` and `kg_rule_matches = null`.

---

## 3. Dataset & Cohort Inventory

| Cohort / Dataset Name | Purpose | Primary Ticket / Query IDs | Total Items | Relevance Ground Truth | Telemetry Ground Truth | Eligibility & Null Semantics |
| :--- | :--- | :--- | :---: | :--- | :--- | :--- |
| **Diagnostic & Replication Cohort** | Replicate baseline & verify pipeline determinism | `TICKET-LLM-001`<br>`TICKET-ST2-002`<br>`TICKET-DS-003` | 3 | None (Unlabelled synthetic tickets) | Controlled Procedure-Derived Fixtures (`case_01`: 6 events, `case_02`: 5 events, `case_03`: 4 events). Zero empirical labels. | `TICKET-LLM-001` & `TICKET-DS-003` evaluated on controlled fixtures (10 events total). `TICKET-ST2-002` fails Stage 9 in both arms $\rightarrow$ `DETECTION_EFFECTIVENESS_NOT_EVALUATED` (`null`). |
| **Grounded Retrieval Holdout Cohort (Reused Frozen KG-EVAL-1.1)** | Evaluate retrieval & bundle completeness against human ground truth | `HOLDOUT-Q01` to `HOLDOUT-Q10` | 10 | 10/10 Queries Human-Adjudicated (`pilot_retrieval_holdout_annotated.json`) | None (Retrieval benchmark only) | Explicitly labelled `REUSED_FROZEN_RESEARCH_EVIDENCE`. If artifact missing, all metrics default to `null` (`NOT_EVALUATED_ARTIFACT_MISSING`). |
| **Operational & Live E2E Evaluation Cohort** | End-to-end paired pipeline evaluation across incident tickets | `TICKET-LIVE-E2E-001`..`005`<br>`TICKET-RC1-GEN-001`<br>`TICKET-DEMO-FINAL-001` | 7 | None | **NONE (`GROUND_TRUTH_UNAVAILABLE`)**. Unlabelled MDE `deviceprocessevents.jsonl` replay only for compiled `process_creation` rules. | All 7 pairs must record `DETECTION_EFFECTIVENESS_NOT_EVALUATED` with `null` TP/FP/TN/FN/Precision/Recall/F1/FPR. Unlabelled match counts recorded only when replay executes. |

---

## 4. Controlled Provider Sensitivity Audit (`RobustAblationControlledLLMProvider`)

Before interpreting downstream specification and Sigma rule results, `RobustAblationControlledLLMProvider` (`controlled-ablation-v1`) was subjected to an isolated 4-input sensitivity audit (`run_provider_sensitivity_validation()`):

- **Input A (`input_a_baseline`):** Ticket + `[ev_sens_base_01]` $\rightarrow$ Predicates: `[('Image', 'endswith', 'schtasks.exe'), ('CommandLine', 'contains', '/create')]`; Cited: `['ev_sens_base_01']`; ATT&CK tags: `['T1053.005']`.
- **Input B (`input_b_additional_relevant_evidence`):** Identical ticket + `[ev_sens_base_01, ev_sens_kg_rel_02]` (relevant KG evidence containing `/ru SYSTEM` and `/sc onlogon` + `T1547`) $\rightarrow$ Predicates: **UNCHANGED**; Cited: **UNCHANGED (`['ev_sens_base_01']`)**; ATT&CK tags: `['T1053.005', 'T1547']` (metadata tags updated).
- **Input C (`input_c_additional_unrelated_evidence`):** Identical ticket + `[ev_sens_base_01, ev_sens_unrel_03]` $\rightarrow$ Predicates: **UNCHANGED**; Cited: **UNCHANGED**.
- **Input D (`input_d_first_slot_swap_control`):** Identical ticket + `[ev_sens_kg_rel_02, ev_sens_base_01]` (relevant KG item moved to slot 0) $\rightarrow$ Predicates: **UNCHANGED** (derived from ticket text); Cited: **`['ev_sens_kg_rel_02']`** (cites slot 0).

**Methodological Limitation:** Because `RobustAblationControlledLLMProvider` derives `selection_conditions` from ticket text and cites only `evidence_items[0]`, it is **predicate-insensitive to supplementary evidence in slots 1..9**. Downstream specification and rule predicate invariance in context-divergent pairs (`TICKET-LIVE-E2E-002`) is therefore bounded by this deterministic provider design and cannot be generalized as proof of external live LLM invariance.
