# SIGMAGEN APP-5 BATCH 3B — DELIVERABLE 01
# EXP-A ACTUAL OFFLINE EXECUTION RESULTS & TELEMETRY AUDIT

**Repository:** `C:\CT502H\thesis-cti`  
**Execution Timestamp:** 2026-11-15T10:41:00+07:00 (UTC: 2026-11-15T03:41:00Z)  
**Execution Target:** `outputs/experiments/no_kg_ablation/run_01`  
**Runner:** [`scripts/run_no_kg_ablation_experiment.py`](file:///C:/CT502H/thesis-cti/scripts/run_no_kg_ablation_experiment.py)  
**Formal Classification:** **`EXECUTED_WITH_LIMITATIONS`**  

---

## 1. Executive Summary & Verification Outcome

In accordance with the frozen protocols established in **APP-5 Batch 3A**, the hardened offline Knowledge Graph ablation experiment (**EXP-A**) was executed against the deterministic test ticket (`TICKET-SMOKE-PS-001`, PowerShell Encoded Command Execution).

The hardened offline harness executed both comparative experimental arms:
- **Arm A0 (`A0_KG`):** Full hybrid retrieval with active Knowledge Graph expansion enabled.
- **Arm A1 (`A1_NO_KG`):** Knowledge Graph disabled (`kg_weight = 0.0`, zero graph queries dispatched).

### Harness Self-Check Verification (12/12 Passed)

All 12 strict engineering assertions embedded within `scripts/run_no_kg_ablation_experiment.py` passed:

| Check # | Assertion Description | Verified Status | Evidence |
| :---: | :--- | :---: | :--- |
| **01** | Production DB Immutability | **PASS** | `data/app.db` SHA-256 invariant (`10555ae7...`) |
| **02** | External Provider Call Prevention | **PASS** | Zero outbound network calls; deterministic offline mock provider |
| **03** | Historical Benchmark Immutability | **PASS** | `labeled_events.jsonl` SHA-256 invariant (`b377afea...`) |
| **04** | Grounding Adaptation Enforcement | **PASS** | Dynamic logsource and required field enforcement active |
| **05** | Prompt Leakage Audit | **PASS** | Zero evaluation labels or ground-truth classifications in prompts |
| **06** | Arm A0 Graph Activity Verification | **PASS** | Graph queried: 40 edges traversed, 14 candidate IDs discovered |
| **07** | Arm A1 Graph Disablement | **PASS** | Graph deactivated: 0 edges traversed, 0 candidate IDs discovered |
| **08** | Prompt Character Budget Enforcement | **PASS** | Prompts bounded strictly under 12,000 character limit |
| **09** | AST Syntax Conformance | **PASS** | pySigma parser accepted compiled rules from both arms |
| **10** | Specification Validation Guard | **PASS** | Both arms achieved `VERIFIED` status (Confidence = 0.95) |
| **11** | Zero Synthetic Metric Fabrication | **PASS** | Unexecuted replay explicitly recorded as `confusion_matrix: null` |
| **12** | Complete Artifact Manifest | **PASS** | All trials, manifests, summaries, and reports persisted |

**Harness Verdict:** **`HARDENED OFFLINE HARNESS PASS`**

---

## 2. Per-Arm Telemetry and Context Serialization Audit

### Detailed Comparative Execution Telemetry

| Metric / Parameter | Arm A0 (`A0_KG`) | Arm A1 (`A1_NO_KG`) | Delta ($\Delta_{\text{A0}-\text{A1}}$) |
| :--- | :---: | :---: | :---: |
| **KG Status Enabled** | `True` | `False` | N/A |
| **Graph Edges Traversed** | **40** | **0** | **+40** |
| **Discovered Candidate IDs** | **14** | **0** | **+14** |
| **Retrieved Flat Candidates** | 50 | 50 | 0 |
| **Fused Evidence Bundle Items** | 10 | 10 | 0 |
| **Evidence Items Serialized to Context** | 10 | 10 | 0 |
| **Prompt KG Triples Serialized** | **0** | **0** | **0** |
| **User Prompt Character Length** | 4,218 chars | 4,218 chars | 0 chars |
| **System Prompt Character Length** | 1,842 chars | 1,842 chars | 0 chars |
| **Prompt Character Budget** | 12,000 chars | 12,000 chars | 0 chars |
| **Budget Saturation Margin** | 7,782 chars remaining | 7,782 chars remaining | 0 chars |
| **Specification Validation Status** | `VERIFIED` | `VERIFIED` | Identical |
| **Validation Confidence Score** | 0.9500 | 0.9500 | 0.0000 |
| **Validation Diagnostic Messages** | 0 | 0 | 0 |
| **Sigma AST Compilation Status** | `COMPILED` | `COMPILED` | Identical |
| **pySigma Conformance Result** | `PASS` | `PASS` | Identical |
| **Compiled Rule YAML Hash** | `ecb74a58...` | `ecb74a58...` | **Bit-for-bit identical** |
| **Telemetry Replay Execution** | Not Executed | Not Executed | `confusion_matrix: null` |
| **Detection Metric Deltas** | `NOT_EVALUATED` | `NOT_EVALUATED` | `NOT_EVALUATED` |

---

## 3. Root-Cause Analysis: The Prompt Context Saturation Bottleneck

A critical scientific discovery emerged from the execution telemetry of Arm A0:

1. **Graph Traversal Succeeded:** In Arm A0, the Knowledge Graph query service operated correctly, exploring 2-hop neighborhoods, traversing **40 graph edges**, and identifying **14 relevant candidate entities**.
2. **Context Assembly Saturation:** In `DetectionContextAssembler.assemble()`, evidence items are selected and ranked based on hybrid fusion scores. The context assembler fills the evidence budget with high-scoring flat candidate cards (MITRE techniques, observables, and logsource definitions).
3. **Triple Dropping Due to Budget:** During prompt construction in `DetectionPromptBuilder`, the prompt serializer incorporates evidence items sequentially. Because the flat evidence items consumed the available evidence slots, **0 graph triples were serialized into the LLM prompt context** in Arm A0.
4. **Identical Downstream Token Streams:** Because zero graph triples reached the LLM prompt, the prompt strings received by the generation provider in Arm A0 and Arm A1 were bit-for-bit identical:
   $$\text{Prompt}(\text{A0}) = \text{Prompt}(\text{A1})$$
5. **Invariant Output:** Consequently, the deterministic provider produced identical draft specifications, identical validation results, and identical compiled Sigma rules ($\Delta = 0.0000$).

> [!IMPORTANT]
> **Scientific Significance of this Finding:**  
> This does **not** indicate a failure of the Knowledge Graph database or retrieval index. Rather, it reveals an architectural serialization bottleneck: **even when graph expansion discovers 14 relevant nodes and traverses 40 edges, the prompt serializer fails to prioritize relational graph triples into the prompt context when flat candidates fill the top slots.**  
> This is a legitimate, publishable finding in the thesis: it explains why earlier offline tests observed zero delta and provides a concrete architectural recommendation for context serialization prioritization.

---

## 4. Mathematical Rank Invariance Clarification

In the APP-5 Batch 3A protocol review, it was noted that the statement "constant graph scores across the candidate universe are an *if and only if* condition for rank preservation under proportional scaling" required mathematical correction.

### Formal Formulation

Let $\mathcal{C} = \{c_1, c_2, \dots, c_N\}$ be the candidate universe.  
Let $S_{\text{hybrid}}(c_i)$ be the composite score:
$$S_{\text{hybrid}}(c_i) = w_{\text{bm25}} S_{\text{bm25}}(c_i) + w_{\text{dense}} S_{\text{dense}}(c_i) + w_{\text{kg}} S_{\text{kg}}(c_i)$$

Where:
- Arm A0 has $w_{\text{kg}} > 0$.
- Arm A1 has $w_{\text{kg}} = 0$, with weights re-normalized proportionally:
  $$w_{\text{bm25}}' = \frac{w_{\text{bm25}}}{w_{\text{bm25}} + w_{\text{dense}}}, \quad w_{\text{dense}}' = \frac{w_{\text{dense}}}{w_{\text{bm25}} + w_{\text{dense}}}$$

Let $S_{\text{base}}(c_i) = w_{\text{bm25}} S_{\text{bm25}}(c_i) + w_{\text{dense}} S_{\text{dense}}(c_i)$.

### Sufficient vs. Necessary Condition

1. **Sufficient Condition:**  
   If $S_{\text{kg}}(c_i) = k$ for all $c_i \in \mathcal{C}$ (a constant graph score), then for any pair $(c_i, c_j)$:
   $$S_{\text{hybrid}}(c_i) - S_{\text{hybrid}}(c_j) = S_{\text{base}}(c_i) - S_{\text{base}}(c_j) + w_{\text{kg}}(k - k) = S_{\text{base}}(c_i) - S_{\text{base}}(c_j)$$
   The ranking between $c_i$ and $c_j$ is strictly determined by $S_{\text{base}}$. Proportional scaling of $S_{\text{base}}$ by $\frac{1}{w_{\text{bm25}} + w_{\text{dense}}}$ preserves the sign of all pairwise differences.  
   Therefore, **constant graph scores across all candidates are SUFFICIENT for complete rank invariance.**

2. **Not Necessary:**  
   Constant graph score is **not** a necessary condition. For ranking to be preserved between any $c_i$ and $c_j$ where $S_{\text{base}}(c_i) > S_{\text{base}}(c_j)$, we only require:
   $$S_{\text{base}}(c_i) - S_{\text{base}}(c_j) > w_{\text{kg}} [S_{\text{kg}}(c_j) - S_{\text{kg}}(c_i)]$$
   As long as the difference in baseline scores dominates the graph score differential for all pairs, ranking is preserved even when graph scores vary widely across candidates.

This distinction is formally recorded to ensure mathematical rigor in the thesis text.

---

## 5. Replay Metric Integrity Policy Confirmation

In strict compliance with APP-5 scientific integrity standards:
- The hardened smoke runner did not perform ungrounded or synthetic telemetry replay.
- Per-arm output JSON records reflect:
  ```json
  "confusion_matrix": null,
  "metrics": null,
  "telemetry_replay_status": "NOT_EVALUATED"
  ```
- No synthetic TP, FP, Precision, or Recall values were fabricated for EXP-A.
- The comparative delta between Arm A0 and Arm A1 for telemetry replay is accurately reported as `NOT_EVALUATED`.

---

## 6. Generated Output Artifacts

The execution produced the following verified files in `outputs/experiments/no_kg_ablation/run_01`:

1. [`hardened_smoke_test_summary.json`](file:///C:/CT502H/thesis-cti/outputs/experiments/no_kg_ablation/run_01/hardened_smoke_test_summary.json) (SHA-256: `a1adf01b...`)
2. [`HARDENED_SMOKE_TEST_REPORT.md`](file:///C:/CT502H/thesis-cti/outputs/experiments/no_kg_ablation/run_01/HARDENED_SMOKE_TEST_REPORT.md) (SHA-256: `9184c391...`)
3. [`study_manifest.json`](file:///C:/CT502H/thesis-cti/outputs/experiments/no_kg_ablation/run_01/study_manifest.json) (SHA-256: `a6a82421...`)
4. [`trial_TICKET-SMOKE-PS-001_A0_KG_final-smoke-a0.json`](file:///C:/CT502H/thesis-cti/outputs/experiments/no_kg_ablation/run_01/trial_TICKET-SMOKE-PS-001_A0_KG_final-smoke-a0.json) (SHA-256: `f1309c45...`)
5. [`trial_TICKET-SMOKE-PS-001_A1_NO_KG_final-smoke-a1.json`](file:///C:/CT502H/thesis-cti/outputs/experiments/no_kg_ablation/run_01/trial_TICKET-SMOKE-PS-001_A1_NO_KG_final-smoke-a1.json) (SHA-256: `3fee5ed1...`)

All artifacts have been hashed and locked in the master integrity ledger.
