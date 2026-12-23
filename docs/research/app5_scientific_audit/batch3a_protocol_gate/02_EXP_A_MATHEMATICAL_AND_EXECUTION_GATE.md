# SIGMAGEN — APP-5 BATCH 3A: DELIVERABLE 2
# EXP-A MATHEMATICAL AND EXECUTION GATE: FUSION WEIGHTS, INVARIANCE CONDITIONS, AND EVIDENCE AUDIT

**Repository:** `C:\CT502H\thesis-cti`  
**Official Thesis Title:** *"Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện"*  
**System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator  
**Phase:** APP-5 Batch 3A (Experimental Protocol Correction & Execution Gate)  
**Verification Date:** `2026-11-15T10:25:00+07:00`  
**Evaluation Standard:** Source-Code Grounded Mathematical Verification  

---

## 1. AUDIT OF FUSION SCORING IMPLEMENTATION

### 1.1 Actual Factor Names & Baseline Weights
In earlier audit drafts, conceptual confusion occurred where Evidence Fusion (Phase EF-1) factors were misattributed to upstream Hybrid Retrieval (BM25 / Dense RRF). Direct inspection of `backend/fusion/fusion_config.py` and `backend/fusion/score_normalizer.py` establishes the true canonical factors:

| Factor Identifier | Code Variable Name | Canonical Description | Component Function | Baseline Weight ($w$) |
| :---: | :--- | :--- | :--- | :---: |
| **$S_{\text{retrieval}}$** | `w_retrieval` | Normalized retrieval rank decay or exact match | `normalize_retrieval_score()` | **0.40** |
| **$S_{\text{graph}}$** | `w_graph` | Subgraph relevance score (0.0 if unreached) | `normalize_graph_score()` | **0.25** |
| **$S_{\text{source}}$** | `w_source` | Policy-defined catalog reliability score | `source_reliability_score()` | **0.20** |
| **$S_{\text{ticket}}$** | `w_ticket` | Lexical, observable, and technique alignment | `ticket_match_score()` | **0.15** |
| **Total Sum** | $\sum w$ | Constraint: $\sum w \equiv 1.0$ | `validate()` | **1.0000** |

```python
# From backend/fusion/fusion_config.py (lines 53-57)
w_retrieval: float = 0.40
w_graph: float = 0.25
w_source: float = 0.20
w_ticket: float = 0.15
# Validated strictly: abs(sum - 1.0) <= 1e-6
```

### 1.2 Verification of Weight Sum Constraints
- **Arm A0 (KG-Assisted):**
  $$w_{\text{retrieval}} + w_{\text{graph}} + w_{\text{source}} + w_{\text{ticket}} = 0.40 + 0.25 + 0.20 + 0.15 = \mathbf{1.0000}$$
- **Arm A1 (No-KG Baseline with Proportional Re-normalization):**
  When $w_{\text{graph}}$ is removed, the remaining non-graph weights are scaled by:
  $$\alpha = \frac{1.0}{1.0 - w_{\text{graph}}} = \frac{1.0}{1.0 - 0.25} = \frac{4}{3} \approx 1.333333$$
  The resulting normalized weights are:
  - $w_{\text{retrieval}}' = 0.40 \times \frac{4}{3} = \frac{1.60}{3} \approx 0.533333$
  - $w_{\text{graph}}' = 0.000000$
  - $w_{\text{source}}' = 0.20 \times \frac{4}{3} = \frac{0.80}{3} \approx 0.266667$
  - $w_{\text{ticket}}' = 0.15 \times \frac{4}{3} = \frac{0.60}{3} = 0.200000$
  - **Sum:** $0.533333 + 0.000000 + 0.266667 + 0.200000 = \mathbf{1.000000}$

**Verification:** All documented weight vectors strictly sum to 1.0.

---

## 2. CANDIDATE UNIVERSE EQUIVALENCE ACROSS ARMS

### 2.1 Candidate Ingestion Mechanism
In `backend/fusion/evidence_fusion_service.py` (lines 190–260), candidate evidence items are gathered into a deduplicated candidate pool:
- **Flat Retrieval Candidates:** $C_{\text{flat}}$, derived from upstream BM25 + Dense RRF ($N = 50$).
- **Graph Discovered Candidates:** $C_{\text{graph}}$, novel evidence IDs discovered via runtime knowledge graph expansion.

### 2.2 Universe Equivalence Conditions
- **Arm A0 Candidate Universe:** $U_{A0} = C_{\text{flat}} \cup C_{\text{graph}}$.
- **Arm A1 Candidate Universe:** $U_{A1} = C_{\text{flat}}$.
- **Empirical Check on `TICKET-SMOKE-PS-001`:**
  - $C_{\text{flat}} = 50$ items.
  - $C_{\text{graph}} = 0$ novel unindexed documents (`graph_discovered_candidate_count = 0`).
  - Therefore, for `TICKET-SMOKE-PS-001`, $U_{A0} \equiv U_{A1}$ ($50 \equiv 50$).
- **General Principle:** If the Knowledge Graph encounters a query where it discovers an unretrieved document ID ($|C_{\text{graph}}| > 0$), candidate universes $U_{A0}$ and $U_{A1}$ will **diverge**. The universe is only identical when graph discovery yields 0 novel items.

---

## 3. MATHEMATICAL PROOF OF $\frac{4}{3}$ SCALING AND RANKING INVARIANCE

### 3.1 Necessary and Sufficient Conditions for Ranking Invariance
Let $S_{A0}(d)$ and $S_{A1}(d)$ be the final fusion scores of document $d$:
$$S_{A0}(d) = 0.40 S_{\text{ret}}(d) + 0.25 S_{\text{graph}}(d) + 0.20 S_{\text{src}}(d) + 0.15 S_{\text{tkt}}(d)$$
$$S_{A1}(d) = \frac{4}{3} \left[ 0.40 S_{\text{ret}}(d) + 0.20 S_{\text{src}}(d) + 0.15 S_{\text{tkt}}(d) \right]$$
Rewriting $S_{A1}(d)$ in terms of $S_{A0}(d)$:
$$S_{A1}(d) = \frac{4}{3} \left[ S_{A0}(d) - 0.25 S_{\text{graph}}(d) \right]$$

### 3.2 When Ranking Is Invariant:
For any two documents $d_1, d_2$:
$$S_{A1}(d_1) - S_{A1}(d_2) = \frac{4}{3} \left[ (S_{A0}(d_1) - S_{A0}(d_2)) - 0.25 (S_{\text{graph}}(d_1) - S_{\text{graph}}(d_2)) \right]$$
**Condition for Exact Rank Invariance:**
$$S_{A1}(d_1) > S_{A1}(d_2) \iff S_{A0}(d_1) > S_{A0}(d_2)$$
This holds **if and only if**:
$$S_{\text{graph}}(d_1) = S_{\text{graph}}(d_2) \quad \forall d_1, d_2 \in U$$
In the hardened smoke test on `TICKET-SMOKE-PS-001`:
- While 40 edges were traversed in the background graph, **none of the 50 flat candidate evidence items had an active graph path attached** ($S_{\text{graph}}(d) = 0.0$ for all $d \in U$).
- Thus:
  $$S_{A1}(d) = \frac{4}{3} S_{A0}(d) \quad \forall d \in U$$
- Because $\frac{4}{3} > 0$ is a strictly positive constant scalar, candidate ranking is **100% invariant**.

### 3.3 When Ranking Can Change:
If the Knowledge Graph assigns a positive score ($S_{\text{graph}}(d_i) > 0$) to a specific candidate $d_i$ while leaving others at 0, the rank difference $S_{A1}(d_1) - S_{A1}(d_2)$ will differ from $S_{A0}(d_1) - S_{A0}(d_2)$. In that scenario, graph expansion **can and will** re-order candidates.

---

## 4. TIE-BREAKING SEMANTICS

In `backend/fusion/evidence_fusion_service.py` (lines 464–469), deterministic candidate sorting is strictly implemented as:

```python
# Sort by: final_fusion_score DESC, retrieval_rank ASC (None -> 999), evidence_id ASC
def sort_key(item: FusedEvidenceItem) -> Tuple[float, int, str]:
    r_rank = item.retrieval_rank if item.retrieval_rank is not None else 999
    return (-item.final_fusion_score, r_rank, item.evidence_id)

fused_items.sort(key=sort_key)
```

### Deterministic Tie-Breaking Order:
1. **Primary Key:** `final_fusion_score` in descending order (`-item.final_fusion_score`).
2. **Secondary Key:** `retrieval_rank` in ascending order (earlier retrieved items win ties; items without retrieval rank are assigned `999`).
3. **Tertiary Key:** `evidence_id` in ascending lexicographical ASCII order (guarantees 100% deterministic tie resolution).

---

## 5. CONTEXT REACH & PROMPT SERIALIZATION AUDIT

In `scripts/run_no_kg_ablation_experiment.py` (lines 720–732):
- Arm A0 traverses **40 graph edges** via `RuntimeKnowledgeGraph`.
- The prompt context assembler (`DetectionContextAssembler`) enforces a strict **12,000-character budget**.
- The top-ranked candidate evidence items fully saturate the character budget.
- Graph triples are appended after evidence cards; when the budget is reached, serialization terminates.
- **Audited Result:**
  - Arm A0 Prompt Triples Serialized: **0**
  - Arm A1 Prompt Triples Serialized: **0**
- **Conclusion:** The Knowledge Graph traversed 40 edges in memory, but **zero graph tokens reached the prompt sent to the LLM**. Both arms presented an identical token prompt to the model.

---

## 6. AUDIT OF EMPIRICAL CLAIMS: MEASURED VS. PREDICTED

### 6.1 What Was Actually Measured in `hardened_smoke_test_run_01`:
- Both arms were executed through ticket ingestion, candidate retrieval, fusion, prompt assembly, mock LLM generation, grounding validation, AST compilation, and pySigma validation.
- Both arms compiled valid Sigma YAML rules.
- The compiled Sigma YAML strings were compared and measured to be **bit-for-bit identical**.

### 6.2 What Was NOT Measured (Correction of False Claims):
- In previous drafts, it was claimed that EXP-A "measured $\Delta Precision = 0.0000, \Delta Recall = 0.0000, \Delta F_1 = 0.0000$ on labeled telemetry."
- **Direct Audit of Artifact:** `outputs/experiments/no_kg_ablation/hardened_smoke_test_run_01/trial_TICKET-SMOKE-PS-001_A0_KG_final-smoke-a0.json` records:
  ```json
  "confusion_matrix": null
  ```
- **Authoritative Fact:** Labeled event replay against the 15 benchmark events was **NOT executed** in `hardened_smoke_test_run_01`.
- **Integrity Rule:** Missing confusion matrices must **NEVER** be replaced with synthetic zeros or reported as executed telemetry evaluations. The delta in detection metrics is a mathematical prediction based on identical YAML rules, **not an empirically logged telemetry replay**.

---

## 7. EXECUTION GATE VERDICT FOR EXP-A

### Formal Decision: **`READY_WITH_LIMITATIONS`**

| Gate Check | Evaluation Criterion | Audit Status | Evidence Reference |
| :---: | :--- | :---: | :--- |
| **G1** | Input parity verified across arms | **PASS** | Shared hybrid candidate set ($N = 50$) |
| **G2** | Fusion mathematics verified | **PASS** | Weights sum to 1.0; tie-breaking deterministic |
| **G3** | Network isolation enforced | **PASS** | Socket connect blocked (`enforce_network_isolation`) |
| **G4** | Timeout & state mutation locked | **PASS** | Cooperative cancellation tested (0.2s fault injection) |
| **G5** | Database immutability verified | **PASS** | `data/app.db` unchanged |
| **G6** | Telemetry execution status | **UNEXECUTED** | Confirmed `confusion_matrix: null` |

### Authorized Execution Command (For Future Execution):
```bash
python scripts/run_no_kg_ablation_experiment.py
```

### Pre-Execution Notice to Thesis Panel:
Executing EXP-A will confirm that Knowledge Graph expansion does not alter the generated rule under default context budgets ($H_0: \Delta = 0.0000$). This null result is a valid scientific finding demonstrating retrieval token saturation, and scoring parameters must **not** be tuned post-hoc to force an artificial positive difference.
