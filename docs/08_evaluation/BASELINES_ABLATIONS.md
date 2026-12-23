# Baselines & Ablation Studies Summary

This document synthesizes the comparative baselines and ablation studies conducted across the `thesis-cti` research pipeline.

---

## 1. Summary of Executed Ablation Series

Across the project, empirical ablation studies were executed to isolate the individual contributions of pipeline components:

```mermaid
flowchart TD
    subgraph RetAblation ["1. Retrieval Fusion Ablation (Methods A-F)"]
        BM25["Method A: BM25 Only"]
        Dense["Method B: Dense Only"]
        ExactBM25["Method C: Exact + BM25"]
        ExactDense["Method D: Exact + Dense"]
        HybridRRF["Method E: Hybrid RRF (Baseline Selected)"]
        Weighted["Method F: Query-Aware Weighted"]
    end

    subgraph KGAblation ["2. Knowledge Graph Expansion Ablation (Methods A-F)"]
        Flat["Method A: FLAT-RRF"]
        Fixed["Method B: FIXED-KG-DET (Displacement Observed)"]
        Adaptive["Method C: ADAPTIVE-KG (Unranked)"]
        MethodD["Method D: ADAPTIVE-KG-RERANK (Frozen Baseline)"]
        StrongUnranked["Method E: ADAPTIVE-KG Tier-1+STRONG"]
        StrongReranked["Method F: ADAPTIVE-KG-RERANK Tier-1+STRONG"]
    end

    subgraph LLMAblation ["3. Live LLM Grounding & Prompt Ablation"]
        Attempt1["Attempt #1: Unbounded Temperature (HTTP 400 Failure)"]
        Attempt2["Attempt #2: Baseline Prompt (NEEDS_REVISION / Ev Inconsistency)"]
        Attempt3["Attempt #3: Hardened Invariant Prompt (VERIFIED, Conf 0.95)"]
    end
```

---

## 2. Key Empirical Findings Across Ablations

### 2.1 Retrieval Channel Contributions
- **Dense Embedding Isolation:** Dense semantic embeddings alone were insufficient for discrete security indicator retrieval (MRR 0.5754 vs. 0.9333 for Hybrid RRF).
- **Exact Matching Impact:** Prioritizing exact IOC matches boosted MRR substantially across all hybrid configurations.
- **Fusion Method:** Reciprocal Rank Fusion ($k=60$) proved more resilient than linear query-aware weighted combinations across heterogeneous query types.
- *Detailed Metrics Table:* [RETRIEVAL_EVALUATION.md](file:///C:/CT502H/thesis-cti/docs/02_retrieval/RETRIEVAL_EVALUATION.md)

### 2.2 Knowledge Graph Traversal & Joint Reranking
- **Candidate Displacement in Fixed BFS:** Unranked 2-hop BFS expansion displaced relevant flat candidates under fixed evidence budgets ($k=10$), degrading Recall@10 on HOLDOUT-Q05 from 0.3333 to 0.1667.
- **Displacement Elimination via Joint Reranking:** In **Method D**, `GraphCandidateScorer` (additive multi-factor scoring with linear hop penalty) and `JointCandidateReranker` completely eliminated displacement across all evaluated queries, maintaining Recall@10 = 0.8000.
- **Tier-2 Semantic Linkage Ablation:** Activating 35 `STRONG` semantic observable entities (URLs and domains) produced zero net change on the reference queries, confirming Method D as the authoritative operational baseline.
- *Detailed Metrics Table:* [KG_ADAPTIVE_RERANKING.md](file:///C:/CT502H/thesis-cti/docs/03_knowledge_graph/KG_ADAPTIVE_RERANKING.md) and [KG_STRONG_ABLATION.md](file:///C:/CT502H/thesis-cti/docs/03_knowledge_graph/KG_STRONG_ABLATION.md)

### 2.3 Live Model Prompt & Grounding Hardening
- **Provider Parameter Robustness:** `gpt-6-luna` rejects explicit `temperature` arguments; omitting temperature restored API compatibility.
- **Deterministic Validation Interception:** In Attempt #2, the validator successfully caught an ungrounded top-level evidence citation (`ev_ip_002`), demonstrating that deterministic validation gates are essential to prevent ungrounded telemetry propagation.
- **Prompt Contract Hardening:** Adding an explicit set-union evidence invariant allowed `gpt-6-luna` to achieve `VERIFIED` status with 0.95 confidence on the smoke fixture without requiring repair calls.
- *Detailed Live Results:* [LLM12_LIVE_PILOT.md](file:///C:/CT502H/thesis-cti/docs/06_llm/LLM12_LIVE_PILOT.md)

### 2.4 Phase RULE-5 Detection Baselines & Zero-Fabrication Ablations
- **Comparative Baselines (A, B, C)**:
  - **Baseline A (Minimal IOC)**: Simple indicator match (e.g., `-enc` without process image scoping, `schtasks.exe` without `/create`). Achieves high raw match counts but suffers severe false positives on administrative tasks ($FPR = 1.0$ on benchmark `schtasks` commands).
  - **Baseline B (Ungrounded Ticket)**: Matches raw, unnormalized strings directly from tickets (e.g., case-sensitive `schtasks.exe /create`, exact hardcoded IP). Fragile against standard syntax variations.
  - **Baseline C (SigmaHQ Inspired Reference Heuristic)**: Locally reconstructed heuristics approximating community logic (`proc_creation_win_powershell_encoded_cmd.yml` [ID: `3b6ab547`] and `proc_creation_win_schtasks_creation.yml` [ID: `926192f4`]). Achieves identical creation recall while exhibiting the same operational challenge on administrative tasks (Office CTR). For Case 03, because SigmaHQ does not maintain static rules for ephemeral adversary IPs, status is recorded as `REFERENCE_RULE_NOT_AVAILABLE` with null metrics.
- **Ablation Conditions (A0–A4)**:
  - **A0 (Full Pipeline)**: Reference anchor; evaluated empirically across the 15-event controlled benchmark ($P=0.8889, R=1.0000, F_1=0.9333, \text{FPR}=0.1111$).
  - **A1–A4 (Component Ablations)**: Zero-fabrication research policy strictly enforced. Because no frozen ablated generation runs were executed to produce executable rules, conditions A1 (No KG), A2 (No Evidence Fusion), A3 (Single-Source CTI), and A4 (No Multi-Source Enrichment) are formally recorded as `status = "ABLATION_ARTIFACT_UNAVAILABLE"` with delta metrics as `null` (`None`). Qualitative architectural contributions are documented without fabricated metrics.
- *Detailed Metrics Table:* [RULE5_EXPERIMENTAL_RULE_EVALUATION.md](file:///C:/CT502H/thesis-cti/docs/08_evaluation/RULE5_EXPERIMENTAL_RULE_EVALUATION.md)

---

## 3. Cross-References

- Evaluation Design: [EXPERIMENT_DESIGN.md](file:///C:/CT502H/thesis-cti/docs/08_evaluation/EXPERIMENT_DESIGN.md)
- Data Split Policy: [DATA_SPLIT_POLICY.md](file:///C:/CT502H/thesis-cti/docs/08_evaluation/DATA_SPLIT_POLICY.md)
- Checkpoint Lineage: [CHECKPOINTS.md](file:///C:/CT502H/thesis-cti/docs/00_project_status/CHECKPOINTS.md)
- Phase RULE-5 Final Report: [RULE5_EXPERIMENTAL_RULE_EVALUATION.md](file:///C:/CT502H/thesis-cti/docs/08_evaluation/RULE5_EXPERIMENTAL_RULE_EVALUATION.md)

