# Provenance-Aware Evidence Fusion (Phase EF-1 & EF-1.1)

This document details the architecture, mathematical scoring formulation, context integrity invariants, and data contracts of the Evidence Fusion Engine (`backend/fusion/`).

---

## 1. System Architecture & Upstream Integration

Implemented in `backend/fusion/`, the Evidence Fusion engine aggregates disparate candidates discovered by hybrid retrieval and Knowledge Graph expansion into a coherent, verifiable `EvidenceBundle`:

```mermaid
flowchart TD
    MethodD["Method D Retriever\n(Flat Hybrid RRF + RuntimeKnowledgeGraph)"] --> FuseService["EvidenceFusionService"]
    
    subgraph Safeguards ["EF-1.1 Context Integrity & Anti-Leakage"]
        IsolationGuard["Runtime Isolation Guard\n(Rejects EvaluationLabelStore & Eval Keys)"]
        Deduplicator["Candidate Deduplication & Channel Attribution\n(FLAT / GRAPH_DISCOVERED / DUAL)"]
        Scorer["Multi-Factor Score Normalization\n(S_retrieval, S_graph, S_source, S_ticket)"]
        SupportValidator["Post-Derivation Support Consistency Validator\n(Prunes ungrounded context facts)"]
    end
    
    FuseService --> IsolationGuard
    IsolationGuard --> Deduplicator
    Deduplicator --> Scorer
    Scorer --> SupportValidator
    SupportValidator --> BundleBuilder["BundleSerializer"]
    BundleBuilder --> Bundle["Validated EvidenceBundle\n(Deterministic UUIDv5 & SHA-256 Hash)"]
```

---

## 2. Core Fusion Invariants & Safeguards

1. **Anti-Leakage Key Inspection:** Fails closed if any benchmark evaluation key (`target_evidence_ids`, `expected_attack_ids`, `expected_target_entities`, `expected_analytics`, `expected_log_sources`, `ground_truth_label`, `benchmark_labels`) is present in ticket dictionaries, metadata, or kwargs—even if empty (`[]` or `None`).
2. **Runtime Isolation Guard:** Rejects `EvaluationLabelStore` with a `TypeError` and rejects any path traversing `GraphScope.EVALUATION_ONLY` edges.
3. **Candidate Origin Attribution:** Explicitly tags each candidate with `CandidateOrigin` (`FLAT`, `GRAPH_DISCOVERED`, or `DUAL`).
4. **Post-Derivation Support Consistency:** Audits every technique and fact in `DetectionContext` against `supporting_evidence`. Any fact lacking at least one supporting evidence ID in the top-$k$ budget is pruned.
5. **Graph Context Origin Typing:** Disambiguates active graph paths (`GraphContextOrigin.METHOD_D_TRAVERSAL`) from 1-hop reference context (`LOCAL_SUPPORTING_CONTEXT`).

---

## 3. Mathematical Score Normalization Formulation

Candidate evidence items are scored across four normalized dimensions in $[0.0, 1.0]$:

$$FinalScore = 0.40 \cdot S_{\text{retrieval}} + 0.25 \cdot S_{\text{graph}} + 0.20 \cdot S_{\text{source}} + 0.15 \cdot S_{\text{ticket}}$$

### Component Dimensions:
- **$S_{\text{retrieval}}$ (Retrieval Rank Decay):**  
  $$S_{\text{retrieval}} = \frac{1.0}{1.0 + 0.10 \times (\text{rank} - 1)}$$  
  Exact IOC matches receive $S_{\text{retrieval}} = 1.00$. Pure graph-discovered items receive $S_{\text{retrieval}} = 0.0$.
- **$S_{\text{graph}}$ (Graph Relevance):**  
  Clamped score from `GraphCandidateScorer` (incorporating query overlap, seed rank discount, relation priors, and linear hop penalty). Pure flat items receive $S_{\text{graph}} = 0.0$.
- **$S_{\text{source}}$ (Epistemological Source Reliability):**  
  Curated taxonomies (MITRE ATT&CK) receive $1.00$; empirical OSINT feeds receive $0.80$; narrative claims receive $0.70$.
- **$S_{\text{ticket}}$ (Direct Ticket Match):**  
  Deterministic indicator, technique, and token overlap between the evidence text and the query ticket.

Full score traces are recorded in `ScoreTrace` for complete explainability.

---

## 4. Formal Data Contracts & EvidenceBundle Schema

- **`EvidenceBundle`**: Root aggregate container:
  - `bundle_id`: Deterministic UUIDv5 generated from `ticket_id + sorted(evidence_ids) + config_hash`.
  - `ticket_summary`: Structured snapshot of query ticket.
  - `supporting_evidence`: List of `FusedEvidenceItem` (bounded to budget, default $k=10$).
  - `graph_context`: List of `GraphContextItem` recording traversed or local edges.
  - `detection_context`: Grounded techniques, tactics, observables, and log sources.
  - `provenance_summary`: Audit summary validating `benchmark_ground_truth_present == False`.

---

## 5. Frozen Checkpoint

- **Head Commit:** [`468c8b7`](file:///C:/CT502H/thesis-cti) (`feat(ef): freeze EF-1.1 evidence grounding and context integrity baseline`)
- **Branch:** `research/ef-1-evidence-fusion`
- **Regression Suite:** 36 passed in `tests/test_evidence_fusion.py` (162 cumulative across repository at freeze).

---

## 6. Cross-References

- Upstream Adaptive Reranking: [KG_ADAPTIVE_RERANKING.md](file:///C:/CT502H/thesis-cti/docs/03_knowledge_graph/KG_ADAPTIVE_RERANKING.md)
- Security Ticket Grounding: [ST2_ENRICHMENT.md](file:///C:/CT502H/thesis-cti/docs/05_security_ticket/ST2_ENRICHMENT.md)
- LLM Context Assembly: [LLM1_CONTEXT_HARDENING.md](file:///C:/CT502H/thesis-cti/docs/06_llm/LLM1_CONTEXT_HARDENING.md)

