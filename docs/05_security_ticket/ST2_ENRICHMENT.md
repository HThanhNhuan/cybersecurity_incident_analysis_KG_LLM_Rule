# Runtime-Safe Security Ticket Enrichment (Phase ST-2 & ST-2.3.1)

This document details the architecture, grounding engines, anti-leakage invariants, and data contracts of the Security Ticket Grounding and Enrichment pipeline (`backend/security_ticket/`).

---

## 1. Enrichment Architecture & Grounding Engines

Implemented in `backend/security_ticket/`, the enrichment service grounds `NormalizedSecurityTicket` observables against authoritative reference indices, producing an immutable `EnrichedSecurityTicket`:

```mermaid
flowchart TD
    NormTicket["NormalizedSecurityTicket\n(From ST-1 Quality Gate)"] --> EnrichService["TicketEnrichmentService"]
    
    subgraph Grounders ["Authoritative Runtime Grounding Engines"]
        EvIndex["RuntimeEvidenceIndex\n(Exact-match over safe evidence catalog;\nquarantines benchmark ground truth)"]
        CanonGrounder["CanonicalGrounder\n(Exact-match over 1,412 DETERMINISTIC\ncanonical threat entities)"]
        AttackGrounder["AttackReferenceGrounder\n(MITRE ATT&CK STIX taxonomy;\nparent-subtechnique links, tactics, status)"]
    end
    
    EnrichService --> EvIndex
    EnrichService --> CanonGrounder
    EnrichService --> AttackGrounder
    
    subgraph AntiLeakage ["Anti-Leakage Safeguards"]
        Guard["Fail-Closed Evaluation Guard\n(Rejects EvaluationLabelStore & Forbidden Keys)"]
        PoisonCheck["Label Mutation Invariance\n(External label changes have 0 impact on output)"]
    end
    
    EnrichService --> Guard
    Guard --> PoisonCheck
    PoisonCheck --> Serializer["EnrichmentSerializer"]
    Serializer --> EnrichedTicket["EnrichedSecurityTicket\n(Deterministic enrichment_hash)"]
```

---

## 2. Anti-Leakage Invariants & Empirical Proofs

1. **Zero Evaluation Knowledge Ingestion:** Fails closed if any of the 9 forbidden evaluation keys (`target_evidence_ids`, `expected_attack_ids`, `expected_target_entities`, `expected_analytics`, `expected_log_sources`, `ground_truth_label`, `evaluation_label_store`, `evaluation_store`, `benchmark_labels`) are supplied in ticket dictionaries, metadata, or kwargs.
2. **Type-Safe Index Separation:** `RuntimeEvidenceIndex` strictly indexes operational and reference evidence. Benchmark ground-truth items are physically diverted to a rejection counter.
3. **Evaluation Label Mutation Invariance:** Verified by `test_evaluation_label_mutation_invariance`: mutating external evaluation labels in `EvaluationLabelStore` results in 100% byte-for-byte identical canonical serialized outputs, runtime fields, and `enrichment_hash`.
4. **Zero Semantic Hallucination:** Free-text mentions of tools or techniques without explicit identifiers (e.g. "PowerShell" without `T1059.001` or "Mimikatz" without `T1003`) are **NEVER** inferred as grounded ATT&CK techniques.

---

## 3. Data Contracts & EnrichedSecurityTicket Schema

- **`EnrichedSecurityTicket`**: Inherits from `NormalizedSecurityTicket`:
  - `grounded_evidence`: List of `GroundedEvidence` linking ticket observables to evidence IDs.
  - `grounded_entities`: List of `GroundedCanonicalEntity` linking observables to canonical entity IDs.
  - `grounded_attacks`: List of `AttackGrounding` capturing technique ID, name, parent technique, tactics, platforms, and `revoked` / `deprecated` flags.
  - `enrichment_provenance`: Full audit metadata recording catalog SHA-256 hashes, STIX revision, runtime sources used, and rejection counts.
  - `enrichment_quality`: Coverage metrics (`observable_grounding_coverage`, `evidence_grounding_coverage`).
  - `enrichment_hash`: Non-volatile SHA-256 digest computed over canonical fields (excluding volatile timestamps).

---

## 4. Frozen Checkpoint

- **Head Commit:** [`0e4cfac`](file:///C:/CT502H/thesis-cti) (`feat(ticket): freeze ST-2.3.1 pre-LLM security ticket baseline`)
- **Branch:** `research/st-2.3-ticket-enrichment`
- **Regression Suite:** 60 passed in `tests/test_security_ticket_enrichment.py` (289 cumulative across repository at freeze).

---

## 5. Cross-References

- Ticket Ingestion: [ST1_INGESTION.md](file:///C:/CT502H/thesis-cti/docs/05_security_ticket/ST1_INGESTION.md)
- Evidence Fusion: [EVIDENCE_FUSION.md](file:///C:/CT502H/thesis-cti/docs/04_evidence_fusion/EVIDENCE_FUSION.md)
- Downstream LLM Grounding: [LLM1_DETECTION_SPEC.md](file:///C:/CT502H/thesis-cti/docs/06_llm/LLM1_DETECTION_SPEC.md)

