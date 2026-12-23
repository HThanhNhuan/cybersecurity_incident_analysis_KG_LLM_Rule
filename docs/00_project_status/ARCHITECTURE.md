# End-to-End System Architecture

**Current Authoritative Checkpoint:** [`336d54e`](file:///C:/CT502H/thesis-cti)  
**Implementation State:** Pipeline implemented and frozen through Detection Specification Validation; downstream Rule Compilation and Evaluation are planned next steps.

---

## 1. System Pipeline Architecture

The complete `thesis-cti` research platform transforms unstructured or semi-structured cyber threat intelligence tickets into verified, grounded detection specifications, and ultimately compiles them into standardized Sigma detection rules.

```mermaid
flowchart TD
    subgraph ST1 ["ST-1: Security Ticket Ingestion & Quality Gate (FROZEN)"]
        RawTicket["Raw Ticket / External CTI Source"] --> Parser["Ticket Ingestion Parser"]
        Parser --> ExtractObs["Observable Extraction & Normalization\n(NormalizedObservable)"]
        ExtractObs --> QualityGate{"Ticket Quality Gate\n(TicketQualityGate)"}
        QualityGate -->|Fail Closed| RejectTicket["Rejected / Discarded"]
        QualityGate -->|Pass| SecTicket["Validated SecurityTicket"]
    end

    subgraph ST2 ["ST-2: Grounding & Enrichment (FROZEN)"]
        SecTicket --> Enricher["Enrichment Engine\n(Anti-Leakage: attack_ids=[], canonical_ids=[])"]
        Enricher --> EnrichedTicket["EnrichedSecurityTicket"]
    end

    subgraph RET_KG ["Retrieval & Runtime Knowledge Graph (FROZEN)"]
        EnrichedTicket --> HybridRet["Hybrid Retrieval v1.1\n(BM25 + Dense Candidates)"]
        HybridRet --> KGExp["Runtime Knowledge Graph (Method D)\n(Adaptive Tier-1 Expansion & Joint Reranking)"]
        KGExp --> FusedCandidates["Reranked Candidate Evidence"]
    end

    subgraph EF ["EF-1.1: Evidence Fusion (FROZEN)"]
        FusedCandidates --> FuseEngine["Evidence Fusion Engine"]
        FuseEngine --> EvBundle["Validated EvidenceBundle\n(Deterministic SHA-256 Hash)"]
    end

    subgraph LLM ["LLM-1.x / LLM-1.2: Detection Specification Synthesis (FROZEN)"]
        EnrichedTicket --> CtxAssembler["DetectionContextAssembler\n(DetectionContextBudget Fail-Closed Invariant)"]
        EvBundle --> CtxAssembler
        CtxAssembler --> PromptBuilder["DetectionPromptBuilder\n(Untrusted Delimiters + Grounding Invariants)"]
        PromptBuilder --> Provider["OpenAIResponsesProvider\n(client.responses.parse / structured output)"]
        RawDraft --> ParserCheck{"Draft Parsing & Schema Validation"}
        ParserCheck -->|Schema / Forbidden Fields Error| RejectOutput["Rejected / Fail Closed\n(Status: REJECTED, Zero Repair)"]
        ParserCheck -->|Valid Schema| Validator{"DetectionSpecValidator\n(Grounding, Syntax, Operator Matrix)"}
        Validator -->|NEEDS_REVISION & repair_attempted=False| RepairPath["Deterministic Single-Repair Flow"]
        RepairPath --> Provider
        Validator -->|VERIFIED / Final NEEDS_REVISION| SpecOutput["DetectionSpecification\n(Status: VERIFIED or NEEDS_REVISION)"]
    end

    subgraph RULE ["Planned Next Phase: RULE-1 & Downstream Evaluation"]
        VerifiedSpec -.->|Phase RULE-1| SigmaCompiler["Deterministic Sigma Compiler\n(AST Generation)"]
        SigmaCompiler -.-> SigmaRule["Standardized Sigma Rule (YAML)"]
        SigmaRule -.-> PySigma["pySigma Backend Conversion\n(Splunk, Elastic, Defender)"]
        PySigma -.-> Telemetry["Mock / Real Telemetry Execution"]
        Telemetry -.-> Metrics["Rule Evaluation Metrics\n(TP, FP, FN, Precision, Recall)"]
        Metrics -.-> Lifecycle["Recommendation & Ticket Lifecycle"]
    end

    classDef frozen fill:#d4edda,stroke:#28a745,stroke-width:2px;
    classDef planned fill:#fff3cd,stroke:#ffc107,stroke-dasharray: 5 5,stroke-width:2px;
    classDef rejected fill:#f8d7da,stroke:#dc3545,stroke-width:2px;

    class ST1,ST2,RET_KG,EF,LLM frozen;
    class RULE planned;
    class RejectTicket rejected;
```

---

## 2. Stage-by-Stage Implementation Status

| Stage | Implementation Status | Authoritative Checkpoint | Description |
|---|---|---|---|
| **ST-1 Ticket Ingestion** | **FROZEN** | [`695dc67`](file:///C:/CT502H/thesis-cti) | Ingestion of raw tickets, extraction of IP, domain, hash, URL, file, and command-line observables, canonical normalization, and fail-closed quality gating. |
| **ST-2 Ticket Enrichment** | **FROZEN** | [`0e4cfac`](file:///C:/CT502H/thesis-cti) | Grounding and observable enrichment into `EnrichedSecurityTicket` while maintaining strict anti-leakage invariants (`attack_ids=[]`, `canonical_ids=[]`). |
| **Hybrid Retrieval v1.1** | **FROZEN** | Historical | BM25 lexical search combined with dense vector representations for initial candidate discovery across unified evidence items. |
| **Runtime Knowledge Graph (Method D)** | **FROZEN** | [`26ca441`](file:///C:/CT502H/thesis-cti) | Physically isolated `RuntimeKnowledgeGraph` (15,418 nodes, 6,640 edges) with zero evaluation-only edges. Adaptive Tier-1 expansion and joint candidate reranking. |
| **EF-1.1 Evidence Fusion** | **FROZEN** | [`468c8b7`](file:///C:/CT502H/thesis-cti) | Provenance-aware aggregation into canonical `EvidenceBundle` instances with deterministic SHA-256 evidence hashing and context integrity verification. |
| **LLM-1.x Grounded Detection Spec** | **FROZEN** | [`62371b6`](file:///C:/CT502H/thesis-cti) | Strict trust boundary separating model-generated `LLMDetectionSpecificationDraft` from system-validated `DetectionSpecification`. Fail-closed context budgeting. |
| **LLM-1.2 Live Provider & Pilot** | **FROZEN** | [`336d54e`](file:///C:/CT502H/thesis-cti) | `OpenAIResponsesProvider` integrating OpenAI Responses API structured output with `gpt-6-luna`, single repair flow, ticket-bundle identity guard, and semantic validation. |
| **RULE-1 Sigma Compilation** | **PLANNED** | *Next Phase* | Deterministic compilation of validated detection specifications into Sigma rule ASTs and YAML definitions. |
| **pySigma Conversion & Validation** | **PLANNED** | *Future Phase* | Automated conversion of Sigma rules into target SIEM/EDR query languages and syntax verification. |
| **Telemetry Execution & Evaluation** | **PLANNED** | *Future Phase* | Mock and real log telemetry execution for quantitative evaluation (TP, FP, FN, Precision, Recall). |
| **Recommendation & Ticket Lifecycle** | **PLANNED** | *Future Phase* | Downstream detection engineering recommendations, false positive tuning, and complete security ticket lifecycle status updates. |

---

## 3. Core Architectural Boundaries & Invariants

### 3.1 Data Flow & Trust Boundary
1. **Model Output Is Untrusted:** The LLM generates only a constrained draft (`LLMDetectionSpecificationDraft`) containing detection logic proposals. It cannot set or alter system fields (`ticket_id`, `evidence_bundle_id`, `spec_hash`, `validation_status`, `validation_messages`, `validated_confidence`).
2. **Deterministic Validation Gate:** All detection logic must pass through `DetectionSpecValidator`. Only rules with valid log sources, ATT&CK techniques, grounded observables, and valid syntax receive `ValidationStatus.VERIFIED`.
3. **Ticket ↔ Bundle Identity Invariant:** `bundle.ticket_id == ticket.ticket_id` and `bundle.ticket_summary.ticket_id == ticket.ticket_id` are strictly asserted before context assembly or LLM invocation.
4. **Context Budget Fail-Closed Invariant:** If the serialized context exceeds `DetectionContextBudget.max_context_chars` after deterministic truncation, context assembly fails closed with `ValueError("Unable to satisfy max_context_chars=...")`.
5. **Physical Knowledge Graph Isolation:** Evaluation labels reside strictly in `EvaluationLabelStore` (50 benchmark scenarios, 678 labels) and are physically separated from the `RuntimeKnowledgeGraph`. The expansion engine rejects any graph containing evaluation-scoped edges.
6. **Anti-Leakage Safeguard:** Evaluation stores and benchmark answers can never enter prompt construction, context assembly, or repair instructions.

---

## 4. Cross-References

- Current Project Status: [CURRENT_STATUS.md](file:///C:/CT502H/thesis-cti/docs/00_project_status/CURRENT_STATUS.md)
- Checkpoint History: [CHECKPOINTS.md](file:///C:/CT502H/thesis-cti/docs/00_project_status/CHECKPOINTS.md)
- Knowledge Graph Isolation: [KG_PHYSICAL_ISOLATION.md](file:///C:/CT502H/thesis-cti/docs/03_knowledge_graph/KG_PHYSICAL_ISOLATION.md)
- Evidence Fusion Specification: [EVIDENCE_FUSION.md](file:///C:/CT502H/thesis-cti/docs/04_evidence_fusion/EVIDENCE_FUSION.md)
- Detection Specification Contract: [LLM1_DETECTION_SPEC.md](file:///C:/CT502H/thesis-cti/docs/06_llm/LLM1_DETECTION_SPEC.md)
- Planned Rule Generation: [README.md](file:///C:/CT502H/thesis-cti/docs/07_rule_generation/README.md)

