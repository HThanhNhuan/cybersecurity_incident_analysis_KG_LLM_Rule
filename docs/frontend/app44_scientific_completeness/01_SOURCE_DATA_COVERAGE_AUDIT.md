# SIGMAGEN APP-4.4A — SOURCE & DATA COVERAGE AUDIT
## Comprehensive Provenance Traceability: Origin → Service → Database → API → UI

**Repository:** `C:\CT502H\thesis-cti`  
**Official Thesis Title:** *"Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện"*  
**Deliverable ID:** `APP44A-DELIV-01`  
**Evaluation Standard:** Zero synthetic claims, strict classification schema, cryptographic SHA-256 verification.  
**Database Invariant:** `data/app.db` SHA-256 = `10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec`

---

## 1. Executive Summary & Audit Mandate

The primary scientific requirement of APP-4.4A is to move beyond superficial functional success badges. Every data field presented in the five-phase Analysis Workspace must substantiate:
1. **What was the actual input?**
2. **What computation was performed?**
3. **What output was produced?**
4. **Which persisted evidence proves the result?**
5. **What remains unverified or limited?**

This audit traces every displayed attribute across all five presentation phases to its exact originating service, database column, API serializer, frontend Vue binding, and rendered DOM element.

### Strict Data Classification Taxonomy
Every field in the platform is mapped to one of the following authoritative classifications:
- `RECORDED_REAL`: Direct database column or stage metadata item produced by production execution.
- `DERIVED_FROM_RECORDED_DATA`: Computed deterministically from `RECORDED_REAL` values (e.g., cryptographic SHA-256 digests, integer counts, substring slicing).
- `CONTROLLED_TEST`: Generated under a deterministic test harness (e.g., `ControlledDemoLLMProvider`).
- `FROZEN_RESEARCH`: Static benchmark reference artifact (e.g., Case 01–03 frozen baseline runs).
- `STATIC_PRESENTATION`: UI label, structural header, or instructional guidance note.
- `NOT_RECORDED`: Field expected conceptually but explicitly absent from database schema or step metadata.
- `NOT_EVALUATED`: Step or check was bypassed or not executed.

---

## 2. Pipeline Order vs Presentation Mapping

SigmaGen enforces a strict separation between the **12-stage persisted generation pipeline** and the **5 user-facing presentation phases**:

```mermaid
flowchart TD
    subgraph P1["Phase 1: Incident Intake & Normalization"]
        S1["Stage 1: CREATED"] --> S2["Stage 2: TICKET_INGESTED (ST-1)"]
        S2 --> S3["Stage 3: ENRICHMENT_COMPLETED (ST-2)"]
    end

    subgraph P2["Phase 2: Intelligence, KG & Context"]
        S3 --> S4["Stage 4: RETRIEVAL_COMPLETED"]
        S4 --> S5["Stage 5: KG_COMPLETED"]
        S5 --> S6["Stage 6: FUSION_COMPLETED"]
        S6 --> S7["Stage 7: CONTEXT_BUILT"]
    end

    subgraph P3["Phase 3: Detection Proposal"]
        S7 --> S8["Stage 8: DRAFT_GENERATED (LLM)"]
    end

    subgraph P4["Phase 4: Verification & Compilation"]
        S8 --> S9["Stage 9: SPEC_VERIFIED (Validator)"]
        S9 --> S10["Stage 10: RULE_COMPILED (Sigma)"]
        S10 --> S11["Stage 11: RULE_VALIDATED (pySigma)"]
        S11 --> S12["Stage 12: RULE_READY"]
    end

    subgraph P5["Phase 5: Telemetry Replay & Evaluation"]
        S12 -.-> EV1["Independent Telemetry Replay Run"]
        S12 -.-> EV2["Empirical Evaluation Run"]
    end
```

---

## 3. End-to-End Field Traceability Matrix

### Phase 1: Incident Intake & Normalization (Stages 1–3)
**Component:** `Phase1Intake.vue`

| UI Field / Element | Classification | Originating Service | Relational / JSON Persistence | API Route & DTO Path | Frontend Vue Binding | Rendered Element | Limitations / Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Ticket Business ID** | `RECORDED_REAL` | `TicketIngestionService` | `security_tickets.ticket_id` | `GET /tickets/{id}` $\rightarrow$ `TicketResponse.ticket_id` | `props.ticket?.ticket_id` | `.narrative-footer` | Immutable business identifier (e.g. `TICKET-LIVE-E2E-002`) |
| **Raw CTI Narrative** | `RECORDED_REAL` | Client / Ingestion Input | `security_tickets.raw_content` | `GET /tickets/{id}` $\rightarrow$ `TicketResponse.raw_content` | `props.ticket?.raw_content` | `.narrative-text` | Full verbatim incident text |
| **Raw Content SHA-256** | `RECORDED_REAL` | `TicketIngestionService` (hashlib) | `security_tickets.raw_hash` | `GET /tickets/{id}` $\rightarrow$ `TicketResponse.raw_hash` | `props.ticket?.raw_hash` | `.hash-tag span` | Truncated to 16 chars in badge; hover shows full 64-hex |
| **Severity Level** | `RECORDED_REAL` | Ingest Schema / Parser | `security_tickets.severity` | `GET /tickets/{id}` $\rightarrow$ `TicketResponse.severity` | `props.ticket?.severity` | `.metric-box .box-val` | Values: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| **Ingestion Status** | `RECORDED_REAL` | `TicketIngestionService` | `security_tickets.status` | `GET /tickets/{id}` $\rightarrow$ `TicketResponse.status` | `props.ticket?.status` | `.metric-box .box-val` | e.g. `INGESTED`, `ENRICHED` |
| **Quality Gate Status** | `RECORDED_REAL` | `TicketQualityGate` | `security_tickets.quality_gate_result` | `GET /tickets/{id}` $\rightarrow$ `TicketResponse.quality_gate_result` | `qualityGateState` | `.phase-header-status-badge .sf-chip` | Evaluated against minimum length and observable presence |
| **Observable Count** | `DERIVED_FROM_RECORDED_DATA` | `ObservableExtractor` | `security_tickets.observables` (JSON list length) | `GET /tickets/{id}` $\rightarrow$ `TicketResponse.observables` | `observables.length` | `.metric-box .box-val` | Count of extracted observable records |
| **Observable Type** | `RECORDED_REAL` | `ObservableExtractor` | `security_tickets.observables[i].type` | `TicketResponse.observables[i].type` | `obs.type` | `.sf-table td:nth-child(1)` | e.g. `process`, `command_line`, `file_name` |
| **Observable Value** | `RECORDED_REAL` | `ObservableExtractor` | `security_tickets.observables[i].value` | `TicketResponse.observables[i].value` | `obs.value` | `.sf-table td:nth-child(2)` | Normalized string value |
| **Canonical Entity ID** | `RECORDED_REAL` / `NOT_RECORDED` | `TicketEnrichmentService` | `security_tickets.observables[i].canonical_entity_id` | `TicketResponse.observables[i].canonical_entity_id` | `obs.canonical_entity_id` | `.sf-table td:nth-child(3)` | 'unresolved' if enrichment did not map entity |
| **Character Span Offsets** | `NOT_RECORDED` | None | None | None | None | Explanatory Notice | **Scientific limitation:** Offsets in raw narrative are not stored in DB schema |

---

### Phase 2: Intelligence Gathering, KG Traversal & Context Budgeting (Stages 4–7)
**Component:** `Phase2Intelligence.vue`

| UI Field / Element | Classification | Originating Service | Relational / JSON Persistence | API Route & DTO Path | Frontend Vue Binding | Rendered Element | Limitations / Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Retrieval Candidate Count** | `RECORDED_REAL` | `HybridRetriever` | `generation_steps[4].step_metadata['retrieved_count']` | `GET /research-trace` $\rightarrow$ `retrieval.retrieved_count` | `retrievalItems.length` | `.topology-summary-strip` | Total candidates retrieved |
| **Evidence ID (Retrieval)** | `RECORDED_REAL` | CTI Data Index | `generation_steps[4].step_metadata['items'][i].evidence_id` | `retrieval.evidence_items[i].evidence_id` | `item.evidence_id` | `.ledger-panel:nth-child(1) td:nth-child(2)` | Persistent CTI identifier |
| **Retrieval Rank** | `RECORDED_REAL` | `HybridRetriever` | `generation_steps[4].step_metadata['items'][i].rank` | `retrieval.evidence_items[i].rank` | `item.rank` | `.ledger-panel:nth-child(1) td:nth-child(1)` | 1-based candidate rank |
| **BM25 Lexical Score** | `RECORDED_REAL` | `BM25Engine` | `generation_steps[4].step_metadata['items'][i].bm25_score` | `retrieval.evidence_items[i].bm25_score` | `item.bm25_score.toFixed(2)` | `.ledger-panel:nth-child(1) td:nth-child(3)` | Lexical match score |
| **Dense Vector Score** | `RECORDED_REAL` | `DenseEmbeddingRetriever` | `generation_steps[4].step_metadata['items'][i].dense_score` | `retrieval.evidence_items[i].dense_score` | `item.dense_score.toFixed(2)` | `.ledger-panel:nth-child(1) td:nth-child(4)` | Cosine similarity score |
| **RRF Score** | `RECORDED_REAL` | `ReciprocalRankFusion` | `generation_steps[4].step_metadata['items'][i].rrf_score` | `retrieval.evidence_items[i].rrf_score` | Expandable drawer | Reciprocal rank fusion score |
| **Traversed Edges Count** | `RECORDED_REAL` | `GraphExpansionService` | `generation_steps[5].step_metadata['kg_edge_count']` | `knowledge_graph.edge_count` | `traversedEdges.length` | `.topology-summary-strip` | Total edges in 2-hop traversal; exploration only, influence on rule predicates is not yet empirically established |
| **Traversed Edge Source** | `RECORDED_REAL` | Operational Knowledge Graph | `generation_steps[5].step_metadata['traversed_edges'][i].source_node` | `knowledge_graph.traversed_edges[i].source_node` | `edge.source_node` | `.ledger-panel:nth-child(2) td:nth-child(1)` | Verified operational entity |
| **Traversed Edge Relation** | `RECORDED_REAL` | Operational Knowledge Graph | `generation_steps[5].step_metadata['traversed_edges'][i].relation` | `knowledge_graph.traversed_edges[i].relation` | `edge.relation` | `.ledger-panel:nth-child(2) td:nth-child(2)` | Operational relation type |
| **Traversed Edge Target** | `RECORDED_REAL` | Operational Knowledge Graph | `generation_steps[5].step_metadata['traversed_edges'][i].target_node` | `knowledge_graph.traversed_edges[i].target_node` | `edge.target_node` | `.ledger-panel:nth-child(2) td:nth-child(3)` | Connected graph entity |
| **KG Triples Injected** | `RECORDED_REAL` / `NOT_RECORDED` | `DetectionContextAssembler` | `generation_steps[7].step_metadata['kg_triples_injected_count']` | `context.kg_triples_injected_count` | Summary badge / note | **Explicit semantics:** Shows `KG_TRIPLES_INJECTED = 0` when recorded as 0; shows `KG_PROMPT_INJECTION_NOT_RECORDED` when missing (e.g. historical runs) |
| **Evidence Bundle ID** | `RECORDED_REAL` / `NOT_RECORDED` | `EvidenceFusionService` | `evidence_snapshots.bundle_id` | `fusion.bundle_id` | Panel subtitle / trace | Unique UUID for fused bundle; displays `BUNDLE_ID_NOT_RECORDED` if absent; never substitutes `context_fingerprint` |
| **Selected Context Slots** | `RECORDED_REAL` | `DetectionContextAssembler` | `generation_steps[7].step_metadata['context_selected_evidence_ids']` | `context.included_evidence_ids` | `selectedEvidenceIds.length` | `.topology-summary-strip` | Stage 7 selected context slots; strictly distinct from Stage 8 prompt-confirmed evidence |
| **Context Slot Evidence ID** | `RECORDED_REAL` | `DetectionContextAssembler` | `generation_steps[7].step_metadata['context_selected_evidence_ids'][i]` | `context.included_evidence_ids[i]` | `evId` | `.slot-item .slot-id` | Status distinguishes `EVIDENCE_ID_CONFIRMED_IN_PROMPT`, `SELECTED_FOR_CONTEXT`, and `PROMPT_PRESENCE_NOT_RECORDED` |
| **Bounded Token Estimate** | `DERIVED_FROM_RECORDED_DATA` | `DetectionContextAssembler` | `generation_steps[7].step_metadata['bounded_token_estimate']` | `context.bounded_token_estimate` | `boundedTokenEstimate` | `.topo-summary-item:nth-child(4)` | Deterministic estimate: `~len(canonical_json)//4` |

---

### Phase 3: Detection Proposal (Stage 8)
**Component:** `Phase3Proposal.vue`

| UI Field / Element | Classification | Originating Service | Relational / JSON Persistence | API Route & DTO Path | Frontend Vue Binding | Rendered Element | Limitations / Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Provider Class** | `RECORDED_REAL` | LLM Runtime Factory | `generation_steps[8].step_metadata['provider_class']` | `llm_draft.provider_class` | `llmDraft.provider_class` | `.provenance-card` | e.g. `ControlledDemoLLMProvider`, `OpenAILLMProvider` |
| **Provider Mode** | `RECORDED_REAL` | Generation Workflow | `generation_steps[8].step_metadata['provider_mode']` | `llm_draft.provider_mode` | `llmDraft.provider_mode` | `.provenance-card` | `CONTROLLED_TEST_PROVIDER` or `EXTERNAL_LIVE_PROVIDER` |
| **Model Identifier** | `RECORDED_REAL` / `NOT_RECORDED` | LLM Provider Instance | `generation_steps[8].step_metadata['model_identifier']` | `llm_draft.model_identifier` | `llmDraft.model_identifier` | `.provenance-card` | Strict: `PROVIDER_NOT_RECORDED` if no model identifier recorded |
| **Draft Title** | `RECORDED_REAL` | LLM Response Parser | `generation_steps[8].step_metadata['draft_title']` | `llm_draft.draft_title` | `llmDraft.draft_title` | `.draft-title` | Unverified specification title |
| **Draft SHA-256** | `RECORDED_REAL` | Generation Workflow (hashlib) | `generation_steps[8].step_metadata['draft_sha256']` | `llm_draft.draft_sha256` | `llmDraft.draft_sha256` | `.hash-badge` | Cryptographic digest of canonical draft JSON |
| **Context Fingerprint** | `RECORDED_REAL` | Context Assembler (hashlib) | `generation_steps[7].step_metadata['context_fingerprint']` | `llm_draft.context_fingerprint` | `llmDraft.context_fingerprint` | `.fingerprint-badge` | SHA-256 of assembled context JSON |
| **Prompt Serialized SHA-256** | `RECORDED_REAL` | Generation Workflow (hashlib) | `generation_steps[8].step_metadata['prompt_serialized_sha256']` | `llm_draft.prompt_serialized_sha256` | `llmDraft.prompt_serialized_sha256` | `.hash-badge` | Hashes reconstructed prompt text, not wire-level HTTP headers |
| **Prompt Injected Evidence IDs** | `RECORDED_REAL` | Generation Workflow | `generation_steps[8].step_metadata['prompt_injected_evidence_ids']` | `llm_draft.prompt_injected_evidence_ids` | `llmDraft.prompt_injected_evidence_ids` | Evidence chip list | Stage 8 prompt-confirmed evidence; verified literal substring presence in prompt text |
| **Unverified Draft Spec** | `RECORDED_REAL` | LLM Response Parser / Workflow | `generation_steps[8].step_metadata['draft']` | `llm_draft.draft` | `llmDraft.draft` | Draft inspector | Pre-validation draft Pydantic schema (`PARSED_NORMALIZED_SPECIFICATION_DRAFT`); stores normalized draft, not necessarily wire-level raw provider output |

---

### Phase 4: Verification & Compilation (Stages 9–12)
**Component:** `Phase4Verification.vue`

| UI Field / Element | Classification | Originating Service | Relational / JSON Persistence | API Route & DTO Path | Frontend Vue Binding | Rendered Element | Limitations / Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Verified Spec ID** | `RECORDED_REAL` | `DetectionSpecValidator` | `detection_specifications.id` | `GET /generation-runs/{id}` $\rightarrow$ `detection_specification.id` | `run.detection_specification.id` | Spec ID banner | Authoritative verified specification UUID |
| **Validation Status** | `RECORDED_REAL` | `DetectionSpecValidator` | `detection_specifications.validation_status` | `detection_specification.validation_status` | `spec.validation_status` | Status badge | `VERIFIED` or `NEEDS_REVISION` |
| **Validated Confidence** | `RECORDED_REAL` | `DetectionSpecValidator` | `detection_specifications.validated_confidence` | `detection_specification.validated_confidence` | `spec.validated_confidence` | Confidence meter | Deterministic validation confidence score |
| **Field Decisions** | `RECORDED_REAL` / `NOT_RECORDED` | `DetectionSpecValidator` | `generation_steps[9].step_metadata['field_decisions']` | `validation.field_decisions` | `fieldDecisions` | Field validation ledger | Displays `FIELD_DECISIONS_NOT_RECORDED` if absent; strictly records actual persisted validator outcomes (`ACCEPTED`, `REJECTED`, `MODIFIED`); zero synthetic `MODIFY` or `ACCEPTED` decisions manufactured |
| **Sigma Rule ID** | `RECORDED_REAL` | `SigmaRuleCompiler` | `sigma_rules.id` | `GET /rules/{id}` $\rightarrow$ `RuleDetailResponse.id` | `rule.id` | Rule header | UUID of persisted rule record |
| **Logical Rule ID** | `RECORDED_REAL` | `SigmaRuleCompiler` | `sigma_rules.logical_rule_id` | `RuleDetailResponse.logical_rule_id` | `rule.logical_rule_id` | Rule header | Append-only logical group ID (e.g. `LR-TEST-002`) |
| **Rule Version** | `RECORDED_REAL` | `SigmaRuleCompiler` | `sigma_rules.version` | `RuleDetailResponse.version` | `rule.version` | Version badge | Incremented monotonically |
| **Sigma YAML Content** | `RECORDED_REAL` | `SigmaRuleCompiler` | `sigma_rules.sigma_yaml` | `RuleDetailResponse.sigma_yaml` | `rule.sigma_yaml` | CodeMirror viewer | Verbatim YAML compiled rule |
| **YAML Artifact SHA-256** | `RECORDED_REAL` | `SigmaRuleCompiler` (hashlib) | `sigma_rules.artifact_sha256` | `RuleDetailResponse.artifact_sha256` | `rule.artifact_sha256` | Hash tag | Hash of exact compiled YAML text |
| **pySigma Conformance** | `RECORDED_REAL` | `pySigmaConformanceValidator` | `validation_runs.pysigma_valid` | `GET /rules/{id}/validations` $\rightarrow$ `items[0].pysigma_valid` | `validation.pysigma_valid` | Conformance badge | True if standard pySigma AST parses rule |
| **Schema Conformance** | `RECORDED_REAL` | `pySigmaConformanceValidator` | `validation_runs.schema_valid` | `validation_runs.schema_valid` | `validation.schema_valid` | Conformance badge | True if Sigma v2 JSON schema validates |

---

### Phase 5: Telemetry Replay & Empirical Evaluation
**Component:** `Phase5Evaluation.vue`

| UI Field / Element | Classification | Originating Service | Relational / JSON Persistence | API Route & DTO Path | Frontend Vue Binding | Rendered Element | Limitations / Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Replay Run ID** | `RECORDED_REAL` | `ReplayWorkflowService` | `replay_runs.id` | `GET /rules/{id}/replay-runs` $\rightarrow$ `items[0].id` | `replay.id` | Replay ledger | Independent downstream execution |
| **Replay Status** | `RECORDED_REAL` | `ReplayWorkflowService` | `replay_runs.status` | `replay_runs.status` | `replay.status` | Status badge | e.g. `COMPLETED`, `FAILED` |
| **Observed Matches** | `RECORDED_REAL` | `TelemetryReplayEngine` | `replay_runs.match_count` | `replay_runs.match_count` | `replay.match_count` | Metric box | Actual count of telemetry events matching rule |
| **False Positive Claim** | `STATIC_PRESENTATION` | Scientific Contract Guard | None | None | UI Warning Banner | Warning callout | **Mandatory boundary:** Zero matches on unlabelled telemetry does NOT prove 0% FPR |
| **Evaluation Run ID** | `RECORDED_REAL` | `EvaluationWorkflowService` | `evaluation_runs.id` | `GET /rules/{id}/evaluation-runs` $\rightarrow$ `items[0].id` | `evaluation.id` | Eval ledger | Independent downstream execution |
| **Precision / Recall / F1** | `RECORDED_REAL` / `FROZEN_RESEARCH` | `EvaluationWorkflowService` | `evaluation_runs.metrics_json` | `evaluation_runs.metrics_json` | `evaluation.metrics` | Metric cards | Precision = $\frac{TP}{TP+FP}$ (Positive Predictive Value), Recall = $\frac{TP}{TP+FN}$ (True Positive Rate); only populated if labelled ground truth benchmark was evaluated |

---

## 4. Verification Checkpoint & Database Invariant

- **Database Path:** `C:\CT502H\thesis-cti\data\app.db`
- **Expected SHA-256:** `10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec`
- **Verified SHA-256:** `10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec`
- **Integrity Status:** INVARIANT PRESERVED. Zero unauthorized in-place database modifications.

---
*Signed: SigmaGen Scientific Audit Team — Deliverable APP44A-DELIV-01 Completed.*
