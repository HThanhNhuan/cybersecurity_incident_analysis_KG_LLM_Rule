# End-to-End System Flow Architecture

## 1. Purpose
This document defines the authoritative end-to-end dataflow and control architecture for the AI-assisted detection engineering system. It connects multi-source Cyber Threat Intelligence (CTI) ingestion, normalization, entity resolution, hybrid retrieval, runtime Knowledge Graph (KG) expansion, and evidence fusion with security incident ingestion, deterministic Sigma rule generation, telemetry replay, and controlled evaluation.

## 2. System Scope
The system addresses the operational and scientific challenge of transforming multi-source, heterogeneous threat intelligence and incoming security telemetry into validated, deterministic, vendor-agnostic detection rules (Sigma) with verifiable ground truth.

```
+---------------------------------------------------------------------------------------------------+
|                                      SYSTEM SCOPE BOUNDARY                                        |
|                                                                                                   |
|  [Multi-Source CTI] ---> [Offline Knowledge Base]                                                 |
|                                  |                                                                |
|                                  v                                                                |
|  [Security Inputs]  ---> [Evidence Fusion] ---> [Bounded Spec] ---> [Sigma Rule] ---> [Evaluation]|
+---------------------------------------------------------------------------------------------------+
```

## 3. Scientific Contribution Boundary
To maintain rigorous scientific standards, the thesis contributions are explicitly bounded:
* **Core Scientific Contribution:** Grounded, provenance-preserving detection engineering combining multi-source CTI entity resolution, hybrid retrieval (BM25 + Dense + RRF), runtime relational Knowledge Graph traversal, evidence fusion into an immutable `EvidenceBundle` (`backend/fusion/fusion_models.py`), bounded context assembly, LLM-assisted draft specification generation, and deterministic AST compilation to Sigma YAML with strict schema conformance.
* **Non-Contribution / Auxiliary Mechanisms:** Operational input capture (browser extension design, event simulators, mock sensors), database UI wrappers (FastAPI, Vue), and SIEM backend APIs are integration and demonstrator mechanisms. They provide interfaces to the scientific pipeline but do not constitute algorithmic research contributions.

## 4. Three-Plane Architecture

The system enforces strict decoupling across three operational planes:

```mermaid
flowchart TD
    subgraph PlaneA["PLANE A: Knowledge Preparation (Offline)"]
        CTI_REALM["CTI-REALM STIX/JSON"]
        MITRE["MITRE ATT&CK STIX 2.1"]
        DIGITALSIDE["DigitalSide OSINT Feeds"]
        
        ADAPTERS["Source Adapters (MitreAttackAdapter, CTIRealmAdapter, DigitalSideAdapter)"]
        NORM["NormalizationService (Canonical Schemas)"]
        ER["EntityResolutionService (Adjudication & Deduplication)"]
        CATALOG["outputs/canonical_entities.json"]
        
        INDEX["Hybrid Index Construction (BM25 Inverted Index + Dense Vectors)"]
        KG_BUILD["KnowledgeGraphBuilder (Offline Topology)"]
        SPLIT["Physical Split"]
        RKG["RuntimeKnowledgeGraph (Exploitation, Mitigations, Targets)"]
        ELS["EvaluationLabelStore (EVALUATION_ONLY Ground Truth)"]
        
        CTI_REALM --> ADAPTERS
        MITRE --> ADAPTERS
        DIGITALSIDE --> ADAPTERS
        ADAPTERS --> NORM
        NORM --> ER
        ER --> CATALOG
        CATALOG --> INDEX
        CATALOG --> KG_BUILD
        KG_BUILD --> SPLIT
        SPLIT --> RKG
        SPLIT --> ELS
    end

    subgraph PlaneB["PLANE B: Detection Runtime (Live / Ticket-Driven)"]
        SEC_INPUT["Security Event / Analyst Input (TicketCreateRequest)"]
        APP_INGEST["Application Persistence (POST /api/v1/tickets -> SecurityTicketRecord)"]
        WORKFLOW["GenerationWorkflowService Adapter"]
        RAW_MODEL["RawSecurityTicketInput (source='analyst_manual')"]
        ST1["ST-1: TicketIngestionService (Normalization, Validation, Observable Extraction)"]
        ST2["ST-2: TicketEnrichmentService (Entity Resolution Grounding, Query Formulation)"]
        
        RETRIEVAL["HybridRetrievalService (BM25 + Dense + RRF k=60)"]
        KG_EXPAND["GraphExpansionService (k-hop Relational Expansion)"]
        FUSION["EvidenceFusionService (Multi-Modal Fusion)"]
        BUNDLE["EvidenceBundle (Canonical Evidence + Hashes)"]
        
        ASSEMBLER["DetectionContextAssembler (Bounded Generation Context)"]
        LLM_DRAFT["LLM Generation (Advisory DetectionSpecificationDraft)"]
        VALIDATOR["DetectionSpecValidator (Deterministic Schema & Logic Validation)"]
        AUTH_SPEC["Authoritative DetectionSpecification"]
        COMPILER["SigmaCompiler (Deterministic AST Compilation)"]
        CONFORMANCE["ConformanceService (pySigma Validation)"]
        RULE_READY["RULE_READY State"]
        
        SEC_INPUT --> APP_INGEST
        APP_INGEST --> WORKFLOW
        WORKFLOW --> RAW_MODEL
        RAW_MODEL --> ST1
        ST1 --> ST2
        ST2 --> RETRIEVAL
        ST2 --> KG_EXPAND
        RKG -.-> KG_EXPAND
        INDEX -.-> RETRIEVAL
        RETRIEVAL --> FUSION
        KG_EXPAND --> FUSION
        FUSION --> BUNDLE
        BUNDLE --> ASSEMBLER
        ST2 --> ASSEMBLER
        ASSEMBLER --> LLM_DRAFT
        LLM_DRAFT --> VALIDATOR
        VALIDATOR --> AUTH_SPEC
        AUTH_SPEC --> COMPILER
        COMPILER --> CONFORMANCE
        CONFORMANCE --> RULE_READY
    end

    subgraph PlaneC["PLANE C: Verification & Application (Decoupled & Asynchronous)"]
        SPLUNK["SplunkTranslationService (Sigma -> SPL)"]
        REPLAY["ReplayWorkflowService (TelemetryReplayService against Sysmon/Telemetry Logs)"]
        EVAL["EvaluationWorkflowService (ControlledEvaluator against EvaluationLabelStore)"]
        
        FASTAPI["FastAPI Backend (REST API / Lifespan / App Database)"]
        VUE["Vue 3 Frontend Demonstrator (FrozenDemoView & LiveWorkflowView)"]
        
        RULE_READY --> SPLUNK
        RULE_READY --> REPLAY
        RULE_READY --> EVAL
        ELS -.-> EVAL
        
        RULE_READY -.-> FASTAPI
        REPLAY -.-> FASTAPI
        EVAL -.-> FASTAPI
        FASTAPI --> VUE
    end
```

## 5. Multi-Source CTI Lineage
The system ingests three complementary threat intelligence repositories:
1. **MITRE ATT&CK Enterprise STIX 2.1:** Authoritative taxonomy of adversary tactics, techniques, procedures (TTPs), sub-techniques, and mitigations. Loaded by `MitreAttackAdapter` (`backend/adapters/mitre_attack_adapter.py`).
2. **CTI-REALM Benchmark Dataset:** Threat reports with ground-truth entity annotations, observable extractions, and ATT&CK tactic/technique linkages. Loaded by `CTIRealmAdapter` (`backend/adapters/cti_realm_adapter.py`).
3. **DigitalSide Threat-Intel OSINT Feed:** Daily tactical indicators of compromise (IoCs), hashes, malicious domains, URLs, and malware execution paths. Loaded by `DigitalSideAdapter` (`backend/adapters/digitalside_adapter.py`).

## 6. Knowledge Preparation Flow (Offline)
Knowledge preparation is executed prior to runtime to reduce query-time work:
1. **Extraction & Raw Records:** Sources are mapped to `RawSourceRecord` (`backend/adapters/base_adapter.py`) preserving source URI, retrieval timestamp, and raw payload.
2. **Normalization:** `NormalizationService` (`backend/services/normalization_service.py`) converts heterogeneous records into `NormalizedRecord` objects with standardized observable types, timestamps, and confidence scores.
3. **Entity Resolution:** `EntityResolutionService` (`backend/services/entity_resolution_service.py`) resolves synonymy, co-references, and aliases across sources into unified `CanonicalEntity` (`backend/models/canonical_entity.py`) records, persisting `outputs/canonical_entities.json`.
4. **Index Construction:** Lexical tokens are indexed into a BM25 inverted index; semantic text representations are embedded using `sentence-transformers/all-MiniLM-L6-v2` into a vector store.
5. **Knowledge Graph Partitioning:** `KnowledgeGraphBuilder` (`backend/graph/knowledge_graph_builder.py`) constructs the unified graph topology and partitions it into `RuntimeKnowledgeGraph` (operational edges) and `EvaluationLabelStore` (`EVALUATION_ONLY` ground-truth edges) to maintain physical separation between operational reasoning and benchmark evaluation.

## 7. Security Input Flow & Adapter Boundary
Security incident data enters the application plane and transitions into the research pipeline through a strict adapter boundary:
1. **Application Input Contract:** Clients submit a `TicketCreateRequest` (`backend/api/schemas/tickets.py`) to `POST /api/v1/tickets`. This schema strictly forbids unknown fields (`extra="forbid"`) and requires:
   * `ticket_id: str`
   * `title: str`
   * `severity: str`
   * `raw_content: str`
2. **Application Persistence:** The API persists a `SecurityTicketRecord` in the application database with status `INGESTED`.
3. **Research Transition Adapter:** When detection generation is initiated via `POST /api/v1/tickets/{ticket_id}/generation-runs`, `GenerationWorkflowService` (`backend/application/services/generation_workflow_service.py`) maps the persisted record to the research transport contract:
   ```python
   raw_input = RawSecurityTicketInput(
       source="analyst_manual",
       page_title=ticket.title,
       raw_text=ticket.raw_content,
       severity=ticket.severity.lower() if ticket.severity else "medium",
   )
   ```
4. **Pipeline Execution:** `raw_input` is handed directly to `TicketIngestionService` (ST-1).

## 8. ST-1 / ST-2 Boundary
The research ticket processing pipeline is strictly staged:
* **ST-1 Ticket Ingestion (`TicketIngestionService` in `backend/tickets/ticket_ingestion_service.py`):** Validates schema compliance, rejects malformed payloads via a structural quality gate, extracts raw observables (IPs, hashes, command lines, URLs) using regex heuristics, and normalizes them into `NormalizedSecurityTicket` (`backend/tickets/ticket_models.py`).
* **ST-2 Ticket Enrichment (`TicketEnrichmentService` in `backend/tickets/ticket_enrichment_service.py`):** Resolves extracted observables against pre-indexed canonical entities, links relevant ATT&CK technique IDs, constructs structured search queries for retrieval, and outputs `EnrichedSecurityTicket`.

## 9. Retrieval, KG, and Evidence Fusion Relationship
Retrieval and relational reasoning operate synergistically:
1. **Hybrid Retrieval (`HybridRetrievalService` in `backend/services/hybrid_retrieval_service.py`):** Executes queries using Exact Match, BM25 lexical ranking, and Dense vector search. Results are merged using Reciprocal Rank Fusion (RRF, $k=60$) guided by `QueryRouterService` (`backend/services/query_router_service.py`).
2. **Runtime KG Expansion (`GraphExpansionService` in `backend/graph/graph_expansion_service.py`):** Traverses the operational graph from seed entities linked in ST-2 up to bounded $k$-hops, retrieving connected techniques, tools, and observable patterns while strictly excluding evaluation-only ground truth.
3. **Evidence Fusion (`EvidenceFusionService` in `backend/fusion/evidence_fusion_service.py`):** Merges textual retrieval evidence and relational graph paths, resolving conflicting signals, weighting provenance, and compiling an `EvidenceBundle` (`backend/fusion/fusion_models.py`).

## 10. EvidenceBundle Specification
The `EvidenceBundle` (`backend/fusion/fusion_models.py`) is the structured intermediate representation passed to detection context assembly:
* Contains primary and secondary retrieved CTI passages with similarity scores.
* Contains graph paths linking ticket observables to ATT&CK techniques.
* Carries cryptographic SHA-256 hashes of underlying evidence artifacts to guarantee auditability and provenance tracking.

## 11. DetectionContextAssembler & Prompt Bounding
The `DetectionContextAssembler` (`backend/detection_spec/context_assembler.py`) formats the `EvidenceBundle` and `EnrichedSecurityTicket` into a bounded generation context:
* Enforces strict token ceilings to eliminate prompt truncation.
* Orders evidence by relevance and provenance certainty.
* Embeds explicit constraints: requires detection logic to bind directly to supplied observables and disallows speculative rule generation.

## 12. LLM Authority Boundary
The Large Language Model operates strictly within an advisory capacity:
* **Role:** Translation of natural language context and evidence into a structured detection specification draft (`DetectionSpecificationDraft` in `backend/detection_spec/spec_models.py`).
* **Boundary:** The LLM does NOT generate raw Sigma YAML strings directly. It cannot authorize rules, bypass schema validation, or execute shell commands.

## 13. DetectionSpecification Authority Transition
Authority transition is governed deterministically:
1. LLM draft is inspected by `DetectionSpecValidator` (`backend/detection_spec/spec_validator.py`).
2. The validator verifies field schema, selection logic, condition syntax, and observable binding.
3. Only upon passing all validation checks is the draft promoted to an immutable, authoritative `DetectionSpecification` (`backend/detection_spec/spec_models.py`).

## 14. Deterministic Sigma Compilation
The authoritative specification is compiled to Sigma YAML:
* Handled exclusively by `SigmaCompiler` (`backend/rule_generation/sigma_compiler.py`).
* Employs deterministic Abstract Syntax Tree (AST) mapping.
* Generates standard Sigma schema sections: `title`, `id`, `status`, `description`, `logsource`, `detection` (selections and boolean condition), `falsepositives`, `level`, and `tags`.

## 15. RULE_READY Definition
A detection rule reaches the `RULE_READY` lifecycle state only when:
1. It has successfully compiled from an authoritative `DetectionSpecification`.
2. It has passed external conformance validation via `ConformanceService` (`backend/rule_validation/conformance_service.py`) (`pySigma` parsing and syntax verification).
3. Complete provenance metadata (source ticket ID, generation run ID, model name, evidence bundle hash) is recorded.

## 16. Replay & Evaluation Separation
Verification is strictly decoupled from generation:
* **Splunk Translation (`SplunkTranslator` in `backend/rule_backend/splunk_translator.py`):** Translates Sigma rules into Splunk Search Processing Language (SPL) on demand.
* **Telemetry Replay (`TelemetryReplayService` in `backend/rule_execution/telemetry_replay_service.py`):** Replays generated rules against captured telemetry fixtures (Sysmon, Windows Event Logs) to verify execution matching.
* **Controlled Evaluation (`ControlledEvaluator` in `backend/rule_evaluation/controlled_evaluator.py`):** Evaluates detection performance against the isolated `EvaluationLabelStore` (`backend/graph/graph_models.py`), calculating empirical metrics ($TP, FP, TN, FN$, Precision, Recall, F1).

## 17. FastAPI Application Boundary
The REST API layer (`backend/api/`) acts as the application control plane:
* Encapsulates domain services through dependency injection (`get_db`, `get_generation_workflow`).
* Provides lifecycle isolation via database sessions (`sqlite:///data/app.db` in production; isolated SQLite engine in testing).
* Exposes standard REST endpoints for ticket ingestion, rule generation, translation, replay, and evaluation.
* **Live Generation Capability Boundary:** Distinguish `INPUT INTEGRATION SUCCESS` from `FULL LIVE DETECTION GENERATION SUCCESS`. The system capability for live generation is currently `LIMITED`: research components such as live vector stores, runtime KG expansion, or external LLM drafting may be unconfigured or disabled, causing generation runs to fail closed at documented integration gates.

## 18. Future Vue Boundary
The future Vue 3 single-page application interacts solely via HTTP REST:
* **`FrozenDemoView.vue`:** Read-only exploration of the frozen research benchmarks (Cases 01, 02, 03) displaying immutable evaluation metrics.
* **`LiveWorkflowView.vue`:** Interactive workflow executing ticket submission, generation tracking, Sigma review, replay execution, and live evaluation reporting.

## 19. Offline vs. Runtime Components
* **Offline Plane:** CTI Adapters, Normalization, Entity Resolution, Vector Indexing, Graph Construction, Graph Partitioning.
* **Runtime Plane:** Ticket Ingestion (ST-1), Ticket Enrichment (ST-2), Query-time Hybrid Retrieval, Graph Expansion, Evidence Fusion, Context Assembly, LLM Draft Generation, Specification Validation, Sigma Compilation, Conformance Verification.
* **On-Demand / Verification Plane:** Backend Translation, Telemetry Replay, Controlled Evaluation.

## 20. Artifact and Provenance Flow
The pipeline produces and persists selected provenance-bearing artifacts across generation and verification stages:
```
Raw CTI / Inputs ---> Normalized Records ---> Canonical Entities (outputs/canonical_entities.json)
                                                        |
                                                        v
Security Ticket ---> EvidenceBundle (SHA-256 hash) ---> DetectionGenerationContext
                                                        |
                                                        v
RULE_READY Rule <--- Authoritative Spec <--- Validated DetectionDraft
       |
       +---> Splunk Query (.spl)
       +---> Replay Execution Result (match_count, logs)
       +---> Evaluation Metrics (Precision, Recall, F1)
```

## 21. Authoritative Case Trace: Case 01 (`case_01_powershell_encoded`)
The end-to-end trace for canonical Case 01 is categorized by factual verification status:

| Pipeline Stage | Entity / Value | Evidence Category & Scientific Boundary |
| :--- | :--- | :--- |
| **Case Metadata** | `case_id: case_01_powershell_encoded`<br>`ticket_id: TICKET-LLM-001`<br>`logical_rule_id: LR-WIN-PS-001`<br>`title: Suspicious Encoded PowerShell Execution`<br>`severity: HIGH` | **CANONICAL CASE METADATA**<br>Frozen in `backend/application/seed/authoritative_seed_loader.py` at research checkpoint `f38dd00`. |
| **Raw Input** | Threat narrative detailing encoded PowerShell execution | **CANONICAL CASE METADATA**<br>Persisted in seeded `SecurityTicketRecord` with `raw_content` describing obfuscated command execution. |
| **ST-1 Extraction** | Extracted observables: `powershell.exe`, `-enc` | **VERIFIED RUNTIME BEHAVIOR**<br>Extracted deterministically by `TicketIngestionService` from raw narrative. |
| **ST-2 Grounding** | Mapped to MITRE ATT&CK technique `T1059.001` | **VERIFIED RUNTIME BEHAVIOR**<br>Resolved against canonical entity catalog. |
| **Retrieval Evidence** | Top-ranked CTI passages describing encoded execution | **NOT MATERIALIZED / NOT VERIFIED IN FROZEN TRACE**<br>Complete historical retrieval queries and retrieved passage text were not persisted in repository seed artifacts. *(Design-level expectation: passages matching T1059.001).* |
| **KG Relational Path** | Relational graph path from technique to mitigations | **NOT MATERIALIZED / NOT VERIFIED IN FROZEN TRACE**<br>Intermediate graph expansion subgraphs were not persisted in repository seed artifacts. *(Design-level expectation: `T1059.001 -> subtechnique_of -> T1059`).* |
| **Evidence Fusion** | `EvidenceBundle` with SHA-256 integrity hash | **CANONICAL CASE METADATA**<br>Preserved as `EvidenceSnapshotRecord` referencing research run metadata. |
| **Detection Context** | Bounded context targeting Windows Process Creation | **ILLUSTRATIVE / DESIGN-LEVEL EXAMPLE**<br>Prompt text was not persisted; reconstructed from `DetectionContextAssembler` specifications. |
| **Validated Spec** | `DetectionSpecificationRecord` targeting CLI and image | **ACTUAL MATERIALIZED ARTIFACT**<br>Persisted in persistence models (`id: f38dd001-0001-0001-0001-000000000003`). |
| **Compiled Rule** | Sigma YAML (`id: f38dd001-0001-0001-0001-000000000002`) | **ACTUAL MATERIALIZED ARTIFACT**<br>Compiled rule with artifact identifier `rule_01_powershell_encoded` targeting `Image|endswith: powershell.exe` and `CommandLine|contains: -enc`. |
| **Telemetry Replay** | Replay against local fixture $\to$ `status: NO_MATCH` | **ACTUAL MATERIALIZED ARTIFACT**<br>Empirical replay executed against fixture; zero matches against negative baseline log. |
| **Evaluation Metrics** | Controlled benchmark (6 evaluated events): $TP=3, FP=0, TN=3, FN=0$<br>$Precision=1.0, Recall=1.0, F1=1.0, FPR=0.0$ | **ACTUAL MATERIALIZED ARTIFACT**<br>Persisted in `EvaluationRunRecord` with status `EVALUATED`. Ground truth status: `AVAILABLE`. |
| **Leakage Status** | `leakage_status = UNRESOLVED` | **CANONICAL CASE METADATA**<br>Frozen RULE-5 semantics: runtime graph and evaluation labels are physically isolated, but historical semantic exposure remains unresolved because historical queries and prompts were not persisted. |

## 22. Known Scientific Limitations
1. **Unresolved Historical Semantic Exposure:** Because full historical retrieval queries and LLM prompts were not persisted during research checkpoint `f38dd00`, data leakage status across Cases 01, 02, and 03 remains strictly `UNRESOLVED`. While runtime knowledge and evaluation labels are physically partitioned, complete historical isolation cannot be retroactively audited.
2. **Heuristic Observable Extraction:** Regex-based observable extraction in ST-1 can encounter edge cases with novel obfuscation schemes.
3. **Context Window Ceiling:** While bounded context assembly prevents truncation, multi-source evidence sets must be aggressively prioritized.
4. **Replay Environment Fidelity:** Static telemetry replays cannot simulate dynamic evasion techniques (e.g., process injection or memory-only payloads) that generate no host log entries.

## 23. Scientific Claim Boundaries
* We claim a verifiable, reproducible pipeline architecture for grounded Sigma rule compilation from structured detection specifications.
* We claim physical separation between the operational runtime graph (`RuntimeKnowledgeGraph`) and ground-truth evaluation labels (`EvaluationLabelStore`).
* We do NOT claim "zero data leakage" or proved absence of leakage; historical semantic exposure remains scientifically `UNRESOLVED`.
* We do NOT claim fully autonomous detection engineering without human analyst oversight.
* We do NOT claim comprehensive zero-day attack discovery or general enterprise EDR sensor capabilities.
