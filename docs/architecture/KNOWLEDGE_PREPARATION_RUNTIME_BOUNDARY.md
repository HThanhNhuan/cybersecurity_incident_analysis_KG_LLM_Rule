# Knowledge Preparation & Runtime Execution Boundary

## 1. Architectural Principle
A fundamental architectural requirement of the detection engineering system is the strict separation between **Offline Knowledge Preparation** and **Online Detection Runtime**. 

Treating knowledge graph construction, entity resolution, and vector embedding as online per-ticket tasks introduces unsustainable latency, non-deterministic graph drift, and evaluation isolation risks. Therefore, the architecture establishes an immutable knowledge boundary.

```
+-----------------------------------------------------------------------------+
|                      PLANE A: OFFLINE KNOWLEDGE PREPARATION                 |
|  CTI Feeds ---> Normalization ---> Entity Resolution ---> Indexing & KG     |
|                                                                 |           |
+-----------------------------------------------------------------|-----------+
                                                                  v (Read-Only)
+-----------------------------------------------------------------------------+
|                      PLANE B: ONLINE DETECTION RUNTIME                      |
|  Security Ticket ---> ST-1 ---> ST-2 ---> Retrieval & Graph Traversal --->   |
|  Evidence Fusion ---> Context Assembly ---> LLM Draft ---> Sigma Compiler   |
+-----------------------------------------------------------------------------+
```

## 2. Component Classification Matrix

The 17 core system components are classified according to their operational plane:

| # | Component | Classification | Responsible Module / Service | Operational Role & Rationale |
| :- | :--- | :--- | :--- | :--- |
| 1 | **CTI Source Acquisition** | **OFFLINE** | `MitreAttackAdapter`, `CTIRealmAdapter`, `DigitalSideAdapter` | Pulls and caches static datasets (`attack-stix-data`, `inspect_evals`, `Threat-Intel`). Executed periodically, never per incident. |
| 2 | **Normalization** | **BOTH** | `NormalizationService` (Offline); `ObservableNormalizer` (Runtime) | **Offline:** Normalizes heterogeneous CTI records into unified schema.<br>**Runtime:** Normalizes incoming ticket observables (IPs, hashes, command lines). |
| 3 | **Entity Resolution** | **BOTH** | `EntityResolutionService` (Offline); `TicketEnrichmentService` (Runtime) | **Offline:** Clusters, adjudicates, and indexes canonical entities across threat intelligence records.<br>**Runtime:** Resolves ticket observables against the pre-computed canonical entity catalog. |
| 4 | **Retrieval Index Construction** | **OFFLINE** | BM25 Inverter, Dense Vector Embedder | Computes sparse inverted index and dense transformer embeddings (`all-MiniLM-L6-v2`) over canonical CTI passages. |
| 5 | **Query-Time Retrieval** | **RUNTIME** | `HybridRetrievalService` (`backend/services/hybrid_retrieval_service.py`) | Executes real-time lexical and semantic search against pre-built indexes using queries generated from the security ticket. |
| 6 | **Knowledge Graph Building** | **OFFLINE** | `KnowledgeGraphBuilder` (`backend/graph/knowledge_graph_builder.py`) | Synthesizes ontology, relations, and node topologies from ATT&CK STIX, CTI-REALM, and canonical entities. Partitions into runtime and evaluation stores. |
| 7 | **Runtime KG Expansion** | **RUNTIME** | `GraphExpansionService` (`backend/graph/graph_expansion_service.py`) | Performs bounded $k$-hop traversals from seed entities over the read-only `RuntimeKnowledgeGraph`. |
| 8 | **Evidence Fusion** | **RUNTIME** | `EvidenceFusionService` (`backend/fusion/evidence_fusion_service.py`) | Merges real-time retrieved passages and relational graph paths into a unified `EvidenceBundle` (`backend/fusion/fusion_models.py`). |
| 9 | **Ticket Ingestion** | **RUNTIME** | `TicketIngestionService` (`backend/tickets/ticket_ingestion_service.py`) | Validates incoming incident payload, enforces structural quality gates, and extracts raw observables. |
| 10 | **Ticket Enrichment** | **RUNTIME** | `TicketEnrichmentService` (`backend/tickets/ticket_enrichment_service.py`) | Links ticket observables to canonical entities and formulates search queries. |
| 11 | **LLM Drafting** | **RUNTIME** | LLM Client / Prompt Engine | Prompts LLM with bounded context to draft a structured `DetectionSpecificationDraft`. |
| 12 | **Specification Validation** | **RUNTIME** | `DetectionSpecValidator` (`backend/detection_spec/spec_validator.py`) | Deterministically verifies the draft against schema constraints and observable bindings. |
| 13 | **Sigma Compilation** | **RUNTIME** | `SigmaCompiler` (`backend/rule_generation/sigma_compiler.py`) | Compiles the validated specification into standard Sigma YAML syntax via deterministic AST generation. |
| 14 | **Conformance Verification** | **RUNTIME** | `ConformanceService` (`backend/rule_validation/conformance_service.py`) | Runs `pySigma` parser and syntax linters to confirm the rule is valid Sigma before declaring `RULE_READY`. |
| 15 | **Translation** | **RUNTIME / ON-DEMAND** | `SplunkTranslator` (`backend/rule_backend/splunk_translator.py`) | Translates Sigma detection syntax to backend-specific queries (Splunk SPL) upon user request. |
| 16 | **Telemetry Replay** | **RUNTIME / ON-DEMAND** | `TelemetryReplayService` (`backend/rule_execution/telemetry_replay_service.py`) | Replays compiled rules against telemetry fixtures to empirically verify log matching. |
| 17 | **Controlled Evaluation** | **RUNTIME / ON-DEMAND** | `ControlledEvaluator` (`backend/rule_evaluation/controlled_evaluator.py`) | Scores detection accuracy against the isolated `EvaluationLabelStore` (`backend/graph/graph_models.py`), calculating precision, recall, and F1. |

## 3. Rationale: Why Knowledge Preparation Must Not Be Re-Executed Per Ticket

Re-running CTI ingestion, normalization, entity resolution, and knowledge graph construction during live ticket processing violates core systems engineering and scientific principles:

### A. Algorithmic Complexity and Query Latency
* Parsing multi-source STIX 2.1 bundles, CTI-REALM threat reports, and DigitalSide IoCs takes minutes of intensive disk I/O and CPU compute.
* In contrast, an operational incident response pipeline requires rapid, predictable execution.
* Performing offline pre-indexing reduces query time from an exhaustive $\mathcal{O}(N_{\text{total\_records}})$ scan to an indexed $\mathcal{O}(\log N_{\text{index}})$ lexical lookup and bounded graph traversal.

### B. Scientific Reproducibility & Controlled Determinism
* The Knowledge Graph topology and Canonical Entity mappings form the fixed prepared knowledge state used by the controlled benchmark experiments.
* Dynamic, on-the-fly graph re-clustering causes non-deterministic drift: the same ticket processed at different times could resolve to different canonical entities depending on transient feed updates.
* Preserving fixed artifacts (`outputs/canonical_entities.json`, `outputs/evidence_correlations.json`) maintains determinism for the controlled local fixture.

### C. Physical Isolation & Leakage Boundary
* To support rigorous benchmarking, ground-truth relations are segregated into the `EvaluationLabelStore` (`backend/graph/graph_models.py`) with an `EVALUATION_ONLY` marker.
* **Leakage Status Scientific Boundary:** While physical separation between the runtime graph and evaluation label store is enforced by construction, the historical semantic leakage status for authoritative Cases 01–03 remains scientifically `UNRESOLVED` because complete historical retrieval queries and LLM prompts were not persisted during research checkpoint `f38dd00`. Re-running graph preparation dynamically would further compromise this boundary.

### D. Memory and Computational Efficiency
* Transformer-based dense embeddings and graph adjacency structures consume significant memory.
* Maintaining persistent, read-only indexes loaded into memory allows concurrent requests to share the same knowledge structures without duplicating memory allocations.
