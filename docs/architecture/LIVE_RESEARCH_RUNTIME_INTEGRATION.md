# Live Research Runtime Integration Architecture (Phase APP-3.6A)

**Status:** APPROVED FOR FREEZE  
**Research Baseline Checkpoint:** `f38dd00`  
**Application Demonstrator Checkpoint:** `2ff3ad7`  
**Target Milestone:** APP-3.6A  

---

## 1. Executive Summary & Scientific Purpose

Phase APP-3.6A bridges the gap between the static, pre-seeded demonstrator cases (`FROZEN_DEMO`) and true, live, end-to-end execution of the authentic research pipeline (`LIVE_GENERATION`). 

Prior to this phase, the application runtime lacked the integration loaders and factories needed to instantiate and wire the authentic research dependencies into `GenerationWorkflowService`. Consequently, submitting a new, unseeded ticket in `LIVE_GENERATION` mode failed closed at Stage 4 (`APPLICATION_INTEGRATION_BLOCKER`) or Stage 8 (`LLM_GENERATION_DISABLED`).

Phase APP-3.6A introduces an authoritative application-level integration layer (`backend.application.integration`) that safely composes the frozen research modules into a production runtime container without modifying a single line of frozen research code or altering any existing REST API schemas.

```mermaid
flowchart TD
    subgraph SecurityInput ["1. Security Event Producer (APP-3.5)"]
        RawEvent["Synthetic Security Event (JSON)"] --> SimAdapter["Security Event Adapter"]
        SimAdapter --> TicketReq["TicketCreateRequest (APP-3 API)"]
        TicketReq --> TicketRec["SecurityTicketRecord (SQLite)"]
    end

    subgraph STPipeline ["2. Ticket Normalization & Enrichment"]
        TicketRec --> ST1["ST-1 TicketIngestionService"]
        ST1 --> ST2["ST-2 TicketEnrichmentService"]
    end

    subgraph ResearchIntegration ["3. Authentic Research Execution (APP-3.6A)"]
        ST2 --> RetLoader["RetrievalRuntimeLoader (HybridRetrievalService)"]
        RetLoader --> DenseCache["Dense/BM25/Exact CTI Cache"]
        RetLoader --> GraphLoader["RuntimeGraphLoader (GraphExpansionService)"]
        GraphLoader --> RTGraph["Isolated Runtime KG (No Eval Edges)"]
        GraphLoader --> Fusion["EvidenceFusionService (Bundle Synthesis)"]
        Fusion --> GroundingAdapt["GroundingContractAdapter (Schema Injection)"]
        GroundingAdapt --> ContextAssembler["DetectionContextAssembler"]
        ContextAssembler --> LLMFactory["LLMRuntimeFactory / ControlledTestLLMProvider"]
        LLMFactory --> DraftSpec["DetectionSpecificationDraft"]
        DraftSpec --> Validator["Deterministic DetectionSpecValidator"]
        Validator --> Compiler["Deterministic Sigma Compiler"]
        Compiler --> pySigma["pySigma Conformance Validator"]
        pySigma --> RuleReady["RULE_READY (Active Sigma Rule)"]
    end

    SecurityInput --> STPipeline
    STPipeline --> ResearchIntegration
```

---

## 2. Scientific & Freeze Invariants

1. **Zero Modifications to Frozen Research Baselines:**
   The 10 frozen research modules remain completely pristine and bit-for-bit identical to research checkpoint `f38dd00`:
   - `backend/tickets/`
   - `backend/services/`
   - `backend/graph/`
   - `backend/fusion/`
   - `backend/detection_spec/`
   - `backend/rule_generation/`
   - `backend/rule_validation/`
   - `backend/rule_backend/`
   - `backend/rule_execution/`
   - `backend/rule_evaluation/`

2. **Zero Schema Contamination:**
   The public REST API contracts defined in APP-3 (`/api/v1/tickets`, `/api/v1/cases`, `/api/v1/rules`, `/api/v1/generation-runs`, `/api/v1/system`) remain completely unchanged. No new endpoints, database tables, or schema modifications were introduced.

3. **Strict Separation of Knowledge Preparation vs. Runtime Execution:**
   - Runtime loaders ingest ONLY public, unlabelled CTI evidence (`outputs/retrieval_v1/`, `outputs/canonical_entities.json`) and isolated runtime graph nodes/edges (`outputs/kg_v1_runtime/`).
   - The graph loader verifies the manifest and strictly asserts that zero `EVALUATION_ONLY` edges or evaluation-only node types exist in the runtime graph.
   - Historical evaluation stores, benchmark ground truth, and labelled test events remain physically isolated from the runtime retrieval and graph services.

4. **Anti-Hardcoding & Generalizability Guarantees:**
   - The grounding contract adapter derives telemetry requirements dynamically from observable types and generic ATT&CK tactics without reading indicator values or referencing case IDs (`case_01`, `case_02`, `case_03`).
   - The system was validated against both Case 01 (`case_01_powershell_encoded.json`) and Case 02 (`case_02_scheduled_task.json`).

5. **Fail-Closed Default Semantics:**
   - When `OPENAI_LIVE_ENABLED=false` and no test provider is injected, the workflow safely fails closed at Stage 8 with `LLM_GENERATION_DISABLED`.
   - When required artifacts or adapters are missing, the pipeline halts immediately with explicit error codes (`APPLICATION_INTEGRATION_BLOCKER`, `DETECTION_SPEC_NOT_VERIFIED`).

---

## 3. Package Architecture: `backend.application.integration`

The integration layer resides strictly in `backend/application/integration/` and comprises five cohesive modules:

### 3.1. `RetrievalRuntimeLoader` (`retrieval_runtime_loader.py`)

- **Purpose:** Reconstructs and manages a singleton instance of `HybridRetrievalService` composed from:
  1. `ExactMatchRetriever`: Initialized from `outputs/canonical_entities.json`.
  2. `BM25Retriever`: Initialized from `outputs/retrieval_v1/evidence_catalog_cache.json`.
  3. `DenseRetriever`: Initialized from `outputs/retrieval_v1/dense_cache.npz` and `all-MiniLM-L6-v2`.
- **Offline Optimization:** Automatically enforces `HF_HUB_OFFLINE=1` and `TRANSFORMERS_OFFLINE=1` to eliminate unauthenticated Hugging Face Hub HTTP roundtrips on Windows, ensuring fast sub-second startup.
- **Concurrency & Caching:** Utilizes a re-entrant lock (`threading.RLock`) to guarantee thread-safe lazy singleton instantiation.

### 3.2. `RuntimeGraphLoader` (`runtime_graph_loader.py`)

- **Purpose:** Reconstructs the isolated `RuntimeKnowledgeGraph` directly from:
  1. `outputs/kg_v1_runtime/runtime_nodes.jsonl`
  2. `outputs/kg_v1_runtime/runtime_edges.jsonl`
  3. `outputs/kg_v1_runtime/runtime_manifest.json`
- **Integrity & Anti-Leakage Audit:**
  - Validates SHA-256 checksums of the node and edge files against `runtime_manifest.json`.
  - Audits all edges during reconstruction, raising `ValueError` if any edge has `dataset_type == "EVALUATION_ONLY"` or `relation == "EVALUATED_AGAINST"`.
- **Expansion Service:** Wraps the validated runtime graph in `GraphExpansionService(graph=rt_graph)`.

### 3.3. `GroundingContractAdapter` (`grounding_contract_adapter.py`)

- **Purpose:** Bridges the contract gap between `EvidenceFusionService` (which does not populate telemetry schema requirements) and `DetectionContextAssembler` (which strictly requires `required_fields` and `required_log_sources`).
- **Telemetry Derivation:**
  - Detects process-related indicators/tactics (`process_name`, `command_line`, `binary_path`, `T1059`, `T1053`, etc.) -> assigns `required_fields=["Image", "CommandLine"]`, `required_log_sources=["process_creation"]`.
  - Detects network-related indicators/tactics (`ipv4`, `domain`, `url`, `T1071`, `T1090`, etc.) -> assigns `required_fields=["DestinationIp", "DestinationPort"]`, `required_log_sources=["network_connection"]`.
- **Anti-Hardcoding Guarantee:** Strictly prohibited from inspecting indicator string values or hardcoding specific executable names.

### 3.4. `LLMRuntimeFactory` (`llm_runtime_factory.py`)

- **Purpose:** Manages the creation of the LLM provider for Stage 8 (`DRAFT_GENERATED`).
- **Safety Control:**
  - Evaluates `OPENAI_LIVE_ENABLED`. If false or missing, returns `None`, allowing the pipeline to fail closed honestly with `LLM_GENERATION_DISABLED`.
  - If `OPENAI_LIVE_ENABLED=true`, runs preflight checks verifying `OPENAI_API_KEY` and `OPENAI_MODEL` before instantiating `OpenAIResponsesProvider`.
  - Supports dependency injection of test providers (`ControlledTestLLMProvider`) for deterministic integration testing.

### 3.5. `ResearchRuntimeFactory` (`research_runtime_factory.py`)

- **Purpose:** The root factory and lifecycle controller for Phase APP-3.6A.
- **Runtime Container:** Returns a `ResearchRuntimeContainer` holding:
  - `retriever: HybridRetrievalService`
  - `graph_service: GraphExpansionService`
  - `grounding_adapter: GroundingContractAdapter`
  - `llm_provider: Optional[LLMProvider]`
- **Activation Switch:** Controlled by the `RESEARCH_RUNTIME_ENABLED` environment variable (default = false, explicit opt-in required: `RESEARCH_RUNTIME_ENABLED=true`). When false or unconfigured, the factory returns an empty container, ensuring fail-closed and backwards-compatible fallback.

---

## 4. Application Dependency Injection

The integration layer was cleanly wired into the FastAPI application via:

1. **`backend/api/dependencies.py`:**
   `get_generation_workflow(db)` checks `ResearchRuntimeFactory.is_enabled()`. When enabled, it acquires the cached research runtime container and injects its `retriever`, `graph_service`, `grounding_adapter`, and `llm_provider` directly into `GenerationWorkflowService`.

2. **`backend/api/routes/system.py`:**
   `get_capabilities()` performs non-network readiness probing:
   - When disabled or unconfigured: components report `"NOT_CONFIGURED"`.
   - When enabled and runtime artifacts initialize successfully: `retrieval`, `knowledge_graph`, and `grounding_adapter` report `"AVAILABLE"`.
   - `llm_drafting` reports `"AVAILABLE"` only when `OPENAI_LIVE_ENABLED=true` and required local configuration (`OPENAI_API_KEY`, `OPENAI_MODEL`) is present; otherwise `"NOT_CONFIGURED"` or `"DISABLED"`.
   - `live_generation.status` remains `"LIMITED"` unless all production dependencies are `"AVAILABLE"`.

---

## 5. Verification and Test Evidence

Phase APP-3.6A was verified across four comprehensive testing tiers:

### 5.1. Unit Integration Suite (`tests/integration/`) — 32/32 Passed
- `test_retrieval_runtime_loader.py` (3 tests): Loads authentic CTI catalog, dense cache, entity dictionary, executes hybrid search, and verifies thread-safe singleton caching.
- `test_runtime_graph_loader.py` (5 tests): Loads runtime graph, verifies manifest SHA-256 digests, executes multi-hop graph expansion, and proves fail-closed rejection of `EVALUATION_ONLY` edges.
- `test_grounding_contract_adapter.py` (6 tests): Proves dynamic schema derivation, case-ID independence, network and process telemetry grounding, empty field isolation for unrecognized inputs, and workflow fail-closed gating.
- `test_llm_runtime_factory.py` (5 tests): Verifies fail-closed disabled defaults, preflight environment validation, probe readiness, and provider injection.
- `test_system_capabilities_readiness.py` (7 tests): Proves non-network capability probing across disabled, missing artifact, unconfigured LLM, fully available states, and `live_generation` limited preservation.
- `test_live_research_case_01.py` (1 test): Full end-to-end traversal of a new non-authoritative ticket (`TICKET-LIVE-INTEGRATION-001`) from synthetic JSON event through all 12 stages to `RULE_READY`.
- `test_live_research_fail_closed.py` (4 tests): Verifies fail-closed behavior on missing LLM, missing grounding adapter, invalid/hallucinated draft spec, and verifies approved `FLAT_RETRIEVAL_NO_KG` fallback when graph service is omitted.
- `test_live_case_02_smoke.py` (1 test): Proves generalization on `case_02_scheduled_task.json` through ST-1, ST-2, Hybrid Retrieval, and KG Expansion.

### 5.2. Simulator Suite (`tests/app/`) — 19/19 Passed
All local security event simulator and adapter tests continue to pass with 0 regressions.

### 5.3. Public API Suite (`tests/api/`) — 50/50 Passed
All REST API endpoint tests, authoritative case projections, and boundary claim checks pass.

### 5.4. Core Research Regression Suite (`tests/test_*.py`) — 630/630 Passed
Full backward compatibility confirmed with 630 passed tests in 114 seconds.

---

## 6. Freeze Audit Summary

```
======================================================================
PHASE APP-3.6A FREEZE AUDIT SUMMARY
======================================================================
Research Baseline:           f38dd00
APP-2 Baseline:              2ff3ad7
APP-3 API Baseline:          Frozen REST Contract
APP-3.5 Simulator Baseline:  Frozen Event Adapter
Frozen Modules Modified:     0 (backend/tickets through rule_evaluation)
Public API Schemas Modified: 0
Regression Failures:         0 (630/630 core + 50 API + 19 app + 32 integration)
Production DB Contamination: False (data/app.db does not exist)
VERDICT:                     APP-3.6A READY FOR FREEZE
======================================================================
```

