# APP-2 — Persistence and Application Orchestration

## 1. Objective

Phase APP-2 operationalized the approved APP-1 architectural design into a fully tested, synchronous application persistence and orchestration engine.

Specifically, APP-2 implemented:
- A synchronous SQLite database schema managed via SQLAlchemy 2.0 ORM across 10 relational tables.
- A clean repository abstraction layer encapsulating all data-access operations.
- Pydantic Data Transfer Objects (DTOs) decoupling database models from application consumers.
- An authoritative seed loader projecting frozen research artifacts into SQLite with cryptographic fidelity.
- Three independent orchestration services for the Generation, Replay, and Evaluation lifecycles.
- Deterministic verification hard gates and fail-closed error handling.

---

## 2. Base Checkpoints

- **Research Baseline Commit**: `f38dd00` (`feat(rule-5): freeze experimental rule evaluation baseline`)
- **APP-2 Frozen Checkpoint**: `2ff3ad7` (`feat(app-2): freeze persistence and orchestration baseline`)
- **Regression Test Baseline**: **630 passing tests** (586 frozen research tests + 44 application persistence/orchestration tests).

---

## 3. New Application Packages

APP-2 introduced two primary packages within `backend/`:

### 1. `backend/persistence/`
Responsible for data modeling, database initialization, and SQL query encapsulation:
- `database.py`: SQLAlchemy database engine initialization, `SessionLocal` factory, and declarative `Base`.
- `models.py`: Declarative ORM models for all 10 relational entities with strict foreign key constraints and UTC timestamp defaults.
- `repositories/`: Repository classes encapsulating querying, merging, and stage transitions (`SecurityTicketRepository`, `GenerationRunRepository`, `SigmaRuleRepository`, `ValidationRunRepository`, `TranslationRunRepository`, `ReplayRunRepository`, `EvaluationRunRepository`).

### 2. `backend/application/`
Responsible for workflow orchestration, data transfer, and frozen artifact projection:
- `dto/`: Pydantic models for tickets, generation runs, steps, evidence snapshots, detection specifications, rules, validations, translations, replays, and evaluations.
- `seed/authoritative_seed_loader.py`: Deterministic projection service mapping frozen research artifacts from `outputs/` into relational database records.
- `services/`: Core application workflow services:
  - `generation_workflow_service.py`: 12-stage generation state machine with fail-closed validation gates.
  - `replay_workflow_service.py`: Telemetry replay executor enforcing `UNKNOWN` alert classifications.
  - `evaluation_workflow_service.py`: Benchmark evaluator enforcing strict rule identity checks and fail-closed ground-truth availability.

---

## 4. Database Architecture

APP-2 implements 10 relational tables in SQLite. All primary and foreign keys use canonical 36-character UUID strings (`String(36)`), and timestamps are stored as timezone-aware UTC datetime objects.

```mermaid
erDiagram
    SECURITY_TICKETS ||--o{ GENERATION_RUNS : "initiates"
    GENERATION_RUNS ||--o{ GENERATION_STEPS : "contains"
    GENERATION_RUNS ||--o| EVIDENCE_SNAPSHOTS : "snapshots"
    GENERATION_RUNS ||--o| DETECTION_SPECIFICATIONS : "produces"
    GENERATION_RUNS ||--o{ SIGMA_RULES : "compiles"
    DETECTION_SPECIFICATIONS ||--o{ SIGMA_RULES : "grounds"
    SIGMA_RULES ||--o{ VALIDATION_RUNS : "validates"
    SIGMA_RULES ||--o{ TRANSLATION_RUNS : "translates"
    SIGMA_RULES ||--o{ REPLAY_RUNS : "replays"
    SIGMA_RULES ||--o{ EVALUATION_RUNS : "evaluates"
```

### Table 1: `security_tickets`
- **Purpose**: Persists raw input intelligence reports, analyst tickets, and ST-1 ingestion metadata.
- **Key Columns**: `id` (PK, UUID), `ticket_id` (Unique, business ID), `title`, `severity`, `status` (`INGESTED`, `ENRICHED`), `raw_content` (Text), `raw_hash` (SHA-256 of raw content), `observables` (JSON list), `quality_gate_result` (JSON dict), `created_at`, `updated_at`.
- **Provenance Role**: Root ancestor of all downstream generation runs.

### Table 2: `generation_runs`
- **Purpose**: Tracks execution runs of the detection generation workflow.
- **Key Columns**: `id` (PK, UUID), `ticket_id` (FK to `security_tickets.id`), `mode` (`FROZEN_DEMO`, `LIVE_GENERATION`), `status` (`RUNNING`, `COMPLETED`, `FAILED`), `current_stage` (e.g., `RULE_READY`), `research_checkpoint` (e.g., `f38dd00`), `authoritative_case_id` (nullable), `generation_architecture` (`FROZEN_DEMO`, `KG_ASSISTED`, `FLAT_RETRIEVAL_NO_KG`), `error_code`, `safe_error_message`, `internal_debug_trace`, `started_at`, `completed_at`.
- **Provenance Role**: Central lifecycle record binding the input ticket to its intermediate steps and resulting rule.

### Table 3: `generation_steps`
- **Purpose**: Fine-grained audit trail of the 12 generation stages.
- **Key Columns**: `id` (PK, UUID), `generation_run_id` (FK to `generation_runs.id`), `stage_name`, `step_order` (1–12), `status` (`SUCCESS`, `FAILED`, `SKIPPED`, `NOT_AVAILABLE`), `execution_mode` (`EXECUTED`, `IMPORTED_FROZEN`, `NOT_AVAILABLE`, `SKIPPED`), `duration_ms` (nullable integer), `source_artifact_path` (relative POSIX path), `source_artifact_sha256`, `step_metadata` (JSON dict), `created_at`.
- **Provenance Role**: Cryptographic verification trail linking each stage to its disk artifact and execution duration.

### Table 4: `evidence_snapshots`
- **Purpose**: Stores pointers and summary statistics for retrieved, graph-expanded, and fused evidence.
- **Key Columns**: `id` (PK, UUID), `generation_run_id` (FK to `generation_runs.id`, Unique), `retrieval_artifact_path`, `retrieval_sha256`, `kg_artifact_path`, `kg_sha256`, `fusion_artifact_path`, `fusion_sha256`, `bundle_id`, `summary_json` (JSON dict detailing `kg_mode`, candidate counts, top evidence IDs), `created_at`.
- **Provenance Role**: Isolates large research graph assets from the relational database while recording factual evidence summaries.

### Table 5: `detection_specifications`
- **Purpose**: Stores the authoritative, validated intermediate detection specification (RULE-1 intermediate).
- **Key Columns**: `id` (PK, UUID), `generation_run_id` (FK to `generation_runs.id`, Unique), `title`, `validation_status` (`VERIFIED`), `validated_confidence` (Float), `attack_techniques` (JSON list), `log_source` (JSON dict), `selection_conditions` (JSON list), `filters` (JSON list), `condition` (String), `spec_hash` (SHA-256 of canonical spec), `generated_at`.
- **Provenance Role**: Represents the conformance-validated artifacts and authoritative foundation for deterministic Sigma compilation.

### Table 6: `sigma_rules`
- **Purpose**: Immutable, append-only detection rule repository.
- **Key Columns**: `id` (PK, UUID), `logical_rule_id` (Indexed), `version` (Integer, default 1), `generation_run_id` (FK to `generation_runs.id`, nullable), `detection_specification_id` (FK to `detection_specifications.id`, nullable), `title`, `level` (`critical`, `high`, `medium`, `low`), `sigma_yaml` (Text), `manifest` (JSON dict), `artifact_path`, `artifact_sha256`, `authoritative_case_id` (nullable), `status` (`ACTIVE`, `INVALID`), `created_at`.
- **Constraints**: `UniqueConstraint("logical_rule_id", "version")`.
- **Provenance Role**: Immutable target detection artifact.

### Table 7: `validation_runs`
- **Purpose**: Persists external Sigma conformance validation records (RULE-2).
- **Key Columns**: `id` (PK, UUID), `rule_id` (FK to `sigma_rules.id`), `conformance_status` (`CONFORMANCE_VERIFIED`, `CONFORMANCE_FAILED`), `pysigma_valid` (Boolean), `schema_valid` (Boolean), `issues` (JSON list of warnings/errors), `evaluated_at`.
- **Provenance Role**: Records independent pySigma and official JSON Schema conformance gates.

### Table 8: `translation_runs`
- **Purpose**: Persists backend query translation and schema compatibility results (RULE-3).
- **Key Columns**: `id` (PK, UUID), `rule_id` (FK to `sigma_rules.id`), `target_backend` (`splunk`), `pipeline` (`sysmon`), `conversion_status` (`SUCCESS`, `FAILED`), `query_text` (Text), `field_compatibility` (JSON dict), `pipeline_field_compatibility` (JSON dict), `error_message`, `translated_at`.
- **Provenance Role**: Records optional downstream SIEM query compilation.

### Table 9: `replay_runs`
- **Purpose**: Persists telemetry replay executions and raw alert captures (RULE-4).
- **Key Columns**: `id` (PK, UUID), `rule_id` (FK to `sigma_rules.id`), `replay_status` (`PASS`, `NO_MATCH`, `TOOL_ERROR`), `telemetry_source` (e.g., `deviceprocessevents.jsonl`), `events_evaluated` (Integer), `match_count` (Integer), `execution_error_count` (Integer), `raw_matches` (JSON list of alert matches with `alert_classification = "UNKNOWN"`), `executed_at`.
- **Provenance Role**: Empirical verification audit trail against raw telemetry.

### Table 10: `evaluation_runs`
- **Purpose**: Persists scientific benchmark evaluations against ground truth (RULE-5).
- **Key Columns**: `id` (PK, UUID), `rule_id` (FK to `sigma_rules.id`), `evaluation_status` (`EVALUATED`, `PARTIALLY_EVALUATED`, `GROUND_TRUTH_UNAVAILABLE`), `ground_truth_status` (`AVAILABLE`, `GROUND_TRUTH_UNAVAILABLE`), `benchmark_type` (`CONTROLLED_PROCEDURE_DERIVED`, `NONE`), `leakage_status` (`CLEAN`, `UNRESOLVED`, `LEAKAGE_CONFIRMED`), `tp`, `fp`, `tn`, `fn`, `precision`, `recall`, `f1_score`, `false_positive_rate`, `evidence_card_json` (JSON dict), `evaluated_at`.
- **Provenance Role**: Records scientific confusion matrices and leakage audit states.

---

## 5. Repository Layer

APP-2 strictly enforces the repository pattern. Application services never directly construct raw SQL strings or ad-hoc query filters where dedicated repositories exist:

| Repository Class | Target Entity | Key Methods Implemented |
|:---|:---|:---|
| `SecurityTicketRepository` | `SecurityTicketRecord` | `save()`, `get_by_id()`, `get_by_ticket_id()`, `list_tickets()`, `count()` |
| `GenerationRunRepository` | `GenerationRunRecord` | `save()`, `get_by_id()`, `get_by_authoritative_case_id()`, `list_runs()`, `add_step()`, `get_steps()`, `save_evidence_snapshot()`, `get_evidence_snapshot()`, `save_detection_spec()`, `get_detection_spec()`, `transition_stage()`, `count()` |
| `SigmaRuleRepository` | `SigmaRuleRecord` | `save()`, `get_by_id()`, `get_by_logical_id_and_version()`, `get_latest_by_logical_id()`, `list_rules()`, `list_versions()`, `count()` |
| `ValidationRunRepository` | `ValidationRunRecord` | `save()`, `get_by_id()`, `get_by_rule_id()`, `list_by_rule_id()` |
| `TranslationRunRepository` | `TranslationRunRecord` | `save()`, `get_by_id()`, `list_by_rule_id()` |
| `ReplayRunRepository` | `ReplayRunRecord` | `save()`, `get_by_id()`, `list_by_rule_id()`, `list_all()` |
| `EvaluationRunRepository` | `EvaluationRunRecord` | `save()`, `get_by_id()`, `list_by_rule_id()`, `list_all()` |

---

## 6. DTO Layer

APP-2 maintains a strict separation:
$$\text{SQLAlchemy ORM Records} \neq \text{Application DTOs} \neq \text{Future API Schemas}$$

### Why This Separation Matters
1. **Thread and Session Safety**: ORM instances are bound to a live SQLAlchemy `Session`. Detached instances risk `DetachedInstanceError` when accessed outside a session context. Pydantic DTOs are plain Python data structures that safely serialize across boundaries.
2. **Security & Sanitization**: Internal database columns such as `internal_debug_trace` or absolute filesystem paths must never leak to API consumers. DTOs act as a sanitization firewall.
3. **Decoupled Evolution**: The relational schema can undergo normalization or indexing changes without breaking the contract expected by application callers or API endpoints.

---

## 7. Authoritative Seed Loader

The `AuthoritativeSeedLoader` (`backend/application/seed/authoritative_seed_loader.py`) is responsible for deterministically populating the SQLite database with the three representative thesis benchmark cases:

1. `case_01_powershell_encoded` (`LR-WIN-PS-001`, `TICKET-LLM-001`): Suspicious Encoded PowerShell Execution (Severity: `HIGH`).
2. `case_02_scheduled_task` (`LR-WIN-SCHTASKS-002`, `TICKET-ST2-002`): Scheduled Task Creation via Schtasks (Severity: `MEDIUM`).
3. `case_03_c2_network_connection` (`LR-NET-C2-003`, `TICKET-DS-003`): Suspicious Outbound Network Connection to C2 IP (Severity: `HIGH`).

### Seed Loader Characteristics
- **Deterministic UUIDs**: Primary keys are derived deterministically using `uuid.uuid5(uuid.NAMESPACE_URL, f"thesis.seed.{case_id}.{entity_name}")`. Running the seed loader multiple times produces identical primary keys.
- **Strict Idempotency**: Existing entities are queried before insertion. Calling `seed_all()` repeatedly results in zero duplicated tickets, runs, or rules.
- **Genuine Cryptographic Verification**: Computes real SHA-256 digests from existing disk artifacts (`sigma_rule.yml`, `external_validation.json`, `detection_specification.json`, `splunk_translation.json`).
- **Disk Remains Authoritative**: The relational database serves as an indexed projection of `outputs/`. The file-backed artifacts remain the ground-truth research assets.
- **Honest Unpersisted Stages**: In the historical research baseline, standalone JSON files for raw retrieval and fusion were not saved for example cases. The seed loader stamps `RETRIEVAL_COMPLETED`, `KG_COMPLETED`, `FUSION_COMPLETED`, `CONTEXT_BUILT`, and `DRAFT_GENERATED` as `status = NOT_AVAILABLE`, `execution_mode = NOT_AVAILABLE`, and `duration_ms = null`.

---

## 8. GenerationWorkflowService

`GenerationWorkflowService` implements a strict 12-stage sequential state machine:

```
[1. CREATED] ──► [2. TICKET_INGESTED] ──► [3. ENRICHMENT_COMPLETED]
                                                  │
[6. FUSION_COMPLETED] ◄── [5. KG_COMPLETED] ◄── [4. RETRIEVAL_COMPLETED]
        │
        ▼
[7. CONTEXT_BUILT] ──► [8. DRAFT_GENERATED] ──► [9. SPEC_VERIFIED]
                                                        │
[12. RULE_READY] ◄── [11. RULE_VALIDATED] ◄── [10. RULE_COMPILED]
```

### Stage-by-Stage Breakdown

| Stage | Name | What Executes | Data Produced | Failure Mode & Error Code |
|:---:|:---|:---|:---|:---|
| **1** | `CREATED` | Run record creation; architecture mode resolution. | Run initialized in database. | N/A (Lifecycle marker; `duration_ms = null`). |
| **2** | `TICKET_INGESTED` | ST-1 `TicketIngestionService.ingest()`. | `NormalizedSecurityTicket` with observables. | Malformed input ticket. |
| **3** | `ENRICHMENT_COMPLETED` | ST-2 `TicketEnrichmentService.enrich()`. | Grounded evidence, entities, MITRE techniques. | Enrichment pipeline failure. |
| **4** | `RETRIEVAL_COMPLETED` | Injected `retriever.retrieve()`. | List of retrieved evidence items. | Retriever is None → `APPLICATION_INTEGRATION_BLOCKER` (`safe_error_msg: "Runtime retrieval pipeline cannot be executed for live tickets without modifying frozen research modules."`). Exception → `RETRIEVAL_EXECUTION_FAILED`. |
| **5** | `KG_COMPLETED` | Injected `graph_service.expand()`. | Graph candidates, traversed edges, paths. | Incompatible output → `APPLICATION_INTEGRATION_BLOCKER` (`safe_error_msg: "Runtime Knowledge Graph output cannot be integrated with evidence fusion."`). Exception → `KG_EXECUTION_FAILED`. If no KG service → `NOT_AVAILABLE`. |
| **6** | `FUSION_COMPLETED` | Frozen `EvidenceFusionService.fuse()`. | `EvidenceBundle` with supporting evidence. | Fusion failure/exception → `FUSION_EXECUTION_FAILED` (`safe_error_msg: "Evidence fusion failed."`). |
| **7** | `CONTEXT_BUILT` | Context assembly & field grounding check. | Grounded context; logsource resolution. | Grounding adapter missing → `APPLICATION_INTEGRATION_BLOCKER` (`safe_error_msg: "Authoritative runtime grounding contract is not available for this ticket."`). Exception → `CONTEXT_ASSEMBLY_FAILED`. |
| **8** | `DRAFT_GENERATED` | `DetectionSpecificationService.generate_specification()`. | `LLMDetectionSpecificationDraft` proposal. | LLM disabled → `LLM_GENERATION_DISABLED` (`safe_error_msg: "LLM draft generation is disabled (OPENAI_LIVE_ENABLED=false). Set OPENAI_LIVE_ENABLED=true or provide a valid LLM provider."`). Exception or null draft → `LLM_DRAFT_FAILED`. |
| **9** | `SPEC_VERIFIED` | `DetectionSpecValidator.validate()` **(Hard Gate 1)**. | Validation status, messages, confidence. | Validation failure → `DETECTION_SPEC_NOT_VERIFIED` (`safe_error_msg: "Detection specification did not pass deterministic verification."`). Run aborted closed; no rule compiled. |
| **10** | `RULE_COMPILED` | `DeterministicSigmaCompiler.compile()`. | Compiled Sigma YAML and compilation manifest. | Compilation error → `COMPILATION_FAILED` (`safe_error_msg: "Sigma rule compilation failed."`). |
| **11** | `RULE_VALIDATED` | `ExternalSigmaValidator.validate_yaml()` **(Hard Gate 2)**. | pySigma parse status, JSON schema status, issues. | Validation FAIL → `SIGMA_CONFORMANCE_FAILED` (`safe_error_msg: "Generated Sigma rule failed external conformance validation."`). Rule marked `INVALID`; run aborted closed. |
| **12** | `RULE_READY` | Rule status set to `ACTIVE`; run marked `COMPLETED`. | Conformance-validated Sigma rule. | N/A (Lifecycle marker; `duration_ms = null`). Optional Splunk translation executed downstream. |

---

## 9. Retrieval Integration

In `LIVE_GENERATION`, `GenerationWorkflowService` requires an injected runtime retriever (`self.retriever`):
- If `retriever is None`, the pipeline **fails closed immediately** at Stage 4 with error code **`APPLICATION_INTEGRATION_BLOCKER`** and message:
  `"Runtime retrieval pipeline cannot be executed for live tickets without modifying frozen research modules."`
- **Honesty Policy**: APP-2 does not fabricate a mock retriever or claim a default production retriever exists.

---

## 10. KG Integration

When a Knowledge Graph service is provided:
- The service executes `graph_service.expand(...)`.
- Actual graph outputs are passed directly into `EvidenceFusionService.fuse()`:
  - `discovered_evidence_ids`
  - `path_explanations`
  - `traversed_edges`
  - `method_d_candidates`
  - `runtime_graph`
  - `evidence_catalog`
- The generation run is stamped with `generation_architecture = "KG_ASSISTED"`.
- If no graph service is provided, the pipeline executes in `FLAT_RETRIEVAL_NO_KG` mode. Stage 5 (`KG_COMPLETED`) is honestly recorded with `status = NOT_AVAILABLE`, `execution_mode = NOT_AVAILABLE`, and `duration_ms = null`.
- If the graph service outputs an incompatible structure that cannot be adapted to evidence fusion, the workflow fails closed with `APPLICATION_INTEGRATION_BLOCKER` and `reason = RUNTIME_KG_FUSION_ADAPTER_NOT_AVAILABLE`.

---

## 11. Evidence Fusion

APP-2 delegates all evidence combination directly to the frozen research class `EvidenceFusionService`:
- Application code **never synthesizes** `FusedEvidenceItem` objects.
- Application code **never manufactures artificial fusion scores** or confidence metrics.
- The resulting `EvidenceBundle` is persisted in the database as an `EvidenceSnapshotRecord` containing factual candidate counts, top evidence IDs, and execution modes.

---

## 12. Grounding Boundary

When an evidence bundle lacks explicit logsource or required field specifications, a `GroundingAdapter` is required to ground observables into telemetry fields:
- If required and unavailable, the workflow fails closed at Stage 7 (`CONTEXT_BUILT`) with `APPLICATION_INTEGRATION_BLOCKER` and message:
  `"Authoritative runtime grounding contract is not available for this ticket."`
- **Integrity Rule**: The application layer strictly refuses to invent ad-hoc hardcoded field mappings (e.g., guessing that `ipv4` maps to `DestinationIp` or `CommandLine`).
- **Integrity Rule**: The application layer strictly refuses to invent ad-hoc hardcoded field mappings (e.g., guessing that `ipv4` maps to `DestinationIp` or `CommandLine`).

---

## 13. DetectionSpecification Hard Gate

Stage 9 enforces **Hard Gate 1**:
- An `LLMDetectionSpecificationDraft` must be verified by `DetectionSpecValidator`.
- If the validator returns anything other than `ValidationStatus.VERIFIED` (e.g., `NEEDS_REVISION` due to low model confidence or ungrounded fields):
  - Stage 9 is recorded as `status = FAILED`.
  - Downstream stages 10, 11, and 12 are recorded as `status = SKIPPED`.
  - Run fails closed with error code `DETECTION_SPEC_NOT_VERIFIED`.
  - **Zero Sigma compilation** is executed.
  - **Zero authoritative DetectionSpecificationRecord** is persisted.

---

## 14. Sigma Conformance Hard Gate

Stage 11 enforces **Hard Gate 2**:
- The compiled Sigma YAML is independently validated by `ExternalSigmaValidator`.
- Both pySigma AST parsing and official Sigma JSON Schema validation must pass (`overall_status == PASS`).
- If validation fails:
  - Stage 11 is recorded as `status = FAILED`.
  - Stage 12 (`RULE_READY`) is recorded as `status = SKIPPED`.
  - The persisted `SigmaRuleRecord` is stamped with `status = "INVALID"`.
  - The run fails closed with error code `SIGMA_CONFORMANCE_FAILED`.

---

## 15. RULE_READY Semantics

In APP-2, `RULE_READY` strictly signifies:
$$\text{RULE\_READY} \iff \text{Deterministic Compilation Succeeded} \land \text{External Conformance Validation Passed}$$

- Vendor backend translation (RULE-3) is a downstream optional verification step.
- In `AuthoritativeSeedLoader`, the `RULE_READY` step's source artifact path points to:
  `outputs/rule_validation/cases/{case_id}/external_validation.json`
  *(NOT `splunk_translation.json`)*.
- The step metadata explicitly records: `"Rule readiness verified by external Sigma conformance validation"`.

---

## 16. Translation Workflow

Backend translation runs are tracked independently in `translation_runs`:
- Executed by `SplunkBackendAdapter.translate(comp_res.yaml_rule, pipeline_name="sysmon")`.
- Records target backend (`splunk`), processing pipeline (`sysmon`), conversion status (`SUCCESS` or `FAILED`), and generated query text.
- Translating or failing to translate into Splunk does not alter the fact that a rule has reached `RULE_READY`.

---

## 17. ReplayWorkflowService

The `ReplayWorkflowService` (`backend/application/services/replay_workflow_service.py`) executes compiled Sigma rules against telemetry:
- **Case 01 (`LR-WIN-PS-001`)**: Replay evaluates against process creation telemetry; returns `NO_MATCH` with 0 execution errors (clean negative baseline).
- **Case 02 (`LR-WIN-SCHTASKS-002`)**: Replay evaluates against process creation telemetry; returns `PASS` with 17 raw matches and 0 execution errors.
  - **Crucial Invariant**: All 17 raw alert matches are serialized with `alert_classification = "UNKNOWN"`. They are raw telemetry triggers, **not** confirmed True Positives or False Positives.
- **Case 03 (`LR-NET-C2-003`)**: Replay against missing empirical network telemetry cleanly returns `TOOL_ERROR` with `execution_error_count = 1`.

---

## 18. EvaluationWorkflowService

The `EvaluationWorkflowService` (`backend/application/services/evaluation_workflow_service.py`) coordinates experimental evaluation against the controlled benchmark:

### Authoritative Frozen Benchmark Metrics
- **Case 01 (`LR-WIN-PS-001`)**: $TP=3, FP=0, TN=3, FN=0 \implies \text{Precision}=1.0, \text{Recall}=1.0, F_1=1.0$ (Status: `EVALUATED`, ground truth `AVAILABLE`).
- **Case 02 (`LR-WIN-SCHTASKS-002`)**: $TP=2, FP=1, TN=2, FN=0 \implies \text{Precision}=0.6667, \text{Recall}=1.0, F_1=0.8000, \text{FPR}=0.3333$ (Status: `EVALUATED`, ground truth `AVAILABLE`).
- **Case 03 (`LR-NET-C2-003`)**: $TP=2, FP=0, TN=2, FN=0 \implies \text{Precision}=1.0, \text{Recall}=1.0, F_1=1.0, \text{FPR}=0.0$ (Status: `PARTIALLY_EVALUATED`, ground truth `AVAILABLE`).
  - *Note on Empirical Limitation*: Empirical replay telemetry for Case 03 is unavailable in local fixtures (producing replay `TOOL_ERROR`). This feasibility limitation does NOT invalidate the controlled procedure-derived benchmark.
- **Overall Macro Averages**:
  - Macro Precision: $\mathbf{0.8889}$
  - Macro Recall: $\mathbf{1.0000}$
  - Macro $F_1$: $\mathbf{0.9333}$
  - Macro False Positive Rate: $\mathbf{0.1111}$
  - Benchmark Leakage Status: **`UNRESOLVED`**
  - Scientific Verdict: **`PASS WITH PARTIAL EVALUATION`**

**Scientific Scope**: These metrics reflect a controlled procedure-derived benchmark of 15 event-rule pairs. They are not enterprise production claims.

---

## 19. Benchmark Safety

To prevent scientific leakage or unwarranted claims, `EvaluationWorkflowService` enforces rigorous benchmark safety:
- **No Fuzzy Matching**: Rules cannot claim benchmark membership based on title keywords (e.g., a rule with "powershell" in its title cannot evaluate against Case 01).
- **Identity Invariant**: The rule must match the exact `logical_rule_id` AND possess an authentic `authoritative_case_id` stamped during authoritative seeding.
- **Factual Status Set for `evaluation_status`**:
  - `EVALUATED`: Rule evaluated against full procedure-derived ground-truth benchmark (Cases 01 and 02).
  - `PARTIALLY_EVALUATED`: Rule evaluated against controlled procedure-derived benchmark with ground truth `AVAILABLE`, but partial empirical replay feasibility due to environment limitations (Case 03).
  - `GROUND_TRUTH_UNAVAILABLE`: Custom rule lacking authentic benchmark provenance; fails closed with `null` metrics.
- **Critical Distinction**: `Replay TOOL_ERROR != Ground Truth Unavailable`. Telemetry replay assesses empirical execution feasibility against raw event streams; scientific evaluation assesses detection predicates against labeled procedural events. A tool failure during replay does not imply benchmark ground truth is absent.
- **Custom Rule Policy**: Any rule lacking authentic benchmark provenance fails closed with:
  - `evaluation_status = GROUND_TRUTH_UNAVAILABLE`
  - `ground_truth_status = GROUND_TRUTH_UNAVAILABLE`
  - Confusion matrix ($TP, FP, TN, FN$) and metrics ($P, R, F_1, FPR$) = `null` (never 0.0)
  - `leakage_status = UNRESOLVED`

---

## 20. Error Persistence

Error states are captured with dual visibility:
- `safe_error_message`: Sanitized, user-facing explanation stripped of local absolute filesystem paths.
- `internal_debug_trace`: Detailed exception traces for internal debugging.
- **Public API Rule**: Public DTOs and API responses expose `safe_error_message` and `error_code`, but **never** expose `internal_debug_trace`.

---

## 21. Lifecycle Timing

APP-2 adheres strictly to honest timing:
- **Lifecycle State Markers (`CREATED`, `RULE_READY`)**: Recorded with `duration_ms = null`. Stamping artificial durations (e.g., `duration_ms = 1`) was audited and eliminated.
- **Computational Stages**: Measured with wall-clock precision via `time.perf_counter()`.
- **Frozen Historical Stages**: Recorded with `duration_ms = null` to reflect that historical per-stage execution times were not measured standalone.

---

## 22. Test Coverage

The complete test suite verifies APP-2 without regression:
- **Total Test Count**: **630 passed tests**
- **Frozen Research Suite**: 586 passed tests
- **APP-2 Test Suite**: 44 passed tests:
  - `tests/test_persistence_models.py` (12 tests): Verifies ORM mapping, UUID generation, foreign keys, cascade rules, and uniqueness constraints.
  - `tests/test_authoritative_seed_loader.py` (10 tests): Verifies idempotent seeding, deterministic UUIDs, SHA-256 verification, and benchmark metrics.
  - `tests/test_application_workflows.py` (22 tests): Verifies fail-closed integration blockers, hard gates, KG-to-Fusion dataflow, replay UNKNOWN alerts, and benchmark safety.

---

## 23. Known Runtime Integration Limitations

| Subsystem | Live Execution Requirement | Frozen Demo Alternative |
|:---|:---|:---|
| **Retrieval** | Requires an injected runtime retriever adapter. | Fully available via pre-compiled authoritative artifacts. |
| **Grounding** | Requires an injected grounding adapter if fields are missing. | Fully available via verified detection specification. |
| **LLM Drafting** | Requires `OPENAI_LIVE_ENABLED=true` or an injected provider. | Fully available without live LLM calls or API tokens. |
| **Knowledge Graph** | Optional; falls back honestly to `FLAT_RETRIEVAL_NO_KG`. | Fully available via historical case projection. |

---

## 24. Files Added

### Core Persistence & Application Code
- `backend/persistence/__init__.py`
- `backend/persistence/database.py`
- `backend/persistence/models.py`
- `backend/persistence/repositories/__init__.py`
- `backend/persistence/repositories/ticket_repo.py`
- `backend/persistence/repositories/generation_run_repo.py`
- `backend/persistence/repositories/sigma_rule_repo.py`
- `backend/persistence/repositories/validation_run_repo.py`
- `backend/persistence/repositories/translation_run_repo.py`
- `backend/persistence/repositories/replay_run_repo.py`
- `backend/persistence/repositories/evaluation_run_repo.py`
- `backend/application/__init__.py`
- `backend/application/dto/__init__.py`
- `backend/application/dto/ticket_dto.py`
- `backend/application/dto/generation_dto.py`
- `backend/application/dto/rule_dto.py`
- `backend/application/dto/replay_dto.py`
- `backend/application/dto/evaluation_dto.py`
- `backend/application/seed/__init__.py`
- `backend/application/seed/authoritative_seed_loader.py`
- `backend/application/services/__init__.py`
- `backend/application/services/generation_workflow_service.py`
- `backend/application/services/replay_workflow_service.py`
- `backend/application/services/evaluation_workflow_service.py`

### Test Suite
- `tests/test_persistence_models.py`
- `tests/test_authoritative_seed_loader.py`
- `tests/test_application_workflows.py`

---

## 25. Freeze Status

- **APP-2 Checkpoint**: `2ff3ad7`
- **Freeze Verdict**: **FROZEN**
- All 44 application tests pass; all 586 research tests pass. Path-scoped research freeze audit: No modifications to frozen research module paths relative to `f38dd00`. APP-2 application changes are intentionally present between `f38dd00` and `2ff3ad7`. APP-2 is sealed and serves as the persistence baseline for APP-3.

