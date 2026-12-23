# Generation API

## 1. Responsibility
The Generation domain owns the end-to-end orchestration of the 12-stage detection rule generation pipeline starting from an ingested security ticket and resulting in a validated, compiled Sigma rule.

## 2. Non-Responsibilities
- Does not own ticket ingestion (delegated to Tickets domain).
- Does not own telemetry replay (delegated to Replay domain).
- Does not own benchmark confusion matrix evaluation (delegated to Evaluation domain).

## 3. APP-2 Dependencies
- `GenerationWorkflowService` (`backend/application/services/generation_workflow_service.py`).
- `GenerationRunRepository` (`backend/persistence/repositories/generation_run_repo.py`).
- `SecurityTicketRepository` (`backend/persistence/repositories/ticket_repo.py`).
- `SigmaRuleRepository` (`backend/persistence/repositories/sigma_rule_repo.py`).

## 4. Endpoint Inventory

| Method | Path | Purpose | State-Changing? |
|:---:|:---|:---|:---:|
| `POST` | `/api/v1/tickets/{ticket_id}/generation-runs` | Trigger LIVE generation run | Yes |
| `GET` | `/api/v1/generation-runs/{run_id}` | Retrieve generation run with 12-stage history | No |

## 5. Request Models
Refer to canonical definitions in [`API_SCHEMA_CATALOG.md`](../API_SCHEMA_CATALOG.md#4-generation-models):
- `GenerationCreateRequest`

## 6. Response Models
Refer to canonical definitions in [`API_SCHEMA_CATALOG.md`](../API_SCHEMA_CATALOG.md#4-generation-models):
- `GenerationRunResponse`
- `GenerationStepResponse`
- `EvidenceSnapshotResponse`
- `DetectionSpecificationResponse`

## 7. Detailed Endpoint Contracts

### 7.1 Start Live Generation Run
- **Method**: `POST`
- **Path**: `/api/v1/tickets/{ticket_id}/generation-runs`
- **Purpose**: Execute live rule generation starting from an ingested security ticket.
- **Path Parameters**:
  - `ticket_id` (String; UUID or business `ticket_id`).
- **Query Parameters**: None.
- **Request Body**: `GenerationCreateRequest`
  ```json
  {
    "logical_rule_id": "LR-CUSTOM-001"
  }
  ```
- **Client-Allowed Fields**:
  - `logical_rule_id` (Optional string, 1–64 chars; defaults to `LR-{ticket_id}`).
- **System-Managed Fields**:
  - `id` (UUID4)
  - `mode` (Enforced to `LIVE_GENERATION`)
  - `research_checkpoint` (Stamps `f38dd00`)
  - `status`, `current_stage`, `started_at`, `completed_at`
  - `generation_architecture` (`KG_ASSISTED` or `FLAT_RETRIEVAL_NO_KG`)
  - All 12 stage step records and artifact hashes
- **Validation Rules**: `extra="forbid"`. Rejects attempts to choose checkpoints or fake validation results.
- **Processing Flow**:
  1. Retrieve ticket from `SecurityTicketRepository`. If not found, return `404 Not Found`.
  2. Call `GenerationWorkflowService.run_generation(ticket_id=ticket.id, mode="LIVE_GENERATION", logical_rule_id=logical_rule_id)`.
  3. Service executes sequential stages:
     - Stage 1 `CREATED`: Initializes run (`duration_ms = null`).
     - Stage 2 `TICKET_INGESTED`: Genuine ST-1 normalization.
     - Stage 3 `ENRICHMENT_COMPLETED`: Genuine ST-2 enrichment.
     - Stage 4 `RETRIEVAL_COMPLETED`: Invokes injected retriever. If missing, fails closed with `APPLICATION_INTEGRATION_BLOCKER` (`409 Conflict`). If retriever raises an unhandled exception during execution, fails closed with `RETRIEVAL_EXECUTION_FAILED` (`500 Internal Server Error`).
     - Stage 5 `KG_COMPLETED`: Invokes graph service if present (`KG_ASSISTED`). If absent, marks `NOT_AVAILABLE` (`FLAT_RETRIEVAL_NO_KG`). If graph service raises an unhandled exception, fails closed with `KG_EXECUTION_FAILED` (`500 Internal Server Error`).
     - Stage 6 `FUSION_COMPLETED`: Invokes `EvidenceFusionService.fuse()`. On unhandled exception, fails closed with `FUSION_EXECUTION_FAILED` (`500 Internal Server Error`).
     - Stage 7 `CONTEXT_BUILT`: Context assembly. If grounding adapter missing when required, fails closed with `APPLICATION_INTEGRATION_BLOCKER` (`409 Conflict`). On unhandled exception, fails closed with `CONTEXT_ASSEMBLY_FAILED` (`500 Internal Server Error`).
     - Stage 8 `DRAFT_GENERATED`: Invokes LLM service. If LLM disabled, fails closed with `LLM_GENERATION_DISABLED` (`409 Conflict`). If LLM service raises an exception or returns an empty draft, fails closed with `LLM_DRAFT_FAILED` (`500 Internal Server Error`).
     - Stage 9 `SPEC_VERIFIED` **(Hard Gate 1)**: Verifies draft via `DetectionSpecValidator`. If invalid, fails closed with `DETECTION_SPEC_NOT_VERIFIED` (`422 Unprocessable Entity`).
     - Stage 10 `RULE_COMPILED`: Compiles YAML via `DeterministicSigmaCompiler`. On failure, emits `COMPILATION_FAILED` (`422 Unprocessable Entity`).
     - Stage 11 `RULE_VALIDATED` **(Hard Gate 2)**: Conformance validation via `ExternalSigmaValidator`. If failed, marks rule `INVALID` and emits `SIGMA_CONFORMANCE_FAILED` (`422 Unprocessable Entity`).
     - Stage 12 `RULE_READY`: Rule becomes `ACTIVE`; run marked `COMPLETED` (`duration_ms = null`).
     - Downstream: Optional Splunk translation executed and recorded in `translation_runs`.
  4. Return `201 Created` with `GenerationRunResponse`.
- **Application Service / Repository**: `GenerationWorkflowService.run_generation()`.
- **Indirect Research Calls**: `TicketIngestionService`, `TicketEnrichmentService`, `EvidenceFusionService`, `DetectionSpecificationService`, `DetectionSpecValidator`, `DeterministicSigmaCompiler`, `ExternalSigmaValidator`, `SplunkBackendAdapter`.
- **Database Reads**: Reads from `security_tickets`, `sigma_rules`.
- **Database Writes**: Inserts 1 `generation_runs`, up to 12 `generation_steps`, 1 `evidence_snapshots`, up to 1 `detection_specifications`, up to 1 `sigma_rules`, up to 1 `validation_runs`, up to 1 `translation_runs`.
- **Success Status**: `201 Created`
- **Success Response**: Full `GenerationRunResponse` (see canonical schema).
- **Errors**:
  - `404 Not Found`: Ticket not found (`RESOURCE_NOT_FOUND`).
  - `409 Conflict`: Missing retriever or grounding adapter (`APPLICATION_INTEGRATION_BLOCKER`), or disabled LLM (`LLM_GENERATION_DISABLED`).
  - `422 Unprocessable Entity`: Verification or conformance failure (`DETECTION_SPEC_NOT_VERIFIED`, `COMPILATION_FAILED`, `SIGMA_CONFORMANCE_FAILED`).
  - `500 Internal Server Error`: Unexpected runtime execution exceptions (`RETRIEVAL_EXECUTION_FAILED`, `KG_EXECUTION_FAILED`, `FUSION_EXECUTION_FAILED`, `CONTEXT_ASSEMBLY_FAILED`, `LLM_DRAFT_FAILED`, `INTERNAL_SERVER_ERROR`). In this scenario, the persisted `generation_run_id` and sanitized error code/stage are returned in the error envelope; internal debug traces and paths are strictly suppressed.
- **Scientific / Provenance Constraints**: Fails closed at the exact point of missing data; never fabricates mock evidence.
- **Idempotency**: `NO` (Each execution produces a new generation run; on success, increments rule version).
- **Frontend Usage**: Triggered by "Generate Detection Rule" button in the Generation Studio (planned APP-4 component: `GenerationStudio.vue`).

---

### 7.2 Get Generation Run
- **Method**: `GET`
- **Path**: `/api/v1/generation-runs/{run_id}`
- **Purpose**: Retrieve full stage-by-stage audit details of a specific generation run.
- **Path Parameters**:
  - `run_id` (String; 36-character UUID).
- **Query Parameters**: None.
- **Request Body**: None.
- **Client-Allowed Fields**: None.
- **System-Managed Fields**: All response fields.
- **Validation Rules**: None.
- **Processing Flow**:
  1. > [!NOTE]
     > **APP3_APPLICATION_SERVICE_GAP**: `GenerationWorkflowService` does not currently expose a query method for retrieving runs. In APP-3, this will be handled via `GenerationRunRepository.get_by_id(run_id)` or an additive query method on the service.
  2. Query `GenerationRunRepository.get_by_id(run_id)`. If not found, return `404 Not Found`.
  3. Query `GenerationRunRepository.get_steps(run_id)`.
  4. Transform to `GenerationRunResponse` (excluding `internal_debug_trace`).
  5. Return `200 OK`.
- **Application Service / Repository**: `GenerationRunRepository.get_by_id()`, `GenerationRunRepository.get_steps()`.
- **Indirect Research Calls**: None.
- **Database Reads**: 1 read on `generation_runs`, 1 read on `generation_steps`, 1 read on linked snapshots/specs.
- **Database Writes**: None.
- **Success Status**: `200 OK`
- **Success Response**: Full `GenerationRunResponse`.
- **Errors**:
  - `404 Not Found`: `error.code: RESOURCE_NOT_FOUND`, message: `"Generation run not found: {run_id}"`.
- **Scientific / Provenance Constraints**: Never leaks `internal_debug_trace` or absolute system paths.
- **Idempotency**: `READ_ONLY`
- **Frontend Usage**: Real-time polling or refresh endpoint for the visual workflow stepper (planned APP-4 component: `GenerationStudio.vue`).

## 8. Error Matrix

| Error Code | HTTP Status | Triggering Condition | Exact Code Safe Error Message |
|:---|:---:|:---|:---|
| `APPLICATION_INTEGRATION_BLOCKER` | 409 | Retriever missing | `"Runtime retrieval pipeline cannot be executed for live tickets without modifying frozen research modules."` |
| `APPLICATION_INTEGRATION_BLOCKER` | 409 | Incompatible KG output | `"Runtime Knowledge Graph output cannot be integrated with evidence fusion."` |
| `APPLICATION_INTEGRATION_BLOCKER` | 409 | Grounding adapter missing | `"Authoritative runtime grounding contract is not available for this ticket."` |
| `LLM_GENERATION_DISABLED` | 409 | LLM calls disabled in environment | `"LLM draft generation is disabled (OPENAI_LIVE_ENABLED=false). Set OPENAI_LIVE_ENABLED=true or provide a valid LLM provider."` |
| `DETECTION_SPEC_NOT_VERIFIED` | 422 | Hard Gate 1 verification failed | `"Detection specification did not pass deterministic verification."` |
| `COMPILATION_FAILED` | 422 | Compiler failed to emit YAML | `"Sigma rule compilation failed."` |
| `SIGMA_CONFORMANCE_FAILED` | 422 | Hard Gate 2 conformance failed | `"Generated Sigma rule failed external conformance validation."` |
| `RETRIEVAL_EXECUTION_FAILED` | 500 | Retriever raised exception | `"Retrieval execution failed."` |
| `KG_EXECUTION_FAILED` | 500 | Graph service raised exception | `"Knowledge Graph expansion failed."` |
| `FUSION_EXECUTION_FAILED` | 500 | Fusion service raised exception | `"Evidence fusion failed."` |
| `CONTEXT_ASSEMBLY_FAILED` | 500 | Context assembler exception | `"Detection context assembly failed."` |
| `LLM_DRAFT_FAILED` | 500 | LLM exception or null draft | `"Detection specification draft generation failed."` |

## 9. Database Side Effects
- `POST /tickets/{id}/generation-runs`: Writes to `generation_runs`, `generation_steps`, `evidence_snapshots`, `detection_specifications`, `sigma_rules`, `validation_runs`, `translation_runs`.
- `GET /generation-runs/{id}`: Read-only.

## 10. Scientific Constraints
- Follows the strict trust boundary: LLM proposals are untrusted; only verified specifications compile; only conforming rules reach `RULE_READY`.
- Splunk translation is downstream verification; failure to translate does not invalidate rule readiness.

## 11. Extension Points
- Injection of alternative embedding/retriever adapters.
- Custom grounding adapters for novel telemetry schemas.
- Alternative local or offline LLM providers.

## 12. Change Impact
Modifying `GENERATION_API.md` impacts:
- Capabilities API responses (`/capabilities`).
- Generation Studio stepper UI (planned APP-4 component: `GenerationStudio.vue`).
- Rule Provenance visualizer.
- Automated API tests (`tests/api/test_api_generation.py`).

