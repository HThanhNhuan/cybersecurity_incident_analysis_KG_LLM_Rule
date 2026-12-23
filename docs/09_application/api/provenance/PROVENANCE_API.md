# Provenance API

## 1. Responsibility
The Provenance domain owns the end-to-end relational and cryptographic lineage graph linking an ingested security ticket to its generation run, intermediate evidence snapshot, authoritative detection specification, compiled Sigma rule, validation runs, translation runs, replay executions, and benchmark evaluations.

## 2. Non-Responsibilities
- Does not generate, compile, or evaluate rules.
- Does not modify relational records or file-backed artifacts.

## 3. APP-2 Dependencies
- `SigmaRuleRepository` (`backend/persistence/repositories/sigma_rule_repo.py`).
- `GenerationRunRepository` (`backend/persistence/repositories/generation_run_repo.py`).
- `SecurityTicketRepository` (`backend/persistence/repositories/ticket_repo.py`).
- `ValidationRunRepository` (`backend/persistence/repositories/validation_run_repo.py`).
- `TranslationRunRepository` (`backend/persistence/repositories/translation_run_repo.py`).
- `ReplayRunRepository` (`backend/persistence/repositories/replay_run_repo.py`).
- `EvaluationRunRepository` (`backend/persistence/repositories/evaluation_run_repo.py`).

## 4. Endpoint Inventory

| Method | Path | Purpose | State-Changing? |
|:---:|:---|:---|:---:|
| `GET` | `/api/v1/rules/{rule_id}/provenance` | Retrieve complete relational lineage graph | No |

## 5. Request Models
None.

## 6. Response Models
Refer to canonical definitions in [`API_SCHEMA_CATALOG.md`](../API_SCHEMA_CATALOG.md#7-provenance--dashboard-models):
- `RuleProvenanceResponse`

## 7. Detailed Endpoint Contracts

### 7.1 Get Rule Provenance Graph
- **Method**: `GET`
- **Path**: `/api/v1/rules/{rule_id}/provenance`
- **Purpose**: Retrieve the auditable, multi-stage lineage graph for a given Sigma rule.
- **Path Parameters**:
  - `rule_id` (String; 36-character UUID).
- **Query Parameters**: None.
- **Request Body**: None.
- **Client-Allowed Fields**: None.
- **System-Managed Fields**: All response fields.
- **Validation Rules**: None.
- **Processing Flow**:
  1. Retrieve rule from `SigmaRuleRepository`. If not found, return `404 Not Found`.
  2. > [!NOTE]
     > **APP3_APPLICATION_SERVICE_GAP**: Requires an additive composed read service `RuleProvenanceQueryService` in `backend/application/queries/` to walk the relational graph across the 7 repositories and assemble the lineage structure.
  3. Load parent `generation_run` and its `steps`.
  4. Load root ancestor `security_ticket`.
  5. Load linked `evidence_snapshot` and `detection_specification`.
  6. Query child `validation_runs`, `translation_runs`, `replay_runs`, and `evaluation_runs`.
  7. Construct and return `200 OK` with `RuleProvenanceResponse`.
- **Application Service / Repository**: Planned `RuleProvenanceQueryService`.
- **Indirect Research Calls**: None.
- **Database Reads**: 7 repository reads across relational tables.
- **Database Writes**: None.
- **Success Status**: `200 OK`
- **Success Response**:
  ```json
  {
    "rule": {
      "id": "rule-uuid-1",
      "logical_rule_id": "LR-WIN-PS-001",
      "version": 1,
      "title": "Suspicious Encoded PowerShell Execution",
      "level": "high",
      "status": "ACTIVE",
      "artifact_sha256": "4a5b6c...64hex",
      "authoritative_case_id": "case_01_powershell_encoded",
      "created_at": "2026-10-28T14:00:00.000000Z"
    },
    "lineage": {
      "ticket": {
        "id": "ticket-uuid-1",
        "ticket_id": "TICKET-LLM-001",
        "title": "Suspicious Encoded PowerShell Execution",
        "raw_hash": "e3b0c442..."
      },
      "generation_run": {
        "id": "gen-run-uuid-1",
        "mode": "FROZEN_DEMO",
        "status": "COMPLETED",
        "research_checkpoint": "f38dd00",
        "generation_architecture": "FROZEN_DEMO",
        "steps_count": 12
      },
      "detection_specification": {
        "id": "spec-uuid-1",
        "title": "Suspicious Encoded PowerShell Execution",
        "validation_status": "VERIFIED",
        "spec_hash": "b2c3d4..."
      },
      "evidence_snapshot": {
        "id": "snap-uuid-1",
        "summary_json": {
          "kg_mode": "NOT_AVAILABLE",
          "retrieval_artifact_status": "NOT_AVAILABLE"
        }
      },
      "validations_count": 1,
      "translations_count": 1,
      "replays_count": 1,
      "evaluations_count": 1
    }
  }
  ```
- **Errors**:
  - `404 Not Found`: Rule not found.
- **Scientific / Provenance Constraints**: Outputs relative POSIX paths and cryptographic SHA-256 digests; absolute filesystem paths are prohibited.
- **Idempotency**: `READ_ONLY`
- **Frontend Usage**: Powers the interactive lineage tree and breadcrumb visualizer.

## 8. Error Matrix

| Endpoint | Status | Code | Cause |
|:---|:---:|:---|:---|
| `GET /rules/{id}/provenance` | 404 | `RESOURCE_NOT_FOUND` | Rule UUID not found |

## 9. Database Side Effects
Zero mutations. Pure read-only aggregation.

## 10. Scientific Constraints
Ensures every compiled rule can be cryptographically traced back to its raw input report text and forward to its downstream evaluation outcomes.

## 11. Extension Points
- Live cryptographic verification check comparing on-disk file bytes against database SHA-256.
- Export of the provenance graph as standard W3C PROV-O JSON-LD.

## 12. Change Impact
Modifying `PROVENANCE_API.md` impacts:
- Lineage tree visualizer (planned APP-4 component: `ProvenanceGraphView.vue`).
- Audit export components.
- Automated API tests (`tests/api/test_api_provenance.py`).

