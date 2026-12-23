# Authoritative Cases API

## 1. Responsibility
The Authoritative Cases domain owns the discovery, metadata inspection, and idempotent relational projection of the three historical research benchmark cases established in RULE-1 through RULE-5.

## 2. Non-Responsibilities
- Does not manage arbitrary user tickets or custom rules.
- Does not regenerate research artifacts or invoke live LLMs.
- Does not re-evaluate or mutate historical evaluation outcomes.

## 3. APP-2 Dependencies
- `AuthoritativeSeedLoader` (`backend/application/seed/authoritative_seed_loader.py`).
- `GenerationWorkflowService.open_frozen_case()` (`backend/application/services/generation_workflow_service.py`).
- Authoritative cases configuration: `case_01_powershell_encoded`, `case_02_scheduled_task`, `case_03_c2_network_connection`.

## 4. Endpoint Inventory

| Method | Path | Purpose | State-Changing? |
|:---:|:---|:---|:---:|
| `GET` | `/api/v1/cases/authoritative` | List three frozen benchmark cases | No |
| `GET` | `/api/v1/cases/authoritative/{case_id}` | Inspect authoritative case details and projected state | No |
| `POST` | `/api/v1/cases/authoritative/{case_id}/open` | Idempotently project frozen case into SQLite | Yes (Idempotent) |

## 5. Request Models
None (all requests in this domain either have no body or are `GET` requests).

## 6. Response Models
Refer to canonical definitions in [`API_SCHEMA_CATALOG.md`](../API_SCHEMA_CATALOG.md#3-authoritative-case-models):
- `AuthoritativeCaseSummary`
- `AuthoritativeCaseDetail`
- `OpenFrozenCaseResponse`

## 7. Detailed Endpoint Contracts

### 7.1 List Authoritative Cases
- **Method**: `GET`
- **Path**: `/api/v1/cases/authoritative`
- **Purpose**: Retrieve summary information for the three representative thesis evaluation cases.
- **Path Parameters**: None.
- **Query Parameters**: None.
- **Request Body**: None.
- **Client-Allowed Fields**: None.
- **System-Managed Fields**: All response fields.
- **Validation Rules**: None.
- **Processing Flow**:
  1. Iterate over the three authoritative case definitions in `AUTHORITATIVE_CASES`.
  2. > [!NOTE]
     > **APP3_APPLICATION_SERVICE_GAP**: Requires `AuthoritativeCaseQueryService` to query projection state across runs, rules, replays, and evaluations without mutating seed data.
  3. For each case, look up corresponding deterministic generation run, compiled rule, replay run, and evaluation run in SQLite.
  4. Return `200 OK` with a list of `AuthoritativeCaseSummary` objects.
- **Application Service / Repository**: Planned `AuthoritativeCaseQueryService`, `AuthoritativeSeedLoader.AUTHORITATIVE_CASES`.
- **Indirect Research Calls**: None.
- **Database Reads**: Lookups on `generation_runs`, `sigma_rules`, `replay_runs`, and `evaluation_runs`.
- **Database Writes**: None.
- **Success Status**: `200 OK`
- **Success Response**:
  ```json
  [
    {
      "case_id": "case_01_powershell_encoded",
      "ticket_id": "TICKET-LLM-001",
      "title": "Suspicious Encoded PowerShell Execution",
      "severity": "HIGH",
      "logical_rule_id": "LR-WIN-PS-001",
      "research_checkpoint": "f38dd00",
      "generation_run_id": "e4b2d1c0-3b7d-4bad-9bdd-2b0d7b3dcb6d",
      "rule_id": "a1b2c3d4-4bad-9bdd-2b0d7b3dcb6d",
      "generation_architecture": "FROZEN_DEMO",
      "replay_status": "NO_MATCH",
      "evaluation_status": "EVALUATED",
      "cti_sources": ["CTI_REPORT_OBSERVABLE", "MITRE_ATTACK_T1059.001"]
    },
    {
      "case_id": "case_02_scheduled_task",
      "ticket_id": "TICKET-ST2-002",
      "title": "Scheduled Task Creation via Schtasks",
      "severity": "MEDIUM",
      "logical_rule_id": "LR-WIN-SCHTASKS-002",
      "research_checkpoint": "f38dd00",
      "generation_run_id": "b2c3d4e5-3b7d-4bad-9bdd-2b0d7b3dcb6d",
      "rule_id": "c3d4e5f6-4bad-9bdd-2b0d7b3dcb6d",
      "generation_architecture": "FROZEN_DEMO",
      "replay_status": "PASS",
      "evaluation_status": "EVALUATED",
      "cti_sources": ["CTI_REPORT_OBSERVABLE", "MITRE_ATTACK_T1053.005"]
    },
    {
      "case_id": "case_03_c2_network_connection",
      "ticket_id": "TICKET-DS-003",
      "title": "Suspicious Outbound Network Connection to C2 IP",
      "severity": "HIGH",
      "logical_rule_id": "LR-NET-C2-003",
      "research_checkpoint": "f38dd00",
      "generation_run_id": "d4e5f6a7-3b7d-4bad-9bdd-2b0d7b3dcb6d",
      "rule_id": "e5f6a7b8-4bad-9bdd-2b0d7b3dcb6d",
      "generation_architecture": "FROZEN_DEMO",
      "replay_status": "TOOL_ERROR",
      "evaluation_status": "PARTIALLY_EVALUATED",
      "cti_sources": ["DIGITALSIDE_IOC_FEED", "MITRE_ATTACK_T1071.001"]
    }
  ]
  ```
- **Errors**: None.
- **Scientific / Provenance Constraints**: 
  - `attack_techniques` is strictly omitted from `AuthoritativeCaseSummary` to prevent ungrounded heuristics or case-name parsing. Techniques are only surfaced in `AuthoritativeCaseDetail` or `DetectionSpecificationResponse` when retrieved from a persisted, verified `DetectionSpecificationRecord`.
  - `cti_sources` is surfaced only when factually present in authoritative case metadata.
  - Case 03 reports `replay_status = "TOOL_ERROR"` due to missing empirical network telemetry in local fixtures, and `evaluation_status = "PARTIALLY_EVALUATED"`. Ground truth remains `AVAILABLE` with controlled benchmark metrics ($TP=2, FP=0, TN=2, FN=0, \text{Precision}=1.0, \text{Recall}=1.0, F_1=1.0, \text{FPR}=0.0$).
- **Idempotency**: `READ_ONLY`
- **Frontend Usage**: Renders the demo case selection carousel or tabs (planned APP-4 component: `FrozenDemoView.vue`).

---

### 7.2 Get Authoritative Case Detail
- **Method**: `GET`
- **Path**: `/api/v1/cases/authoritative/{case_id}`
- **Purpose**: Inspect the full research metadata, threat behavior, and current projection state of a frozen case without triggering mutations.
- **Path Parameters**:
  - `case_id` (String; must be `case_01_powershell_encoded`, `case_02_scheduled_task`, or `case_03_c2_network_connection`).
- **Query Parameters**: None.
- **Request Body**: None.
- **Client-Allowed Fields**: None.
- **System-Managed Fields**: All response fields.
- **Validation Rules**: `case_id` must match one of the three authoritative case keys.
- **Processing Flow**:
  1. Validate `case_id`. If invalid, return `404 Not Found`.
  2. > [!NOTE]
     > **APP3_APPLICATION_SERVICE_GAP**: Requires an additive composed read service `AuthoritativeCaseQueryService` in `backend/application/queries/` to inspect `AUTHORITATIVE_CASES` configuration and query projected run/rule IDs from SQLite without executing seed mutations.
  3. Look up deterministic run, rule, replay, and evaluation IDs if seeded in SQLite.
  4. Return `200 OK` with `AuthoritativeCaseDetail`.
- **Application Service / Repository**: Planned `AuthoritativeCaseQueryService`.
- **Indirect Research Calls**: None.
- **Database Reads**: 1–4 reads on `generation_runs`, `sigma_rules`, `replay_runs`, `evaluation_runs`.
- **Database Writes**: **NONE** (Strictly read-only; does not seed or open).
- **Success Status**: `200 OK`
- **Success Response (Case 01 Example)**:
  ```json
  {
    "case_id": "case_01_powershell_encoded",
    "ticket_id": "TICKET-LLM-001",
    "logical_rule_id": "LR-WIN-PS-001",
    "title": "Suspicious Encoded PowerShell Execution",
    "severity": "HIGH",
    "threat_behavior": "Adversary executes obfuscated base64 encoded PowerShell commands to evade CLI monitoring.",
    "cti_sources": ["CTI_REPORT_OBSERVABLE", "MITRE_ATTACK_T1059.001"],
    "research_checkpoint": "f38dd00",
    "generation_architecture": "FROZEN_DEMO",
    "generation_run_id": "e4b2d1c0-3b7d-4bad-9bdd-2b0d7b3dcb6d",
    "rule_id": "a1b2c3d4-4bad-9bdd-2b0d7b3dcb6d",
    "replay_status": "NO_MATCH",
    "evaluation_status": "EVALUATED",
    "known_scientific_limitations": [
      "Controlled procedure-derived benchmark with 6 evaluated events.",
      "Leakage status unresolved due to unpersisted historical extraction context."
    ]
  }
  ```
- **Success Response (Case 03 Example — Partially Evaluated with Replay TOOL_ERROR)**:
  ```json
  {
    "case_id": "case_03_c2_network_connection",
    "ticket_id": "TICKET-DS-003",
    "logical_rule_id": "LR-NET-C2-003",
    "title": "Suspicious Outbound Network Connection to C2 IP",
    "severity": "HIGH",
    "threat_behavior": "Adversary establishes outbound command-and-control connection to malicious C2 infrastructure.",
    "cti_sources": ["DIGITALSIDE_IOC_FEED", "MITRE_ATTACK_T1071.001"],
    "research_checkpoint": "f38dd00",
    "generation_architecture": "FROZEN_DEMO",
    "generation_run_id": "d4e5f6a7-3b7d-4bad-9bdd-2b0d7b3dcb6d",
    "rule_id": "e5f6a7b8-4bad-9bdd-2b0d7b3dcb6d",
    "replay_status": "TOOL_ERROR",
    "evaluation_status": "PARTIALLY_EVALUATED",
    "known_scientific_limitations": [
      "Empirical replay telemetry is unavailable in local fixture environment (producing TOOL_ERROR with 1 execution error).",
      "Controlled procedure-derived benchmark evaluation remains valid with ground truth AVAILABLE (TP=2, FP=0, TN=2, FN=0, Precision=1.0, Recall=1.0, F1=1.0, FPR=0.0).",
      "Leakage status unresolved due to unpersisted historical extraction context."
    ]
  }
  ```
- **Errors**:
  - `404 Not Found`: Unknown `case_id`.
- **Scientific / Provenance Constraints**: 
  - Reports explicit known limitations and exact historical research checkpoint (`f38dd00`).
  - For `case_03_c2_network_connection`, `replay_status` is honestly reported as `TOOL_ERROR` due to unavailable empirical network telemetry, and `evaluation_status` is `PARTIALLY_EVALUATED`. Ground truth status remains `AVAILABLE` with controlled benchmark metrics ($TP=2, FP=0, TN=2, FN=0, \text{Precision}=1.0, \text{Recall}=1.0, F_1=1.0, \text{FPR}=0.0$). Empirical replay limitations do NOT invalidate the controlled procedure-derived benchmark.
- **Idempotency**: `READ_ONLY`
- **Frontend Usage**: Overview card on the Case Detail tab before the user clicks "Open Case" (planned APP-4 component: `FrozenDemoView.vue`).

---

### 7.3 Open Frozen Case (Idempotent Projection)
- **Method**: `POST`
- **Path**: `/api/v1/cases/authoritative/{case_id}/open`
- **Purpose**: Idempotently project the authoritative frozen case into the database and retrieve its complete generation run and rule.
- **Path Parameters**:
  - `case_id` (String; must be `case_01_powershell_encoded`, `case_02_scheduled_task`, or `case_03_c2_network_connection`).
- **Query Parameters**: None.
- **Request Body**: None.
- **Client-Allowed Fields**: None.
- **System-Managed Fields**: All response fields.
- **Validation Rules**: `case_id` must match one of the three authoritative case keys.
- **Processing Flow**:
  1. Validate `case_id`. If invalid, return `404 Not Found`.
  2. Invoke `GenerationWorkflowService.open_frozen_case(case_id)`.
  3. If records exist, project existing records. If not, load via `AuthoritativeSeedLoader._seed_case(case_cfg)`.
  4. Always return `200 OK` (idempotent open).
- **Application Service / Repository**: `GenerationWorkflowService.open_frozen_case()`.
- **Indirect Research Calls**: None (reads pre-compiled disk artifacts from `outputs/`).
- **Database Reads**: Reads across `generation_runs`, `sigma_rules`, `generation_steps`.
- **Database Writes**: Inserts rows only on initial projection; zero mutations on repeated calls.
- **Success Status**: `200 OK`
- **Success Response**:
  ```json
  {
    "case_id": "case_01_powershell_encoded",
    "generation_run": {
      "id": "e4b2d1c0-...",
      "ticket_id": "3fa85f64-...",
      "mode": "FROZEN_DEMO",
      "status": "COMPLETED",
      "current_stage": "RULE_READY",
      "research_checkpoint": "f38dd00",
      "authoritative_case_id": "case_01_powershell_encoded",
      "generation_architecture": "FROZEN_DEMO",
      "steps": [ ... 12 steps ... ]
    },
    "rule": {
      "id": "a1b2c3d4-...",
      "logical_rule_id": "LR-WIN-PS-001",
      "version": 1,
      "title": "Suspicious Encoded PowerShell Execution",
      "level": "high",
      "status": "ACTIVE",
      "artifact_sha256": "4a5b6c...",
      "authoritative_case_id": "case_01_powershell_encoded",
      "created_at": "2026-10-28T14:00:00.000000Z"
    }
  }
  ```
- **Errors**:
  - `404 Not Found`: Unknown `case_id`.
- **Scientific / Provenance Constraints**: Uses `uuid.uuid5(uuid.NAMESPACE_URL, f"thesis.seed.{case_id}.{entity_name}")`.
- **Idempotency**: `YES` (Always returns `200 OK`; zero duplicate entities created).
- **Frontend Usage**: The main "Open Frozen Case" button in the demo interface (planned APP-4 component: `FrozenDemoView.vue`).

## 8. Error Matrix

| Endpoint | Status | Code | Cause |
|:---|:---:|:---|:---|
| `/cases/authoritative/{id}` | 404 | `RESOURCE_NOT_FOUND` | `case_id` is not one of the 3 authoritative cases |
| `/cases/authoritative/{id}/open` | 404 | `RESOURCE_NOT_FOUND` | `case_id` is not one of the 3 authoritative cases |

## 9. Database Side Effects
- `GET /cases/authoritative`: None.
- `GET /cases/authoritative/{id}`: None.
- `POST /cases/authoritative/{id}/open`: Inserts records on initial seed; zero mutations on subsequent calls.

## 10. Scientific Constraints
- Frozen cases represent immutable historical research artifacts.
- Projections preserve original cryptographic SHA-256 digests and record `duration_ms = null` for unpersisted stages.

## 11. Extension Points
- Additional authoritative benchmark cases may only be registered after a formal research freeze with verified disk artifacts in `outputs/`.

## 12. Change Impact
Modifying `AUTHORITATIVE_CASE_API.md` impacts:
- Demo walkthrough stepper (planned APP-4 component: `FrozenDemoView.vue`).
- Seed loader regression tests (`tests/test_authoritative_seed_loader.py`).
- API integration tests (`tests/api/test_api_cases.py`).

