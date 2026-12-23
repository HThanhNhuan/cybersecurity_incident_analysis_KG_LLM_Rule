# Evaluation API

## 1. Responsibility
The Evaluation domain owns scientific rule evaluation against independent labeled benchmarks (RULE-5), computing confusion matrices ($TP, FP, TN, FN$), standard classification metrics ($P, R, F_1, FPR$), and reporting leakage audit states.

## 2. Non-Responsibilities
- Does not stream empirical unannotated telemetry (owned by Replay domain).
- Does not generate or compile Sigma rules (owned by Generation domain).
- Does not fabricate artificial benchmark labels or scores for custom rules.

## 3. APP-2 Dependencies
- `EvaluationWorkflowService` (`backend/application/services/evaluation_workflow_service.py`).
- `EvaluationRunRepository` (`backend/persistence/repositories/evaluation_run_repo.py`).
- `EvaluationRunRecord` (`backend/persistence/models.py`).

## 4. Endpoint Inventory

| Method | Path | Purpose | State-Changing? |
|:---:|:---|:---|:---:|
| `POST` | `/api/v1/rules/{rule_id}/evaluation-runs` | Execute benchmark evaluation against ground truth | Yes |
| `GET` | `/api/v1/rules/{rule_id}/evaluation-runs` | List evaluation runs for a specific rule | No |
| `GET` | `/api/v1/evaluation-runs/{run_id}` | Retrieve details of a single evaluation run | No |

## 5. Request Models
Refer to canonical definitions in [`API_SCHEMA_CATALOG.md`](../API_SCHEMA_CATALOG.md#6-replay--evaluation-models):
- `EvaluationCreateRequest`

## 6. Response Models
Refer to canonical definitions in [`API_SCHEMA_CATALOG.md`](../API_SCHEMA_CATALOG.md#6-replay--evaluation-models):
- `EvaluationRunResponse`

## 7. Detailed Endpoint Contracts

### 7.1 Execute Benchmark Evaluation
- **Method**: `POST`
- **Path**: `/api/v1/rules/{rule_id}/evaluation-runs`
- **Purpose**: Execute scientific evaluation of a Sigma rule against independent ground-truth benchmark events.
- **Path Parameters**:
  - `rule_id` (String; 36-character UUID).
- **Query Parameters**: None.
- **Request Body**: `EvaluationCreateRequest` (Optional hint)
  ```json
  {
    "case_id": "case_01_powershell_encoded"
  }
  ```
- **Client-Allowed Fields**:
  - `case_id` (Optional string: request hint only; cannot override APP-2 eligibility checks).
- **System-Managed Fields**:
  - `id` (Auto-generated UUID4)
  - `evaluation_status`, `ground_truth_status`, `benchmark_type`, `leakage_status`
  - `tp`, `fp`, `tn`, `fn`, `precision`, `recall`, `f1_score`, `false_positive_rate`
  - `evidence_card_json`, `evaluated_at`
- **Validation Rules**: `extra="forbid"`.
- **Processing Flow**:
  1. Retrieve rule from `SigmaRuleRepository`. If not found, return `404 Not Found`.
  2. Invoke `EvaluationWorkflowService.run_evaluation(rule_id=rule.id, case_id=case_id)`.
  3. `EvaluationWorkflowService` verifies authentic benchmark eligibility:
     - Rule must match exact logical ID (`LR-WIN-PS-001`, `LR-WIN-SCHTASKS-002`, `LR-NET-C2-003`).
     - Rule must possess authentic `authoritative_case_id` stamped during seeding.
  4. If the rule is a custom rule lacking authentic benchmark provenance:
     - Emits `GROUND_TRUTH_UNAVAILABLE`.
     - Leaves confusion matrix counts and metrics strictly as `null`.
     - Sets `leakage_status = "UNRESOLVED"`.
  5. If the rule is an authoritative benchmark candidate:
     - Evaluates against controlled benchmark procedures via `RuleEvaluator`.
     - Computes exact confusion matrix and macro metrics.
     - Attaches scientific evidence card from `outputs/rule_evaluation/evidence_cards/`.
  6. Persists `EvaluationRunRecord`.
  7. Return `201 Created` with `EvaluationRunResponse`.
- **Application Service / Repository**: `EvaluationWorkflowService.run_evaluation()`.
- **Indirect Research Calls**: `GroundTruthBuilder`, `ReplayRunner`, `RuleEvaluator`.
- **Database Reads**: 1 read on `sigma_rules`.
- **Database Writes**: 1 row inserted into `evaluation_runs`.
- **Success Status**: `201 Created`
- **Success Response (Case 01 Example — Perfect Benchmark)**:
  ```json
  {
    "id": "eval-uuid-1",
    "rule_id": "rule-uuid-1",
    "evaluation_status": "EVALUATED",
    "ground_truth_status": "AVAILABLE",
    "benchmark_type": "CONTROLLED_PROCEDURE_DERIVED",
    "leakage_status": "UNRESOLVED",
    "tp": 3,
    "fp": 0,
    "tn": 3,
    "fn": 0,
    "precision": 1.0,
    "recall": 1.0,
    "f1_score": 1.0,
    "false_positive_rate": 0.0,
    "evidence_card_json": {
      "case_id": "case_01_powershell_encoded",
      "procedure": "T1059.001 EncodedCommand execution",
      "metrics_summary": "Clean execution on controlled benchmark"
    },
    "evaluated_at": "2026-10-28T14:15:00.000000Z"
  }
  ```
- **Success Response (Case 02 Example — Controlled FP)**:
  ```json
  {
    "id": "eval-uuid-2",
    "rule_id": "rule-uuid-2",
    "evaluation_status": "EVALUATED",
    "ground_truth_status": "AVAILABLE",
    "benchmark_type": "CONTROLLED_PROCEDURE_DERIVED",
    "leakage_status": "UNRESOLVED",
    "tp": 2,
    "fp": 1,
    "tn": 2,
    "fn": 0,
    "precision": 0.6667,
    "recall": 1.0,
    "f1_score": 0.8,
    "false_positive_rate": 0.3333,
    "evidence_card_json": {
      "case_id": "case_02_scheduled_task",
      "procedure": "T1053.005 Scheduled Task creation"
    },
    "evaluated_at": "2026-10-28T14:15:00.000000Z"
  }
  ```
- **Success Response (Case 03 Example — Partially Evaluated)**:
  ```json
  {
    "id": "eval-uuid-3",
    "rule_id": "rule-uuid-3",
    "evaluation_status": "PARTIALLY_EVALUATED",
    "ground_truth_status": "AVAILABLE",
    "benchmark_type": "CONTROLLED_PROCEDURE_DERIVED",
    "leakage_status": "UNRESOLVED",
    "tp": 2,
    "fp": 0,
    "tn": 2,
    "fn": 0,
    "precision": 1.0,
    "recall": 1.0,
    "f1_score": 1.0,
    "false_positive_rate": 0.0,
    "evidence_card_json": {
      "case_id": "case_03_c2_network_connection",
      "procedure": "T1071.001 C2 Network Connection"
    },
    "evaluated_at": "2026-10-28T14:15:00.000000Z"
  }
  ```
- **Success Response (Custom Rule — Fail Closed)**:
  ```json
  {
    "id": "eval-uuid-custom",
    "rule_id": "rule-uuid-custom",
    "evaluation_status": "GROUND_TRUTH_UNAVAILABLE",
    "ground_truth_status": "GROUND_TRUTH_UNAVAILABLE",
    "benchmark_type": "NONE",
    "leakage_status": "UNRESOLVED",
    "tp": null,
    "fp": null,
    "tn": null,
    "fn": null,
    "precision": null,
    "recall": null,
    "f1_score": null,
    "false_positive_rate": null,
    "evidence_card_json": null,
    "evaluated_at": "2026-10-28T14:15:00.000000Z"
  }
  ```
- **Errors**:
  - `404 Not Found`: Rule not found.
  - `422 Unprocessable Entity`: Invalid request payload.
- **Scientific / Provenance Constraints**:
  - The caller can **never override** benchmark safety. Custom rules without verified provenance receive `metrics = null`.
  - Replay feasibility limitations (such as Case 03 missing empirical telemetry) must **not** be conflated with benchmark ground-truth availability.
- **Idempotency**: `NO` (Records a new evaluation run record on every call).
- **Frontend Usage**: Renders interactive confusion matrix and evidence card on the rule evaluation tab.

---

### 7.2 List Rule Evaluation Runs
- **Method**: `GET`
- **Path**: `/api/v1/rules/{rule_id}/evaluation-runs`
- **Purpose**: List historical benchmark evaluation runs for a specific rule.
- **Path Parameters**:
  - `rule_id` (String; 36-character UUID).
- **Query Parameters**: None.
- **Request Body**: None.
- **Client-Allowed Fields**: None.
- **System-Managed Fields**: All response fields.
- **Validation Rules**: None.
- **Processing Flow**:
  1. Verify rule existence in `SigmaRuleRepository`. If not found, return `404 Not Found`.
  2. > [!NOTE]
     > **APP3_APPLICATION_SERVICE_GAP**: Requires querying `EvaluationRunRepository.list_by_rule_id(rule_id)`.
  3. Query evaluation records ordered by `evaluated_at` descending.
  4. Return `200 OK` with `List[EvaluationRunResponse]`.
- **Application Service / Repository**: `EvaluationRunRepository.list_by_rule_id()`.
- **Indirect Research Calls**: None.
- **Database Reads**: 1 read on `sigma_rules`, 1 select on `evaluation_runs`.
- **Database Writes**: None.
- **Success Status**: `200 OK`
- **Success Response**: List of `EvaluationRunResponse` objects.
- **Errors**:
  - `404 Not Found`: Rule not found.
- **Scientific / Provenance Constraints**: None.
- **Idempotency**: `READ_ONLY`
- **Frontend Usage**: Evaluation history card.

---

### 7.3 Get Evaluation Run Details
- **Method**: `GET`
- **Path**: `/api/v1/evaluation-runs/{run_id}`
- **Purpose**: Retrieve full metrics, confusion matrix, and evidence card for a single evaluation execution.
- **Path Parameters**:
  - `run_id` (String; 36-character UUID).
- **Query Parameters**: None.
- **Request Body**: None.
- **Client-Allowed Fields**: None.
- **System-Managed Fields**: All response fields.
- **Validation Rules**: None.
- **Processing Flow**:
  1. > [!NOTE]
     > **APP3_APPLICATION_SERVICE_GAP**: Requires querying `EvaluationRunRepository.get_by_id(run_id)`.
  2. Query `EvaluationRunRepository.get_by_id(run_id)`. If not found, return `404 Not Found`.
  3. Return `200 OK` with `EvaluationRunResponse`.
- **Application Service / Repository**: `EvaluationRunRepository.get_by_id()`.
- **Indirect Research Calls**: None.
- **Database Reads**: 1 read on `evaluation_runs`.
- **Database Writes**: None.
- **Success Status**: `200 OK`
- **Success Response**: Full `EvaluationRunResponse`.
- **Errors**:
  - `404 Not Found`: Evaluation run not found.
- **Scientific / Provenance Constraints**: None.
- **Idempotency**: `READ_ONLY`
- **Frontend Usage**: Deep inspection view for evidence card metadata.

## 8. Error Matrix

| Endpoint | Status | Code | Cause |
|:---|:---:|:---|:---|
| `POST /rules/{id}/evaluation-runs` | 404 | `RESOURCE_NOT_FOUND` | Rule UUID not found |
| `GET /rules/{id}/evaluation-runs` | 404 | `RESOURCE_NOT_FOUND` | Rule UUID not found |
| `GET /evaluation-runs/{id}` | 404 | `RESOURCE_NOT_FOUND` | Evaluation run UUID not found |

## 9. Database Side Effects
- `POST /rules/{id}/evaluation-runs`: Inserts 1 row into `evaluation_runs`.
- `GET` endpoints: Pure read-only queries.

## 10. Scientific Constraints
- Follows the RULE-5 scientific protocol: controlled benchmark of 15 event-rule pairs.
- Leakage status is honestly reported as `UNRESOLVED`.
- Overall benchmark verdict: `PASS WITH PARTIAL EVALUATION`.
- Does not make unconstrained enterprise accuracy claims.

## 11. Extension Points
- Future sealed benchmark sets with independent third-party labels.
- Additional metrics (e.g. Balanced Accuracy, Matthews Correlation Coefficient).
- Systematic ablation evaluation runs (Method A vs B vs C vs D).

## 12. Change Impact
Modifying `EVALUATION_API.md` impacts:
- Confusion matrix visualizer (planned APP-4 component: `ConfusionMatrixCard.vue`).
- Evidence card drawer.
- Overview dashboard benchmark summary card.
- Automated API tests (`tests/api/test_api_evaluation.py`).

