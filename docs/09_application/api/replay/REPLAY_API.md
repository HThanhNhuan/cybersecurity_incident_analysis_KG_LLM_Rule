# Replay API

## 1. Responsibility
The Replay domain owns the telemetry replay execution lifecycle (RULE-4), streaming recorded endpoint and network events against compiled Sigma rules and capturing raw alert matches.

## 2. Non-Responsibilities
- Does not compute precision, recall, or confusion matrices (owned by Evaluation domain).
- Does not label raw alert triggers as True Positives or False Positives.
- Does not mutate Sigma rules or compile new YAML.

## 3. APP-2 Dependencies
- `ReplayWorkflowService` (`backend/application/services/replay_workflow_service.py`).
- `ReplayRunRepository` (`backend/persistence/repositories/replay_run_repo.py`).
- `ReplayRunRecord` (`backend/persistence/models.py`).

## 4. Endpoint Inventory

| Method | Path | Purpose | State-Changing? |
|:---:|:---|:---|:---:|
| `POST` | `/api/v1/rules/{rule_id}/replay-runs` | Execute telemetry replay run | Yes |
| `GET` | `/api/v1/rules/{rule_id}/replay-runs` | List replay runs for a specific rule | No |
| `GET` | `/api/v1/replay-runs/{run_id}` | Retrieve details of a single replay run | No |

## 5. Request Models
None. In accordance with the actual APP-2 `ReplayWorkflowService.run_replay(rule_id)` method signature, `POST /rules/{rule_id}/replay-runs` accepts **no request body** in the MVP. Configurable custom telemetry is documented as a future extension point.

## 6. Response Models
Refer to canonical definitions in [`API_SCHEMA_CATALOG.md`](../API_SCHEMA_CATALOG.md#6-replay--evaluation-models):
- `ReplayRunResponse`

## 7. Detailed Endpoint Contracts

### 7.1 Execute Telemetry Replay
- **Method**: `POST`
- **Path**: `/api/v1/rules/{rule_id}/replay-runs`
- **Purpose**: Execute an empirical telemetry replay run for a compiled Sigma rule against standard telemetry event streams.
- **Path Parameters**:
  - `rule_id` (String; 36-character UUID).
- **Query Parameters**: None.
- **Request Body**: **NONE** (Calls `ReplayWorkflowService.run_replay(rule_id)` directly).
- **Client-Allowed Fields**: None.
- **System-Managed Fields**:
  - `id` (Auto-generated UUID4)
  - `replay_status` (`PASS`, `NO_MATCH`, `TOOL_ERROR`)
  - `telemetry_source` (Automatically resolved from rule logsource)
  - `events_evaluated`, `match_count`, `execution_error_count`
  - `raw_matches` (List of raw alert matches with `alert_classification = "UNKNOWN"`)
  - `executed_at` (UTC timestamp)
- **Validation Rules**: None.
- **Processing Flow**:
  1. Retrieve rule from `SigmaRuleRepository`. If not found, return `404 Not Found`.
  2. Invoke `ReplayWorkflowService.run_replay(rule_id=rule.id)`.
  3. `ReplayWorkflowService`:
     - Resolves the rule's logsource category (`process_creation` $\to$ `deviceprocessevents.jsonl`, `network` $\to$ `devicenetworkevents.jsonl`).
     - Extracts `ExecutableRule` predicates and condition AST.
     - Streams telemetry events bounded by runner limits.
     - If telemetry file is missing on local disk, records `TOOL_ERROR` with `execution_error_count = 1`.
     - Executes `ReplayEngine`. If execution errors occur, records `TOOL_ERROR`. If matches > 0, records `PASS`. If matches == 0, records `NO_MATCH`.
     - Serializes every alert match explicitly with `alert_classification = "UNKNOWN"`.
     - Persists `ReplayRunRecord`.
  4. Return `201 Created` with `ReplayRunResponse`.
- **Application Service / Repository**: `ReplayWorkflowService.run_replay()`.
- **Indirect Research Calls**: `ReplayRunner`, `ReplayEngine`, `FieldNormalizer`, `stream_telemetry`.
- **Database Reads**: 1 read on `sigma_rules`.
- **Database Writes**: 1 row inserted into `replay_runs`.
- **Success Status**: `201 Created`
- **Success Response (Case 02 Example — 17 Raw Matches)**:
  ```json
  {
    "id": "replay-uuid-2",
    "rule_id": "rule-uuid-2",
    "replay_status": "PASS",
    "telemetry_source": "deviceprocessevents.jsonl",
    "events_evaluated": 500,
    "match_count": 17,
    "execution_error_count": 0,
    "raw_matches": [
      {
        "event_id": "evt-101",
        "timestamp": "2026-10-01T12:00:00Z",
        "matched_predicates": ["selection_schtasks"],
        "alert_classification": "UNKNOWN"
      }
    ],
    "executed_at": "2026-10-28T14:10:00.000000Z"
  }
  ```
- **Success Response (Case 03 Example — Tool Error on Missing Telemetry)**:
  ```json
  {
    "id": "replay-uuid-3",
    "rule_id": "rule-uuid-3",
    "replay_status": "TOOL_ERROR",
    "telemetry_source": "devicenetworkevents.jsonl",
    "events_evaluated": 0,
    "match_count": 0,
    "execution_error_count": 1,
    "raw_matches": [],
    "executed_at": "2026-10-28T14:10:00.000000Z"
  }
  ```
- **Errors**:
  - `404 Not Found`: Rule not found.
- **Scientific / Provenance Constraints**:
  - **Crucial Rule**: Raw matches are strictly classified as **`UNKNOWN`**. Replay against unannotated telemetry cannot determine ground truth and must never claim True Positives or False Positives.
- **Idempotency**: `NO` (Records a new execution run on every invocation).
- **Frontend Usage**: Triggered by "Run Telemetry Replay" button on the rule detail page.

---

### 7.2 List Rule Replay Runs
- **Method**: `GET`
- **Path**: `/api/v1/rules/{rule_id}/replay-runs`
- **Purpose**: List historical telemetry replay runs for a specific rule.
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
     > **APP3_APPLICATION_SERVICE_GAP**: `ReplayWorkflowService` lacks a list query helper. In APP-3, this endpoint will call `ReplayRunRepository.list_by_rule_id(rule_id)` via repository injection.
  3. Query matching `ReplayRunRecord` objects ordered by `executed_at` descending.
  4. Return `200 OK` with `List[ReplayRunResponse]`.
- **Application Service / Repository**: `ReplayRunRepository.list_by_rule_id()`.
- **Indirect Research Calls**: None.
- **Database Reads**: 1 read on `sigma_rules`, 1 select on `replay_runs`.
- **Database Writes**: None.
- **Success Status**: `200 OK`
- **Success Response**: List of `ReplayRunResponse` objects.
- **Errors**:
  - `404 Not Found`: Rule not found.
- **Scientific / Provenance Constraints**: Preserves historical alert counts.
- **Idempotency**: `READ_ONLY`
- **Frontend Usage**: Replay history table on the rule detail page.

---

### 7.3 Get Replay Run Details
- **Method**: `GET`
- **Path**: `/api/v1/replay-runs/{run_id}`
- **Purpose**: Retrieve full details and raw alert match payloads for a single replay execution.
- **Path Parameters**:
  - `run_id` (String; 36-character UUID).
- **Query Parameters**: None.
- **Request Body**: None.
- **Client-Allowed Fields**: None.
- **System-Managed Fields**: All response fields.
- **Validation Rules**: None.
- **Processing Flow**:
  1. > [!NOTE]
     > **APP3_APPLICATION_SERVICE_GAP**: `ReplayWorkflowService` lacks a single-run query helper. In APP-3, this endpoint calls `ReplayRunRepository.get_by_id(run_id)`.
  2. Query `ReplayRunRepository.get_by_id(run_id)`. If not found, return `404 Not Found`.
  3. Return `200 OK` with `ReplayRunResponse`.
- **Application Service / Repository**: `ReplayRunRepository.get_by_id()`.
- **Indirect Research Calls**: None.
- **Database Reads**: 1 read on `replay_runs`.
- **Database Writes**: None.
- **Success Status**: `200 OK`
- **Success Response**: Full `ReplayRunResponse`.
- **Errors**:
  - `404 Not Found`: Replay run not found.
- **Scientific / Provenance Constraints**: None.
- **Idempotency**: `READ_ONLY`
- **Frontend Usage**: Modal view for inspecting individual alert match events.

## 8. Error Matrix

| Endpoint | Status | Code | Cause |
|:---|:---:|:---|:---|
| `POST /rules/{id}/replay-runs` | 404 | `RESOURCE_NOT_FOUND` | Rule UUID not found |
| `GET /rules/{id}/replay-runs` | 404 | `RESOURCE_NOT_FOUND` | Rule UUID not found |
| `GET /replay-runs/{id}` | 404 | `RESOURCE_NOT_FOUND` | Replay run UUID not found |

## 9. Database Side Effects
- `POST /rules/{id}/replay-runs`: Inserts 1 row into `replay_runs`.
- `GET` endpoints: Pure read-only queries.

## 10. Scientific Constraints
- Telemetry replay evaluates empirical execution feasibility against raw event streams.
- Raw alert matches must **never** be labeled as True Positives or False Positives. They are strictly classified as `UNKNOWN`.

## 11. Extension Points
- Future custom telemetry file upload or selection via request body (`FUTURE EXTENSION`).
- Integration with external streaming log test harnesses.

## 12. Change Impact
Modifying `REPLAY_API.md` impacts:
- Replay card on rule detail page (planned APP-4 component: `RuleReplayView.vue`).
- Alert inspection drawer.
- Automated API tests (`tests/api/test_api_replay.py`).

