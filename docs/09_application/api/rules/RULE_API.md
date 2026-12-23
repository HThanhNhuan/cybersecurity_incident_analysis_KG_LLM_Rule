# Rules API

## 1. Responsibility
The Rules domain owns the compiled Sigma rule repository, rule detail inspection, pySigma/schema conformance validation records, and SIEM backend query translations.

## 2. Non-Responsibilities
- Does not generate or compile rules (owned by Generation domain).
- Does not execute telemetry replay (owned by Replay domain).
- Does not evaluate benchmark accuracy (owned by Evaluation domain).
- Does not allow manual in-place editing, updating, or deletion of rules (rules are append-only and immutable).

## 3. APP-2 Dependencies
- `SigmaRuleRepository` (`backend/persistence/repositories/sigma_rule_repo.py`).
- `ValidationRunRepository` (`backend/persistence/repositories/validation_run_repo.py`).
- `TranslationRunRepository` (`backend/persistence/repositories/translation_run_repo.py`).
- `SigmaRuleRecord`, `ValidationRunRecord`, `TranslationRunRecord` (`backend/persistence/models.py`).

## 4. Endpoint Inventory

| Method | Path | Purpose | State-Changing? |
|:---:|:---|:---|:---:|
| `GET` | `/api/v1/rules` | Paginated list of compiled Sigma rules | No |
| `GET` | `/api/v1/rules/{rule_id}` | Retrieve rule details, YAML, and manifest | No |
| `GET` | `/api/v1/rules/{rule_id}/validations` | List conformance validation runs | No |
| `GET` | `/api/v1/rules/{rule_id}/translations` | List backend query translations | No |

## 5. Request Models
None (all endpoints in this domain are read-only `GET` requests).

## 6. Response Models
Refer to canonical definitions in [`API_SCHEMA_CATALOG.md`](../API_SCHEMA_CATALOG.md#5-rule-models):
- `RuleSummaryResponse`
- `RuleListResponse`
- `RuleDetailResponse`
- `ValidationRunResponse`
- `TranslationRunResponse`

## 7. Detailed Endpoint Contracts

### 7.1 List Rules
- **Method**: `GET`
- **Path**: `/api/v1/rules`
- **Purpose**: Paginated listing of compiled Sigma rules with filtering by status, logical rule ID, or authoritative case.
- **Path Parameters**: None.
- **Query Parameters**:
  - `status` (Optional string: `ACTIVE`, `INVALID`).
  - `logical_rule_id` (Optional string: filter by logical rule group ID).
  - `authoritative_case_id` (Optional string: filter by frozen case ID).
  - `limit` (Optional int, default `50`, bounds $1 \le \text{limit} \le 200$).
  - `offset` (Optional int, default `0`, bound $\text{offset} \ge 0$).
- **Request Body**: None.
- **Client-Allowed Fields**: Query parameters only.
- **System-Managed Fields**: All response fields.
- **Validation Rules**: Standard integer pagination bounds.
- **Processing Flow**:
  1. Validate query parameters.
  2. > [!NOTE]
     > **APP3_APPLICATION_SERVICE_GAP**: Current `SigmaRuleRepository.list_rules(status, limit, offset)` supports status filtering and pagination, but lacks native `logical_rule_id` and `authoritative_case_id` filters. In APP-3, `SigmaRuleRepository` will be extended with these optional filters.
  3. Query matching rules and total count.
  4. Return `200 OK` with `RuleListResponse`.
- **Application Service / Repository**: `SigmaRuleRepository.list_rules()`, `SigmaRuleRepository.count()`.
- **Indirect Research Calls**: None.
- **Database Reads**: 1 select query + 1 count query on `sigma_rules`.
- **Database Writes**: None.
- **Success Status**: `200 OK`
- **Success Response**:
  ```json
  {
    "items": [
      {
        "id": "a1b2c3d4-4bad-9bdd-2b0d7b3dcb6d",
        "logical_rule_id": "LR-WIN-PS-001",
        "version": 1,
        "title": "Suspicious Encoded PowerShell Execution",
        "level": "high",
        "status": "ACTIVE",
        "artifact_sha256": "4a5b6c...64hex",
        "authoritative_case_id": "case_01_powershell_encoded",
        "created_at": "2026-10-28T14:00:00.000000Z"
      }
    ],
    "total": 1,
    "limit": 50,
    "offset": 0
  }
  ```
- **Errors**:
  - `422 Unprocessable Entity`: Invalid query parameters.
- **Scientific / Provenance Constraints**: Reports immutable version and exact SHA-256 digest.
- **Idempotency**: `READ_ONLY`
- **Frontend Usage**: Primary table on the Rules page.

---

### 7.2 Get Rule Details
- **Method**: `GET`
- **Path**: `/api/v1/rules/{rule_id}`
- **Purpose**: Retrieve full details of a compiled Sigma rule, including complete YAML text, compilation manifest, validation records, and SIEM query translations.
- **Path Parameters**:
  - `rule_id` (String; 36-character UUID).
- **Query Parameters**: None.
- **Request Body**: None.
- **Client-Allowed Fields**: None.
- **System-Managed Fields**: All response fields.
- **Validation Rules**: None.
- **Processing Flow**:
  1. Query `SigmaRuleRepository.get_by_id(rule_id)`. If not found, return `404 Not Found`.
  2. > [!NOTE]
     > **Composition Policy**: To ensure thread and session safety without relying on unjoined lazy relationships outside active sessions, `RuleDetailResponse` is composed explicitly by querying:
     > - `SigmaRuleRepository.get_by_id(rule_id)`
     > - `ValidationRunRepository.list_by_rule_id(rule_id)`
     > - `TranslationRunRepository.list_by_rule_id(rule_id)`
  3. Assemble `RuleDetailResponse`.
  4. Return `200 OK`.
- **Application Service / Repository**: `SigmaRuleRepository`, `ValidationRunRepository`, `TranslationRunRepository`.
- **Indirect Research Calls**: None (Never compiles, validates, or translates on `GET`).
- **Database Reads**: 3 select queries (`sigma_rules`, `validation_runs`, `translation_runs`).
- **Database Writes**: None.
- **Success Status**: `200 OK`
- **Success Response**: Full `RuleDetailResponse` (see canonical schema).
- **Errors**:
  - `404 Not Found`: Rule not found.
- **Scientific / Provenance Constraints**: Outputs relative POSIX path and lowercase 64-char SHA-256 digest.
- **Idempotency**: `READ_ONLY`
- **Frontend Usage**: Main rule view with tabs for Sigma YAML, Compilation Manifest, and Splunk Query.

---

### 7.3 Get Rule Validations
- **Method**: `GET`
- **Path**: `/api/v1/rules/{rule_id}/validations`
- **Purpose**: List external Sigma conformance validation records for a specific rule.
- **Path Parameters**:
  - `rule_id` (String; 36-character UUID).
- **Query Parameters**: None.
- **Request Body**: None.
- **Client-Allowed Fields**: None.
- **System-Managed Fields**: All response fields.
- **Validation Rules**: None.
- **Processing Flow**:
  1. Verify rule existence in `SigmaRuleRepository`. If not found, return `404 Not Found`.
  2. Query `ValidationRunRepository.list_by_rule_id(rule_id)`.
  3. Return `200 OK` with `List[ValidationRunResponse]`.
- **Application Service / Repository**: `ValidationRunRepository.list_by_rule_id()`.
- **Indirect Research Calls**: None.
- **Database Reads**: 1 read on `sigma_rules`, 1 read on `validation_runs`.
- **Database Writes**: None.
- **Success Status**: `200 OK`
- **Success Response**:
  ```json
  [
    {
      "id": "val-uuid-1",
      "rule_id": "rule-uuid-1",
      "conformance_status": "CONFORMANCE_VERIFIED",
      "pysigma_valid": true,
      "schema_valid": true,
      "issues": [],
      "evaluated_at": "2026-10-28T14:00:00.000000Z"
    }
  ]
  ```
- **Errors**:
  - `404 Not Found`: Rule not found.
- **Scientific / Provenance Constraints**: Pure read of historical validation; never re-executes pySigma or JSON schema gates.
- **Idempotency**: `READ_ONLY`
- **Frontend Usage**: Conformance validation history card.

---

### 7.4 Get Rule Translations
- **Method**: `GET`
- **Path**: `/api/v1/rules/{rule_id}/translations`
- **Purpose**: List target SIEM query translation records for a specific rule.
- **Path Parameters**:
  - `rule_id` (String; 36-character UUID).
- **Query Parameters**: None.
- **Request Body**: None.
- **Client-Allowed Fields**: None.
- **System-Managed Fields**: All response fields.
- **Validation Rules**: None.
- **Processing Flow**:
  1. Verify rule existence in `SigmaRuleRepository`. If not found, return `404 Not Found`.
  2. Query `TranslationRunRepository.list_by_rule_id(rule_id)`.
  3. Return `200 OK` with `List[TranslationRunResponse]`.
- **Application Service / Repository**: `TranslationRunRepository.list_by_rule_id()`.
- **Indirect Research Calls**: None.
- **Database Reads**: 1 read on `sigma_rules`, 1 read on `translation_runs`.
- **Database Writes**: None.
- **Success Status**: `200 OK`
- **Success Response**:
  ```json
  [
    {
      "id": "trans-uuid-1",
      "rule_id": "rule-uuid-1",
      "target_backend": "splunk",
      "pipeline": "sysmon",
      "conversion_status": "SUCCESS",
      "query_text": "index=windows EventCode=1 (CommandLine=\"*-enc*\")",
      "field_compatibility": {
        "compatible": true,
        "mapped_fields": ["CommandLine"]
      },
      "pipeline_field_compatibility": null,
      "error_message": null,
      "translated_at": "2026-10-28T14:00:00.000000Z"
    }
  ]
  ```
- **Errors**:
  - `404 Not Found`: Rule not found.
- **Scientific / Provenance Constraints**: Pure read of historical translation; never re-executes `SplunkBackendAdapter`.
- **Idempotency**: `READ_ONLY`
- **Frontend Usage**: SIEM query export tab on the rule detail page.

## 8. Error Matrix

| Endpoint | Status | Code | Cause |
|:---|:---:|:---|:---|
| `GET /rules/{id}` | 404 | `RESOURCE_NOT_FOUND` | Rule UUID not found |
| `GET /rules/{id}/validations` | 404 | `RESOURCE_NOT_FOUND` | Rule UUID not found |
| `GET /rules/{id}/translations` | 404 | `RESOURCE_NOT_FOUND` | Rule UUID not found |

## 9. Database Side Effects
Zero mutations. Pure read-only queries.

## 10. Scientific Constraints
- Compiled rules are append-only. No route exists to edit or overwrite rule YAML in-place.
- Validation and translation history are immutable audit records.

## 11. Extension Points
- Additional target SIEM query adapters (e.g. Microsoft Sentinel KQL, Elastic EQL).
- Rule diff and version comparison API.
- Direct raw YAML download endpoint (`/rules/{rule_id}/download`).

## 12. Change Impact
Modifying `RULE_API.md` impacts:
- Rules catalog table (planned APP-4 component: `RuleList.vue`).
- Rule inspection drawer (planned APP-4 component: `RuleDetail.vue`).
- Replay and Evaluation trigger components.
- Automated API tests (`tests/api/test_api_rules.py`).

