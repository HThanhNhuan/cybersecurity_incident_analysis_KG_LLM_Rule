# Dashboard API

## 1. Responsibility
The Dashboard domain owns the high-level operational overview and scientific summary endpoint. It aggregates live database entity counts while surfacing the immutable controlled benchmark evaluation results.

## 2. Non-Responsibilities
- Does not compute live precision/recall across unannotated rules.
- Does not modify any underlying records.
- Does not conflate experimental research metrics with production operational monitoring.

## 3. APP-2 Dependencies & Capability Audit

### 3.1 Existing APP-2 Capabilities
- `SecurityTicketRepository.count()` — Unconditional total count of security tickets (`ticket_count`).
- `GenerationRunRepository.count()` — Unconditional total count of generation runs (`generation_run_count`).
- `SigmaRuleRepository.count()` — Unconditional total count of compiled Sigma rules (`rule_count`).
- Frozen research baseline constants bound to `f38dd00` (RULE-5 benchmark metrics and RULE-2 conformance rates).

### 3.2 APP3_APPLICATION_SERVICE_GAP: Filtered Counts
Existing APP-2 repositories only provide unconditional row counts (`count()`). They do **not** support status filtering or authoritative case filtering.
Specifically:
- `completed_generation_count` and `failed_generation_count`: Require additive capability to count generation runs by status (`status="COMPLETED"`, `status="FAILED"`).
- `active_rule_count`: Requires additive capability to count Sigma rules by status (`status="ACTIVE"`).
- `frozen_case_count`: Requires additive capability to count seeded authoritative cases in SQLite.

**Architectural Policy**: Route handlers must **never** circumvent repositories by executing ad-hoc raw SQL queries. In APP-3, an additive query service `DashboardQueryService` (located in `backend/application/queries/`) backed by additive repository methods (e.g., `GenerationRunRepository.count_by_status()`, `SigmaRuleRepository.count_by_status()`, and an authoritative case check) must be implemented.

## 4. Endpoint Inventory

| Method | Path | Purpose | State-Changing? |
|:---:|:---|:---|:---:|
| `GET` | `/api/v1/dashboard/summary` | Aggregated demonstrator counts and research benchmark summary | No |

## 5. Request Models
None.

## 6. Response Models
Refer to canonical definitions in [`API_SCHEMA_CATALOG.md`](../API_SCHEMA_CATALOG.md#7-provenance--dashboard-models):
- `DashboardSummaryResponse`

## 7. Detailed Endpoint Contracts

### 7.1 Get Dashboard Summary
- **Method**: `GET`
- **Path**: `/api/v1/dashboard/summary`
- **Purpose**: Retrieve top-level operational counts and the authoritative frozen research benchmark evaluation summary.
- **Path Parameters**: None.
- **Query Parameters**: None.
- **Request Body**: None.
- **Client-Allowed Fields**: None.
- **System-Managed Fields**: All response fields.
- **Validation Rules**: None.
- **Processing Flow**:
  1. > [!NOTE]
     > **APP3_APPLICATION_SERVICE_GAP**: Composed read service `DashboardQueryService` in `backend/application/queries/` aggregates repository counts using additive filtered query methods and combines them with immutable research constants.
  2. Query live database counts:
     - `ticket_count`: total rows in `security_tickets` via `SecurityTicketRepository.count()`.
     - `generation_run_count`: total rows in `generation_runs` via `GenerationRunRepository.count()`.
     - `completed_generation_count`: rows with `status = "COMPLETED"` via `GenerationRunRepository.count_by_status("COMPLETED")`.
     - `failed_generation_count`: rows with `status = "FAILED"` via `GenerationRunRepository.count_by_status("FAILED")`.
     - `rule_count`: total rows in `sigma_rules` via `SigmaRuleRepository.count()`.
     - `active_rule_count`: rows with `status = "ACTIVE"` via `SigmaRuleRepository.count_by_status("ACTIVE")`.
     - `frozen_case_count`: count of projected authoritative cases in SQLite.
  3. Load immutable frozen research benchmark metrics bound to `research_checkpoint = "f38dd00"`:
     - `macro_precision`: `0.8889`
     - `macro_recall`: `1.0`
     - `macro_f1`: `0.9333`
     - `macro_fpr`: `0.1111`
     - `leakage_status`: `"UNRESOLVED"`
     - `verdict`: `"PASS WITH PARTIAL EVALUATION"`
     - `note`: `"Metrics derived from controlled procedure-derived benchmark. External validity not claimed."`
  4. Load frozen Sigma conformance validation metrics:
     - `pysigma_parse_rate`: `1.0`
     - `json_schema_valid_rate`: `1.0`
     - `overall_status`: `"PASS"`
  5. Assemble and return `200 OK` with `DashboardSummaryResponse`.
- **Application Service / Repository**: Planned `DashboardQueryService`.
- **Indirect Research Calls**: None.
- **Database Reads**: Count queries across `security_tickets`, `generation_runs`, and `sigma_rules`.
- **Database Writes**: None.
- **Success Status**: `200 OK`
- **Success Response**:
  ```json
  {
    "application": {
      "ticket_count": 3,
      "generation_run_count": 3,
      "completed_generation_count": 3,
      "failed_generation_count": 0,
      "rule_count": 3,
      "active_rule_count": 3,
      "frozen_case_count": 3
    },
    "controlled_benchmark": {
      "scope": "3 frozen representative cases / 15 event-rule pairs",
      "macro_precision": 0.8889,
      "macro_recall": 1.0,
      "macro_f1": 0.9333,
      "macro_fpr": 0.1111,
      "leakage_status": "UNRESOLVED",
      "verdict": "PASS WITH PARTIAL EVALUATION",
      "note": "Metrics derived from controlled procedure-derived benchmark. External validity not claimed."
    },
    "sigma_conformance": {
      "scope": "3 / 3 frozen representative rules",
      "pysigma_parse_rate": 1.0,
      "json_schema_valid_rate": 1.0,
      "overall_status": "PASS"
    }
  }
  ```
- **Errors**: None.
- **Scientific / Provenance Constraints**:
  - **Strict Boundary**: Live application counts are kept strictly separate from controlled scientific benchmark metrics. The system **never** derives an "aggregate accuracy" score from unannotated live runs.
- **Idempotency**: `READ_ONLY`
- **Frontend Usage**: Powers the top metrics cards and summary charts on the Overview dashboard (planned APP-4 component: `DashboardView.vue`).

## 8. Error Matrix
None.

## 9. Database Side Effects
Zero mutations. Pure read-only aggregation.

## 10. Scientific Constraints
- Benchmark metrics are checkpoint-scoped immutable constants bound to `f38dd00`.
- The dashboard must explicitly display the controlled scope and unresolved leakage state.

## 11. Extension Points
- Additional scoped summary cards (e.g. Breakdown of rules by MITRE tactic).
- Live execution duration distribution graphs.

## 12. Change Impact
Modifying `DASHBOARD_API.md` impacts:
- Top-level Overview dashboard (planned APP-4 component: `DashboardView.vue`).
- Automated API tests (`tests/api/test_api_dashboard.py`).

