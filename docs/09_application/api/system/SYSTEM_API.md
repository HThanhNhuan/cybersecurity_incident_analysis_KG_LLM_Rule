# System API

## 1. Responsibility
The System domain owns foundational service health, runtime capability inspection, environment reporting, and verification of frozen research and persistence checkpoints.

## 2. Non-Responsibilities
- Does not ingest or query threat intelligence tickets.
- Does not execute rule generation, replay, or evaluation.
- Does not modify database state or runtime component configurations.

## 3. APP-2 Dependencies
- SQLAlchemy `SessionLocal` or database engine ping (`SELECT 1`).
- `AuthoritativeSeedLoader.AUTHORITATIVE_CASES` disk artifact existence checks.
- Environment variables (`OPENAI_LIVE_ENABLED`).
- Inspection of injected application service adapters (`retriever`, `graph_service`, `grounding_adapter`, `llm_provider`).

## 4. Endpoint Inventory

| Method | Path | Purpose | State-Changing? |
|:---:|:---|:---|:---:|
| `GET` | `/api/v1/health` | Service health and research checkpoints | No |
| `GET` | `/api/v1/capabilities` | Inspect runtime adapter availability | No |

## 5. Request Models
None (all endpoints in this domain are parameterless `GET` requests).

## 6. Response Models
Refer to canonical definitions in [`API_SCHEMA_CATALOG.md`](../API_SCHEMA_CATALOG.md#1-system-models):
- `HealthResponse`
- `CapabilitiesResponse`

## 7. Detailed Endpoint Contracts

### 7.1 Health Check
- **Method**: `GET`
- **Path**: `/api/v1/health`
- **Purpose**: Verify web service health, database connectivity, and report operational research checkpoints.
- **Path Parameters**: None.
- **Query Parameters**: None.
- **Request Body**: None.
- **Client-Allowed Fields**: None.
- **System-Managed Fields**: All response fields.
- **Validation Rules**: None.
- **Processing Flow**:
  1. Ping SQLite database using an infrastructure-only query: `SELECT 1`.
  2. Verify authoritative research cases exist on local disk.
  3. Assemble status, research checkpoint (`f38dd00`), and persistence checkpoint (`2ff3ad7`).
  4. Return `200 OK` with `HealthResponse`.
- **Application Service / Repository**: Direct database session ping (`Session.execute(text("SELECT 1"))`).
- **Indirect Research Calls**: None.
- **Database Reads**: 1 lightweight connectivity check (`SELECT 1`).
- **Health SQL Policy**: Ad-hoc raw SQL for business queries or domain entities is strictly forbidden across all API endpoints. An infrastructure connectivity ping (`SELECT 1`) is the sole permitted exception and is restricted exclusively to this health check route.
- **Database Writes**: None.
- **Success Status**: `200 OK`
- **Success Response**:
  ```json
  {
    "status": "HEALTHY",
    "application": "CTI Detection Engineering Demonstrator",
    "api_version": "v1",
    "research_checkpoint": "f38dd00",
    "app_checkpoint": "2ff3ad7",
    "database": "CONNECTED",
    "frozen_demo_available": true
  }
  ```
- **Errors**:
  - `500 Internal Server Error`: `error.code: DATABASE_UNAVAILABLE`, message: `"Database connection is unavailable."` (Refer to canonical shared definition in [`API_ERROR_CONTRACT.md`](../API_ERROR_CONTRACT.md#2-canonical-error-code-catalog)). The response remains strictly sanitized and never leaks database URLs, connection strings, filesystem paths, stack traces, internal exceptions, or credentials.
- **Scientific / Provenance Constraints**: Reports immutable research commit (`f38dd00`) and persistence baseline (`2ff3ad7`).
- **Idempotency**: `READ_ONLY`
- **Frontend Usage**: Polled on web application boot before mounting dashboard routes.

---

### 7.2 Capabilities Inspection
- **Method**: `GET`
- **Path**: `/api/v1/capabilities`
- **Purpose**: Inform client which optional runtime adapters are configured, enabling honest UI gating for live generation.
- **Path Parameters**: None.
- **Query Parameters**: None.
- **Request Body**: None.
- **Client-Allowed Fields**: None.
- **System-Managed Fields**: All response fields.
- **Validation Rules**: None.
- **Processing Flow**:
  1. Inspect runtime configuration for frozen demo outputs on disk.
  2. Inspect live generation prerequisites (`OPENAI_LIVE_ENABLED=true` and LLM provider availability).
  3. Inspect replay engine status against local telemetry fixtures.
  4. Inspect evaluation baseline status for authoritative frozen benchmark cases.
  5. Inspect runtime registration for individual components (`retrieval`, `knowledge_graph`, `grounding_adapter`, `llm_drafting`). Allowed status values: `AVAILABLE`, `LIMITED`, `NOT_CONFIGURED`, `DISABLED`.
  6. Assemble and return `200 OK` with `CapabilitiesResponse`.
- **Application Service / Repository**: Inspection of application runtime dependency injection context and environment.
- **Indirect Research Calls**: None.
- **Database Reads**: None.
- **Database Writes**: None.
- **Success Status**: `200 OK`
- **Success Response**:
  ```json
  {
    "frozen_demo": {
      "status": "AVAILABLE",
      "description": "Historical research cases (01, 02, 03) can be projected and evaluated with zero external dependencies."
    },
    "live_generation": {
      "status": "LIMITED",
      "description": "Live generation is limited by configured runtime components."
    },
    "replay": {
      "status": "AVAILABLE",
      "description": "Telemetry replay execution engine is operational against local telemetry fixtures."
    },
    "controlled_evaluation": {
      "status": "AVAILABLE",
      "scope": "authoritative frozen cases only",
      "description": "Scientific rule evaluation baseline against ground truth is operational for authoritative benchmark cases."
    },
    "components": {
      "retrieval": "NOT_CONFIGURED",
      "knowledge_graph": "NOT_CONFIGURED",
      "grounding_adapter": "NOT_CONFIGURED",
      "llm_drafting": "DISABLED"
    }
  }
  ```
- **Errors**: None.
- **Scientific / Provenance Constraints**: Prevents frontend from misleading analysts into thinking unconfigured live pipelines are fully operational.
- **Idempotency**: `READ_ONLY`
- **Frontend Usage**: Disables or adds informational tooltips to the "Run Live Generation" button on ticket detail views.

## 8. Error Matrix

| Endpoint | Status | Code | Cause |
|:---|:---:|:---|:---|
| `/health` | 500 | `DATABASE_UNAVAILABLE` | Infrastructure database connectivity check (`SELECT 1`) failed |

## 9. Database Side Effects
Zero mutations. Pure read-only queries.

## 10. Scientific Constraints
Must strictly report factual operational checkpoints. Cannot claim `frozen_demo_available = true` if disk outputs are missing.

## 11. Extension Points
- Runtime capability status additions (e.g. reporting vector database connectivity or Neo4j graph connection status).
- Diagnostic health metrics (e.g. disk space check for `outputs/`).

## 12. Change Impact
Modifying `SYSTEM_API.md` impacts:
- Web demonstrator bootstrap logic (planned APP-4 component: `App.vue` or router guards).
- Capabilities display badges on the top navigation bar.
- Automated API test suite (`tests/api/test_api_system.py`).

