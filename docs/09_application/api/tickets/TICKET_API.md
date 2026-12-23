# Tickets API

## 1. Responsibility
The Tickets domain owns the ingestion, listing, filtering, and retrieval of security threat intelligence tickets. It serves as the entry boundary for analyst-supplied threat reports.

## 2. Non-Responsibilities
- Does not execute rule generation, detection specification synthesis, or compiler runs.
- Does not evaluate rules against telemetry or benchmarks.
- Does not support editing, mutation, or deletion of tickets in the MVP (ingestion is append-only).

## 3. APP-2 Dependencies
- `SecurityTicketRepository` (`backend/persistence/repositories/ticket_repo.py`).
- `SecurityTicketRecord` (`backend/persistence/models.py`).

## 4. Endpoint Inventory

| Method | Path | Purpose | State-Changing? |
|:---:|:---|:---|:---:|
| `POST` | `/api/v1/tickets` | Ingest new security ticket | Yes |
| `GET` | `/api/v1/tickets` | Paginated list of ingested tickets | No |
| `GET` | `/api/v1/tickets/{ticket_id}` | Retrieve ticket details by UUID or business ID | No |

## 5. Request Models
Refer to canonical definitions in [`API_SCHEMA_CATALOG.md`](../API_SCHEMA_CATALOG.md#2-ticket-models):
- `TicketCreateRequest`

## 6. Response Models
Refer to canonical definitions in [`API_SCHEMA_CATALOG.md`](../API_SCHEMA_CATALOG.md#2-ticket-models):
- `TicketResponse`
- `TicketListResponse`

## 7. Detailed Endpoint Contracts

### 7.1 Ingest Security Ticket
- **Method**: `POST`
- **Path**: `/api/v1/tickets`
- **Purpose**: Ingest an unstructured threat report or security ticket into the database.
- **Path Parameters**: None.
- **Query Parameters**: None.
- **Request Body**: `TicketCreateRequest`
  ```json
  {
    "ticket_id": "TICKET-CUSTOM-001",
    "title": "Suspicious PowerShell Execution",
    "severity": "HIGH",
    "raw_content": "Attacker executed powershell.exe -enc ... communicating with 198.51.100.25."
  }
  ```
- **Client-Allowed Fields**:
  - `ticket_id` (Required string, 1–64 chars; analyst-supplied business identifier)
  - `title` (Required string, 1–255 chars)
  - `severity` (Required string: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`)
  - `raw_content` (Required string, min length 1)
- **System-Managed Fields**:
  - `id` (Auto-generated UUID4)
  - `raw_hash` (Computed SHA-256 of `raw_content`)
  - `status` (Set to `INGESTED`)
  - `observables` (Initialized to `[]`)
  - `quality_gate_result` (Initialized to `{}`)
  - `created_at`, `updated_at` (UTC timestamps)
- **Validation Rules**:
  - `extra="forbid"`: Rejects unrecognized payload keys.
  - `ticket_id`: Required string; must be unique across all tickets.
  - `severity`: Validates against case-insensitive allowed values.
- **Processing Flow**:
  1. Validate request body against `TicketCreateRequest`.
  2. Query `SecurityTicketRepository.get_by_ticket_id(ticket_id)`. If exists, abort with `409 Conflict`.
  3. Compute `raw_hash = hashlib.sha256(raw_content.encode("utf-8")).hexdigest()`.
  4. Instantiate `SecurityTicketRecord` with system fields.
  5. Call `SecurityTicketRepository.save(ticket_record)`.
  6. Return `201 Created` with `TicketResponse`.
- **Application Service / Repository**: `SecurityTicketRepository.save()`, `SecurityTicketRepository.get_by_ticket_id()`.
- **Indirect Research Calls**: None (ST-1 normalization executes downstream during generation).
- **Database Reads**: 1 read on `security_tickets` to check for duplicate `ticket_id`.
- **Database Writes**: 1 row inserted into `security_tickets`.
- **Success Status**: `201 Created`
- **Success Response**:
  ```json
  {
    "id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
    "ticket_id": "TICKET-CUSTOM-001",
    "title": "Suspicious PowerShell Execution",
    "severity": "HIGH",
    "status": "INGESTED",
    "raw_content": "Attacker executed powershell.exe -enc ... communicating with 198.51.100.25.",
    "raw_hash": "a1b2c3d4e5f6...64hex",
    "observables": [],
    "quality_gate_result": {},
    "created_at": "2026-10-28T14:00:00.000000Z",
    "updated_at": "2026-10-28T14:00:00.000000Z"
  }
  ```
- **Errors**:
  - `409 Conflict`: `error.code: DUPLICATE_TICKET_ID`, message: `"Ticket with business ID TICKET-CUSTOM-001 already exists."`
  - `422 Unprocessable Entity`: `error.code: VALIDATION_ERROR`, invalid schema or missing required field.
- **Scientific / Provenance Constraints**: Immediately binds the raw content to a SHA-256 digest to guarantee tamper-evident traceability throughout subsequent generation runs.
- **Idempotency**: `NO` (Duplicate business `ticket_id` returns 409 Conflict).
- **Frontend Usage**: Ingestion modal or page where analysts submit threat intelligence text.

---

### 7.2 List Tickets
- **Method**: `GET`
- **Path**: `/api/v1/tickets`
- **Purpose**: Paginated retrieval of ingested security tickets with optional filtering.
- **Path Parameters**: None.
- **Query Parameters**:
  - `severity` (Optional string: filter by severity level)
  - `status` (Optional string: filter by status e.g. `INGESTED`, `ENRICHED`)
  - `limit` (Optional int, default `50`, bounds $1 \le \text{limit} \le 200$)
  - `offset` (Optional int, default `0`, bound $\text{offset} \ge 0$)
- **Request Body**: None.
- **Client-Allowed Fields**: Query parameters only.
- **System-Managed Fields**: All response fields.
- **Validation Rules**: Standard integer pagination bounds.
- **Processing Flow**:
  1. Validate pagination bounds.
  2. > [!NOTE]
     > **APP3_APPLICATION_SERVICE_GAP**: Current `SecurityTicketRepository.list_tickets(limit, offset)` supports pagination but lacks native `severity` and `status` keyword filters. In APP-3, `SecurityTicketRepository` must be augmented with optional `severity` and `status` filter parameters. Route handlers must never write inline raw SQL to implement these filters.
  3. Query matching ticket records and total count.
  4. Return `200 OK` with `TicketListResponse`.
- **Application Service / Repository**: `SecurityTicketRepository.list_tickets()`, `SecurityTicketRepository.count()`.
- **Indirect Research Calls**: None.
- **Database Reads**: 1 select query + 1 count query on `security_tickets`.
- **Database Writes**: None.
- **Success Status**: `200 OK`
- **Success Response**:
  ```json
  {
    "items": [
      {
        "id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
        "ticket_id": "TICKET-CUSTOM-001",
        "title": "Suspicious PowerShell Execution",
        "severity": "HIGH",
        "status": "INGESTED",
        "raw_content": "Attacker executed...",
        "raw_hash": "a1b2c3d4...",
        "observables": [],
        "quality_gate_result": {},
        "created_at": "2026-10-28T14:00:00.000000Z",
        "updated_at": "2026-10-28T14:00:00.000000Z"
      }
    ],
    "total": 1,
    "limit": 50,
    "offset": 0
  }
  ```
- **Errors**:
  - `422 Unprocessable Entity`: Invalid query parameters.
- **Scientific / Provenance Constraints**: None.
- **Idempotency**: `READ_ONLY`
- **Frontend Usage**: Primary table view on the Tickets page.

---

### 7.3 Get Ticket Details
- **Method**: `GET`
- **Path**: `/api/v1/tickets/{ticket_id}`
- **Purpose**: Retrieve full details of an ingested security ticket by its UUID or business `ticket_id`.
- **Path Parameters**:
  - `ticket_id` (String; accepts either a 36-character UUID or a business ticket ID like `TICKET-LLM-001` or `TICKET-CUSTOM-001`).
  - *Note*: Case identifiers (such as `case_01_powershell_encoded`) are **not** ticket IDs and must not be used here.
- **Query Parameters**: None.
- **Request Body**: None.
- **Client-Allowed Fields**: None.
- **System-Managed Fields**: All response fields.
- **Validation Rules**: None.
- **Processing Flow**:
  1. Attempt retrieval by UUID via `SecurityTicketRepository.get_by_id(ticket_id)`.
  2. If not found, attempt retrieval by business ID via `SecurityTicketRepository.get_by_ticket_id(ticket_id)`.
  3. If still not found, return `404 Not Found`.
  4. Return `200 OK` with `TicketResponse`.
- **Application Service / Repository**: `SecurityTicketRepository.get_by_id()`, `SecurityTicketRepository.get_by_ticket_id()`.
- **Indirect Research Calls**: None.
- **Database Reads**: 1–2 reads on `security_tickets`.
- **Database Writes**: None.
- **Success Status**: `200 OK`
- **Success Response**: *(Same as `TicketResponse` in 7.1)*
- **Errors**:
  - `404 Not Found`: `error.code: RESOURCE_NOT_FOUND`, message: `"Ticket not found: {ticket_id}"`
- **Scientific / Provenance Constraints**: None.
- **Idempotency**: `READ_ONLY`
- **Frontend Usage**: Ticket detail drawer and starting point for launching live generation.

## 8. Error Matrix

| Endpoint | Status | Code | Cause |
|:---|:---:|:---|:---|
| `POST /tickets` | 409 | `DUPLICATE_TICKET_ID` | Business `ticket_id` already exists |
| `POST /tickets` | 422 | `VALIDATION_ERROR` | Missing required field, empty content, or invalid severity |
| `GET /tickets/{id}` | 404 | `RESOURCE_NOT_FOUND` | Ticket UUID or business ID not found |

## 9. Database Side Effects
- `POST /tickets`: Inserts 1 row into `security_tickets`.
- `GET /tickets`: Read-only.
- `GET /tickets/{id}`: Read-only.

## 10. Scientific Constraints
- Preserves raw input text byte-for-byte; computes and locks `raw_hash` upon ingestion.
- Never mutates ticket text once ingested.

## 11. Extension Points
- Additional metadata fields (e.g. external MISP event UUID, incident reference).
- Advanced full-text search across `raw_content`.
- Bulk ticket import endpoint.

## 12. Change Impact
Modifying `TICKET_API.md` impacts:
- Ingestion UI form (planned APP-4 component: `TicketCreateModal.vue`).
- Ticket catalog table (planned APP-4 component: `TicketList.vue`).
- Generation launch view (planned APP-4 component: `GenerationStudio.vue`).
- Automated tests (`tests/api/test_api_tickets.py`).

