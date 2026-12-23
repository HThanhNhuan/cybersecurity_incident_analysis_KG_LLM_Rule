# API Shared Conventions

This document establishes the universal design conventions, data formatting rules, and protocol standards for all endpoints in the APP-3 REST API.

All domain contracts inherit these conventions. Domain-specific documents must not redefine or contradict them.

---

## 1. Routing & Protocol

- **Base Namespace**: `/api/v1`
- **Protocol**: HTTP/1.1 (JSON over HTTP)
- **Content Type**: `application/json; charset=utf-8` on all requests with a body and all responses.
- **Synchronous Execution Model**: All route handlers execute synchronously against SQLite and SQLAlchemy sessions, matching the APP-2 concurrency architecture.

---

## 2. Identifier & Hash Formatting

- **Resource Identifiers (UUIDs)**: All primary and foreign keys are canonical 36-character hyphenated UUID strings (UUID4 for live entities, UUID5 for authoritative frozen seed entities).
  - Example: `550e8400-e29b-41d4-a716-446655440000`
- **Cryptographic Hashes**: All content digests (raw report hash, specification hash, artifact hash) are serialized as lowercase 64-character hexadecimal SHA-256 strings.
  - Example: `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
- **Case Identifiers**: Fixed case keys for the three frozen thesis benchmark cases:
  - `case_01_powershell_encoded`
  - `case_02_scheduled_task`
  - `case_03_c2_network_connection`
- **Business Ticket Identifiers**: Formatted as uppercase hyphenated strings (e.g., `TICKET-LLM-001`, `TICKET-ST2-002`, `TICKET-DS-003`, `TICKET-CUSTOM-001`).
- **Logical Rule Identifiers**: Formatted as uppercase hyphenated strings (e.g., `LR-WIN-PS-001`, `LR-WIN-SCHTASKS-002`, `LR-NET-C2-003`).

---

## 3. Date & Time Conventions

- **Standard**: All timestamps are formatted according to ISO-8601 UTC:
  `YYYY-MM-DDTHH:MM:SS.ffffffZ` (or `+00:00`)
- **Timezone**: All internal and database times are strictly UTC (`timezone.utc`). Clients must supply UTC timestamps or ISO-8601 strings with explicit timezone offsets.

---

## 4. Path & Provenance Sanitization

- **Relative POSIX Paths Only**: Every file pointer in API responses is normalized to a relative POSIX path starting from the repository root.
  - Allowed: `outputs/rule_generation/examples/case_01_powershell_encoded/sigma_rule.yml`
  - Strictly Forbidden: `C:\CT502H\thesis-cti\...` or `/home/user/...`
- **Dual Error Sanitization**:
  - `safe_error_message`: Sanitized, path-stripped explanation safe for analyst-facing UI.
  - `internal_debug_trace`: Internal stack trace stored in database for server debugging. **Never exposed in public API responses.**

---

## 5. Pagination Standards

All collection endpoints (`GET /api/v1/tickets`, `GET /api/v1/rules`) follow standardized pagination query parameters and response envelopes:

### Query Parameters
- `limit`: Integer, default `50`, bounds $1 \le \text{limit} \le 200$.
- `offset`: Integer, default `0`, bound $\text{offset} \ge 0$.

### Response Envelope
```json
{
  "items": [ ... ],
  "total": 120,
  "limit": 50,
  "offset": 0
}
```

---

## 6. Null Metric Semantics

To uphold scientific integrity and prevent false precision:
- When a rule has not been evaluated against an independent ground-truth benchmark, or when ground-truth labels are absent:
  `tp`, `fp`, `tn`, `fn`, `precision`, `recall`, `f1_score`, `false_positive_rate` must serialize as **`null`**.
- The API strictly forbids defaulting uncalculated or ungrounded metrics to `0.0`.

---

## 7. HTTP Method Semantics

- **`GET`**: Strictly safe and read-only. Calling any `GET` endpoint must result in **zero** database insertions, updates, or deletions. `GET` must never trigger rule compilation, validation, or telemetry replay.
- **`POST`**: State-changing operations that create new runs, ingest tickets, or execute idempotent projections.

---

## 8. CORS Contract

To enable local frontend development with Vite:
- **Allowed Origins**: `http://localhost:5173`, `http://127.0.0.1:5173`
- **Allowed Methods**: `GET`, `POST`, `OPTIONS`
- **Allowed Headers**: `Content-Type`, `Accept`
- **Credentials**: Allowed for local origins. Wildcard origin (`*`) with credentials is explicitly forbidden.

---

## 9. Database Access & SQL Policy

- **No Raw SQL for Business Data**: Route handlers and API presentation services must never execute ad-hoc raw SQL queries for business data or domain entities. All data access must pass through the repository layer or approved query services.
- **Infrastructure Health Probe Exception**: A constant infrastructure-only database connectivity probe such as `SELECT 1` (via `Session.execute(text("SELECT 1"))`) is explicitly permitted solely within the health check handler (`GET /api/v1/health`) to verify database engine reachability.

