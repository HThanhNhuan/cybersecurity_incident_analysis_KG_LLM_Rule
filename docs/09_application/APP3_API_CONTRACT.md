# APP-3 — Master REST API Contract

## 1. Purpose

This document establishes the master architectural contract and index for Phase APP-3 of the detection engineering application demonstrator.

Phase APP-3 exposes the application persistence foundation and orchestration workflows frozen in APP-2 (`2ff3ad7`) via a modular, documented, and type-safe FastAPI service under the `/api/v1` namespace.

**Core Invariant**: The API layer is strictly an **HTTP transport and presentation interface**. It must **never implement research logic**, synthesize scientific outputs, manipulate raw database cursors, or bypass application service hard gates.

---

## 2. Base Checkpoints

- **Application Persistence Baseline**: `2ff3ad7` (`feat(app-2): freeze persistence and orchestration baseline`)
- **Research Baseline**: `f38dd00` (`feat(rule-5): freeze experimental rule evaluation baseline`)
- **Regression Status**: 630 tests passing (586 frozen research tests + 44 application tests).
- **Implementation Status**: **NOT IMPLEMENTED** *(Design & contract phase only)*.
- **Contract Status**: **CONTRACT DRAFT / PENDING REVIEW**.

---

## 3. Architecture Boundary & Read Services

The API tier operates between the Vue 3 frontend and the APP-2 application services:

```
[ Frontend: Vue 3 Client ]
           │ HTTP JSON (/api/v1)
           ▼
[ API Tier: FastAPI Routers ]
     │                        │
     ▼ (Commands / Runs)      ▼ (Read Models)
[ Workflow Services ]     [ Read Query Services / Repositories ]
- GenerationWorkflow      - AuthoritativeCaseQueryService
- ReplayWorkflow          - RuleProvenanceQueryService
- EvaluationWorkflow      - DashboardQueryService
- Repositories            - Direct Repository Read Queries
```

### Read Architecture Policy
1. **Simple Entity Reads**: Route handlers may inject and call APP-2 repositories directly via FastAPI dependency injection for straightforward queries (`get_by_id`, `get_by_ticket_id`, `list_by_rule_id`, `list`, `count`). Routes must **never** construct ad-hoc raw SQL queries for business data or domain entities.
2. **Infrastructure Health Probe Exception**: A constant infrastructure-only connectivity probe such as `SELECT 1` (via `Session.execute(text("SELECT 1"))`) is explicitly permitted strictly within `GET /api/v1/health` to verify database engine reachability.
3. **Composed Read Models**: For complex multi-repository aggregations (e.g., Authoritative Case Detail, Rule Provenance Graph, Dashboard Overview), additive read services are defined under `backend/application/queries/`:
   - `AuthoritativeCaseQueryService`: Inspects configuration and queries projected state without mutating seed data.
   - `RuleProvenanceQueryService`: Walks the relational graph from root ticket to leaf evaluation runs.
   - `DashboardQueryService`: Aggregates live database counts alongside immutable research constants.

---

## 4. Design Principles

- **Predictable REST Hierarchy**: Uniform resources under `/api/v1`.
- **Strict Pydantic Validation**: Input models enforce `extra="forbid"`.
- **No Direct ORM Exposure**: SQLAlchemy records are transformed into DTOs and public API schemas.
- **Fail-Closed Integration**: Missing runtime adapters abort closed with explicit structured errors.
- **Synchronous Execution**: Matches the synchronous SQLite and SQLAlchemy connection architecture.

---

## 5. Domain Ownership Map

Every endpoint belongs to exactly **one** authoritative domain document:

| Domain | Specification Document | Owned Routes | Primary Responsibility | APP-2 Dependency | Frontend Consumer (Planned APP-4) |
|:---|:---|:---|:---|:---|:---|
| **System** | [`api/system/SYSTEM_API.md`](api/system/SYSTEM_API.md) | `GET /health`<br/>`GET /capabilities` | Service health, adapter capabilities, checkpoints | Session ping, environment | App bootstrap, nav badges (`App.vue`) |
| **Tickets** | [`api/tickets/TICKET_API.md`](api/tickets/TICKET_API.md) | `POST /tickets`<br/>`GET /tickets`<br/>`GET /tickets/{id}` | Ingestion, filtering, and retrieval of security tickets | `SecurityTicketRepository` | Ticket table, ingest modal (`TicketList.vue`, `TicketCreateModal.vue`) |
| **Authoritative Cases** | [`api/cases/AUTHORITATIVE_CASE_API.md`](api/cases/AUTHORITATIVE_CASE_API.md) | `GET /cases/authoritative`<br/>`GET /cases/authoritative/{id}`<br/>`POST /cases/authoritative/{id}/open` | Frozen case discovery, metadata, and idempotent projection | `AuthoritativeSeedLoader`, `GenerationWorkflowService` | Frozen demo selector, stepper (`FrozenDemoView.vue`) |
| **Generation** | [`api/generation/GENERATION_API.md`](api/generation/GENERATION_API.md) | `POST /tickets/{id}/generation-runs`<br/>`GET /generation-runs/{id}` | Live 12-stage rule generation and execution audit | `GenerationWorkflowService`, `GenerationRunRepository` | Generation studio, stepper (`GenerationStudio.vue`) |
| **Rules** | [`api/rules/RULE_API.md`](api/rules/RULE_API.md) | `GET /rules`<br/>`GET /rules/{id}`<br/>`GET /rules/{id}/validations`<br/>`GET /rules/{id}/translations` | Rule catalog, YAML inspection, conformance history, SIEM translation | `SigmaRuleRepository`, `ValidationRunRepository`, `TranslationRunRepository` | Rule catalog, rule detail (`RuleList.vue`, `RuleDetail.vue`) |
| **Replay** | [`api/replay/REPLAY_API.md`](api/replay/REPLAY_API.md) | `POST /rules/{id}/replay-runs`<br/>`GET /rules/{id}/replay-runs`<br/>`GET /replay-runs/{id}` | Telemetry replay against event streams; raw alert capture (`UNKNOWN`) | `ReplayWorkflowService`, `ReplayRunRepository` | Replay runner, alert viewer (`RuleReplayView.vue`) |
| **Evaluation** | [`api/evaluation/EVALUATION_API.md`](api/evaluation/EVALUATION_API.md) | `POST /rules/{id}/evaluation-runs`<br/>`GET /rules/{id}/evaluation-runs`<br/>`GET /evaluation-runs/{id}` | Controlled benchmark evaluation, confusion matrices, evidence cards | `EvaluationWorkflowService`, `EvaluationRunRepository` | Confusion matrix, card drawer (`ConfusionMatrixCard.vue`) |
| **Provenance** | [`api/provenance/PROVENANCE_API.md`](api/provenance/PROVENANCE_API.md) | `GET /rules/{id}/provenance` | Complete relational and cryptographic lineage graph | Multi-repository query service | Lineage visualizer (`ProvenanceGraphView.vue`) |
| **Dashboard** | [`api/dashboard/DASHBOARD_API.md`](api/dashboard/DASHBOARD_API.md) | `GET /dashboard/summary` | Aggregated demonstrator counts and research benchmark summary | Repository counts + frozen constants | Overview dashboard (`DashboardView.vue`) |

---

## 6. Endpoint Inventory

The 22 planned endpoints across the 9 domains:

| Method | Path | Owning Domain | State-Changing? | Success Status | Primary Response Schema |
|:---:|:---|:---|:---:|:---:|:---|
| `GET` | `/api/v1/health` | System | No | `200 OK` | `HealthResponse` |
| `GET` | `/api/v1/capabilities` | System | No | `200 OK` | `CapabilitiesResponse` |
| `POST` | `/api/v1/tickets` | Tickets | Yes | `201 Created` | `TicketResponse` |
| `GET` | `/api/v1/tickets` | Tickets | No | `200 OK` | `TicketListResponse` |
| `GET` | `/api/v1/tickets/{ticket_id}` | Tickets | No | `200 OK` | `TicketResponse` |
| `GET` | `/api/v1/cases/authoritative` | Authoritative Cases | No | `200 OK` | `List[AuthoritativeCaseSummary]` |
| `GET` | `/api/v1/cases/authoritative/{case_id}` | Authoritative Cases | No | `200 OK` | `AuthoritativeCaseDetail` |
| `POST` | `/api/v1/cases/authoritative/{case_id}/open` | Authoritative Cases | Yes (Idempotent) | `200 OK` | `OpenFrozenCaseResponse` |
| `POST` | `/api/v1/tickets/{ticket_id}/generation-runs` | Generation | Yes | `201 Created` | `GenerationRunResponse` |
| `GET` | `/api/v1/generation-runs/{run_id}` | Generation | No | `200 OK` | `GenerationRunResponse` |
| `GET` | `/api/v1/rules` | Rules | No | `200 OK` | `RuleListResponse` |
| `GET` | `/api/v1/rules/{rule_id}` | Rules | No | `200 OK` | `RuleDetailResponse` |
| `GET` | `/api/v1/rules/{rule_id}/validations` | Rules | No | `200 OK` | `List[ValidationRunResponse]` |
| `GET` | `/api/v1/rules/{rule_id}/translations` | Rules | No | `200 OK` | `List[TranslationRunResponse]` |
| `POST` | `/api/v1/rules/{rule_id}/replay-runs` | Replay | Yes | `201 Created` | `ReplayRunResponse` |
| `GET` | `/api/v1/rules/{rule_id}/replay-runs` | Replay | No | `200 OK` | `List[ReplayRunResponse]` |
| `GET` | `/api/v1/replay-runs/{run_id}` | Replay | No | `200 OK` | `ReplayRunResponse` |
| `POST` | `/api/v1/rules/{rule_id}/evaluation-runs` | Evaluation | Yes | `201 Created` | `EvaluationRunResponse` |
| `GET` | `/api/v1/rules/{rule_id}/evaluation-runs` | Evaluation | No | `200 OK` | `List[EvaluationRunResponse]` |
| `GET` | `/api/v1/evaluation-runs/{run_id}` | Evaluation | No | `200 OK` | `EvaluationRunResponse` |
| `GET` | `/api/v1/rules/{rule_id}/provenance` | Provenance | No | `200 OK` | `RuleProvenanceResponse` |
| `GET` | `/api/v1/dashboard/summary` | Dashboard | No | `200 OK` | `DashboardSummaryResponse` |

---

## 7. Shared Specifications Reference

Shared contracts are centralized to avoid cross-domain duplication:
- **Universal Conventions**: Defined in [`api/API_CONVENTIONS.md`](api/API_CONVENTIONS.md). Covers ISO-8601 UTC dates, 36-char UUIDs, lowercase 64-char hex SHA-256 digests, relative POSIX paths, pagination bounds, null metric rules, and CORS.
- **Error Model & HTTP Mapping**: Defined in [`api/API_ERROR_CONTRACT.md`](api/API_ERROR_CONTRACT.md). Details standard `ErrorResponse` envelope, HTTP status code mappings (404, 409, 422, 500), canonical error codes (including `DATABASE_UNAVAILABLE`), and fail-closed policies.
- **Schema Catalog**: Defined in [`api/API_SCHEMA_CATALOG.md`](api/API_SCHEMA_CATALOG.md). Central source of truth for all 25 public Pydantic request and response schemas.

---

## 8. Scientific Claim Boundaries

API responses and documentation adhere strictly to defensible scientific terminology:
1. **AI-Assisted Detection Engineering**: The system performs AI-assisted specification drafting governed by deterministic validation and compilation. It is not an "autonomous AI rule author".
2. **Controlled Benchmark Scope**: Benchmark precision ($0.8889$), recall ($1.0$), and $F_1$ ($0.9333$) are derived from a **controlled procedure-derived benchmark of 15 event-rule pairs** across 3 representative techniques. They are not enterprise production claims.
3. **Replay Trigger Classification**: Case 02 replay triggers 17 matches on process telemetry. These are **unlabeled raw matches** classified as `UNKNOWN`, **not** confirmed True Positives or False Positives.
4. **Tool Error Honesty**: Case 03 telemetry replay emits `TOOL_ERROR` due to missing empirical network telemetry in the local test environment. This represents an execution feasibility limitation, not a detection logic failure. In the controlled benchmark, Case 03 is `PARTIALLY_EVALUATED` with ground truth `AVAILABLE` ($TP=2, FP=0, TN=2, FN=0, \text{Precision}=1.0, \text{Recall}=1.0, F_1=1.0, \text{FPR}=0.0$).
5. **Leakage Status**: Benchmark leakage status is honestly reported as **`UNRESOLVED`** in accordance with the RULE-5 audit protocol.
6. **Anti-Fabrication Policy**: Custom rules evaluated without verified ground truth return `evaluation_status = "GROUND_TRUTH_UNAVAILABLE"` and `metrics = null`. Fabricating `0.0` or synthetic scores is prohibited.

---

## 9. CORS Contract

To support local frontend development with Vite:
- **Allowed Origins**: `http://localhost:5173`, `http://127.0.0.1:5173`
- **Allowed Methods**: `GET`, `POST`, `OPTIONS`
- **Allowed Headers**: `Content-Type`, `Accept`
- **Disallowed**: Wildcard origins (`*`) with credentials are strictly forbidden.

---

## 10. OpenAPI Tag Plan

FastAPI interactive documentation (`/docs` and `/redoc`) will group routes under 9 tags:
1. **System**: Health, capabilities, operational checkpoints.
2. **Tickets**: Ingestion and listing of security tickets.
3. **Authoritative Cases**: Thesis benchmark cases and idempotent projection.
4. **Generation**: Rule generation runs and stage execution audits.
5. **Rules**: Compiled Sigma rules, YAML content, conformance validation, and Splunk translations.
6. **Replay**: Telemetry replay execution and raw alert capture.
7. **Evaluation**: Controlled benchmark evaluation, confusion matrices, and evidence cards.
8. **Provenance**: End-to-end scientific lineage graph.
9. **Dashboard**: High-level system counts and research benchmark summary.

---

## 11. APP-3 Implementation Acceptance Criteria

Before Phase APP-3 can be considered complete and frozen, all acceptance criteria must be satisfied:

1. **Zero Research Modification**: No files under `backend/tickets/`, `backend/services/`, `backend/graph/`, `backend/fusion/`, `backend/detection_spec/`, `backend/rule_generation/`, `backend/rule_validation/`, `backend/rule_backend/`, `backend/rule_execution/`, or `backend/rule_evaluation/` are modified.
2. **Zero Semantic Regressions**: All 630 existing baseline tests remain passing.
3. **Contract Conformance**: Every endpoint strictly implements the path, method, schema, status code, and idempotency defined in its domain document.
4. **Test Isolation**: All API integration tests execute against temporary, in-memory or isolated SQLite databases using FastAPI `TestClient`.
5. **Sanitization Verification**: Automated tests verify that `internal_debug_trace` and absolute system paths never appear in public responses.
6. **Idempotent Projection**: Calling `/api/v1/cases/authoritative/{case_id}/open` repeatedly always returns `200 OK` and creates zero duplicate rows.
7. **Service Gap Resolution**: Dedicated read query services (`AuthoritativeCaseQueryService`, `RuleProvenanceQueryService`, `DashboardQueryService`) and repository query extensions resolve all identified service gaps without embedding raw SQL in route handlers.

---

## 12. Contract Status

- **Research Baseline**: `f38dd00`
- **Persistence Baseline**: `2ff3ad7`
- **Implementation Status**: **NOT IMPLEMENTED**
- **Contract Status**: **CONTRACT DRAFT / PENDING REVIEW**

*Detailed endpoint specifications reside in the modular domain documents under [`api/`](api/README.md).*
