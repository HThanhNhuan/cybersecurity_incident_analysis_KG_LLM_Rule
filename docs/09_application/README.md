# 09_application — Detection Engineering Application Demonstrator

This directory contains the authoritative specifications, architecture decisions, persistence models, and API contracts for the thesis web application layer.

The application layer encapsulates the frozen research baseline (**RULE-1** through **RULE-5**) into a reproducible, analyst-facing demonstrator.

---

## Document Index

| Document | Phase | Status | Checkpoint | Focus |
|:---|:---|:---|:---|:---|
| [**APP1_APPLICATION_ARCHITECTURE.md**](APP1_APPLICATION_ARCHITECTURE.md) | APP-1 | **DESIGN COMPLETE** | `f38dd00` | Architectural design, workflow boundaries, runtime modes, trust boundaries, error policy |
| [**APP2_PERSISTENCE_ORCHESTRATION.md**](APP2_PERSISTENCE_ORCHESTRATION.md) | APP-2 | **IMPLEMENTED & FROZEN** | `2ff3ad7` | Relational schema (10 SQLite tables), repositories, DTOs, seed projection, orchestration services, hard gates |
| [**APP3_API_CONTRACT.md**](APP3_API_CONTRACT.md) | APP-3 | **CONTRACT DRAFT / PENDING REVIEW** | `2ff3ad7` (base) | Master API contract, read-service architecture, shared conventions, endpoint inventory |
| [**api/README.md**](api/README.md) | APP-3 | **DOMAIN SPECIFICATION** | `2ff3ad7` (base) | Domain-owned API contracts, schema catalog, error model, change management process |

---

## Phase Roadmap

```mermaid
flowchart LR
    A["APP-1: Architecture Design<br/>(DESIGN COMPLETE)"] --> B["APP-2: Persistence & Orchestration<br/>(FROZEN @ 2ff3ad7)"]
    B --> C["APP-3: FastAPI REST API<br/>(CONTRACT DRAFT / PENDING REVIEW)"]
    C --> D["APP-4: Vue Frontend<br/>(NOT STARTED)"]
    D --> E["APP-5: E2E Hardening<br/>(NOT STARTED)"]
```

1. **APP-1 (Architecture Design)**: Architectural design separating generation, replay, and evaluation lifecycles; defining fail-closed security invariants; establishing the trust boundary between untrusted LLM proposals and authoritative detection specifications. Status: **DESIGN COMPLETE**.
2. **APP-2 (Persistence & Orchestration)**: Synchronous SQLite persistence foundation using SQLAlchemy 2.0; 10 relational tables; repository layer; DTO layer; authoritative frozen case projection; generation, replay, and evaluation orchestration services; 630 passed tests. Status: **IMPLEMENTED & FROZEN @ 2ff3ad7**.
3. **APP-3 (FastAPI REST API Contract)**: Comprehensive HTTP REST API specification under `/api/v1`; detailed request/response schemas; strict provenance sanitization; error envelopes; CORS and OpenAPI contracts; modular domain documentation under [`api/`](api/README.md). Status: **CONTRACT DRAFT / PENDING REVIEW** *(Implementation NOT STARTED)*.
4. **APP-4 (Vue 3 Demonstrator Frontend)**: Modern web interface with Pinia and Tailwind/Naive UI; interactive workflow stepper; side-by-side artifact viewer; confusion matrix visualization. Status: **NOT STARTED**.
5. **APP-5 (Integration & Demo Hardening)**: End-to-end integration testing, sample ticket demonstrations, demo dataset validation, deployment packaging. Status: **NOT STARTED**.

---

## Research Baseline Invariants

All application layer development operates strictly on top of the frozen research core:
- **Baseline Research Checkpoint**: `f38dd00` (`feat(rule-5): freeze experimental rule evaluation baseline`)
- **APP-2 Persistence Baseline**: `2ff3ad7` (`feat(app-2): freeze persistence and orchestration baseline`)
- **Regression Suite**: 630 passing tests (586 research tests + 44 application tests)
- **Constraint**: The application layer must **never** modify frozen research algorithms, synthesize artificial research outputs, or present controlled benchmark metrics as unconstrained production claims.
