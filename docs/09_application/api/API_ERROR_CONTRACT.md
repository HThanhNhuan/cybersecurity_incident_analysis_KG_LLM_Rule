# API Error Contract

This document specifies the standard error response envelope, HTTP status code mappings, and canonical error codes for the APP-3 REST API.

---

## 1. Canonical Error Envelope

All 4xx client errors and 5xx server errors return a standard JSON envelope:

```json
{
  "error": {
    "code": "APPLICATION_INTEGRATION_BLOCKER",
    "message": "Runtime retrieval pipeline cannot be executed for live tickets without modifying frozen research modules.",
    "stage": "RETRIEVAL_COMPLETED"
  },
  "generation_run_id": "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d"
}
```

### Fields
- **`error.code`** (string, required): A machine-readable enumeration identifying the error type.
- **`error.message`** (string, required): A human-readable, sanitized explanation safe for display in UI toasts or error banners. Absolute system paths and internal traces are stripped.
- **`error.stage`** (string, optional): The name of the generation workflow stage where failure occurred (e.g., `RETRIEVAL_COMPLETED`, `KG_COMPLETED`, `SPEC_VERIFIED`). Omitted for non-generation endpoints.
- **`generation_run_id`** (string, optional): The UUID of the failed `generation_runs` record if execution progressed to the point of run persistence. `null` for request-level validation failures or missing resources.

---

## 2. Canonical Error Code Catalog

The APP-3 REST API distinguishes three classes of non-404 failure conditions:
- **409 Conflict**: Precondition or environment configuration conflicts that prevent execution from proceeding safely (e.g., duplicate IDs, unconfigured adapters, disabled LLM).
- **422 Unprocessable Entity**: Deterministic gate rejections or schema violations where input was well-formed but rejected by specification verification, compilation, or external conformance checks.
- **500 Internal Server Error**: Unexpected runtime execution exceptions raised by injected adapters, fusion services, internal system components, or infrastructure probe failures (`DATABASE_UNAVAILABLE`).
  - *Persisted Run Semantics*: When returning 500 during generation, the server populates `generation_run_id`, `error.code`, `error.message`, and `error.stage` in the envelope while strictly suppressing `internal_debug_trace` and absolute filesystem paths.
  - *Infrastructure Probe Semantics (`DATABASE_UNAVAILABLE`)*: The error response must remain strictly sanitized: never expose database URLs, connection strings, local filesystem paths, stack traces, internal exceptions, or credentials.

| HTTP Status | Error Code | Meaning / Trigger Condition | Default Safe Message Semantics |
|:---:|:---|:---|:---|
| **404** | `RESOURCE_NOT_FOUND` | Target resource UUID or ticket ID does not exist in SQLite. | Resource with identifier `{id}` was not found. |
| **409** | `DUPLICATE_TICKET_ID` | Attempted to create a ticket with an existing `ticket_id`. | Ticket with business ID `{ticket_id}` already exists. |
| **409** | `APPLICATION_INTEGRATION_BLOCKER` | Missing or incompatible runtime integration adapter (retriever, KG output, or grounding adapter). | Runtime component cannot execute without modifying frozen research modules or providing an adapter. |
| **409** | `LLM_GENERATION_DISABLED` | LLM drafting reached but `OPENAI_LIVE_ENABLED=false` and no mock provider supplied. | LLM draft generation is disabled (OPENAI_LIVE_ENABLED=false). |
| **422** | `DETECTION_SPEC_NOT_VERIFIED` | Draft specification failed `DetectionSpecValidator` **(Hard Gate 1)**. | Detection specification did not pass deterministic verification. |
| **422** | `COMPILATION_FAILED` | `DeterministicSigmaCompiler.compile()` failed to emit valid Sigma AST. | Sigma rule compilation failed. |
| **422** | `SIGMA_CONFORMANCE_FAILED` | Compiled rule failed external pySigma parse or official JSON Schema **(Hard Gate 2)**. | Generated Sigma rule failed external conformance validation. |
| **422** | `VALIDATION_ERROR` | Request payload failed Pydantic schema validation (missing fields, wrong types, unknown fields). | Request body failed schema validation. |
| **500** | `DATABASE_UNAVAILABLE` | The infrastructure-only database connectivity health probe fails. | Database connection is unavailable. |
| **500** | `RETRIEVAL_EXECUTION_FAILED` | Injected retriever raised an unhandled exception during execution. | Retrieval execution failed. |
| **500** | `KG_EXECUTION_FAILED` | Injected Knowledge Graph service raised an unhandled exception during expansion. | Knowledge Graph expansion failed. |
| **500** | `FUSION_EXECUTION_FAILED` | Frozen `EvidenceFusionService.fuse()` raised an unhandled exception. | Evidence fusion failed. |
| **500** | `CONTEXT_ASSEMBLY_FAILED` | `DetectionContextAssembler.assemble()` raised an unhandled exception. | Detection context assembly failed. |
| **500** | `LLM_DRAFT_FAILED` | LLM service raised an exception or returned an empty draft. | Detection specification draft generation failed. |
| **500** | `INTERNAL_SERVER_ERROR` | Unhandled server exception or database crash. | An unexpected internal error occurred. |

---

## 3. Non-Error Scientific States

The following conditions represent scientifically valid outcomes and are **not** treated as HTTP errors:

### `GROUND_TRUTH_UNAVAILABLE`
- **Context**: Evaluating a custom or uncharacterized Sigma rule that lacks authentic benchmark provenance.
- **HTTP Response**: `201 Created` (for POST) or `200 OK` (for GET).
- **Behavior**: Returns `evaluation_status = "GROUND_TRUTH_UNAVAILABLE"`, `ground_truth_status = "GROUND_TRUTH_UNAVAILABLE"`, `metrics = null`, `leakage_status = "UNRESOLVED"`.

### `NO_MATCH`
- **Context**: Telemetry replay where 0 events matched the rule's criteria with 0 execution errors.
- **HTTP Response**: `201 Created` (for POST) or `200 OK` (for GET).
- **Behavior**: Clean negative execution baseline. Classified as successful execution.

### `TOOL_ERROR`
- **Context**: Telemetry replay against a missing telemetry file or environment with 0 events evaluated and execution errors > 0.
- **HTTP Response**: `201 Created` (for POST) or `200 OK` (for GET).
- **Behavior**: Records tool-level feasibility limitation without failing the HTTP request.

---

## 4. Frontend Error Handling Guidelines

1. **Stepper Stage Highlighting**: When `error.stage` is present, the frontend stepper highlights that specific stage in red and embeds `error.message` within the stage drawer.
2. **Sanitization Invariant**: The UI must display `error.message`. It must never attempt to parse or expect internal stack traces from the public API.
3. **Form Error Binding**: On `422 VALIDATION_ERROR`, the UI maps validation error details directly to form inputs.

