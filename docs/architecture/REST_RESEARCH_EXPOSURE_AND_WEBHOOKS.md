# REST Research Exposure & Outbound Webhooks (Phase APP-3.7)

## 1. Executive Summary & Architectural Invariants

Phase **APP-3.7** introduces two major operational capabilities to the Grounded CTI Detection Engineering Demonstrator:
1. **REST Research Observability & Controlled Ablation**: Exposing live research integration traces (`GET /api/v1/generation-runs/{generation_run_id}/research-trace`) and controlled same-input ablation experiments (`POST /api/v1/tickets/{ticket_id}/research-ablation`) via canonical, schema-validated REST endpoints.
2. **Outbound Webhook Delivery Engine**: A failure-isolated, post-commit event dispatcher that streams versioned lifecycle events (`generation.completed`, `generation.failed`, `rule.ready`, `evaluation.completed`, `replay.completed`) with HMAC-SHA256 cryptographic signatures and SSRF defenses.

### Non-Negotiable Invariants
- **Frozen Research Baseline (`f38dd00`)**: Zero modifications were made to the exact 10 frozen research packages (`backend/tickets/`, `backend/services/`, `backend/graph/`, `backend/fusion/`, `backend/detection_spec/`, `backend/rule_generation/`, `backend/rule_validation/`, `backend/rule_backend/`, `backend/rule_execution/`, `backend/rule_evaluation/`).
- **REST Contract Compatibility**: All pre-existing REST endpoints and schemas remain 100% backward compatible.
- **Zero Fabrication**: No detection specifications, telemetry schemas, or Sigma rules are ever hallucinated.
- **Anti-Leakage Isolation**: Trace reconstruction and ablation endpoints enforce recursive verification ensuring zero ground truth labels or evaluation fixtures contaminate generation traces.
- **Privacy Boundary**: Private LLM reasoning, chain-of-thought, system prompts, and API keys are strictly excluded from all public traces and webhook envelopes.
- **Authority Boundary (Webhook Decoupling)**: Webhooks operate strictly as post-commit side effects. Outbound delivery attempts or failures (HTTP 4xx/5xx, timeouts, network partition) **never** determine, delay, or revoke `RULE_READY` status, and **never** fail or roll back generation or evaluation database transactions.

---

## 2. REST Research Trace Endpoint

### 2.1 Specification
- **Path**: `GET /api/v1/generation-runs/{generation_run_id}/research-trace`
- **Response Model**: `ResearchIntegrationTrace`
- **Controller**: `backend/api/routes/generation.py` (`get_research_trace`)
- **Service**: `ResearchTraceService` (`backend/application/research_trace/trace_service.py`)

### 2.2 Replay-Free Dynamic Reconstruction
The research trace endpoint reconstructs end-to-end provenance dynamically from persisted database records:
- `GenerationRunRecord`
- `GenerationStepRecord` (stages 1 to 12)
- `EvidenceSnapshotRecord`
- `DetectionSpecificationRecord`
- `SigmaRuleRecord`
- `ValidationRunRecord`

The reconstruction does **not** re-invoke retrieval indexes, graph traversal, or LLM providers.

### 2.3 HTTP Response Codes & Error Semantics
| HTTP Status | Error Code | Condition |
| :--- | :--- | :--- |
| **200 OK** | *(None)* | Trace reconstructed successfully. |
| **404 Not Found** | `RESOURCE_NOT_FOUND` | `generation_run_id` does not exist in the database. |
| **500 Internal Server Error** | `RESEARCH_TRACE_ISOLATION_VIOLATION` | Anti-leakage gate detected evaluation label contamination or privacy boundary violation. |

---

## 3. REST Controlled Ablation Endpoint

### 3.1 Specification
- **Path**: `POST /api/v1/tickets/{ticket_id}/research-ablation`
- **Query Parameters**: `experiment_id: Optional[str]`
- **Response Model**: `AblationComparison`
- **Controller**: `backend/api/routes/tickets.py` (`run_research_ablation`)
- **Runner**: `AblationRunner` (`backend/application/research_trace/ablation_runner.py`)

### 3.2 Scientific Invariants
The controlled ablation runner executes a same-input comparative experiment between:
- **Architecture A**: `FLAT_RETRIEVAL_NO_KG` (Hybrid Retrieval $\rightarrow$ No KG Expansion $\rightarrow$ Fusion $\rightarrow$ Grounding $\rightarrow$ LLM Draft $\rightarrow$ Validation $\rightarrow$ Sigma Conformance)
- **Architecture B**: `KG_ASSISTED` (Hybrid Retrieval $\rightarrow$ Runtime KG Expansion $\rightarrow$ Fusion $\rightarrow$ Grounding $\rightarrow$ LLM Draft $\rightarrow$ Validation $\rightarrow$ Sigma Conformance)

The experiment strictly enforces:
1. **Identical Input**: Validated against the SHA-256 fingerprint of the ticket's raw content.
2. **Upstream Retrieval Equality**: Validated by asserting that `retrieved_count` and the exact list of retrieved `evidence_ids` are identical between Architecture A and Architecture B before fusion.
3. **Deterministic Drafting**: Driven by identical prompt schemas and deterministic LLM providers.
4. **Factual Claim Verification**: Evaluates evidence differences (`delta_kg_candidates`, `delta_kg_paths`, `kg_only_fusion_evidence_count`) against Rules 24 & 25 without inflated claims.

### 3.3 HTTP Response Codes & Error Semantics
| HTTP Status | Error Code | Condition |
| :--- | :--- | :--- |
| **200 OK** | *(None)* | Ablation comparison completed successfully. |
| **404 Not Found** | `RESOURCE_NOT_FOUND` | Ticket does not exist. |
| **409 Conflict** | `APPLICATION_INTEGRATION_BLOCKER` | Research runtime dependencies (`retriever`, `graph_service`, `grounding_adapter`) are unavailable. |
| **409 Conflict** | `LLM_GENERATION_DISABLED` | External LLM drafting is disabled and no operational or test provider was injected. |
| **409 Conflict** | `ABLATION_INVARIANT_VIOLATION` | Upstream retrieval results differ between Flat and KG architectures. |

---

## 4. Outbound Webhook Delivery Architecture

### 4.1 System Topology & Authority Boundary
```
[Client / Simulator]
         │
         ▼
[FastAPI REST API]
         │
         ▼
[Workflow Service] ────► [Database Transaction: COMMIT]
                                    │
                       (Post-Commit Isolated Hook)
                                    ▼
                          [Webhook Service]
                         /                  \
                        ▼                    ▼
             [Persistence Audit]    [Webhook Dispatcher]
             (webhook_deliveries)            │ (SSRF Guard & HMAC-SHA256)
                                             ▼
                                     [External SIEM / SOAR]
```

Webhooks execute strictly **after** database transactions are successfully committed. Delivery failures or HTTP timeouts can never invalidate a generation run, compromise rule readiness (`RULE_READY`), or roll back database records.

### 4.2 Canonical Versioned Envelope
All outbound webhooks adhere to the version 1.0 canonical envelope:
```json
{
  "event_id": "c1f7b824-3ea1-42cb-9f68-7b96041a8a29",
  "event_type": "generation.completed",
  "event_version": "1.0",
  "occurred_at": "2026-11-04T15:20:00.123456Z",
  "resource_type": "generation_run",
  "resource_id": "gen-run-uuid-001",
  "data": {
    "generation_run_id": "gen-run-uuid-001",
    "ticket_id": "TICKET-LLM-001",
    "status": "COMPLETED",
    "generation_architecture": "KG_ASSISTED",
    "mode": "LIVE_GENERATION",
    "rule_id": "rule-uuid-001",
    "logical_rule_id": "LR-WIN-PS-001",
    "rule_title": "Suspicious Encoded PowerShell Execution"
  }
}
```

### 4.3 Supported Event Types
1. `generation.completed`: Emitted when live generation completes with status `COMPLETED` and reaches `RULE_READY`.
2. `generation.failed`: Emitted when live generation terminates with status `FAILED`.
3. `rule.ready`: Emitted alongside `generation.completed` when a compiled Sigma rule is validated and ready for deployment.
4. `evaluation.completed`: Emitted when an empirical or controlled evaluation run completes.
5. `replay.completed`: Emitted when an empirical telemetry replay execution completes.

### 4.4 Cryptographic Signing (HMAC-SHA256)
- **Header**: `X-Webhook-Signature: sha256=<hex>`
- **Algorithm**: `HMAC-SHA256(secret, payload_bytes)`
- **Verification**: Verified using constant-time comparison (`hmac.compare_digest`) to prevent timing side-channel attacks.
- **Additional Headers**:
  - `X-Webhook-Event-Id`: Unique event UUID.
  - `X-Webhook-Event-Type`: Canonical event identifier.
  - `X-Webhook-Timestamp`: Event generation timestamp in UTC.
  - `User-Agent`: `CTI-Detection-Demonstrator-Webhook/1.0`

### 4.5 SSRF Guard & Transport Security
- **Allowed Protocols**: `http` and `https` only.
- **Embedded Credentials**: Prohibits userinfo credentials (e.g. `http://user:pass@host/`). Any credential-bearing URL is rejected before dispatch and sanitized to `REJECTED_TARGET` before persistence in `WebhookDeliveryRecord` to avoid leaking credentials.
- **Production Mode (`NORMAL`)**:
  - Local inspection policy without external DNS / network probe.
  - Prohibits target host `localhost`.
  - Rejects loopback (`127.0.0.0/8`, `::1`), private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local (`169.254.0.0/16`, `fe80::/10`), multicast, and reserved IP spaces.
  - Zero outbound HTTP requests are performed when a target URL fails SSRF inspection.
- **Test Mode (`TEST`)**:
  - Permitted when `WEBHOOK_MODE=TEST` or `TEST_MODE=true` or injected in tests.
  - Allows localhost (`127.0.0.1`, `::1`) for mock test servers and test harness receivers.

### 4.6 Retry Policy & Delivery State Machine
- **Configurable Parameters**:
  - `WEBHOOK_ENABLED`: Enable/disable webhook dispatching.
  - `WEBHOOK_TARGET_URL`: External receiver URL.
  - `WEBHOOK_SECRET`: Shared HMAC-SHA256 secret.
  - `WEBHOOK_TIMEOUT_SECONDS`: Request timeout (default: `5.0` seconds).
  - `WEBHOOK_MAX_ATTEMPTS`: Maximum attempts (default: `3`).
- **Delivery States**:
  - `PENDING`: Initial state upon persistence before HTTP dispatch.
  - `DELIVERED`: Destination returned HTTP 2xx.
  - `FAILED`: Delivery failed after max attempts (5xx or connection error), or non-retryable client error (4xx except 429).
  - `DISABLED`: Webhooks disabled in application configuration.
- **Retry Logic**:
  - Network timeouts, connection errors, HTTP 429 (Too Many Requests), and HTTP 5xx trigger exponential backoff retries up to `WEBHOOK_MAX_ATTEMPTS`.
  - HTTP 4xx client errors (e.g. 400 Bad Request, 401 Unauthorized, 404 Not Found) are non-retryable and fail immediately without wasteful retries.

---

## 5. Inspection Endpoints & Capabilities

### 5.1 Webhook Deliveries Audit Endpoints
- `GET /api/v1/webhook-deliveries`:
  - Query parameters: `limit` (1-100), `offset` ($\ge 0$), `event_type`, `delivery_status`.
  - Returns `WebhookDeliveryListResponse` with pagination metadata.
- `GET /api/v1/webhook-deliveries/{delivery_id}`:
  - Returns `WebhookDeliveryResponse` or 404 `RESOURCE_NOT_FOUND`.

### 5.2 System Capabilities Reporting
`GET /api/v1/capabilities` reports real-time webhook status under `components.webhooks`:
- `"AVAILABLE"`: `WEBHOOK_ENABLED=true`, `WEBHOOK_TARGET_URL` and `WEBHOOK_SECRET` are configured, AND `WEBHOOK_TARGET_URL` passes NORMAL-mode local validation / SSRF policy without any external network probe.
- `"NOT_CONFIGURED"`: `WEBHOOK_ENABLED=true` but target URL or secret is missing, or the target URL fails NORMAL-mode local validation / SSRF policy (e.g. malformed, unsupported scheme, localhost, private IP, link-local, or credential-bearing).
- `"DISABLED"`: Reserved for `WEBHOOK_ENABLED=false`.

---

## 6. Audit & Verification Summary

### Regression Test Suite Results
- **Core Research Test Suites (`tests/test_*.py`)**: 630 passed.
- **API Test Suite (`tests/api/`)**: 68 passed.
- **Simulator & Adapter Test Suite (`tests/app/`)**: 31 passed.
- **Runtime Integration Test Suite (`tests/integration/`)**: 56 passed.
- **Total Test Coverage**: **785 passed**, 0 failures, 0 regressions.

### Baseline Integrity Audit
- `git diff f38dd00 -- backend/tickets backend/services backend/graph backend/fusion backend/detection_spec backend/rule_generation backend/rule_validation backend/rule_backend backend/rule_execution backend/rule_evaluation`: **0 files changed, 0 lines changed**.
- Real database file `data/app.db`: **Absent (guaranteed SQLite isolation in test fixtures)**.

**Status: APP-3.7 READY FOR FREEZE.**

