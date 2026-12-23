# Application API Domain Documentation

This directory contains the modular, domain-owned REST API contracts for the thesis detection engineering demonstrator (Phase APP-3).

Every HTTP route in the `/api/v1` namespace is assigned to exactly **one** owning domain. Domain contracts authoritatively specify request/response flows, database side effects, error mappings, extension points, and change impacts.

---

## 1. Domain Ownership Map

| Domain | Specification Document | Owned Routes | Primary Responsibility | Status |
|:---|:---|:---|:---|:---:|
| **System** | [`system/SYSTEM_API.md`](system/SYSTEM_API.md) | `GET /api/v1/health`<br/>`GET /api/v1/capabilities` | Health checks, runtime capability inspection, research checkpoints | `CONTRACT UNDER REVIEW` |
| **Tickets** | [`tickets/TICKET_API.md`](tickets/TICKET_API.md) | `POST /api/v1/tickets`<br/>`GET /api/v1/tickets`<br/>`GET /api/v1/tickets/{ticket_id}` | Threat report ingestion, listing, filtering, and ticket detail retrieval | `CONTRACT UNDER REVIEW` |
| **Authoritative Cases** | [`cases/AUTHORITATIVE_CASE_API.md`](cases/AUTHORITATIVE_CASE_API.md) | `GET /api/v1/cases/authoritative`<br/>`GET /api/v1/cases/authoritative/{case_id}`<br/>`POST /api/v1/cases/authoritative/{case_id}/open` | Frozen research case inspection and idempotent relational projection | `CONTRACT UNDER REVIEW` |
| **Generation** | [`generation/GENERATION_API.md`](generation/GENERATION_API.md) | `POST /api/v1/tickets/{ticket_id}/generation-runs`<br/>`GET /api/v1/generation-runs/{run_id}` | Live 12-stage rule generation, hard gates, and execution audit history | `CONTRACT UNDER REVIEW` |
| **Rules** | [`rules/RULE_API.md`](rules/RULE_API.md) | `GET /api/v1/rules`<br/>`GET /api/v1/rules/{rule_id}`<br/>`GET /api/v1/rules/{rule_id}/validations`<br/>`GET /api/v1/rules/{rule_id}/translations` | Sigma rule catalog, manifest inspection, pySigma conformance, Splunk translation | `CONTRACT UNDER REVIEW` |
| **Replay** | [`replay/REPLAY_API.md`](replay/REPLAY_API.md) | `POST /api/v1/rules/{rule_id}/replay-runs`<br/>`GET /api/v1/rules/{rule_id}/replay-runs`<br/>`GET /api/v1/replay-runs/{run_id}` | Telemetry replay execution against event streams; raw alert capture (`UNKNOWN`) | `CONTRACT UNDER REVIEW` |
| **Evaluation** | [`evaluation/EVALUATION_API.md`](evaluation/EVALUATION_API.md) | `POST /api/v1/rules/{rule_id}/evaluation-runs`<br/>`GET /api/v1/rules/{rule_id}/evaluation-runs`<br/>`GET /api/v1/evaluation-runs/{run_id}` | Controlled benchmark evaluation, confusion matrices, evidence cards | `CONTRACT UNDER REVIEW` |
| **Provenance** | [`provenance/PROVENANCE_API.md`](provenance/PROVENANCE_API.md) | `GET /api/v1/rules/{rule_id}/provenance` | Complete relational and cryptographic lineage graph | `CONTRACT UNDER REVIEW` |
| **Dashboard** | [`dashboard/DASHBOARD_API.md`](dashboard/DASHBOARD_API.md) | `GET /api/v1/dashboard/summary` | Aggregated demonstrator counts and frozen research benchmark summary | `CONTRACT UNDER REVIEW` |

---

## 2. Shared Specifications

Universal conventions, errors, and schemas are defined centrally and imported by domain documents:

- [**`API_CONVENTIONS.md`**](API_CONVENTIONS.md): Universal HTTP conventions, `/api/v1` namespace, ISO-8601 UTC dates, 36-char UUIDs, 64-char SHA-256 hashes, relative POSIX paths, pagination bounds, null metric rules, and CORS.
- [**`API_ERROR_CONTRACT.md`**](API_ERROR_CONTRACT.md): Canonical error response envelope, HTTP status code mapping, canonical error code enumeration, and frontend error guidelines.
- [**`API_SCHEMA_CATALOG.md`**](API_SCHEMA_CATALOG.md): Canonical source of truth for all 25 public Pydantic request and response models grouped by domain.

---

## 3. How to Change the API

To evolve or modify an API endpoint, developers must strictly adhere to the following workflow:

1. **Identify the Owning Domain**: Determine which of the 9 domain documents owns the target endpoint.
2. **Update the Domain Contract**: Document proposed method, path, parameter, payload, and error semantics within the domain file.
3. **Review Shared Schema Impact**: If request or response fields change, update [`API_SCHEMA_CATALOG.md`](API_SCHEMA_CATALOG.md).
4. **Review Shared Error Contract**: If a novel error code or status mapping is introduced, update [`API_ERROR_CONTRACT.md`](API_ERROR_CONTRACT.md).
5. **Review Common Convention Impact**: Verify compliance with relative paths, UUID formats, and null metric policies in [`API_CONVENTIONS.md`](API_CONVENTIONS.md).
6. **Verify APP-2 Capability**: Confirm that underlying repositories and workflow services support the query or operation without introducing raw SQL into route handlers.
7. **Update Master Endpoint Inventory**: If a path, method, or responsibility changes, update the master inventory table in [`../APP3_API_CONTRACT.md`](../APP3_API_CONTRACT.md).
8. **Update API Tests**: Add or modify test cases under `tests/api/`.
9. **Update Frontend Consumers**: Update Pinia stores and API client modules under `frontend/src/api/`.
10. **Execute Targeted Tests**: Verify domain test suite passes.
11. **Run Full Regression**: Ensure all 630 repository tests remain green.
12. **Record Checkpoint**: Commit documentation and code updates before freezing.

---

## 4. Change Impact Checklist

Before opening a pull request or requesting review for API changes, verify each item:

- [ ] Owning domain explicitly identified (no endpoint defined in multiple domain files).
- [ ] Request model changes updated in [`API_SCHEMA_CATALOG.md`](API_SCHEMA_CATALOG.md).
- [ ] Response model changes updated in [`API_SCHEMA_CATALOG.md`](API_SCHEMA_CATALOG.md).
- [ ] Error codes and HTTP status mappings validated against [`API_ERROR_CONTRACT.md`](API_ERROR_CONTRACT.md).
- [ ] Database read and write side effects verified against APP-2 repository capabilities.
- [ ] Scientific claim boundaries maintained (no positive claims of production readiness; raw matches labeled `UNKNOWN`; ungrounded metrics serialized as `null`).
- [ ] Provenance paths remain strictly relative POSIX paths (no absolute Windows paths).
- [ ] Automated API route tests added/updated.
- [ ] Frontend API client impact reviewed.
- [ ] Master endpoint inventory in [`../APP3_API_CONTRACT.md`](../APP3_API_CONTRACT.md) updated.
- [ ] Full regression suite passing (all 630 baseline tests green).

