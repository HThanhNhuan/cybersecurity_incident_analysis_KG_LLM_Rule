# FINAL-05D-R3 Lineage Reconciliation Report

## 1. Inspected `pub_05_splunk_schtasks` Identity Values (`data/app_ollama_smoke.db`)
- `case_id`: `pub_05_splunk_schtasks`
- `generation_run.id`: `7b1fb40e-1286-5f43-8878-08acd7ea3bd6` (`status=SUCCEEDED`, `mode=FROZEN_E2_RESEARCH_REPLAY`, `generation_architecture=task03j_e2_brgdg_v1`, `authoritative_case_id=None`)
- `ticket.id` (internal UUID): `6f511dc5-dede-5522-94d5-976ff93250a8`
- `ticket.ticket_id` (business ID): `E2-M3-PUB_05_SPLUNK_SCHTASKS`
- `generation_run.ticket_id`: `6f511dc5-dede-5522-94d5-976ff93250a8`
- `generation_run.ticket_business_id`: `E2-M3-PUB_05_SPLUNK_SCHTASKS`
- `evidence_snapshot.generation_run_id`: `7b1fb40e-1286-5f43-8878-08acd7ea3bd6`
- `detection_specification.generation_run_id`: `7b1fb40e-1286-5f43-8878-08acd7ea3bd6`
- `rule.id` / `rule.generation_run_id`: `5d9219d5-b8cc-5908-87b8-61db5d881c3b` / `7b1fb40e-1286-5f43-8878-08acd7ea3bd6`
- `research_trace.generation_run_id`: `7b1fb40e-1286-5f43-8878-08acd7ea3bd6`
- `evaluation.id` / `evaluation.rule_id`: `4f3c98c2-6acd-535b-a96e-b064c669ddb1` / `5d9219d5-b8cc-5908-87b8-61db5d881c3b` (`benchmark_type=FROZEN_E2_SIED_V1`, `tp=1, fp=0, tn=2, fn=0`)
- `validation.id` / `validation.conformance_status`: `535a2d5e-58bd-5863-9f81-dcba37cd82ca` / `CONFORMANCE_VERIFIED`

## 2. Before / After Identity Resolution
- **Before:** `activeInvestigation.ts` only queried `/api/v1/cases/authoritative/{caseId}` and rejected `pub_05_splunk_schtasks` with HTTP `404` -> `INVALID`.
- **After:** When `/cases/authoritative/{caseId}` returns `404`, `activeInvestigation.ts` checks `caseService.listFrozenE2()`, resolves `title` and verifies `projected_run_id === h.runId` when present, returning `VERIFIED` for valid E2 projections while preserving `INVALID` for genuine contradictions or unknown case IDs.
