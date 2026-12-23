# FINAL-05D-R3 Frozen E2 Root Cause Report

## 1. Root Cause of `INVALID LINEAGE CONTEXT` (`pub_05_splunk_schtasks`)
- **Observed Failure:** Opening `pub_05_splunk_schtasks` navigated to `/workspace?runId=7b1fb40e-1286-5f43-8878-08acd7ea3bd6&caseId=pub_05_splunk_schtasks`, displaying `INVALID LINEAGE CONTEXT`.
- **Exact Root Cause (`frontend/src/stores/activeInvestigation.ts`, lines 331–342):** When `h.caseId` was present, `verify()` exclusively called `caseService.getAuthoritative(h.caseId)` (`/api/v1/cases/authoritative/pub_05_splunk_schtasks`), which only serves the 3 legacy APP-4.4D cases. The resulting HTTP `404` caused `verify()` to push `Case "pub_05_splunk_schtasks" does not exist in the authoritative case registry.` and return `INVALID`.
- **Category:** **D (Frozen projection contract incompatibility)** — the DB records in `data/app_ollama_smoke.db` (`generation_run`, `security_ticket`, `evidence_snapshot`, `detection_specification`, `sigma_rule`, `validation_run`, `evaluation_run`) all existed with matching `generation_run_id` (`7b1fb40e-1286-5f43-8878-08acd7ea3bd6`) and `ticket_id` (`6f511dc5-dede-5522-94d5-976ff93250a8`), and `authoritative_case_id = None` on the E2 run.
- **Secondary Gaps Observed:**
  1. `GET /api/v1/generation-runs/7b1fb40e-1286-5f43-8878-08acd7ea3bd6/e2-investigation` returned `artifact_bundle_available: false` because frozen E2 runs store artifacts in `docs/research_refinement/task03j_e2_execution_closure/` and `task03j_e2_closure_runs/e944ef14ed95/`, not `data/run_artifacts/{run_id}/`.
  2. `ticket.quality_gate_result` recorded `status: "PASS"` and `behavioral_requirements` without numerical ST-1 composite/component quality scores (`NOT_RECORDED` in source).
  3. Inline inspector in `AuthoritativeCasesView.vue` rendered below the 16-row table, making `Inspect` appear non-responsive at desktop viewport heights.
