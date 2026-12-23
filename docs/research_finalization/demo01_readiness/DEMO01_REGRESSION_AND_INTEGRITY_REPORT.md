# DEMO-01 — Regression and Integrity Report

- **Backend API Verification** (`TestClient` against `data/app_ollama_smoke.db`, run `7b1fb40e-1286-5f43-8878-08acd7ea3bd6`, 0 LLM calls):
  - `GET /api/v1/generation-runs/7b1fb40e-1286-5f43-8878-08acd7ea3bd6/e2-investigation` -> `200 OK`: `case_id=pub_05_splunk_schtasks`, `rule_id=5d9219d5-b8cc-5908-87b8-61db5d881c3b`, `run_status=SUCCEEDED`, `eval_status=EVALUATED`, `observed_facts=1`, `behavioral_requirements=2`, `canonical_candidate_registry=8`, `c0_verification.status=PASSED`, `compilation_eligibility.eligible=True`, `benign_robustness_summary=(evaluated=4, fp=2, tn=2, fpr=0.5)`.
  - `GET /api/v1/generation-runs/7b1fb40e-1286-5f43-8878-08acd7ea3bd6/rule-integrity` -> `200 OK`: `is_allowed_root=True`, `physical_file_exists=True`, `error=None`, `overall_integrity_status=VERIFIED_MATCH`.
- **Unit & Integration Tests**:
  - Backend: `pytest tests/unit/test_final07b_e2_adapter_safety.py tests/integration/test_final07e_contract_integration.py -q` -> **20 passed** in `7.80s`.
  - Frontend:
    - `aw03V08Phase1Intake.spec.ts`: **8/8 passed**.
    - `aw05V01Phase3Proposal.spec.ts` + `aw05V02Phase3Proposal.spec.ts`: **59/59 passed**.
    - `aw04V01Phase2Intelligence.spec.ts`: **29/30 passed** (1 pre-existing stale assertion at line 188 expecting `.` instead of `(bounded hop depth 2 hops).` on untouched line 267 of `Phase2Intelligence.vue`).
- **Modified Files**:
  - `backend/application/e2_methodology/artifact_resolver.py`
  - `backend/api/routes/generation.py`
  - `backend/application/services/phase4_evidence_service.py`
  - `frontend/src/components/workspace/Phase1Intake.vue`
  - `frontend/src/components/workspace/Phase2Intelligence.vue`
  - `frontend/src/components/workspace/Phase4Verification.vue`
  - `frontend/src/components/workspace/Phase5Evaluation.vue`
- **Preservation**: Zero modifications to frozen E2 artifacts, ground truth, published results, or `data/app_ollama_smoke.db`. Zero LLM calls executed.
