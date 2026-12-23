# PUB05 Frozen E2 Demonstration Recovery Plan (Proposed — Not Implemented)

- **Audit Conclusion**: **`RECOVERABLE_FROM_EXISTING_ARTIFACTS`**
- **Scope**: Minimum read-only adapter and presentation fixes to display authoritative `FROZEN_E2_RESEARCH_REPLAY` (`7b1fb40e-1286-5f43-8878-08acd7ea3bd6`) evidence faithfully without fabricating telemetry or modifying frozen research artifacts.

## Proposed Minimum Changes

1. **Backend — `FROZEN_E2_RESEARCH_REPLAY` Investigation Bundle Resolver (`backend/api/routes/generation.py` & `backend/application/e2_methodology/`)**:
   - When `run_record.mode == "FROZEN_E2_RESEARCH_REPLAY"` and `load_e2_investigation_bundle(run_id)` is `None`:
     - Always populate `rule_id` (`5d9219d5-b8cc-5908-87b8-61db5d881c3b`) and `evaluation_status` (`EVALUATED`).
     - Read-only load `checkpoints/pub_05_splunk_schtasks__M3.json`, `requests/pub_05_splunk_schtasks__M3.json`, `registries/pub_05_splunk_schtasks__M3.json`, `requirements/pub_05_splunk_schtasks__M3.json`, and `alias_maps/pub_05_splunk_schtasks__M3.json` (plus `generation_steps` metadata) to populate `authorized_observations`, `requirements`, `canonical_candidates`, `effective_model_request`, `llm_selection`, `c0_verification`, `behavioral_verification`, `compilation_eligibility`, and `selected_evidence_ids_by_origin` truthfully.
2. **Frontend — Guard Preflight Abstention Fallback (`frontend/src/components/workspace/Phase2Intelligence.vue:277`)**:
   - Never display `"preflight abstained before LLM context construction"` when `run?.status === 'SUCCEEDED'` or `e2Investigation?.run_status === 'SUCCEEDED'`; distinguish `NOT_RECORDED_IN_REPLAY_PROJECTION` from actual preflight abstention.
3. **Backend/Frontend — Frozen Research Checkpoint Storage Root (`backend/application/services/phase4_evidence_service.py`)**:
   - For `FROZEN_E2_RESEARCH_REPLAY` rules, recognize `docs/research_refinement/task03j_e2_closure_runs/e944ef14ed95/checkpoints/` as a read-only authorized research checkpoint root (or display `FROZEN_RESEARCH_CHECKPOINT` instead of `DISALLOWED_STORAGE_ROOT`).
4. **Frontend — Separate Benign Robustness Disclosure (`frontend/src/components/workspace/Phase5Evaluation.vue`)**:
   - Surface the `4` separate `FINAL01_BENIGN_ROBUSTNESS_LEDGER.csv` outcomes for `pub_05_splunk_schtasks` (`2 FP`, `2 TN`) alongside the `3` primary `SIED_V1` outcomes (`TP=1, TN=2, FP=0, FN=0`), keeping denominators strictly separate.
5. **Frontend — Phase 1 Quality Score Label (`frontend/src/components/workspace/Phase1Intake.vue`)**:
   - Label absent numeric intake quality scores as `NOT_APPLICABLE (Frozen E2 research ticket)` rather than implying missing runtime telemetry.
