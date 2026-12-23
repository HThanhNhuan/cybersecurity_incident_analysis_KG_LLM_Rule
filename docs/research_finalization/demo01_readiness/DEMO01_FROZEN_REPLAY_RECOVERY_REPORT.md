# DEMO-01 — Workstream A: Frozen E2 Replay Recovery Report

- **Target Replay**: `E2-M3-PUB_05_SPLUNK_SCHTASKS` (`pub_05_splunk_schtasks`), Run `7b1fb40e-1286-5f43-8878-08acd7ea3bd6`, Architecture `task03j_e2_brgdg_v1`, Mode `FROZEN_E2_RESEARCH_REPLAY`.
- **Database**: `data/app_ollama_smoke.db` (unmodified).
- **Status**: **`FROZEN_DEMO_READY`**

## Implemented Corrections (General, Manifest/Checkpoint-Driven)

1. **Generic Frozen Replay Bundle Resolver** (`backend/application/e2_methodology/artifact_resolver.py` & `backend/api/routes/generation.py`):
   - Added `load_frozen_replay_e2_investigation_bundle(...)` invoked when `run_record.mode == "FROZEN_E2_RESEARCH_REPLAY"` and `load_e2_investigation_bundle(run_id)` returns `None`.
   - Resolves `case_id` and `research_checkpoint` from persisted run/step/rule metadata (zero hardcoded PUB05 IDs).
   - Populates `observed_facts`, `behavioral_requirements`, `canonical_candidate_registry`, `effective_request`, `selection_response` (`MIGRATED_FROM_E1_BATCH_01`), `c0_verification`, `behavioral_verification`, `compilation_eligibility`, `canonical_spec`, `sigma_yaml`, `validation`, `rule_id`, `evaluation_status`, and separate `benign_robustness_summary`.
2. **Narrow Read-Only Checkpoint Storage Support** (`backend/application/services/phase4_evidence_service.py` & `frontend/src/components/workspace/Phase4Verification.vue`):
   - Allows read-only containment verification for `FROZEN_E2_RESEARCH_REPLAY` paths under `docs/research_refinement/task03j_e2_closure_runs/` ending with `__M3.json` (`storage_kind="FROZEN_RESEARCH_CHECKPOINT_JSON"`), displaying `FROZEN_RESEARCH_CHECKPOINT` instead of `DISALLOWED_STORAGE_ROOT`.
3. **Frontend Truthful Presentation** (`Phase1Intake.vue`, `Phase2Intelligence.vue`, `Phase4Verification.vue`, `Phase5Evaluation.vue`):
   - `Phase1Intake.vue`: Displays `NOT_APPLICABLE (Frozen E2)` for unrecorded numeric intake quality scores.
   - `Phase2Intelligence.vue`: Guards the preflight-abstention message so it never appears on `SUCCEEDED` runs; preserves `GRAPH_REFERENCES_ONLY_NO_PERSISTED_PATHS` and `traversed_edges: []`.
   - `Phase5Evaluation.vue`: Displays the `4` separate `FINAL01_BENIGN_ROBUSTNESS_LEDGER.csv` outcomes (`2 FP`, `2 TN`, `50.0%` FPR) in a distinct non-pooled card alongside the `3` primary `SIED_V1` outcomes (`TP=1, TN=2, FP=0, FN=0`).
