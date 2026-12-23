# PUB05 Frozen E2 Demonstration Integrity Audit

- **Target Ticket**: `E2-M3-PUB_05_SPLUNK_SCHTASKS` (`pub_05_splunk_schtasks`, DB `id`: `6f511dc5-dede-5522-94d5-976ff93250a8`)
- **Frozen Run**: `7b1fb40e-1286-5f43-8878-08acd7ea3bd6` (`mode="FROZEN_E2_RESEARCH_REPLAY"`, `status="SUCCEEDED"`, `current_stage="RULE_READY"`, `generation_architecture="task03j_e2_brgdg_v1"`, `research_checkpoint="e944ef14ed95"`)
- **Database Inspected**: `data/app_ollama_smoke.db` (read-only)
- **Final Audit Disposition**: **`RECOVERABLE_FROM_EXISTING_ARTIFACTS`**

---

## Executive Summary

Almost all Phase 2–4 defects on the PUB05 Frozen E2 replay stem from **three verified integration/projection gaps**, NOT from missing historical research data:

1. **Missing `run_artifacts/{run_id}/` Bundle for `FROZEN_E2_RESEARCH_REPLAY`**: `frozen_e2_replay_loader.py` projected `7b1fb40e-1286-5f43-8878-08acd7ea3bd6` into SQLite (`data/app_ollama_smoke.db`) without creating `data/run_artifacts/7b1fb40e-1286-5f43-8878-08acd7ea3bd6/`. Consequently, `GET /api/v1/generation-runs/{id}/e2-investigation` calls `load_e2_investigation_bundle(run_id=...)`, receives `None`, and returns early at `backend/api/routes/generation.py:498-506` with `artifact_bundle_available: False` and **omits** `rule_id`, `authorized_observations`, `requirements`, `canonical_candidates`, `llm_selection`, `c0_verification`, `behavioral_verification`, and `compilation_eligibility` — even though all of those exist in SQLite and `docs/research_refinement/task03j_e2_execution_closure/` + `checkpoints/pub_05_splunk_schtasks__M3.json`!
2. **Misleading Frontend Fallback Assumption (`Phase2Intelligence.vue:277` & `Phase4Verification.vue:1038-1046`)**:
   - `Phase2Intelligence.vue:59-66,277` equates `!isE2ModelRequestConstructed` (caused by `artifact_bundle_available: false`) with `"MODEL_REQUEST_NOT_CONSTRUCTED — preflight abstained before LLM context construction"`, contradicting `run_status === "SUCCEEDED"`.
   - `Phase4Verification.vue:1020-1046` renders `NOT_EXECUTED` and `NO_RULE_GENERATED` because `e2Investigation.rule_id` and verification objects are absent from the early-return payload.
3. **Storage Root Mismatch (`phase4_evidence_service.py:1052-1060` & `Phase4Verification.vue:825-826`)**: `sigma_rules.artifact_path` stores `'docs/research_refinement/task03j_e2_closure_runs/e944ef14ed95/checkpoints/pub_05_splunk_schtasks__M3.json'`, which resolves outside `ALLOWED_ARTIFACT_ROOTS`, causing `DISALLOWED_STORAGE_ROOT`.

---

## Phase-by-Phase Findings

### Phase 1 (`Phase1Intake.vue`)
- **Observed**: Quality gate displays `PASS`, while composite and individual quality scores display `NOT_RECORDED`.
- **Authoritative Evidence**: `security_tickets.quality_gate_result` in `data/app_ollama_smoke.db` contains `{"status": "PASS", "logsource_category": "process_creation", "behavioral_requirements": [...]}` without numeric quality scores.
- **Classification**: **Genuinely not recorded** in Frozen E2 M3 (not a bug; frozen research tickets did not use numeric intake quality scoring).

### Phase 2 (`Phase2Intelligence.vue`)
- **Hybrid retrieval (14 candidates)**: Verified in `generation_steps` (`RETRIEVAL_COMPLETED.step_metadata.retrieved_count == 14`, `evidence_items` len 14). **Accurate**.
- **KG graph visualization unavailable & `GRAPH_REFERENCES_ONLY_NO_PERSISTED_PATHS`**: Verified in `KG_COMPLETED.step_metadata` (`kg_mode: "GRAPH_REFERENCES_ONLY_NO_PERSISTED_PATHS"`, `traversed_edges: []`, `kg_path_count: 0`, `discovered_evidence_ids: ["analytic:AN1221", "analytic:AN0578"]`). **Genuinely not persisted** in frozen E2 closure (edges/paths must NOT be fabricated).
- **Evidence fusion = 0 selected / Context = 0 slots / Preflight abstention message**: **Incorrect/Misleading**. `FUSION_COMPLETED.step_metadata` only persisted `{"candidate_count": 8}` (omitting `selected_evidence_ids_by_origin` / `supporting_evidence_count`), `CONTEXT_BUILT.step_metadata` omitted context slots, and `e2-investigation` returned `artifact_bundle_available: False`. `Phase2Intelligence.vue:277` then falsely displays `"preflight abstained before LLM context construction"` despite `SUCCEEDED` and despite `requests/pub_05_splunk_schtasks__M3.json` existing.

### Phase 3 (`Phase3Proposal.vue`)
- **Observed**: Authorized observations, behavioral requirements, canonical candidates, model selection, and dispatch info display `NOT_RECORDED`, while Detection Specification (`d3c21ff0-d654-56eb-9884-fbbebfbc6fd0`) is compiled (`VERIFIED`).
- **Root Cause**: `get_e2_investigation` returned early with `artifact_bundle_available: False` because `data/run_artifacts/7b1fb40e-1286-5f43-8878-08acd7ea3bd6/` does not exist, even though `requirements/pub_05_splunk_schtasks__M3.json`, `registries/pub_05_splunk_schtasks__M3.json`, `requests/pub_05_splunk_schtasks__M3.json`, `alias_maps/pub_05_splunk_schtasks__M3.json`, `checkpoints/pub_05_splunk_schtasks__M3.json`, and `DRAFT_GENERATED.step_metadata` all exist.

### Phase 4 (`Phase4Verification.vue`)
- **Stages 9–12 `SUCCESS` vs E2 Verification Summary `NOT_EXECUTED` / `NO_RULE_GENERATED`**: Contradiction caused by `generation.py:498-506` early return omitting `rule_id`, `c0_verification`, `behavioral_verification`, and `compilation_eligibility` when `bundle is None`. Authoritative checkpoint `pub_05_splunk_schtasks__M3.json` records `c0_accepted: true`, `behavioral_status: "BEHAVIORAL_COVERAGE_VERIFIED_COMPLETE"`, `semantic_acceptance_status: "SEMANTIC_ACCEPTANCE_PENDING_RESEARCHER"`, `terminal_outcome: "COMPILED_STRUCTURALLY_COVERED"`, and `sigma_rules` (`5d9219d5-b8cc-5908-87b8-61db5d881c3b`) is `ACTIVE`.
- **`DISALLOWED_STORAGE_ROOT`**: `sigma_rules.artifact_path` points to `docs/research_refinement/.../pub_05_splunk_schtasks__M3.json`, outside `ALLOWED_ARTIFACT_ROOTS` in `phase4_evidence_service.py:90,1052-1060`.

### Phase 5 (`Phase5Evaluation.vue`)
- **Primary SIED_V1 Metrics (`TP=1, TN=2, FP=0, FN=0`)**: **Consistent** with `FINAL01_285_EVENT_LEDGER.csv` for `pub_05_splunk_schtasks` (`PUB05_EVAL_01=TP`, `PUB05_EVAL_02=TN`, `PUB05_EVAL_03=TN`).
- **Presentation Scope Gap**: `FINAL01_BENIGN_ROBUSTNESS_LEDGER.csv` also records `4` separate benign robustness events for `pub_05_splunk_schtasks` (`t03_ben_pub05_01=TN`, `t03_ben_pub05_02=FP`, `t03_ben_pub05_03=TN`, `t03_ben_pub05_04=FP` -> `2 FP, 2 TN`, `50%` benign FPR), which are not surfaced alongside the primary `TP=1, TN=2, FP=0, FN=0` scorecard.
