# Canonical Frozen E2 Pipeline & Stage Contracts (`task03j_e2_brgdg_v1`)

- **Frozen Methodology Version:** `task03j_e2_brgdg_v1` (Manifest SHA-256: `e944ef14ed95d5ad160bedc54444bbaa3ec0d194d227cfe9314616328dc71127`)
- **Run Directory:** [e944ef14ed95](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03j_e2_closure_runs/e944ef14ed95)
- **Additional LLM Inference Executed:** `0`

---

## 1. Canonical Stage-by-Stage Execution Order

| Order | Stage Identity | Source Module & Function | Input Schema -> Output Schema | Impl. Type | KG Dep. | Persisted Artifact Location |
|---|---|---|---|---|---|---|
| **S1** | Ticket & Observation Loading | `scripts/run_task03c_full_benchmark.py` (`ALL_16_CASES`, `CONTROL_CASES`) | Raw case JSON -> `ticket` dict + `observed_facts` | Deterministic | No | `data/cases/` / manifest `input_hashes` |
| **S2** | Hybrid Retrieval & KG Augmentation | `scripts/run_task03i_final_benchmark.py` (`build_all_48_task03i_cells`) + `backend/services/task02_kg_refinement.py` (`attribute_task02_predicates`) | `ticket` + `runtime_nodes.jsonl` -> `fus` (`reference_guidance`, `graph_paths`), `attrs` | Deterministic | **Yes** (`M3`, `D-G`) | `task03j_e2_execution_closure/` (`build_all_48_task03j_e1_cells`) |
| **S3** | Grounded Candidate Materialization (`GselV2`) | `backend/detection_spec/gsel_v2.py` (`materialize_gsel_v2_candidates`) | `fus` + `observed_facts` + `reference_guidance` -> `GselV2GroundingBundle` (`gb`) + canonical registry `reg` | Deterministic | Provenance tags | `registries/{case_id}__{config}.json` |
| **S4** | Behavioral Requirement Extraction & Mapping | `backend/services/task03j_e_brgdg.py` (`extract_behavioral_requirements_v2`, `map_requirements_to_candidates_v2`) | `ticket` + `gb` -> `BehavioralRequirementBundle` + requirement-to-candidate map | Deterministic | No | `requirements/{case_id}__{config}.json` |
| **S5** | Preflight Feasibility Gate | `backend/services/task03j_e_brgdg.py` (`assess_task03j_e_feasibility`) | `BehavioralRequirementBundle` + `reg` -> `DISPATCH_LIVE` vs `DETERMINISTIC_PREFLIGHT_ABSTENTION` | Deterministic | No | `TASK03J_E2_CLOSURE_EXECUTION_MANIFEST.json` |
| **S6** | Selection Payload & Alias Map | `backend/services/task03j_e1_brgdg.py` (`build_task03j_e1_selection_payload`, `build_task03j_e1_ollama_chat_payload`) | `ticket` + `reg` + `reqs` -> bounded prompt + `alias_maps` (`can_*`/`beh_*`) | Deterministic | No | `requests/{case_id}__{config}.json`, `alias_maps/{case_id}__{config}.json` |
| **S7** | Structured Selection (LLM vs Deterministic) | **LLM:** `_call_ollama_once` (`gpt-oss:20b`)<br>**Det:** `backend/services/task04a_deterministic_selector.py` | Prompt + schema -> `BrgdgSelectionDecision` JSON (`selected_candidate_aliases`, `condition`, `detection_objective`) | **LLM** (`M2_A`,`M3`,`M2_B`) / Det (`D-A`,`D-G`) | No | `responses/{sha}.json` (LLM) / `task04a_deterministic_baseline/` (Det) |
| **S8** | `C0` Grounding & `E2` Behavioral Verification | `task03g_evaluator.py` (`verify_task03g_c0`) + `task03j_e2_brgdg.py` (`P43–P46` Boolean DNF verifier) | `DetectionSpecification` + `reqs` + `gb` -> `c0_accepted`, `behavioral_verification_status` | Deterministic | No | `checkpoints/{case_id}__{config}.json` |
| **S9** | Sigma Compilation & `pySigma` Validation | `DeterministicSigmaCompiler` + `PySigmaAdapter` | Verified `DetectionSpecification` -> `sigma_yaml` + `pySigma` status | Deterministic | No | `checkpoints/{case_id}__{config}.json` |
| **S10** | Controlled Replay & Accounting | `scripts/run_task03_experiment.py` (`replay_task03_rule`) + `run_task04b_reconciliation.py` | `final_spec_dict` + `BAL_GT_PATH` + `BENIGN_EVENTS_PATH` -> `TP/FP/TN/FN`, benign FPR | Deterministic | No | `FINAL01_285_EVENT_LEDGER.csv`, `FINAL01_BENIGN_ROBUSTNESS_LEDGER.csv` |

---

## 2. Reconciliation with Frontend & Thesis 5 Presentation Phases

Per [AnalysisWorkspaceView.vue](file:///c:/CT502H/thesis-cti/frontend/src/views/AnalysisWorkspaceView.vue#L6-L10) and [trace_models.py](file:///c:/CT502H/thesis-cti/backend/application/research_trace/trace_models.py#L3-L15):
1. **Phase 1: Incident Intake (Stages 1–3 / `ST-1`, `ST-2`):** Maps to **S1** (raw ST ingestion & normalized `observed_facts`).
2. **Phase 2: Intelligence & Evidence (Stages 4–7 / Retrieval, KG, Fusion, Grounding, Context):** Maps to **S2–S6** (hybrid retrieval, KG expansion, `GselV2` registry, behavioral requirements, preflight feasibility, and alias-mapped prompt).
3. **Phase 3: Detection Proposal (Stage 8 / LLM Draft):** Maps to **S7** (`gpt-oss:20b` `BrgdgSelectionDecision` or Task 04A deterministic selection).
4. **Phase 4: Verification & Sigma Rule (Stages 9–12 / Validation, Compilation, `pySigma`, Lifecycle):** Maps to **S8–S9** (`C0` + `task03j_e2_brgdg_v1` verification + `DeterministicSigmaCompiler` + `PySigmaAdapter`).
5. **Phase 5: Detection Evaluation (Downstream Workflow):** Maps to **S10** (`SIED` + benign robustness replay).

---

## 3. Frozen E2 Research Pipeline vs. Current Production Runtime

- **Frozen E2 (`task03j_e2_brgdg_v1`):** Runs offline via `scripts/run_task03j_final_benchmark.py` using pinned Ollama `gpt-oss:20b`, `GselV2`, `BehavioralRequirementBundle`, `verify_task03g_c0`, and `task03j_e2_brgdg_v1` Boolean DNF verification.
- **Current Production Runtime (`backend/application/services/generation_workflow_service.py`):** Runs `FROZEN_DEMO` (idempotent seeded projection) and `LIVE_GENERATION` (via `ResearchRuntimeFactory`, `GroundingContractAdapter`, `DetectionSpecificationService`, and `DetectionSpecValidator`). It does **not** invoke `task03j_e2_brgdg_v1` behavioral verification or `DETERMINISTIC_PREFLIGHT_ABSTENTION` mapping. They are **not** identical.
