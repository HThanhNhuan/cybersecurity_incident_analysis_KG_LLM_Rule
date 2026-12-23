# FINAL07A — Research-to-Application Parity Report (Checkpoint A3)

## 1. Execution Sequence & Function Call Sites (`backend/application/e2_methodology/e2_pipeline.py`)
Verified in exact execution order:
1. `build_gsel_v2_behavioral_bundle(...)` (`e2_pipeline.py:246`) — constructs behavioral candidate bundle from `observed_records` & `reference_records`.
2. `build_canonical_candidate_registry(...)` (`e2_pipeline.py:252`) — canonicalizes predicates across observations.
3. `extract_behavioral_requirements_v2(...)` (`e2_pipeline.py:261`) — extracts `REQ_*` from ticket + `gsel_bundle` + `fus`.
4. `build_task03i_c_selection_payload(...)` (`e2_pipeline.py:266`) — builds `base_alias_maps` prior to requirement mapping.
5. `map_requirements_to_candidates_v2(...)` (`e2_pipeline.py:279`, `attrs=[]`) — maps `REQ_*` to canonical candidates.
6. `assess_task03j_e_feasibility(...)` (`e2_pipeline.py:291`) — deterministic preflight gate; abstains with `ABSTAINED` / `PREFLIGHT_FEASIBILITY` if `deterministic_feasible` is false.
7. `build_task03j_e1_selection_payload(...)` (`e2_pipeline.py:322`) — builds constrained selection prompt + `alias_maps`.
8. `build_task03j_e1_ollama_chat_payload(...)` (`e2_pipeline.py:337`) — formats `/api/chat` JSON schema payload with `E2_RUNTIME_CONFIG` (`gpt-oss:20b`, pinned digest `f38aa0c5...`, `MXFP4`, `temperature=0.0`, `num_gpu=0`, `num_ctx=16384`, `num_predict=6144`, `http_timeout_seconds=1800.0`).
9. `materialize_gsel_v2_candidates(...)` (`e2_pipeline.py:415`) — materializes selected candidate aliases into `DetectionSpecification` dict.
10. `verify_task03g_c0(...)` (`e2_pipeline.py:436`) — C0 structural verification.
11. `verify_task03j_e2_behavioral_completeness(...)` (`e2_pipeline.py:448`) — P43–P46 behavioral completeness verification.
12. `canonicalize_task03g_spec(...)` (`e2_pipeline.py:483`) — deterministic DNF/spec canonicalization.
13. `DeterministicSigmaCompiler().compile(...)` (`e2_pipeline.py:500`) & `ExternalSigmaValidator().validate_yaml(...)` (`e2_pipeline.py:512`).

## 2. Parity Findings (Adapter vs Research Harness)
- **Core E2 Modules:** Reused directly without modification; runtime configuration (`E2_RUNTIME_CONFIG`) matches the retained research baseline.
- **Observation Handoff Parity Defect (`e2_adapter.py:25–50, 195–198`):** The research harness provides structured `observed_records` (`Image`, `CommandLine`, etc.) from SIED case bundles, whereas `e2_adapter.py` omits `"executable_name"` from `_FIELD_ALIASES`, dropping ST-1 `executable_name` observables and yielding `observed_records=[]`, `platform="unknown"`, `logsource_category="unknown"`.
- **Observation ID Aliasing (Resolved in Application Adapter):** Run `002` (`79dea520...`) failed because `OBS-TKT-...` long IDs caused a 1-char hallucination (`OBS-TKT-TGT-...`); short deterministic aliases (`OBS-01`) in `e2_adapter.py:154,209` resolved this in Run `003` (`4b388066...`).
- **Evidence Provenance Mapping (Resolved in Application Adapter):** `e2_adapter.py:237–262` preserves `FLAT_ONLY` → `FLAT`, `KG_ONLY` → `GRAPH_DISCOVERED`, `DUAL_ORIGIN` → `DUAL`.
