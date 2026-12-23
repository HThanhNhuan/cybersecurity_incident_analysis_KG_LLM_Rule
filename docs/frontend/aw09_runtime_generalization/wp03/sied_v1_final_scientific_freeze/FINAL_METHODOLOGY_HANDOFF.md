# SIGMAGEN — Final Methodology Handoff (Chapter 3 Thesis Handoff)

**Frozen Methodology:** `V3 Structured Semantic Decision + Deterministic Materialization & Fail-Closed Grounding`  
**Live Inference Executed in Gate 5:** `0`

---

## 1. Epistemic & Architectural Separation (Chapter 3 Reference Table)

| Stage | Module / Artifact | Epistemic Role | Key Contract |
| :--- | :--- | :--- | :--- |
| **1. Observed Telemetry (ST-1 V2)** | [st1_v2.py](file:///c:/CT502H/thesis-cti/backend/tickets/st1_v2.py) | `AUTHORITATIVE_OBSERVED_TELEMETRY` | Preserves per-event `event_uid` boundaries; repairs `\"` CommandLine truncation and multi-command extraction. |
| **2. Knowledge Association (ST-2 V2, M3 only)** | [st2_v2.py](file:///c:/CT502H/thesis-cti/backend/tickets/enrichment/st2_v2.py) | `CONFIRMED_EXACT_MATCH` / `CANDIDATE_HYPOTHESIS` | Blind to ground truth; separates exact canonical entity matches from lexical tool-to-analytic associations (`LEXICAL_TOOL_MATCH_ONLY`). |
| **3. Shared Hybrid Retrieval (M2 & M3)** | [shared_retrieval_v2.py](file:///c:/CT502H/thesis-cti/backend/services/shared_retrieval_v2.py) | `FLAT_SHARED_BM25_DENSE_RRF` | BM25 + `SentenceTransformerEncoder` (`all-MiniLM-L6-v2`, `require_real_dense=True`) + RRF (`k=60`, `w_bm25=0.7`, `w_dense=0.3`) over `26,007` deduplicated records. M2 `top_k=12`; M3 `top_k=8`. |
| **4. Native KG Expansion (M3 only)** | [shared_retrieval_v2.py](file:///c:/CT502H/thesis-cti/backend/services/shared_retrieval_v2.py) | `GRAPH_DISCOVERED` (`score=None`) | Seeds from ST-2 V2 + `attack_procedure.target_technique_id` along `DETECTS` / `HAS_ANALYTIC` (`max_kg_expand=4`); `max_reference_guidance=12` for both M2 & M3. |
| **5. Grounding & Candidate Registry (GSEL V2)** | [gsel_v2.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/gsel_v2.py) | `SOURCE_BACKED_BEHAVIORAL_HYPOTHESIS` | Requires observed entailment AND sanitized reference corroboration; separates `unverified_semantic_hypotheses` (`PENDING_REVIEW`) from `behavioral_hypotheses`. |
| **6. LLM Semantic Decision (V3)** | [run_gate3_pub05_live_pair_v3.py](file:///c:/CT502H/thesis-cti/scripts/run_gate3_pub05_live_pair_v3.py) / [run_gate4_live_experiment.py](file:///c:/CT502H/thesis-cti/scripts/run_gate4_live_experiment.py) | `LLM_SEMANTIC_DECISION` | `gpt-oss:20b` (`num_ctx=16384`, `num_predict=8192`, `num_gpu=0`, `1800s` timeout, `0` retries) selects `predicate_groups` over enum-constrained `Cxx` aliases and `graph_evidence_aliases` (`Gxx`); abstention-only enforced when registry is empty. |
| **7. Deterministic Materialization & Verification** | [typed_predicate_grounding_c0_v2.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/typed_predicate_grounding_c0_v2.py), [detection_spec_validator.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/detection_spec_validator.py) | `VERIFIED_SPECIFICATION` | Backend serializes bounded DNF, reconstructs provenance from candidate records (kept separate from LLM `graph_evidence_aliases`), and runs `C0 V2` + `DetectionSpecValidator`. |
| **8. Compilation & Diagnostic Replay** | [sigma_compiler.py](file:///c:/CT502H/thesis-cti/backend/rule_generation/sigma_compiler.py), [pysigma_adapter.py](file:///c:/CT502H/thesis-cti/backend/rule_validation/pysigma_adapter.py) | `COMPILED_RULE` / `REPLAY_TRACE` | Deterministic Sigma YAML -> `pySigma` syntax validation -> `app44d_pipeline` replay against `SIED_V1_FINALIZED_GROUND_TRUTH_APPROVED.json`. |

---

## 2. Frozen Reproducibility Anchors

- **Gate 2 Manifest SHA-256:** `d55c92821c...` (recorded verbatim in [FINAL_REPRODUCIBILITY_MANIFEST.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/sied_v1_final_scientific_freeze/FINAL_REPRODUCIBILITY_MANIFEST.json))
- **Gate 3 V3 Manifest SHA-256:** `3fd29ca0af128baf4821b2f75ddf8436adef99a8a700e4a5dc53cafcf603aa63`
- **Gate 4 Manifest SHA-256:** `546fddcd5e788961ce21cc6e3d0ba611e6fa15d01d9d90e8c602c746b5e42ced`
- **Approved Ground-Truth SHA-256:** Recorded in [FINAL_REPRODUCIBILITY_MANIFEST.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/sied_v1_final_scientific_freeze/FINAL_REPRODUCIBILITY_MANIFEST.json).
