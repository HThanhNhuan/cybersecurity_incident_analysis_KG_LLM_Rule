# FINAL-04A Acceptance Matrix & Remaining FINAL-04B Scope

- **Decision:** **`FINAL04A_INTEGRATED_FROZEN_REPLAY_VERIFIED`**
- **Additional LLM Inference Executed:** `0`

---

## 1. Compact Acceptance Matrix

| Level | Verification Basis | Outcome | Evidence |
|---|---|---|---|
| **1. Artifact Loading & Integrity** | `FrozenE2ReplayLoader` verifies E2 manifest SHA-256 (`e944ef14ed95...`), request/registry/alias/requirement/response hashes across all `16` `M3` tickets | **PASSED** | `test_01`, `test_02` |
| **2. Cross-Stage Identity & Contracts** | Rejects `UNKNOWN_CASE_ID`, `MANIFEST_HASH_MISMATCH`, `HASH_MISMATCH`, `RESPONSE_HASH_MISMATCH`, `EVALUATION_LABEL_LEAKAGE`, `YAML_SPEC_MISMATCH` | **PASSED** | `test_02` |
| **3. Persistence & Idempotency** | Double projection of `syn_01_certutil_decode` produces `0` duplicate `GenerationRunRecord`s; `mode="FROZEN_E2_RESEARCH_REPLAY"`, `generation_architecture="task03j_e2_brgdg_v1"` | **PASSED** | `test_01` |
| **4. API Serialization & Missing Data** | `GET /api/v1/cases/e2-research` (`16` cases), `POST /api/v1/cases/e2-research/{case_id}/open`, `research-trace`, `evaluation-runs`, `replay-runs` (`syn_01`, `pub_03`, `pub_08`, `syn_08`) | **PASSED** | `test_03`, `representative_api_responses.json` |
| **5. Five-Phase Frontend Integration** | `AuthoritativeCasesView.vue` lists all `16` E2 `M3` cases with `Open in 5-Phase Workspace` -> `/workspace?run_id=...`; `vue-tsc` + `vite build` | **PASSED** (build verified; live browser click-through not run in this session) | `AuthoritativeCasesView.vue`, `caseService.ts`, `cases.ts` |
| **6. Abstention Handling** | `syn_08_insufficient_evidence_ctrl` projects `status="ABSTAINED"`, `rule=None`, `0` fabricated rules/evaluations | **PASSED** | `test_01`, `test_03` |
| **7. Legacy Seeded-Case Regression** | `case_01_powershell_encoded`, `case_02_scheduled_task`, `case_03_c2_network_connection` unchanged (`10/10` tests pass) | **PASSED** | `test_authoritative_seed_loader.py` |
| **8. Zero-Live-Inference Enforcement** | `POST /api/v1/tickets/{id}/generation-runs` fails closed (`HTTP 409`) when live provider is disabled | **PASSED** | `test_03` |

---

## 2. Remaining FINAL-04B Scope (Not Implemented Yet)
Distinguishing **Artifact Projection Parity (achieved in FINAL-04A)** from remaining **FINAL-04B** work:
1. **Stage Contract Parity:** Adapt `GroundingContractAdapter` & `DetectionSpecificationService` in `LIVE_GENERATION` to consume `GselV2` `canonical_candidates` and `BehavioralRequirementBundle` directly.
2. **Actual Execution Parity:** Route `GenerationWorkflowService.LIVE_GENERATION` through `task03j_e2_brgdg_v1` (`assess_task03j_e_feasibility`, `verify_task03g_c0`, Boolean DNF behavioral verifier `P43–P46`) with explicit `ABSTAINED` / `BEHAVIORAL_VERIFICATION_REJECTED` status mapping.
3. **Live Provider Parity:** Add fail-closed `OLLAMA_LIVE_ENABLED` (`gpt-oss:20b`) support and async background polling in `LLMRuntimeFactory` / `GenerationWorkflowService` to handle `~275 s` mean inference latency without HTTP timeouts.
