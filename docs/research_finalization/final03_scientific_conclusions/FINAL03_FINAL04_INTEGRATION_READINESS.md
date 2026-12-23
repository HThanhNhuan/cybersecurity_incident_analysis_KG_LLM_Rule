# FINAL-03: FINAL-04 Runtime Integration Readiness Assessment (Read-Only)

- **Selected Research Methodology for Potential FINAL-04 Integration:** `E2 M3` (`task03j_e2_brgdg_v1`), subject to researcher approval.
- **Status:** Read-only assessment (`0` production code changes made in FINAL-03).

---

## 1. Current Runtime vs. Selected Frozen Research Implementation

| Component | Current Runtime Implementation | Selected Frozen Research Implementation (`E2 M3`) |
|---|---|---|
| Orchestrator | [generation_workflow_service.py](file:///c:/CT502H/thesis-cti/backend/application/services/generation_workflow_service.py) (`FROZEN_DEMO` + `LIVE_GENERATION`) | [task03j_e2_brgdg.py](file:///c:/CT502H/thesis-cti/backend/services/task03j_e2_brgdg.py) + [task03j_e_brgdg.py](file:///c:/CT502H/thesis-cti/backend/services/task03j_e_brgdg.py) (`task03j_e2_brgdg_v1`) |
| Dependency Container | [research_runtime_factory.py](file:///c:/CT502H/thesis-cti/backend/application/integration/research_runtime_factory.py) (`HybridRetrievalService`, `GraphExpansionService`, `GroundingContractAdapter`, `LLMProvider`) | Frozen E2 manifest bundles (`requests/`, `registries/`, `alias_maps/`, `requirements/`) + pinned Ollama `gpt-oss:20b` |
| Grounding & Spec Validation | `GroundingContractAdapter` (`CATEGORY_SCHEMAS` across 6 categories) + `DetectionSpecValidator` + `DetectionSpecificationService` | `verify_task03g_c0` (C0) + `task03j_e2_brgdg_v1` Boolean/typed behavioral verifier |
| Rule Compilation & Validation | `DeterministicSigmaCompiler` + `ExternalSigmaValidator` | `DeterministicSigmaCompiler` + `pySigma` |
| API / Frontend Exposure | `backend/api/routes/generation.py`, `rules.py`, `evaluation.py`, `replay.py` | Offline benchmark runner (`scripts/run_task03j_final_benchmark.py`) |

---

## 2. Contract Differences

1. **Requirement & Alias Contract:** `task03j_e2_brgdg_v1` uses `BehavioralRequirementBundle` (global, alternative `X or Y`, branch-local, unresolved claims) and `alias_maps` (`_build_alias_to_selection_map_v2`), whereas `GenerationWorkflowService.LIVE_GENERATION` passes `DetectionGenerationContext` + `GroundingContractAdapter` (`required_fields`, `required_log_sources`) directly to `DetectionSpecificationService`.
2. **Grounding & Verification Gate:** Runtime `DetectionSpecValidator` does not execute `task03j_e2_brgdg_v1`'s Boolean DNF behavioral verification (`P43–P46`), so `LIVE_GENERATION` lacks E2's behavioral rejection checks (`MISSING_MODEL_GLOBAL_REQUIREMENT`, `OBJECTIVE_OVERCLAIM`, etc.).
3. **Abstention & Persistence Contract:** `E2 M3` emits explicit `DETERMINISTIC_PREFLIGHT_ABSTENTION` / `INSUFFICIENT_EVIDENCE` outcomes without compiling a rule; `GenerationWorkflowService` persists `GenerationRunRecord`, `DetectionSpecificationRecord`, `SigmaRuleRecord`, and `ValidationRunRecord` in SQLite/SQLAlchemy and expects either a valid run record or structured failure/blocker status.
4. **LLM Provider Binding:** `E2 M3` ran against pinned Ollama `gpt-oss:20b` (`f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe`), whereas `GenerationWorkflowService` uses `LLMRuntimeFactory` / `OPENAI_LIVE_ENABLED` gating (`FROZEN_DEMO` projects seeded cases).

---

## 3. Required Integration Changes & Regression Tests (For FINAL-04)

1. **Required Integration Changes:**
   - Add an isolated adapter/strategy inside `GenerationWorkflowService` (or `DetectionSpecificationService`) invoking `task03j_e2_brgdg_v1` verification on `LIVE_GENERATION` outputs without altering `FROZEN_DEMO` seeded projection.
   - Map `DETERMINISTIC_PREFLIGHT_ABSTENTION` and E2 behavioral rejection codes cleanly to `GenerationRunDTO` / `GenerationStepRecord` statuses so the API and UI display abstention reasons rather than HTTP 500 errors.
   - Preserve `ResearchRuntimeFactory` (`RESEARCH_RUNTIME_ENABLED`) and `GroundingContractAdapter` anti-hardcoding invariants.
2. **Required Regression Tests:**
   - `FROZEN_DEMO` idempotency and seeded hash preservation (`test_app2_stability_regression.py`).
   - `LIVE_GENERATION` fail-closed behavior when `RESEARCH_RUNTIME_ENABLED=false` or `OPENAI_LIVE_ENABLED=false`.
   - `task03j_e2_brgdg_v1` verification gate integration tests (valid compilation, abstention on insufficient evidence, rejection on `OBJECTIVE_OVERCLAIM` / omitted global requirement).
   - API schema & frontend DTO compatibility for `GenerationRunDTO`, `SigmaRuleDTO`, and `ValidationRunRecord`.
3. **Risks to Existing Workflows:**
   - Breaking `FROZEN_DEMO` seeded case hashes or `AuthoritativeSeedLoader` expectations if `task03j_e2_brgdg_v1` is applied to seeded demo runs.
   - Breaking frontend `generation.py` / `cases.py` polling if `ABSTAINED` / `BEHAVIORAL_VERIFICATION_REJECTED` statuses are not mapped to supported UI status enums.
   - Latency (`~275 s` mean per live `gpt-oss:20b` call in E2) causing HTTP request timeouts if executed synchronously instead of via background task/polling.
