# Controlled No-LLM Baseline Feasibility Audit

**Decision:** `NO_LLM_BASELINE_FEASIBLE`  
**Additional LLM inference executed:** `0`  
**Scope:** Feasibility audit only (no new baseline implemented or evaluated).

## 1. Existing Reusable Source Components
Existing deterministic components already handle ingestion, retrieval, candidate extraction, requirement extraction, constraint closure, materialization, verification, compilation, and replay:
- **Retrieval & KG Fusion:** `retrieve_task03i_c_evidence` (`backend/services/task03i_c_methodology.py`) — produces `M2_A` (flat hybrid retrieval without KG) and `M3` (hybrid + KG fusion).
- **Candidate Registry & Alias Maps:** `build_task03i_c_gsel_bundle`, `build_task03i_c_canonical_registry` (`backend/services/task03i_c_methodology.py`).
- **Deterministic Requirement Extraction & Mapping:** `extract_behavioral_requirements_v2`, `map_requirements_to_candidates_v2` (`backend/services/task03j_e_brgdg.py`).
- **Constraint Closure & Feasibility Gate:** `analyze_task03i_c_constraint_closure` (`backend/services/task03i_c_methodology.py`) and `assess_task03j_a_feasibility` (`backend/services/task03j_a_brgdg.py`) / `assess_task03j_e_feasibility` (`backend/services/task03j_e_brgdg.py`).
- **Materialization, C0, E2 Verifier & Compilation:** `materialize_gsel_v2_candidates`, `verify_task03g_c0`, `verify_task03j_e2_behavioral_completeness`, `DeterministicSigmaCompiler`, `PySigmaAdapter`, `replay_task03_rule`.

**Gap vs Existing Artifacts:** No credible no-LLM *selection* baseline exists in historical artifacts. `assess_task03j_a_feasibility` / `assess_task03j_e_feasibility` only checks whether a bounded witness (`1 Image + 1..2 companions`) exists and stops at the first hit (`break`); it does not compose multi-observation DNF rules, synthesize `detection_objective`, or emit a `BrgdgSelectionDecision`.

## 2. Proposed Controlled Baseline (`D-A` and `D-G`)
Two offline configurations using the exact same authorized inputs (`observed_facts`, `reference_guidance`, `canonical_registry`, `alias_maps`, `req_bundle`, `req_map`) as `M2_A` and `M3`:
- **`D-A`:** Shared hybrid retrieval without KG (`M2_A` inputs) + deterministic selection (no LLM).
- **`D-G`:** Hybrid retrieval with KG (`M3` inputs) + deterministic selection (no LLM).

### A Priori Generalizable Deterministic Selection Policy
1. **Preflight Gate:** Run `assess_task03j_e_feasibility`. If `deterministic_feasible == False`, emit `abstain=True` with `feasibility_status`.
2. **Observation-Local Conjunction:** For each feasible observation `obs_id`, select: (a) the required `ACTOR` (`Image`) candidate in `obs_id`, plus (b) the highest-ranked `matched_candidates` (or `parent_path_only_candidates` with `reduced_scope_explicit=True` when `matched_candidates` is empty for a `GLOBAL_REQUIRED` registry target) covering every `GLOBAL_REQUIRED` and `ALTERNATIVE_GROUP_MEMBER` requirement in `obs_id`. Tie-break deterministically by `support_strength` (`LITERAL_REFERENCE_SUPPORT > SEMANTIC_REFERENCE_SUPPORT > LEXICAL_REFERENCE_MENTION_ONLY`), then canonical alias order (`C01 < C02 ...`), and verify observation-local C0 acceptance.
3. **DNF Composition:** Combine all valid observation-local conjunctions via `OR` (`predicate_groups`).
4. **Contract Synthesis:** Generate `detection_objective` deterministically from selected predicate tokens and boolean structure (e.g., `"Detect <actor> with <p1> [or <p2>]"`), populate `global_required_claims`, `alternative_claim_groups`, `requirement_coverage_claims`, `unsupported_or_unresolved_requirements`, and `abstention_or_partial_scope_reason`, without accessing any LLM outputs, ground-truth labels, or replay results.

## 3. Fair Verification Parity
- **Identical Checks:** `materialize_gsel_v2_candidates`, `verify_task03g_c0`, `audit_objective_predicate_consistency_v4` (P43/P46), `parent_path_only` `reduced_scope_explicit` + `MISSING_PARTIAL_SCOPE_REASON` (P44), `selected_aliases == union(predicate_groups)`, `global_required_claims`, `alternative_claim_groups`, and deterministic `GLOBAL_REQUIRED` / `ALTERNATIVE_GROUP` completeness all run identically on `D-A` and `D-G`.
- **Model-Only Fields:** `identified_requirements` and `requirement_to_candidate_mappings` remain `[]` for `D-A`/`D-G` (no fabricated LLM spans); all deterministic behavioral and C0 constraints remain strictly enforced.

## 4. Evaluation Protocol & Scientific Claim Boundaries
- **Protocol:** Run `D-A` and `D-G` across all 48 frozen cells (`0` LLM inference) and finalize via the exact same 171-row SIED V1 event ledger and benign robustness cohort as E2 (`M2_A`, `M3`, `M2_B`), comparing `(D-A vs M2_A)` and `(D-G vs M3)` for LLM contribution, and `(D-A vs D-G)` for deterministic KG contribution.
- **Claim Boundaries:** Because the 16 benchmark cases were previously inspected during E1/E2 development, `D-A`/`D-G` must be reported transparently as a *post-hoc controlled deterministic baseline* using an a priori fixed tie-breaking policy (never tuned on replay outcomes).
