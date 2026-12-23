# Task 04A Deterministic Selection Policy (`task04a_deterministic_v1`)

## 1. Purpose & Scope
This policy defines an **a priori, deterministic, zero-LLM selection baseline** (`D-A` from frozen `M2_A` inputs; `D-G` from frozen `M3` inputs) to measure the incremental contribution of LLM-assisted behavioral analysis and predicate selection in SigmaGen.

## 2. Authorized Inputs Only
The selector (`select_deterministic_baseline_decision` in `backend/services/task04a_deterministic_selector.py`) accesses ONLY:
- `ticket` (`case_id`, `title`, `description`, `logsource_category`, `platform`)
- `gsel_bundle` (`observed_facts`, `reference_guidance`, `behavioral_hypotheses`)
- `alias_maps` (`candidate_alias_to_id`, `candidate_id_to_alias`)
- `req_bundle` (`BehavioralRequirementBundle` from `extract_behavioral_requirements_v2`)
- `req_mapping` (deterministic requirement-to-candidate mapping from `map_requirements_to_candidates_v2`)
- `feasibility` (from `assess_task03j_e_feasibility`) and `analyze_task03i_c_constraint_closure`

## 3. Prohibited Data & Constraints
- **Zero LLM inference**: `Additional LLM inference executed = 0`.
- **No LLM decision access**: Never reads E1/E2 model responses, checkpoints, or prompts.
- **No ground-truth or replay access**: Never reads `BAL_GT_PATH`, `evaluation_events.jsonl`, `BENIGN_EVENTS_PATH`, or expected Sigma YAML.
- **No case-ID-specific exceptions**: Selection logic is 100% ticket-agnostic.
- **No fabricated model requirements**: `identified_requirements = []` and `requirement_to_candidate_mappings = []`.

## 4. Deterministic Selection Algorithm
1. **Abstention Gate**: Abstain immediately if `gsel_bundle.behavioral_hypotheses` is empty, if any `GLOBAL_REQUIRED` or `UNRESOLVED` deterministic requirement lacks a valid candidate mapping, or if any `ALTERNATIVE_GROUP` lacks at least one mapped branch.
2. **Observation-Local Closure & Combination Search**: Enumerate valid per-observation predicate combinations from `analyze_task03i_c_constraint_closure` (`MAX_BRANCH_COMBINATIONS_PER_OBS = 32`, `MAX_TOTAL_DNF_BRANCHES = 12`).
3. **Mandatory & Alternative Coverage Filtering**:
   - Filter candidate combinations to those covering all `GLOBAL_REQUIRED` requirements (without collapsing `ALTERNATIVE_GROUP` into a single `AND`).
   - Require every selected `Image` candidate with `MUST_PAIR_WITH_COMMAND_OR_TARGET_PREDICATE` to pair with a companion non-Image predicate in the same branch.
   - Verify each branch with `verify_task03g_c0`.
4. **Deterministic Ranking & Deduplication**:
   - Rank branches by support strength (`LITERAL_REFERENCE_SUPPORT` < `SEMANTIC_REFERENCE_SUPPORT` < `LEXICAL_REFERENCE_MENTION_ONLY` < `UNVERIFIED_BEHAVIORAL_HYPOTHESIS`), companion completeness, and canonical alias order.
   - Deduplicate branches with identical `(field, operator, normalized_value)` signatures across observations.
5. **Reduced Scope & Objective Synthesis**:
   - Explicitly set `reduced_scope_explicit = True` when any `GLOBAL_REQUIRED` requirement is `PARTIAL_PARENT_SCOPE` or any selected candidate carries `PARENT_PATH_PREFIX_SCOPE`.
   - Synthesize a Boolean-accurate `detection_objective` purely from selected predicates (`_synthesize_deterministic_objective`), intersecting common `(field, token)` pairs across all branches and joining branch-varying tokens with `or`.
