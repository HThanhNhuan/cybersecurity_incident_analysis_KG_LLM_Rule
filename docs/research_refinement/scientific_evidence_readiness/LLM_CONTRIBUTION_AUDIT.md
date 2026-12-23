# LLM Contribution Audit (Zero-Inference Read-Only Assessment)

## 1. Actual LLM-Dependent Operations in E2
In the current Task 03J-E2 pipeline, **only Stage 6 (`BrgdgSelectionDecision`) is LLM-based** (`qwen3` via Ollama `/api/chat` with strict 14-field JSON schema):
1. Identifying/confirming `identified_requirements` from the ticket and binding them to `observed_refs` and `reference_ids` (`Rxx`).
2. Mapping requirements to `candidate_aliases` (`Cxx`) or declaring `unsupported_or_unresolved_requirements`.
3. Selecting `selected_aliases` and composing DNF `predicate_groups`.
4. Writing `detection_objective`, `reduced_scope_explicit`, and `abstention_or_partial_scope_reason`.

## 2. Historical Extraction vs Current E2 Generation
- Historical Task 01 (`TASK01_OFFLINE_COMPARISON.csv`) and Task 02 (`TASK02_OFFLINE_COMPARISON.csv`) evaluated earlier extraction/refinement prototypes separately and must NOT be conflated with E2 generation metrics.
- In E2 (31/48 checkpoints), the LLM achieved **20/22** compilation on non-abstaining cells (`2` genuine model failures: `pub_03__M2_A` bare-binary and `pub_03__M2_B` `/y` overclaim).

## 3. Baseline Limitation (Critical Scientific Gap)
- **No comparable no-LLM deterministic selection baseline exists in E2** (e.g., a deterministic rule synthesizer selecting directly from `req_mapping` + `assess_task03j_e_feasibility` branches).
- Therefore, while E2 demonstrates that the LLM *can* perform valid joint selection and DNF composition under C0/E2 guardrails, **causal improvement over a deterministic no-LLM selector is NOT established** without adding a controlled no-LLM baseline.
