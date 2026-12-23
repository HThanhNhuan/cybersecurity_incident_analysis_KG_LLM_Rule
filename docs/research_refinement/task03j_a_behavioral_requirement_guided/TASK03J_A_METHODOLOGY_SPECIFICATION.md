# TASK 03J-A — Behavioral Requirement-Guided Detection Generation (BRG-DG) Specification

**Module**: [task03j_a_brgdg.py](file:///c:/CT502H/thesis-cti/backend/services/task03j_a_brgdg.py) (`task03j_a_brgdg_v1`)  
**Schema**: [TASK03J_A_BEHAVIORAL_REQUIREMENT_SCHEMA.json](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03j_a_behavioral_requirement_guided/TASK03J_A_BEHAVIORAL_REQUIREMENT_SCHEMA.json)  
**Offline Runner**: [run_task03j_a_offline_assessment.py](file:///c:/CT502H/thesis-cti/scripts/run_task03j_a_offline_assessment.py)  

## 1. Architectural Separation of Concerns

BRG-DG explicitly separates five verification dimensions without weakening C0 or trusting LLM self-reports:
1. **Evidence Grounding** (`verify_task03g_c0` intact): every predicate is entailed by an authorized observation and supported by retrieved references within observation-local conjunction bounds.
2. **Structural Validity** (`materialize_gsel_v2_candidates` + pySigma): valid DNF Sigma syntax and authorized canonical `Cxx` aliases.
3. **Behavioral Requirement Coverage** (`P25`–`P28`): typed behavioral requirements (`ACTOR`, `ACTION`, `TARGET`, `CONTEXT`, `TELEMETRY_CONSTRAINT`) with explicit modality (`GLOBAL_REQUIRED`, `BRANCH_LOCAL_REQUIRED`, `ALTERNATIVE_GROUP_MEMBER`, `OPTIONAL`, `UNRESOLVED`) and uncertainty (`EXPLICIT`, `INFERRED`, `UNCERTAIN`) mapped to canonical candidates and verified post-materialization.
4. **Objective Consistency & Scope** (`P28`–`P29`): detects objective overclaims, omitted mandatory dimensions, redundant branches, and overly broad single-predicate rules independently of the LLM's `generated_objective`.
5. **Detection Effectiveness**: evaluated strictly offline during post-run replay, never exposed in generation payloads.

## 2. Module Components (P25–P31)

- **P25 (`extract_behavioral_requirements`)**: Extracts `BehavioralRequirementBundle` using only ticket title/description, authorized `observed_facts`, and permitted context. Distinguishes `Image` actors from `CommandLine` argument executables (`TARGET`) and `ParentImage` (`CONTEXT`/`OPTIONAL`). Detects temporal/statistical/cross-event cues as `TELEMETRY_CONSTRAINT` (`UNRESOLVED`).
- **P26 (`map_requirements_to_candidates`)**: Evaluates role, logsource, field, operator, value semantics, observation identity, reference provenance, and observation-local feasibility. Separates `lexical_overlap_diagnostic` from `semantic_coverage_verified` and classifies each requirement into `SUPPORTED`, `PARTIALLY_SUPPORTED`, `AMBIGUOUS`, `MISSING_CANDIDATE`, `UNSUPPORTED_TELEMETRY`, `UNSUPPORTED_DETECTION_SEMANTICS`, or `INSUFFICIENT_EVIDENCE`.
- **P27 (`build_task03j_a_selection_payload`, `BrgdgSelectionDecision`)**: Exposes behavioral requirements, alternative groups, requirement-to-candidate mappings, canonical candidates, companion constraints, observation-local compatibility, and authorized graph aliases with zero solver witnesses and zero GT/evaluation data.
- **P28–P29 (`verify_task03j_a_behavioral_completeness`)**: Runs post-materialization and post-C0. Separates `VERIFIED_STRUCTURAL_COVERAGE`, `VERIFIED_EVIDENCE_SUPPORT`, `BEHAVIORAL_COVERAGE_PENDING_REVIEW`, and `SEMANTIC_ACCEPTANCE_PENDING_RESEARCHER`.
- **P30 (`compute_task03j_a_kg_requirement_attribution`)**: Tracks requirement-level and candidate-level `FLAT_ONLY` / `BOTH` / `GRAPH_ONLY` support equally across `M2_A`, `M3`, and `M2_B`.
- **P31 (`assess_task03j_a_feasibility`)**: Bounded search (`max_combinations=128`) classifying feasibility honestly without fabricating single-event equivalents for unsupported temporal/statistical semantics.
