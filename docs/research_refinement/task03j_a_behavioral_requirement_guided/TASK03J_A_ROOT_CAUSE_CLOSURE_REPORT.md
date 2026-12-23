# TASK 03J-A — P25–P31 Closure & 48-Cell Offline Feasibility Report

**Additional LLM Inference Executed**: `0`  
**Frozen Task 03I Manifest Preserved**: `372838bbf4437d1975347ad9f59b395e126c7fd40be1edab058aea1150dcd54d`

## 1. P25–P31 Closure Status

| Item | Component | Status | Evidence Artifact |
|---|---|---|---|
| **P25** | Typed Behavioral Requirement Representation | CLOSED | [TASK03J_A_REQUIREMENT_EXTRACTION.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03j_a_behavioral_requirement_guided/TASK03J_A_REQUIREMENT_EXTRACTION.csv) |
| **P26** | Requirement-to-Candidate Coverage Mapping | CLOSED | [TASK03J_A_REQUIREMENT_CANDIDATE_MAPPING.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03j_a_behavioral_requirement_guided/TASK03J_A_REQUIREMENT_CANDIDATE_MAPPING.csv) |
| **P27** | Requirement-Aware Selection Contract | CLOSED | [TASK03J_A_BEHAVIORAL_REQUIREMENT_SCHEMA.json](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03j_a_behavioral_requirement_guided/TASK03J_A_BEHAVIORAL_REQUIREMENT_SCHEMA.json) |
| **P28** | Independent Behavioral Completeness Verifier | CLOSED | [TASK03J_A_HISTORICAL_RULE_DIAGNOSTICS.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03j_a_behavioral_requirement_guided/TASK03J_A_HISTORICAL_RULE_DIAGNOSTICS.csv) |
| **P29** | Rule Scope & Detection Semantics Diagnostics | CLOSED | [TASK03J_A_HISTORICAL_RULE_DIAGNOSTICS.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03j_a_behavioral_requirement_guided/TASK03J_A_HISTORICAL_RULE_DIAGNOSTICS.csv) |
| **P30** | KG Requirement-Level Attribution | CLOSED | [TASK03J_A_KG_REQUIREMENT_ATTRIBUTION.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03j_a_behavioral_requirement_guided/TASK03J_A_KG_REQUIREMENT_ATTRIBUTION.csv) |
| **P31** | Bounded Offline Behavioral Feasibility Gate | CLOSED | [TASK03J_A_48_CELL_FEASIBILITY_MATRIX.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03j_a_behavioral_requirement_guided/TASK03J_A_48_CELL_FEASIBILITY_MATRIX.csv) |

## 2. Actual 48-Cell Offline Feasibility Results (Per Configuration: 15 Positive + 1 Control)

Across all three configurations (`M2_A`, `M3`, `M2_B`), positive-case offline feasibility is:
- `REQUIRED_DIMENSIONS_REPRESENTABLE`: **10/15 (66.67%)**
- `PARTIAL_BEHAVIORAL_SCOPE_REPRESENTABLE`: **2/15 (13.33%)**
- `UNRESOLVED_SEMANTIC_REQUIREMENTS`: **1/15 (6.67%)**
- `NO_SUPPORTED_CANDIDATE_MAPPING`: **1/15 (6.67%)**
- `INSUFFICIENT_EVIDENCE`: **1/15 (6.67%)**
- Control `syn_08_insufficient_evidence_ctrl`: **INSUFFICIENT_EVIDENCE** across all 3 configurations.

Offline feasibility remains **below the 12/15–13/15 full-requirement target** because:
1. Temporal/statistical/cross-event detection semantics (e.g., DGA/beaconing) cannot be represented in single-event Sigma grammar.
2. Partial-observation cases (e.g., `pub_04` HTTP listener, `syn_07` multi-observation Startup drop where only one observation grounds an actor `Image`) lack full behavioral candidate coverage without fabricating unsupported predicates.

## 3. Historical Rule Diagnostic Findings (Frozen Task 03I Decisions)

Applying `verify_task03j_a_behavioral_completeness` diagnostically to frozen Task 03I decisions (without altering historical statuses):
- `M2_A`: `VERIFIED_STRUCTURAL_COVERAGE = 6/15`, `BEHAVIORAL_COVERAGE_PENDING_REVIEW = 9/15` (`verified_structural_coverage = True` on `7/15`, `False` on `8/15`).
- `M3`: `VERIFIED_STRUCTURAL_COVERAGE = 6/15`, `BEHAVIORAL_COVERAGE_PENDING_REVIEW = 9/15` (`verified_structural_coverage = True` on `7/15`, `False` on `8/15`).
- `M2_B`: `VERIFIED_STRUCTURAL_COVERAGE = 5/15`, `BEHAVIORAL_COVERAGE_PENDING_REVIEW = 10/15` (`verified_structural_coverage = True` on `6/15`, `False` on `9/15`).
- Key findings on `M3`:
  - `pub_01` passes `VERIFIED_STRUCTURAL_COVERAGE` under explicit `AlternativeGroup` semantics (`download` / `transfer`).
  - `pub_07` fails with `OBJECTIVE_OVERCLAIM:['-Exec']`, `MISSING_GLOBAL_REQUIREMENT:-Exec`, and `MISSING_GLOBAL_REQUIREMENT:bypass`.
  - `pub_06` surfaces `UNDECLARED_UNRESOLVED_REQUIREMENT` on the full `\Updater.` target path.
  - `syn_01`, `syn_02`, `syn_03` surface branch-level observation-ID mapping gaps (`GLOBAL_REQUIREMENT_OMITTED_IN_BRANCH`) when distinct observations have separate candidate aliases.
  - `syn_04` and `syn_07` surface missing behavioral requirements (`dump`, `startup`).

## 4. KG Requirement Support Findings (`TASK03J_A_KG_REQUIREMENT_ATTRIBUTION.csv`)

- `M2_A` / `M2_B`: `graph_reference_availability = 0`, `req_flat_only = 25`, `req_both = 0`, `req_graph_only = 0`, `req_unsupported = 3`.
- `M3`: `graph_reference_availability = 36`, `authorized_graph_aliases = 36`, `candidate_flat_only = 43`, `candidate_both = 11`, `candidate_graph_only = 3`, `representative_graph_origin = 0`, `req_flat_only = 15`, `req_both = 10`, `req_graph_only = 0`, `req_unsupported = 3`, `potential_graph_exclusive_requirement_support = False`.
- KG evidence corroborates `10` of `25` supported behavioral requirements (`req_both = 10`) alongside flat retrieval, but provides `0` graph-exclusive requirement support (`req_graph_only = 0`).
