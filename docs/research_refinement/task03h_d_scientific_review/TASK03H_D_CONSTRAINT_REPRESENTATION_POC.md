# SIGMAGEN — TASK 03H-D CONSTRAINT-GUIDED SELECTION POC

## 1. Purpose

Isolated proof of concept ([task03h_constraint_poc.py](file:///c:/CT502H/thesis-cti/backend/services/task03h_constraint_poc.py)) demonstrating how an explicit, observation-local constraint representation prevents false abstentions like `syn_07__M3` without modifying live production methodology, substituting witnesses, or weakening C0.

## 2. What the Representation Exposes

For any `GselV2GroundingBundle` + `alias_maps`:
- **Observation-local candidate groups** (`observation_groups` keyed by `observed_source_ref`).
- **Mandatory companion roles** and **available compatible companion aliases** within the same observation.
- **Unsatisfied constraints** per candidate inside each observation.
- **Registry-level vs. branch-level feasibility** (`registry_level_feasible`, `feasible_observation_ids`, `infeasible_observation_ids`).
- **Cross-observation conjunction prohibition** (`CROSS_OBSERVATION_CONJUNCTION_UNSUPPORTED`).

## 3. Offline POC Findings on Task 03H-C Abstentions

- **`syn_07_startup_folder_drop__M3`:** POC marks `obs-syn07_gen_01` as `observation_branch_feasible: false` (`MUST_PAIR_WITH_IMAGE_PREDICATE_IN_SAME_OBSERVATION` unsatisfied) while explicitly marking `obs-syn07_gen_02` as `observation_branch_feasible: true` (`registry_level_feasible: true`), directly refuting the model's false global abstention.
- **`pub_04_otrf_psh_httplistener__M3`:** POC marks `registry_level_feasible: false` (`infeasible_observation_ids: ["obs-pub04_gen_01"]`, `MUST_PAIR_WITH_COMMAND_OR_TARGET_PREDICATE` unsatisfied).

Regression tests pass in [test_task03h_d_constraint_poc.py](file:///c:/CT502H/thesis-cti/tests/unit/test_task03h_d_constraint_poc.py).
