# SIGMAGEN — TASK 03E PROVENANCE ACCOUNTING REPORT

## 1. Canonical Registry Provenance Preservation (`WP B`)

`build_canonical_candidate_registry` deduplicates candidates by `(logsource_category, field, operator, value, observed_source_ref, verification_requirements)` without discarding any supporting `reference_knowledge_id` or `GRAPH_DISCOVERED` origin.

- Across `M3` (16 cases), `TASK03E_OFFLINE_FEASIBILITY_MATRIX.csv` shows graph-supported unique predicates available in:
  - `PUB01` (`1`), `PUB02` (`2`), `PUB06` (`1`), `PUB07` (`1`), `PUB08` (`2`), `SYN01` (`3`), `SYN02` (`2`), `SYN05` (`2`), `SYN07` (`1`).
- Critically, on `syn_07_startup_folder_drop`, `M2_A` has `1` unique predicate (`STRUCTURALLY_INFEASIBLE`), whereas **`M3` reaches `2` unique predicates (`FEASIBLE_FOR_SELECTION`)** solely because `analytic:AN0430` supplies `Image|endswith|\powershell.exe` (`has_graph_support=True`).

## 2. Historical Task 03C Graph Provenance Accounting Correction (`WP E`)

As verified in [TASK03D_GRAPH_PROVENANCE_CORRECTION.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03d_audit/TASK03D_GRAPH_PROVENANCE_CORRECTION.csv), `PUB01 M3`, `SYN02 M3`, and `SYN07 M3` each had **1** actually selected `GRAPH_DISCOVERED` predicate masked by early returns in `run_task03c_full_benchmark.py` (`verified=0`, `compiled=0` remain `0` because all 3 failed `C0 V2`).
