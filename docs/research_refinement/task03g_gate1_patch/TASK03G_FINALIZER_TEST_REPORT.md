# SIGMAGEN — TASK 03G FINALIZER TEST REPORT

- **Finalizer (`finalize_run` in [run_task03g_improved_benchmark.py](file:///c:/CT502H/thesis-cti/scripts/run_task03g_improved_benchmark.py)):** Consumes validated 48-cell checkpoints without LLM calls, using `BinaryMetrics.f1_score` and `false_positive_rate` and separating `DETERMINISTIC_PREFLIGHT_ABSTENTION` from `ABSTAINED` (`llm_abstentions`).
- **Offline Test (`test_checkpoint_validation_and_synthetic_48_cell_finalizer`):** Verified that incomplete runs (`0/48` checkpoints) raise `RuntimeError("FINALIZE_BLOCKED")` and complete synthetic 48-cell checkpoint fixtures produce per-config aggregate metrics (`deterministic_preflight_abstentions=1`, `llm_abstentions=0`).
