# SIGMAGEN — TASK 03G EXECUTION PATH REPORT

- **Runner:** [run_task03g_improved_benchmark.py](file:///c:/CT502H/thesis-cti/scripts/run_task03g_improved_benchmark.py) (`--mode preflight` default; `--mode execute --authorize-live-task03g --expected-manifest-sha256 63ec71023b330da73c942e52e5a459f01cd0dab7dfccad534019c23488f38aa5` fail-closed).
- **Shared 14-Stage Evaluator (`evaluate_task03g_downstream` in [task03g_evaluator.py](file:///c:/CT502H/thesis-cti/backend/services/task03g_evaluator.py)):**
  1. Structured decision validation (`validate_and_resolve_task03_decision`)
  2. Exact alias resolution
  3. Candidate identity verification
  4. Materialization (`materialize_gsel_v2_candidates`)
  5. Recovered C0 (`verify_task03g_c0`)
  6. Typed claim reconciliation (`reconcile_task03e_claims`)
  7. Narrative audit (`audit_narrative_claims`)
  8. Version-consistent DNF canonicalization (`canonicalize_task03g_spec`)
  9. Post-canonicalization C0 revalidation (`c0_post`)
  10. `DetectionSpecValidator().validate_detailed`
  11. `DeterministicSigmaCompiler().compile`
  12. `PySigmaAdapter().analyze_yaml`
  13. Graph provenance accounting (computed BEFORE all early returns)
  14. Controlled replay (`replay_task03_rule` with `BinaryMetrics.f1_score` & `false_positive_rate`)
- **Reproducible Offline Preflight Command:**
```powershell
cd c:\CT502H\thesis-cti
.\.venv\Scripts\python.exe -m scripts.run_task03g_improved_benchmark --mode preflight
```
