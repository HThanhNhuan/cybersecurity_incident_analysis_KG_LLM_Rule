# SIGMAGEN — TASK 03G GATE 2 RELEASE CHECK REPORT

## 1. Release Readiness Summary

All Gate 2 mechanical verification and accounting checks are complete with **zero live LLM inference** and **zero methodology/corpus/ground-truth modifications**.

- **Final Execution Manifest SHA-256:** `50acdc2519d2e20f057d692b70d6aade1555ba0e2d2d77390fc1217b20f7ac50` ([TASK03G_FINAL_EXECUTION_MANIFEST.json](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03g_gate1_closure/TASK03G_FINAL_EXECUTION_MANIFEST.json))
- **Planned Dispatch Counts:** `38` `NEW_LIVE_REQUEST` + `4` `REUSED_IDENTICAL_BATCH_RESPONSE` + `6` `DETERMINISTIC_PREFLIGHT_ABSTENTION` = `48` cells ([TASK03G_FINAL_DISPATCH_PLAN.json](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03g_gate1_closure/TASK03G_FINAL_DISPATCH_PLAN.json))
- **Pinned Model & Digest:** `gpt-oss:20b` (`f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe`, `MXFP4`, `temperature=0.0`, `num_gpu=0`, `num_ctx=16384`, `num_predict=6144`, `retries=0`, `fallback=false`, `automatic_repair=false`)
- **Regression Suite:** **37 passed in 6.02s** ([raw_pytest_output.txt](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03g_gate1_closure/raw_pytest_output.txt))
- **Restored Historical Modules:**
  - `backend/detection_spec/task03_claim_reconciliation.py` (`c41f8058ee8e9483efe7d1e43a2fe40d4762961818108f81d35840d64a2645e6`)
  - `backend/services/task03e_recovery.py` (`43c0f07063bae1ee0e095726fe1b0ecb675e6532cdd2a58ed58d59cf0b238155`)

---

## 2. Essential Accounting Corrections Verified

- **A. Negative Denominator:** `finalize_run` now counts `final_label == "BENIGN"` (`23` events across the 15 positive cases) and tracks `final_label == "UNKNOWN"` (`15` events) separately (`end_to_end_unknown_events_total = 15`), never sweeping `UNKNOWN` into the benign denominator.
- **B. Inference Cost Accounting:** Distinguishes `unique_executed_inferences` (`NEW_LIVE_REQUEST` / `RESUMED_SAVED_RESPONSE`), `unique_inference_total_latency_s`, `unique_inference_prompt_tokens`, and `unique_inference_eval_tokens` from per-cell `attributed_*` totals so `REUSED_IDENTICAL_BATCH_RESPONSE` cells are never double-counted as new inference.
- **C. Replay Schema & Variant Denominators:** `finalize_run` reads `sied_v1_metrics["accounting"]` (`unknown_label_events`, `indeterminate_events`, `errored_events`, `skipped_events`) and `sied_v1_traces[*]["ground_truth_label"]`, and exports both conditional and end-to-end denominators for `exact_repeat_recall` and `unseen_variant_recall`.
- **D. Objective Consistency Terminology:** `task03g_evaluator.py` reports `"DETERMINISTIC_CLAIMS_CONSISTENT_NOT_SEMANTICALLY_VERIFIED"` (never equating claim consistency with semantic sufficiency), and `TASK03G_CASE_LEVEL_RESULTS.csv` exports `original_incident_objective`, `generated_objective`, and `selected_predicates` for independent scope comparison.
- **E. Search Completeness:** `bounded_search_complete` is `6/15` per config (`syn_06` + the 5 failing positive cases exhausted all combinations up to size 3; the 10 `SUCCEEDED` cases stopped early on witness). `global_search_complete` is `4/15` (`False` whenever any observation has `>3` canonical candidates).
- **F. Checkpoint Integrity:** `_validate_checkpoint` enforces compatibility between `ckpt_data["inference_source"]` and `mc["dispatch_action"]` plus response artifact hash binding.

---

## 3. Researcher-Controlled Live Execution Commands (PowerShell)

```powershell
# 1. Start the pinned Ollama server (if not already running)
$env:OLLAMA_HOST = "127.0.0.1:11434"
ollama serve

# 2. Verify the pinned gpt-oss:20b model digest (must match f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe)
(Invoke-RestMethod -Uri "http://127.0.0.1:11434/api/tags").models | Where-Object { $_.name -eq "gpt-oss:20b" } | Select-Object name, digest

# 3. Execute the approved 48-cell benchmark
cd c:\CT502H\thesis-cti
.\.venv\Scripts\python.exe -m scripts.run_task03g_improved_benchmark --mode execute --authorize-live-task03g --expected-manifest-sha256 50acdc2519d2e20f057d692b70d6aade1555ba0e2d2d77390fc1217b20f7ac50

# 4. Monitor progress (in another PowerShell window)
Get-Content docs\research_refinement\task03g_runs\50acdc2519d2\TASK03G_PROGRESS.json

# 5. Safely resume an interrupted run (validates all existing responses and checkpoints first)
cd c:\CT502H\thesis-cti
.\.venv\Scripts\python.exe -m scripts.run_task03g_improved_benchmark --mode resume --authorize-live-task03g --expected-manifest-sha256 50acdc2519d2e20f057d692b70d6aade1555ba0e2d2d77390fc1217b20f7ac50

# 6. Finalize completed results without issuing any inference
cd c:\CT502H\thesis-cti
.\.venv\Scripts\python.exe -m scripts.run_task03g_improved_benchmark --mode finalize --expected-manifest-sha256 50acdc2519d2e20f057d692b70d6aade1555ba0e2d2d77390fc1217b20f7ac50
```

**Status:** `TASK03G_GATE2_RELEASE_READY`
