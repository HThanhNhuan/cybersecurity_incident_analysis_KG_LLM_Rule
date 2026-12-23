# SIGMAGEN — TASK 03I-C FINAL RELEASE REPORT

## 1. Release Summary

Task 03I-C final paired benchmark release preflight is complete with **zero additional LLM inference** (`additional_llm_inference_executed = 0`) and **bit-for-bit preservation** of all historical Task 03C, Task 03G, Task 03H-C, Task 03I-A, and Task 03I-B artifacts.

- **Exact Execution Manifest SHA-256:** `860900498e6a8f303054ab1b1d3defe86035ca862c65ec303200802d7f8b5434` ([TASK03I_C_EXECUTION_MANIFEST.json](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03i_c_final_release/TASK03I_C_EXECUTION_MANIFEST.json))
- **Actual Unique Inference Budget ([TASK03I_C_DISPATCH_PLAN.json](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03i_c_final_release/TASK03I_C_DISPATCH_PLAN.json)):** `38` `NEW_LIVE_REQUEST` + `4` `REUSED_IDENTICAL_BATCH_RESPONSE` + `6` `DETERMINISTIC_PREFLIGHT_ABSTENTION` = `48` cells.
- **Context Budget Range ([TASK03I_C_CONTEXT_BUDGET_REPORT.json](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03i_c_final_release/TASK03I_C_CONTEXT_BUDGET_REPORT.json)):** `all_budget_safe: true`, buffered input tokens **`2,270` – `6,334`** (within `num_ctx=16384`, `num_predict=6144`).
- **Offline Feasibility (15 Positive Cases per Config, `M2_A`/`M3`/`M2_B` identical):**
  - Complete C0 Feasibility & Direct Downstream Eligibility: **13/15 (86.67%)**
  - Full Shared-Path Witness Eligibility: **11/15 (73.33%)**
  - Extracted Lexical Requirement Support: **12/15 (80.00%)**
  - `SYN08` Control: `EMPTY_REGISTRY` (`DETERMINISTIC_PREFLIGHT_ABSTENTION`)
- **Pinned Runtime:** `gpt-oss:20b` (`f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe`, `MXFP4`, `temperature=0.0`, `num_gpu=0`, `num_ctx=16384`, `num_predict=6144`, `retries=0`, `fallback=false`, `automatic_repair=false`).

---

## 2. Researcher-Controlled PowerShell Execution Commands

```powershell
# 1. Start Ollama with OLLAMA_MODELS=D:\Ollama\models
$env:OLLAMA_MODELS = "D:\Ollama\models"
$env:OLLAMA_HOST = "127.0.0.1:11434"
ollama serve

# 2. Verify exact gpt-oss:20b model digest (f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe)
(Invoke-RestMethod -Uri "http://127.0.0.1:11434/api/tags").models | Where-Object { $_.name -eq "gpt-oss:20b" } | Select-Object name, digest

# 3. Verify Task 03I-C Execution Manifest SHA-256 (860900498e6a8f303054ab1b1d3defe86035ca862c65ec303200802d7f8b5434)
Get-FileHash docs\research_refinement\task03i_c_final_release\TASK03I_C_EXECUTION_MANIFEST.json -Algorithm SHA256

# 4. Execute the full paired 48-cell benchmark (38 unique live requests)
cd c:\CT502H\thesis-cti
.\.venv\Scripts\python.exe -m scripts.run_task03i_final_benchmark --mode execute --authorize-live-task03i --expected-manifest-sha256 860900498e6a8f303054ab1b1d3defe86035ca862c65ec303200802d7f8b5434

# 5. Monitor progress & durable dispatch journal
Get-Content docs\research_refinement\task03i_runs\860900498e6a\TASK03I_PROGRESS.json
Get-Content docs\research_refinement\task03i_runs\860900498e6a\TASK03I_C_DISPATCH_JOURNAL.jsonl

# 6. Safely resume an interrupted run
.\.venv\Scripts\python.exe -m scripts.run_task03i_final_benchmark --mode resume --authorize-live-task03i --expected-manifest-sha256 860900498e6a8f303054ab1b1d3defe86035ca862c65ec303200802d7f8b5434

# 7. Finalize without additional inference
.\.venv\Scripts\python.exe -m scripts.run_task03i_final_benchmark --mode finalize --expected-manifest-sha256 860900498e6a8f303054ab1b1d3defe86035ca862c65ec303200802d7f8b5434
```

**Status:** `TASK03I_C_FINAL_RELEASE_READY`
