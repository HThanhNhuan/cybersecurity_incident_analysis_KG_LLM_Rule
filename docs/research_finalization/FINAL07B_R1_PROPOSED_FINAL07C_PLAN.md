# FINAL07B-R1 — Proposed FINAL07C Controlled Verification Plan (PROPOSAL ONLY — NOT EXECUTED)

## 1. Environment & Isolation
- **Database**: Isolated verification DB `data/app_final07c_verify.db` (never `data/app_ollama_smoke.db`).
- **Artifacts**: Isolated directory `data/run_artifacts_final07c/` (or isolated run UUIDs).
- **Methodology & Model**: `task03j_e2_brgdg_v1`, `provider_mode="ollama"`, `gpt-oss:20b` (`f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe`, `MXFP4`, `temperature=0.0`, `num_gpu=0`, `num_ctx=16384`, `num_predict=6144`).
- **Evidence**: Real `HybridRetrievalService` + `GraphService` only; no evaluation labels or expected Sigma rules as generation evidence.

## 2. Three-Tier Verification Matrix

### Group A — Negative Authorization Checks (0 LLM Dispatches Expected)
1. **NEG-01**: `"No schtasks.exe execution was observed."` -> Expect `authorized_observed_count = 0`, `ABSTAINED` (`PREFLIGHT_FEASIBILITY`), `0` Ollama calls.
2. **NEG-02**: `"The analyst observed a filename in documentation: schtasks.exe."` -> Expect `authorized_observed_count = 0`, `ABSTAINED` (`PREFLIGHT_FEASIBILITY`), `0` Ollama calls.

### Group B — Deterministic Preflight Insufficient-Evidence Checks (0 LLM Dispatches Expected)
1. **PRE-01**: `"Observed schtasks.exe /Create configuring scheduled task persistence."` (no structured `CommandLine`) -> Expect `authorized_observed_count = 1` (`Image: schtasks.exe`), `stage7_diagnostics` persisted, `ABSTAINED` (`INSUFFICIENT_EVIDENCE` on `REQ_02`), `0` Ollama calls.

### Group C — Structured Positive Control (Maximum 1 Authorized Ollama Dispatch)
1. **POS-01**: Synthetic structured `process_creation` ticket with explicit `Platform: windows`, `Logsource: process_creation`, `Image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, `CommandLine: powershell.exe -WindowStyle Hidden` -> Expect `authorized_observed_count = 1` (`STRUCTURED_TELEMETRY`), `FEASIBLE`, **at most 1** `/api/chat` dispatch, C0 + behavioral verification + `stage7_diagnostics` persisted in `requirements.json` and API response.

## 3. Stopping Conditions
- Maximum total real Ollama `/api/chat` dispatches across `FINAL07C`: **1** (Group C only).
- Abort immediately if any Group A or Group B case reaches Stage 8 (`DRAFT_GENERATED`) or if `stage7_diagnostics` is missing from `e2-investigation`.
