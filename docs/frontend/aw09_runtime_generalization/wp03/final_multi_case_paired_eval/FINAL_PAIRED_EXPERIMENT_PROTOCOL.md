# WP03 — Final Paired Experiment Protocol (`WP03_FINAL_MULTI_CASE_PAIRED_KG_EVAL_V1`)

**Manifest SHA-256:** `fc1638fde81d4a8868a2cc60aed1e83c4e992cc7c9317f611ee22c10647556b4`  
**Authorization Status:** `NOT_GRANTED` ([FINAL_PAIRED_AUTHORIZATION_PENDING.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/final_multi_case_paired_eval/FINAL_PAIRED_AUTHORIZATION_PENDING.json))

---

## 1. Unified Experimental Methodology (Identical Across M2 & M3)

- **Model & Runtime:** Local Ollama `gpt-oss:20b` (`MXFP4`, digest `f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe`, `num_gpu=0`, `num_ctx=16384`, `num_predict=8192`, `retries=0`, `fallback=false`, `repair=false`).
- **Generation Contract:** `grounded_predicate_selection_v1` (`LLMPredicateSelectionDraft.model_json_schema()`).
- **Materialization & Resolution:** `logsource_resolution_policy="deterministic_v1"` integrated directly into [run_wp03_local_campaign.py](file:///c:/CT502H/thesis-cti/scripts/run_wp03_local_campaign.py).
- **Verification & Replay:** Unmodified `IntegrationPreflightServiceC0`, `DetectionSpecValidator`, `DeterministicSigmaCompiler`, `PySigmaAdapter`, and `app44d_pipeline` (`replay_events` + `aggregate_replay_traces`).
- **Intended Difference:** M3 adds KG-derived reference context & graph relation (`DETECTS`) while sharing identical base observed telemetry and `GroundedPredicateRegistry.observed_predicates` with M2.

## 2. Achievable Cohort & Maximum Inference Budget

- **Generation-Eligible Positive Cases (`3` pairs = `6` requests):**
  - `case_01_powershell_encoded` (`SGD212_001` generation; `SGD212_002..015` replay)
  - `case_02_scheduled_task` (`SGD212_016` generation; `SGD212_017..030` replay)
  - `case_03_c2_network_connection` (`SGD212_031` generation; `SGD212_032..045` replay)
- **Insufficient-Evidence Abstention Controls (`2` pairs = `4` requests):**
  - `TICKET-LIVE-E2E-003` (`M2` / `M3`)
  - `TKT-8840` (`M2` / `M3`)
- **Total Proposed Paired Requests:** `10` (`6` positive generation-eligible + `4` abstention controls).

## 3. Predeclared Metrics, Aggregation & Stopping Rules

- **Metrics Reported Separately:** Generation yield, compilation yield, raw specification quality, conditional exact-match replay fidelity (`TP, FP, TN, FN, Precision, Recall, F1, FPR` on verified rules only — never on uncompiled rules), and unseen-variant detection (`N/A — 0 unseen positive variants in repo`).
- **Stopping Criteria:** Abort immediately on model digest mismatch, manifest/context/registry hash mismatch, token-budget breach, or `>2` consecutive provider transport/HTTP failures.
