# TASK 03J-C — Research Decision & Corrected Preflight Proposal

- **Additional LLM Inference Executed**: `0`
- **Original Task 03J-B First-Pass Result Preserved**: `0/15` across `M2_A`, `M3`, `M2_B` (prompt-schema contract regression, not a valid evaluation of BRG-DG).
- **Offline Recoverability**: `0` fully recoverable decisions (`33/37` unique responses / `35/48` cells structurally groundable in C0 diagnostic only, missing `detection_objective`; `4` unrecoverable; `9` deterministic preflight abstentions).

## Corrected Preflight Candidate (`corrected_preflight_release/`)

- **Manifest SHA-256**: `40e8763ba75cbca78e38223032af21e21fbc33827039a112b2acaedc893750a0`
- **All 48 System Messages & Schemas Validated**: `True` (`TASK03J_BRGDG_SYSTEM_PROMPT` + `build_brgdg_response_schema()` with 14 required top-level fields)
- **Proposed Inference Budget (NOT EXECUTED)**:
  - `NEW_LIVE_REQUEST`: `37`
  - `REUSED_IDENTICAL_BATCH_RESPONSE`: `2`
  - `DETERMINISTIC_PREFLIGHT_ABSTENTION`: `9`
  - `min_buffered_tokens = 3790`, `max_buffered_tokens = 6917`, `all_budget_safe = true` (`num_ctx = 16384`, `num_predict = 6144`)

## Recommendation

Preserve Task 03J-B as an implementation-incident baseline (`0%` coverage) and await explicit researcher authorization to execute a clean **37-request** live rerun using `corrected_preflight_release/` (`40e8763ba75cbca78e38223032af21e21fbc33827039a112b2acaedc893750a0`). No guarantee is made that a rerun will achieve `>=12/15` or `13/15`.
