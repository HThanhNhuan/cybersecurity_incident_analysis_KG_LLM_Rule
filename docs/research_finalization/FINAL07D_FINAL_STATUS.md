# FINAL07D — Final Status

**Status**: **`FINAL07D_REGRESSION_EVALUATION_READY_FOR_REVIEW`**

## Verification Checklist
- [x] **Evidence Reconciliation**: Reconciled `FINAL07C` DB, artifacts, dispatch guard, model digest (`f38aa0c5...`), Stage 7 diagnostic parity, and fresh read-only SHA-256 of frozen E2 manifest (`e944ef14...`).
- [x] **`PRE-01` Discrepancy**: Root-caused read-only to `EnrichedTicket.observables` vs `e2_adapter.py` `getattr(enriched_ticket, "ticket", None)`.
- [x] **Isolated Regression Evaluation**: Executed `1` evaluation (`7b57d7ba-fcc2-480e-8cb8-9fa2c33ab302`) on `dcc394da-e58f-4715-be4b-e5af6ab46fc5` against `app_eval_smoke003_hidden_window_v1@1.0.0` in `data/app_final07c_verify.db` + `data/eval_env_final07d/` (`0` additional LLM dispatches).
- [x] **Run 003 Comparison**: `8/8` event-level agreement (`TP=2, FP=2, TN=3, FN=0`, `EV-08` excluded `UNKNOWN`, `P=0.50, R=1.00, F1=0.666667, FPR=0.40`).
- [x] **Invariance**: `data/app_ollama_smoke.db`, frozen E2 manifest, Run 003 Sigma YAML, and Run 003 `evaluation_result.json` hashes all verified `True`.
- [x] **Thesis Handoff**: All 6 evidence tiers separated with exact source artifacts, populations, and limitations.
