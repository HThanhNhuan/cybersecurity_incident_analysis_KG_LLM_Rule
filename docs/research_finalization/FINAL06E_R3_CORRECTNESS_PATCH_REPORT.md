# FINAL06E-R3 — Correctness Patch Report

1. **Phase 3 Execution-State Corrections (`frontend/src/components/workspace/E2MechanismWalkthroughCard.vue`):**
   - Removed the unsupported inference that `FAILED` + `structured_selection_response` + no rejection + no rule implies `COMPILATION_FAILURE`. Compilation failure now requires explicit Stage 10 (`RULE_COMPILED` status `FAILED`), `compilation_eligibility.eligible === false`, `compilation_error`, or explicit `COMPIL` error code.
   - Removed invented preflight reason/origin fallbacks (`INSUFFICIENT_EVIDENCE`, `PREFLIGHT_FEASIBILITY`); unavailable fields render `NOT_RECORDED`.
   - Added `executionContradictions` (`CONTRADICTORY_EXECUTION_EVIDENCE`) checking `provider_executed=false` vs `dispatch_count > 0` or `structured_selection_response`, `provider_executed=true` vs `dispatch_count=0`, and Stage 8 `abstained=true` vs provider execution/response. Stopped inferring provider execution solely from `rule_id`.

2. **Event Outcome Adapter (`frontend/src/utils/eventOutcomeAdapter.ts`):**
   - Extended contradiction detection to cover: `replay_status` vs `engine_status`, `matched` vs `predicted_positive`, `SKIPPED` ledger category vs `MATCH`, ground-truth polarity (`final_label` / `ground_truth_label` / `expected_label`) vs reconciled `TP/FP/TN/FN` classification, and `execution_error` vs incompatible successful outcomes.
   - Preserved missing event identities (`eventId: null`, rendered as `NOT_RECORDED`) and missing classifications (`reconciledOutcome: null`, rendered as `NOT_RECORDED`) without fabricating `EVENT_N` or `INDETERMINATE`.

3. **Minor Evaluation Layout Correction (`frontend/src/views/EvaluationView.vue`):**
   - Kept the unified searchable combobox and `minmax(260px, 28%) minmax(0, 1fr)` layout.
   - Made `.history-list` independently scrollable (`max-height: 620px; overflow-y: auto;`) and added `min-width: 0; overflow-wrap: anywhere;` to result panels and long identifiers to prevent horizontal page overflow.
