# FINAL06E-R2 — Confirmed Source Defects

1. **Evaluation Workbench (`EvaluationView.vue`):**
   - **E1:** Rule selector rendered `r.authoritative_case_id ? 'FROZEN_DEMO' : 'LIVE_E2'` instead of using `execution_origin` / `resolveRuleOriginKey`.
   - **E2:** Separate filter input + native `<select>` + adjacent UUID panel instead of a unified searchable combobox with compact expandable UUID lookup.
   - **E3:** `.workbench-two-col` used `minmax(260px, 28%) minmax(0, 72%)` instead of `minmax(260px, 28%) minmax(0, 1fr)`, and `View Evaluation Details` / `View Replay Details` sat in the global header instead of inside their selected-result panels.
   - **E4–E5:** `isReplayAlertMatch()` / `formatReplayOutcomeLabel()` did not handle historical E2 ledger fields (`replay_status`, `reconciled_outcome`, `final_label`, `ledger_category`, `event_uid`), and replay rendered default expanded `CodeViewer` cards named `alert_N.json` for every event.
   - **E6:** Ground-truth event table still contained `evRow.engine_status || (evRow.predicted_positive ? 'MATCH' : 'NO_MATCH')` truthiness fallback.
2. **Phase 3 (`E2MechanismWalkthroughCard.vue`):**
   - Inferred preflight abstention from `dispatch_count === 0` or `ABSTAINED` + missing artifacts, inferred post-dispatch failure from `FAILED`, and coerced missing arrays (`observed_facts`, `behavioral_requirements`, `canonical_candidates`) to `0`.
3. **Phase 5 (`Phase5Evaluation.vue`):**
   - Classified all `ABSTAINED` runs as `PREFLIGHT_ABSTAINED` and used hardcoded fallback strings `'INSUFFICIENT_EVIDENCE'` and `'VERIFICATION_REJECTED'` instead of `'REASON_NOT_RECORDED'`.
4. **Generation Run Inspector (`RunDetailTabsPanel.vue` & `GenerationRunDetailView.vue`):**
   - Grouped Stage 9 (`SPEC_VERIFIED`) with Stage 8 (`08–09`) instead of `08` (Detection Proposal) and `09–12` (Verification & Compilation), and labeled missing stage records `'NOT_EXECUTED'` instead of `'NOT_RECORDED'`.
