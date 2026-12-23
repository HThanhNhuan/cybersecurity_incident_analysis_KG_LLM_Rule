# FINAL-05D-R1 Functional Repair Report

## 1. Detection Rules Repairs (`RulesCatalogView.vue`, `RuleDetailView.vue`, `rules.ts`, `rules.py`)
- **Row Selection Root-Cause Fix:** Enabled `:clickable-rows="true"` and `:selected-row-key="rulesStore.selectedRuleId"` on `<DataTable>` in `frontend/src/views/RulesCatalogView.vue`, restoring click-based selection across all 4 rules (`LR-TKT-FINAL04C-SMOKE-003`, `LR-NET-C2-003`, `LR-WIN-SCHTASKS-002`, `LR-WIN-PS-001`). Added keyboard `Enter`/`Space` row activation and `tabindex="0"` in `frontend/src/components/common/DataTable.vue` when `clickableRows` is `true`.
- **Stale State & Silent Fallback Removal:** Updated `loadRuleWorkspace` in `frontend/src/stores/rules.ts` to clear `selectedRule`, `validations`, and `translations` immediately on selection change; removed `filteredCatalogRows[0]` fallback from `activeRule` in `RulesCatalogView.vue`; added explicit loading, unavailable, and failed states; added `evalRequestSeq` guard for rule evaluation history.
- **Metadata & Scientific Honesty:**
  - Added `ticket_severity` projection to `backend/api/schemas/rules.py` and `backend/api/routes/rules.py` (`_enrich_rule_summary`, `get_rule_detail`) with frontend `ticketService.get` fallback.
  - Parsed authoritative `level:` and `status:` from persisted `sigma_yaml` in `RulesCatalogView.vue` and `RuleDetailView.vue` so Run 003 displays Sigma YAML `level: informational` / `status: experimental` alongside Ticket Severity `HIGH` without mutating DB records.
  - Replaced misleading Validation tab labels with evidence-bound statuses (`LINKED_SPEC_ID`, `YAML_PRESENT`, `HASH_RECORDED`, `NOT_RECORDED` for missing `semantic_preserved`).
  - Added module-scoped light-theme overrides for `SearchField` and `FilterSelect` in `RulesCatalogView.vue`.

## 2. Evaluation Workbench Repairs (`evaluationWorkbench.ts`, `EvaluationView.vue`)
- **Canonical Route Context:** Normalized query parameters to `?ruleId=...&tab=...` (supporting legacy `?rule_id=...` and stripping it via `router.replace`) and cleared `inspectedEventId`/`inspectedEventDetail` whenever `store.ruleId` or `store.selectedEvaluation?.id` changes.
- **Parallel Read-Only History Loading:** Updated `setRuleId` in `frontend/src/stores/evaluationWorkbench.ts` to reset `selectedDatasetId`/`selectedDatasetVersion` and load both `loadReplayHistory()` and `loadEvaluationHistory()` in parallel via GET. Added `replayHistoryState` and `evaluationHistoryState` (`NOT_LOADED`, `LOADING`, `EMPTY`, `AVAILABLE`, `REQUEST_FAILED`) so tab badges never show `0` when unloaded or failed.
- **Selected Rule Summary & Layout Simplification:** Added a Selected Rule Metadata summary card via `ruleService.get`, moved manual UUID lookup (`#rule-id-input`) into collapsible `Advanced Lookup`, and removed the redundant `global-ledger-status-banner` from the default top view.
- **Replay Identity Audit:** Confirmed replay `bba5243c-b89a-4ac6-8ccc-78fd128eea03` in `data/app_ollama_smoke.db` belongs to Run 003's rule (`dba23720-bc8b-4679-bfb4-e5905f314087`), executed `2026-12-09 02:00:35.767296` UTC against `deviceprocessevents.jsonl` (`NO_MATCH`, `events_evaluated=4838`, `match_count=0`, `execution_error_count=0`).

## 3. Runtime & Invariance Notes
- **Service Restart Required:** FastAPI must be restarted to serve the new `ticket_severity` field from `backend/api/routes/rules.py` (though `RulesCatalogView.vue` includes a `ticketService.get` fallback).
- **Invariance Verified:** `data/app_ollama_smoke.db` counts remain `security_tickets=6, generation_runs=6, sigma_rules=4, validation_runs=4, evaluation_runs=4, replay_runs=4`; Run 003 YAML SHA-256 = `9da71c40e5b997af8e5751e0969826b9e51c0efbc57c94e5b9041c9d9ca0d944`; `evaluation_result.json` SHA-256 = `41b2b8fd384a1455537e41a29d82d85c7fc91273484eba2070d2507e8e07c4bb`.
