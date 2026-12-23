# AW-08 C01 Cohort & Canonical Ownership Reconciliation

## 1. APP-4.4B Cohort Reconciliation (`B03`)

Reconciled strictly read-only across `outputs/experiments/kg_paired_ablation_results.json`, `outputs/experiments/app44b_kg_paired_ablation_snapshot.db`, and `data/app.db`:

- **Reported paired experiment (`kg_paired_ablation_results.json`):** `10` pairs (`20` paired `generation_runs`: `10` `FLAT_RETRIEVAL_NO_KG`, `10` `KG_ASSISTED`).
- **Exact run ID overlap in `app44b_kg_paired_ablation_snapshot.db`:** All `20/20` paired run IDs match `generation_runs.id` AND matching `ticket_id` (`14` `COMPLETED`, `6` `FAILED`).
- **Pre-existing baseline overlap (`data/app.db`):** `54` baseline rows carried into the snapshot DB (`51` `KG_ASSISTED`/`FLAT_RETRIEVAL_NO_KG` + `3` `FROZEN_DEMO`).
- **Exact accounting identity:** `20 + 54 = 74` total rows (`71` architecture-filtered `KG_ASSISTED` or `FLAT_RETRIEVAL_NO_KG` rows).
- **Scientific discrepancy preserved:** `APP44B-CLAIMED-RUNS` retains `RECALCULATION_DISCREPANT` comparing the `20` paired runs against `71` architecture-filtered snapshot rows in `docs/experiments/prospective_preflight/PREFLIGHT_READINESS_REPORT.md`.

### Pair Inventory (All 10 Pairs Verified Against Snapshot DB)

| Pair ID | Ticket ID | Cohort | Pair Classification | Flat / KG Snapshot Status |
| :--- | :--- | :--- | :--- | :--- |
| `PAIR-TICKET-LLM-001` | `TICKET-LLM-001` | `DIAGNOSTIC_REPLICATION` | `SAME_CONTEXT_SAME_RULE` | `COMPLETED` / `COMPLETED` |
| `PAIR-TICKET-ST2-002` | `TICKET-ST2-002` | `DIAGNOSTIC_REPLICATION` | `BOTH_ARMS_FAILED` | `FAILED` / `FAILED` |
| `PAIR-TICKET-DS-003` | `TICKET-DS-003` | `DIAGNOSTIC_REPLICATION` | `SAME_CONTEXT_SAME_RULE` | `COMPLETED` / `COMPLETED` |
| `PAIR-TICKET-LIVE-E2E-001` | `TICKET-LIVE-E2E-001` | `OPERATIONAL_EVALUATION` | `SAME_CONTEXT_SAME_RULE` | `COMPLETED` / `COMPLETED` |
| `PAIR-TICKET-LIVE-E2E-002` | `TICKET-LIVE-E2E-002` | `OPERATIONAL_EVALUATION` | `DIFFERENT_CONTEXT_SAME_RULE` | `COMPLETED` / `COMPLETED` |
| `PAIR-TICKET-LIVE-E2E-003` | `TICKET-LIVE-E2E-003` | `OPERATIONAL_EVALUATION` | `BOTH_ARMS_FAILED` | `FAILED` / `FAILED` |
| `PAIR-TICKET-LIVE-E2E-004` | `TICKET-LIVE-E2E-004` | `OPERATIONAL_EVALUATION` | `SAME_CONTEXT_SAME_RULE` | `COMPLETED` / `COMPLETED` |
| `PAIR-TICKET-LIVE-E2E-005` | `TICKET-LIVE-E2E-005` | `OPERATIONAL_EVALUATION` | `SAME_CONTEXT_SAME_RULE` | `COMPLETED` / `COMPLETED` |
| `PAIR-TICKET-RC1-GEN-001` | `TICKET-RC1-GEN-001` | `OPERATIONAL_EVALUATION` | `SAME_CONTEXT_SAME_RULE` | `COMPLETED` / `COMPLETED` |
| `PAIR-TICKET-DEMO-FINAL-001` | `TICKET-DEMO-FINAL-001` | `OPERATIONAL_EVALUATION` | `BOTH_ARMS_FAILED` | `FAILED` / `FAILED` |

## 2. Canonical Case 01–03 Ownership (`B06`)

Verified against `AUTHORITATIVE_CASE_RULE_BINDINGS`, live read-only `data/app.db`, Sigma YAML UUIDs, and `outputs/rule_evaluation/benchmark/labeled_events.jsonl` (no `ORDER BY version ASC LIMIT 1` heuristic):

| Case ID | DB Rule ID (`v1`) | Sigma YAML UUID | DB Ticket ID | Manifest Ticket ID | Evals / Replays / Events |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `case_01_powershell_encoded` | `6cb694b7-535c-5461-a920-b51bdeebd822` | `7483f79b-58bf-55aa-9326-b278000d43d9` | `TICKET-LLM-001` | `TICKET-LLM-001` | `3` / `2` / `6` |
| `case_02_scheduled_task` | `86978a21-bc70-5f69-9558-fb74db23993e` | `e6eabe28-81a5-5597-b51c-cc81142b3172` | `TICKET-ST2-002` | `TICKET-LLM-002` *(discrepancy preserved)* | `1` / `2` / `5` |
| `case_03_c2_network_connection` | `640bd46d-e4c3-539e-8534-b9b511db43e2` | `f8e70299-37c4-51c7-b2bd-706858d449f4` | `TICKET-DS-003` | `TICKET-LLM-003` *(discrepancy preserved)* | `1` / `2` / `4` |
