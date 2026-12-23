# WP03-GT Dataset Independence Reconciliation

## 1. Key Discovery: `generation_runs` DB Join Reclassifies 3 Tickets

Joining `data/runtime/app_working.db::security_tickets` with `generation_runs` revealed that `TICKET-LIVE-NET-001`, `TICKET-LIVE-NEG-001`, and `TICKET-LIVE-NEG-002` each have `1` prior `generation_runs` record in the database (`WP03_GT_SOURCE_PROVENANCE_MANIFEST.json`).

Accordingly, the 16 candidates partition as:
- **`NO_PRIOR_EXPOSURE_FOUND_IN_AUDITED_SCOPE` (`5` cases):** `TKT-8841`, `TKT-8840`, `TKT-8839`, `TKT-8838`, `TKT-8837` (zero file hits in audited repo dirs AND zero `generation_runs` rows in `app_working.db`, zero alternate IDs with identical `raw_content`, zero exact match in `evidence_catalog_cache.json`).
- **`RETROSPECTIVE_REEVALUATION_ELIGIBLE` (`11` cases):** `TICKET-LIVE-NET-001`, `TICKET-LIVE-NEG-001`, `TICKET-LIVE-NEG-002`, `TICKET-LLM-001`, `TICKET-ST2-002`, `TICKET-LIVE-E2E-001`–`004`, `TICKET-DEMO-FINAL-001`, `TICKET-RC1-GEN-001`.

## 2. Audit Scope & Limitations

- Audited: `data/runtime/app_working.db` (`security_tickets` + `generation_runs`), `outputs/retrieval_v1/evidence_catalog_cache.json`, and text/JSON/Python files `<= 2 MB` in `outputs/`, `tests/`, `datasets/` (excluding `inspect_evals/`), and `scripts/` (excluding `run_wp03_*`).
- Limitation: Files `> 2 MB`, `datasets/inspect_evals/`, and external/untracked logs were not scanned; hence the conservative label `NO_PRIOR_EXPOSURE_FOUND_IN_AUDITED_SCOPE` is used instead of `VERIFIED_HELD_OUT`.
