# WP03-GT Human Approval Checklist

- [x] **GT-01:** Authentic incident review pack exported for all 16 cases from `app_working.db::security_tickets` (`raw_content`, persisted vs. recomputed observables, actual persisted quality gate)
- [x] **GT-02:** Case-level annotation drafts prepared in `WP03_GT_CASE_LEVEL_ANNOTATION_DRAFTS.json` (all `DRAFT_PENDING_HUMAN_REVIEW`, isolated from runtime)
- [x] **GT-03:** Dataset independence reconciled (`5` `NO_PRIOR_EXPOSURE_FOUND_IN_AUDITED_SCOPE`, `11` `RETROSPECTIVE_REEVALUATION_ELIGIBLE` via `generation_runs` DB join + repo scan)
- [x] **GT-04:** Final operational `RawScore` rules (`T`, `L`, `P`, `C`, `G`, `U`) and `NOT_EVALUATED` missing-data policy frozen
- [x] **GT-05:** All 32 R1 paired requests verified against authentic DB `raw_content` with zero ground-truth leakage (`WP03_GT_REQUEST_AND_LEAKAGE_RECONCILIATION.json`)
- [x] **GT-06:** Human adjudication worksheet & blind scoring form prepared (`WP03_GT_HUMAN_ADJUDICATION_WORKSHEET.md`)
- [ ] **Human Adjudication:** Researcher records `APPROVE` / `APPROVE_WITH_REVISIONS` / `EXCLUDE` / `MARK_INSUFFICIENT` / `REQUEST_ADDITIONAL_REFERENCE` for all 16 cases (pending)
- [ ] **WP03-B Authorization:** Separate explicit human authorization for live paired campaign (pending)
