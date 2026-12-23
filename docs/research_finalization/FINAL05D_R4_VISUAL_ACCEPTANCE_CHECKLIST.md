# FINAL-05D-R4 Benchmark Case Modal Visual Acceptance Checklist

> Status: **PENDING LIVE BROWSER VISUAL INSPECTION** (verified via TypeScript check, Vite build, mounted Vitest suites, and backend pytest; live browser visual inspection to be performed after FastAPI restart).

## Pre-Check
- [ ] Restart FastAPI so `http://127.0.0.1:8000` serves the updated `GET /api/v1/cases/e2-research/{case_id}/detail` with reconciled digests and `artifacts[]`.

## Modal & Library Checks
- [ ] Benchmark Library E2 table and card views display only `View Details` (no projection-triggering `Open` button).
- [ ] Clicking `View Details` opens the near-full-screen Azure Lavender modal (`95vw`, `92dvh`) with no raw JSON expanded by default.
- [ ] Switching tabs or cases resets the modal body scroll position to top.
- [ ] **Tab 1 (Overview):** `pub_01` and `pub_05` show `Parent process → Observed process` diagram and copyable command lines; `syn_06` shows `QueryName` without forcing process-creation fields.
- [ ] **Tab 2 (Evidence & Grounding):** `pub_01` shows 15 reference guidance entries, 3 graph membership cards (`G01`, `G02`, `G03`), `0 (verified)` model citations, behavioral requirements, and candidate registry table.
- [ ] **Tab 3 (Rule & Verification):** `pub_01` shows `Image endswith \bitsadmin.exe` `AND` `CommandLine contains transfer` + light YAML `CodeViewer`; `pub_04` / `syn_08` show abstention notice and no YAML.
- [ ] **Tab 4 (Evaluation):** `pub_01` shows `1 / 3` determinate coverage, `TN=1`, `Precision=N/A`, `Recall=N/A`, `F1=N/A`, `FPR=0.0000 (Denominator: 1 negative event(s))`; `pub_03` shows `Unavailable (NON_DETERMINATE_ONLY)`.
- [ ] **Tab 5 (Artifacts & Reproducibility):** Non-null SHA-256 digests with `VERIFIED_SHA256` badges and copy buttons; `pub_04` response shows `NOT_APPLICABLE_PREFLIGHT_ABSTENTION`.
