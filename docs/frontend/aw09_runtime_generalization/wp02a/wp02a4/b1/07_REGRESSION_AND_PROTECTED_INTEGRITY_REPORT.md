# AW09-WP02A.4-B1 — Regression and Protected Integrity Report

**Manifest Verification (`wp02a4_b1_protected_before.json` -> `wp02a4_b1_protected_after.json`):**
- **Total Protected Files:** `834` (includes `data/**`, `outputs/**`, `docs/research/**`, `docs/experiments/**`, `app44c_sup_v3_freeze_package/**`, `scratch/thesis_reference/**`, `AW08_C03_FINAL_CLOSURE_REVIEW.zip`, `wp01/**`, `wp02a0/**`, `wp02a1*`, `wp02a2/**`, `wp02a3/**`, `wp02a4/b0/**`, and `.env`)
- **Matched Unchanged:** `834`
- **Modified:** `0` (`[]`)
- **Missing:** `0` (`[]`)
- **Integrity Status:** `ok: true`

## Boundary Compliance

- `data/app.db` SHA-256 unchanged: `a2d15ee03f3a1ead7a6b876c90f1ebf6085893cd2ad5c7f250ea871ba994d3f5`.
- `.env` never read or exposed in logs, reports, or tests (`dotenv` suppressed in isolated runs).
- Zero database migrations, zero git commits/pushes/merges, zero live external LLM dispatches.
